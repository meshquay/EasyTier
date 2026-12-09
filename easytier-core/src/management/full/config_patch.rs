use std::{fmt::Debug, sync::Arc};

use anyhow::Context as _;
use easytier_proto::api::config::{
    self, AclPatch, ConfigPatchAction, ExitNodePatch, InstanceConfigPatch, PatchConfigResponse,
    Patchable, PortForwardPatch, ProxyNetworkPatch, RoutePatch, UrlPatch, VpnPortalClientPatch,
};
use easytier_proto::common::FlagsPatch;
use optionize::Optionized as _;
use sha2::{Digest as _, Sha256};

use crate::{
    config::{
        peers::AclRuleConfig,
        runtime::CoreInstanceRuntimeConfig,
        toml::{ConfigLoader as _, TomlConfig},
    },
    instance::{CoreInstance, CoreInstanceConfig, CoreInstanceHost, CoreInstanceState},
    peers::credential_manager::CredentialManager,
};

#[async_trait::async_trait]
pub trait ConfigPatchPersistence: Send + Sync {
    async fn persist(&self, instance_id: uuid::Uuid, config: &TomlConfig) -> anyhow::Result<()>;

    /// Giga R2: persists the configuration after an ACL-only patch. Its only
    /// caller is `apply_acl_patch`, which `apply_config_patch` reaches only for
    /// a patch that passes `is_acl_only_patch`. The default is [`Self::persist`];
    /// the process-level persistence lets a config with no file (stdin, as the
    /// R2 runner launches the core) keep such a patch in memory only.
    async fn persist_acl_only(
        &self,
        instance_id: uuid::Uuid,
        config: &TomlConfig,
    ) -> anyhow::Result<()> {
        self.persist(instance_id, config).await
    }
}

/// Receipt of one config patch (Giga). The ACL fields always describe the ACL
/// that is in effect when the patch returns.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigPatchReceipt {
    /// The patch changed the configuration. False for a stale or repeated ACL
    /// revision and for a rejected ACL.
    pub applied: bool,
    pub acl_requested_revision: u64,
    pub acl_applied_revision: u64,
    pub acl_sha256: String,
    /// The requested ACL was rejected; the previous ACL stays in effect.
    pub acl_rolled_back: bool,
}

impl From<ConfigPatchReceipt> for PatchConfigResponse {
    fn from(receipt: ConfigPatchReceipt) -> Self {
        Self {
            applied: receipt.applied,
            acl_requested_revision: receipt.acl_requested_revision,
            acl_applied_revision: receipt.acl_applied_revision,
            acl_sha256: receipt.acl_sha256,
            acl_rolled_back: receipt.acl_rolled_back,
        }
    }
}

/// ACL revisions are stored in the TOML configuration, whose integers are
/// signed 64-bit.
const MAX_ACL_REVISION: u64 = i64::MAX as u64;

/// True when the patch carries nothing but its ACL section. An ACL patch is
/// applied on its own so its receipt describes exactly one change.
fn is_acl_only_patch(patch: &InstanceConfigPatch) -> bool {
    let mut rest = patch.clone();
    rest.acl = None;
    rest == InstanceConfigPatch::default()
}

/// Lowercase hex SHA-256 of the ACL, TCP whitelist and UDP whitelist in
/// effect (same input format as Giga 2.6.3).
pub(crate) fn acl_config_hash(config: &TomlConfig) -> String {
    let payload = format!(
        "{:?}|{:?}|{:?}",
        config.get_acl(),
        config.get_tcp_whitelist(),
        config.get_udp_whitelist()
    );
    let digest = Sha256::digest(payload.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn applied_acl_revision(config: &TomlConfig) -> u64 {
    config.get_acl_revision().unwrap_or(0)
}

fn current_acl_receipt(config: &TomlConfig) -> ConfigPatchReceipt {
    ConfigPatchReceipt {
        applied: true,
        acl_applied_revision: applied_acl_revision(config),
        acl_sha256: acl_config_hash(config),
        ..Default::default()
    }
}

pub async fn apply_config_patch<H>(
    instance: &Arc<CoreInstance<H>>,
    patch: InstanceConfigPatch,
    persistence: Option<&dyn ConfigPatchPersistence>,
) -> anyhow::Result<ConfigPatchReceipt>
where
    H: CoreInstanceHost,
{
    let _operation = instance.operation.lock().await;
    if instance.state() != CoreInstanceState::Running {
        anyhow::bail!("instance is not ready; config patch rejected");
    }

    let config = instance
        .toml_config()
        .ok_or_else(|| anyhow::anyhow!("shared TOML configuration is not available"))?;
    if patch.acl.is_some() {
        if !is_acl_only_patch(&patch) {
            anyhow::bail!("ACL patch must not be mixed with other config patch sections");
        }
        return apply_acl_patch(instance, &config, patch, persistence).await;
    }
    let candidate = config.detached_snapshot();
    let parsed_prefix =
        parse_ipv6_public_addr_prefix_patch(patch.ipv6_public_addr_prefix.as_deref())?;
    // Take the credential set out first so the host-facing copy below never
    // clones secret material.
    let mut patch = patch;
    let managed_credentials = patch.managed_credentials.take();
    let patch_for_host = patch_without_managed_credentials(&patch);

    // Preserve the existing ordered partial-commit contract: earlier valid
    // sub-patches remain applied if a later sub-patch fails.
    let patch_result: anyhow::Result<(bool, bool)> = async {
        if !patch.port_forwards.is_empty() {
            patch_port_forwards(&candidate, patch.port_forwards)?;
            // Port forwards have fallible host resources. Reserve them before the
            // durable write, then commit resources and readback together. A failed
            // bind or persistence operation must leave the previous rule usable.
            let normalized = validate_candidate(instance, &candidate)?;
            let runtime = runtime_config_from_normalized(&normalized);
            #[cfg(feature = "proxy-smoltcp-stack")]
            let prepared = instance.prepare_port_forwards(&runtime).await?;
            persist_candidate_if_changed(instance, &config, &candidate, persistence).await?;
            instance
                .commit_runtime_config_under_operation(
                    runtime,
                    #[cfg(feature = "proxy-smoltcp-stack")]
                    prepared,
                    || config.replace_from_snapshot(&candidate),
                )
                .await?;
        }

        let result = patch_proxy_networks(&candidate, patch.proxy_networks);
        validate_persist_and_commit_candidate(instance, &config, &candidate, persistence).await?;
        result?;

        let result = patch_routes(&candidate, patch.routes, patch.enable_manual_routes);
        validate_persist_and_commit_candidate(instance, &config, &candidate, persistence).await?;
        result?;

        let result = patch_exit_nodes_config(&candidate, patch.exit_nodes);
        let normalized =
            validate_persist_and_commit_candidate(instance, &config, &candidate, persistence)
                .await?;
        result?;
        instance
            .update_exit_nodes(normalized.peer.exit_nodes.clone())
            .await;

        let result = patch_mapped_listeners(&candidate, patch.mapped_listeners);
        validate_persist_and_commit_candidate(instance, &config, &candidate, persistence).await?;
        result?;

        patch_connectors(instance, patch.connectors)?;

        let mut provider_config_changed = false;
        if let Some(hostname) = patch.hostname {
            candidate.set_hostname(Some(hostname));
        }
        if let Some(dns) = &patch.dns {
            patch_dns(&candidate, dns)?;
        }
        if let Some(ipv4) = patch.ipv4
            && !candidate.get_dhcp()
        {
            candidate.set_ipv4(Some(ipv4.into()));
        }
        if let Some(ipv6) = patch.ipv6
            && !candidate.get_dhcpv6()
        {
            candidate.set_ipv6(Some(ipv6.into()));
        }
        candidate.patch_flags(FlagsPatch {
            disable_relay_data: patch.disable_relay_data,
            prefer_peer_relay: patch.prefer_peer_relay,
            ..Default::default()
        });
        if let Some(enabled) = patch.ipv6_public_addr_provider {
            candidate.set_ipv6_public_addr_provider(enabled);
            provider_config_changed = true;
        }
        if let Some(enabled) = patch.ipv6_public_addr_auto {
            candidate.set_ipv6_public_addr_auto(enabled);
        }
        if let Some(prefix) = parsed_prefix {
            candidate.set_ipv6_public_addr_prefix(prefix);
            provider_config_changed = true;
        }
        let mut managed_credentials_changed = false;

        // Runs last so client validation sees the fully patched candidate,
        // including routes and the node IPv4 set earlier in this request.
        if !patch.vpn_portal_clients.is_empty() {
            let previous = config.detached_snapshot();
            apply_vpn_portal_client_patches(&candidate, patch.vpn_portal_clients)?;
            // Deep-validate and durably persist before hot-applying. A failed
            // write leaves the live Portal untouched. If the host rejects the
            // hot update, restore the previous durable snapshot before
            // returning so a later patch cannot overwrite from stale shared
            // state and a restart cannot apply a rejected client set.
            let normalized = validate_candidate(instance, &candidate)?;
            persist_candidate_if_changed(instance, &config, &candidate, persistence).await?;
            #[cfg(feature = "vpn-portal")]
            {
                let portal = normalized
                    .vpn_portal
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("VPN portal is not configured"))?;
                if let Err(error) = instance
                    .update_vpn_portal_clients(
                        portal.clients,
                        &runtime_config_from_normalized(&normalized),
                    )
                    .await
                {
                    if let Some(persistence) = persistence
                        && let Err(rollback_error) =
                            persistence.persist(instance.instance_id(), &previous).await
                    {
                        return Err(error.context(format!(
                            "failed to restore durable configuration after VPN portal update: \
                             {rollback_error:#}"
                        )));
                    }
                    return Err(error);
                }
            }
            #[cfg(not(feature = "vpn-portal"))]
            {
                let _ = normalized;
            }
            config.replace_from_snapshot(&candidate);
        }

        if let Some(managed) = &managed_credentials {
            // Managed credential patch transaction: validate and reserve →
            // persist → install. The reservation prevents base or ephemeral
            // credential mutations from invalidating the replacement while
            // the durable write is in flight, without holding a synchronous
            // lock across the await. Dropping the replacement before install
            // releases the reservation.
            //
            // Accepted consistency limits:
            //
            // 1. A persistence implementation may finish its write after this
            //    RPC future is cancelled. The reservation is then released and
            //    the running instance keeps its previous credentials even if
            //    the durable file contains the replacement. A retry, controller
            //    reconcile, or restart is required to converge; until then a
            //    removed credential may remain trusted by the running instance.
            //
            // 2. This instance operation is not serialized with a process-level
            //    instance overwrite. The built-in web reconciler serializes its
            //    own actions, but independently concurrent admin RPCs are
            //    last-writer-wins and may leave the running instance and durable
            //    file on different config generations. A restart aligns runtime
            //    with the file; controller reconcile is required to restore its
            //    desired generation.
            let credential_manager = instance.credential_manager();
            let entries = managed
                .entries
                .iter()
                .map(|credential| credential.clone().upgrade())
                .collect::<Result<Vec<_>, _>>()?;
            let replacement = credential_manager
                .validate_managed_credentials(&entries)
                .map_err(anyhow::Error::msg)?;
            candidate.set_managed_credentials(entries);
            validate_candidate(instance, &candidate)?;
            // When durable storage is configured, persist before installing
            // secret authority so a successful replacement survives restart.
            if let Some(persistence) = persistence {
                persistence
                    .persist(instance.instance_id(), &candidate)
                    .await?;
            }
            config.replace_from_snapshot(&candidate);
            managed_credentials_changed =
                CredentialManager::install_managed_credentials(replacement);
        } else {
            validate_persist_and_commit_candidate(instance, &config, &candidate, persistence)
                .await?;
        }
        let normalized = validate_candidate(instance, &candidate)?;
        let runtime = runtime_config_from_normalized(&normalized);
        if patch_for_host != InstanceConfigPatch::default() {
            instance
                .instance_runtime
                .synchronize_config(&patch_for_host, &runtime);
        }
        Ok((provider_config_changed, managed_credentials_changed))
    }
    .await;

    instance
        .update_runtime_config_under_operation(runtime_config_from_toml(instance, &config)?)
        .await?;
    let (provider_config_changed, managed_credentials_changed) = patch_result?;
    if patch_for_host != InstanceConfigPatch::default() {
        instance
            .instance_runtime
            .publish_config_patch(patch_for_host);
    }
    if managed_credentials_changed {
        instance.notify_credential_changed();
    }
    #[cfg(feature = "public-ipv6-provider")]
    if provider_config_changed && instance.state() == CoreInstanceState::Running {
        instance.reconcile_public_ipv6_provider().await;
    }
    #[cfg(not(feature = "public-ipv6-provider"))]
    let _ = provider_config_changed;
    Ok(current_acl_receipt(&config))
}

/// Applies an ACL-only patch with Giga's revision contract (Giga ae2f368,
/// 2.6.3 `InstanceConfigPatcher::patch_acl`):
///
/// - the revision must be newer than the applied one; an equal or older
///   revision changes nothing and reports the applied revision (idempotent
///   repeat, stale reject);
/// - an ACL that does not build or validate changes nothing and reports a
///   rollback;
/// - the applied revision is written with the ACL in the same durable
///   configuration write, so a restart cannot accept an older patch.
async fn apply_acl_patch<H>(
    instance: &Arc<CoreInstance<H>>,
    config: &TomlConfig,
    patch: InstanceConfigPatch,
    persistence: Option<&dyn ConfigPatchPersistence>,
) -> anyhow::Result<ConfigPatchReceipt>
where
    H: CoreInstanceHost,
{
    let acl_patch = patch.acl.clone().expect("caller checked the ACL section");
    let current_revision = applied_acl_revision(config);
    let requested_revision = match acl_patch.revision {
        Some(revision) => revision,
        None => current_revision.saturating_add(1),
    };
    if requested_revision > MAX_ACL_REVISION {
        anyhow::bail!(
            "ACL revision {requested_revision} exceeds the supported maximum {MAX_ACL_REVISION}"
        );
    }
    let unchanged = |rolled_back| ConfigPatchReceipt {
        applied: false,
        acl_requested_revision: requested_revision,
        acl_applied_revision: current_revision,
        acl_sha256: acl_config_hash(config),
        acl_rolled_back: rolled_back,
    };
    if requested_revision <= current_revision {
        return Ok(unchanged(false));
    }

    let candidate = config.detached_snapshot();
    let normalized = match patch_acl(&candidate, Some(acl_patch)).and_then(|()| {
        candidate.set_acl_revision(Some(requested_revision));
        validate_candidate(instance, &candidate)
    }) {
        Ok(normalized) => normalized,
        Err(error) => {
            tracing::warn!(
                ?error,
                requested_revision,
                current_revision,
                "ACL patch rejected; the previous ACL stays in effect"
            );
            return Ok(unchanged(true));
        }
    };

    // Same order as a port-forward patch: reserve host resources, write the
    // ACL and its revision in one durable write, then publish the runtime ACL
    // and the shared configuration together. A failed write leaves the file
    // and the running instance unchanged.
    let runtime = runtime_config_from_normalized(&normalized);
    #[cfg(feature = "proxy-smoltcp-stack")]
    let prepared = instance.prepare_port_forwards(&runtime).await?;
    // `persist_candidate_if_changed`, through `persist_acl_only`.
    if config.dump() != candidate.dump()
        && let Some(persistence) = persistence
    {
        persistence
            .persist_acl_only(instance.instance_id(), &candidate)
            .await?;
    }
    let published = std::sync::atomic::AtomicBool::new(false);
    let committed = instance
        .commit_runtime_config_under_operation(
            runtime.clone(),
            #[cfg(feature = "proxy-smoltcp-stack")]
            prepared,
            || {
                config.replace_from_snapshot(&candidate);
                published.store(true, std::sync::atomic::Ordering::Relaxed);
            },
        )
        .await;
    if let Err(error) = committed {
        // Restore the file only if the new ACL was not published; otherwise
        // the file already matches the running ACL.
        if !published.load(std::sync::atomic::Ordering::Relaxed)
            && let Some(persistence) = persistence
            && let Err(restore_error) = persistence
                .persist_acl_only(instance.instance_id(), config)
                .await
        {
            return Err(error.context(format!(
                "failed to restore durable configuration after ACL update: {restore_error:#}"
            )));
        }
        return Err(error);
    }
    instance
        .instance_runtime
        .synchronize_config(&patch, &runtime);
    instance.instance_runtime.publish_config_patch(patch);

    Ok(ConfigPatchReceipt {
        applied: true,
        acl_requested_revision: requested_revision,
        acl_applied_revision: requested_revision,
        acl_sha256: acl_config_hash(config),
        acl_rolled_back: false,
    })
}

fn patch_dns(
    candidate: &TomlConfig,
    patch: &easytier_proto::core_config::DnsConfigRaw,
) -> anyhow::Result<()> {
    if patch.zone.is_none() && patch.domain.is_none() {
        return Ok(());
    }

    let mut dns = candidate.get_dns().unwrap_or_default();
    if let Some(zones) = &patch.zone {
        dns.zone = Some(zones.clone());
    }
    if let Some(domain) = &patch.domain {
        dns.domain = Some(domain.clone());
    }
    crate::config::dns::compile_dns(&dns)?;
    candidate.set_dns(Some(dns));
    Ok(())
}

fn patch_without_managed_credentials(patch: &InstanceConfigPatch) -> InstanceConfigPatch {
    let mut patch = patch.clone();
    patch.managed_credentials = None;
    patch
}

fn validate_candidate<H>(
    instance: &CoreInstance<H>,
    candidate: &TomlConfig,
) -> anyhow::Result<CoreInstanceConfig>
where
    H: CoreInstanceHost,
{
    let normalized = CoreInstanceConfig::from_toml_with_host(candidate, instance.host_config())?;
    let runtime = runtime_config_from_normalized(&normalized);
    runtime.services.public_ipv6_provider.validate()?;
    instance.validate_runtime_config_capabilities(&runtime)?;
    Ok(normalized)
}

async fn validate_persist_and_commit_candidate<H>(
    instance: &CoreInstance<H>,
    shared: &TomlConfig,
    candidate: &TomlConfig,
    persistence: Option<&dyn ConfigPatchPersistence>,
) -> anyhow::Result<CoreInstanceConfig>
where
    H: CoreInstanceHost,
{
    let normalized = validate_candidate(instance, candidate)?;
    if persist_candidate_if_changed(instance, shared, candidate, persistence).await? {
        shared.replace_from_snapshot(candidate);
    }
    Ok(normalized)
}

async fn persist_candidate_if_changed<H>(
    instance: &CoreInstance<H>,
    shared: &TomlConfig,
    candidate: &TomlConfig,
    persistence: Option<&dyn ConfigPatchPersistence>,
) -> anyhow::Result<bool>
where
    H: CoreInstanceHost,
{
    if shared.dump() == candidate.dump() {
        return Ok(false);
    }
    if let Some(persistence) = persistence {
        persistence
            .persist(instance.instance_id(), candidate)
            .await?;
    }
    Ok(true)
}

fn runtime_config_from_toml<H>(
    instance: &CoreInstance<H>,
    config: &TomlConfig,
) -> anyhow::Result<CoreInstanceRuntimeConfig>
where
    H: CoreInstanceHost,
{
    let normalized = CoreInstanceConfig::from_toml_with_host(config, instance.host_config())?;
    Ok(runtime_config_from_normalized(&normalized))
}

pub(super) fn runtime_config_from_normalized(
    config: &CoreInstanceConfig,
) -> CoreInstanceRuntimeConfig {
    CoreInstanceRuntimeConfig {
        services: config.connectivity.runtime.clone(),
        peer: Arc::new(config.peer.snapshot.clone()),
    }
}

fn parse_ipv6_public_addr_prefix_patch(
    prefix: Option<&str>,
) -> anyhow::Result<Option<Option<cidr::Ipv6Cidr>>> {
    let Some(prefix) = prefix else {
        return Ok(None);
    };
    let prefix = prefix.trim();
    if prefix.is_empty() {
        return Ok(Some(None));
    }
    Ok(Some(Some(prefix.parse().with_context(|| {
        format!("failed to parse ipv6 public address prefix: {prefix}")
    })?)))
}

fn trace_patchables<T: Debug>(patches: &[Patchable<T>]) {
    for patch in patches {
        match patch.action {
            Some(ConfigPatchAction::Add) | Some(ConfigPatchAction::Remove) => {
                if let Some(value) = &patch.value {
                    tracing::info!(?patch.action, ?value, "applying configuration patch");
                } else {
                    tracing::warn!(?patch.action, "ignored configuration patch without value");
                }
            }
            Some(ConfigPatchAction::Clear) => {
                tracing::info!("clearing configuration collection");
            }
            None => tracing::warn!("ignored invalid configuration patch action"),
        }
    }
}

#[cfg(test)]
mod managed_credential_tests {
    use easytier_proto::api::manage::ManagedCredentialSet;

    use super::*;

    #[test]
    fn event_patch_drops_managed_credential_secrets() {
        let patch = InstanceConfigPatch {
            managed_credentials: Some(ManagedCredentialSet::default()),
            ..Default::default()
        };

        assert!(
            patch_without_managed_credentials(&patch)
                .managed_credentials
                .is_none()
        );
    }
}

fn patch_port_forwards(config: &TomlConfig, patches: Vec<PortForwardPatch>) -> anyhow::Result<()> {
    if patches.is_empty() {
        return Ok(());
    }
    let mut current = config.get_port_forwards();
    let patches = patches
        .into_iter()
        .map(|patch| Patchable {
            action: ConfigPatchAction::try_from(patch.action).ok(),
            value: patch.cfg.map(Into::into),
        })
        .collect::<Vec<_>>();
    trace_patchables(&patches);
    config::patch_vec(&mut current, patches);
    config.set_port_forwards(current);
    Ok(())
}

fn patch_acl(config: &TomlConfig, patch: Option<AclPatch>) -> anyhow::Result<()> {
    let Some(patch) = patch else {
        return Ok(());
    };
    let mut acl = AclRuleConfig {
        acl: config.get_acl(),
        tcp_whitelist: config.get_tcp_whitelist(),
        udp_whitelist: config.get_udp_whitelist(),
        whitelist_priority: None,
    };
    if let Some(next) = patch.acl {
        acl.acl = Some(next);
    }
    if !patch.tcp_whitelist.is_empty() {
        let patches = patch
            .tcp_whitelist
            .into_iter()
            .map(Into::into)
            .collect::<Vec<_>>();
        trace_patchables(&patches);
        config::patch_vec(&mut acl.tcp_whitelist, patches);
    }
    if !patch.udp_whitelist.is_empty() {
        let patches = patch
            .udp_whitelist
            .into_iter()
            .map(Into::into)
            .collect::<Vec<_>>();
        trace_patchables(&patches);
        config::patch_vec(&mut acl.udp_whitelist, patches);
    }
    acl.build()?;
    config.set_acl(acl.acl);
    config.set_tcp_whitelist(acl.tcp_whitelist);
    config.set_udp_whitelist(acl.udp_whitelist);
    Ok(())
}

fn patch_proxy_networks(
    config: &TomlConfig,
    patches: Vec<ProxyNetworkPatch>,
) -> anyhow::Result<()> {
    for patch in patches {
        match ConfigPatchAction::try_from(patch.action) {
            Ok(ConfigPatchAction::Add) => {
                let Some(cidr) = patch.cidr.map(Into::into) else {
                    tracing::warn!("ignored proxy-network add without CIDR");
                    continue;
                };
                config.add_proxy_cidr(cidr, patch.mapped_cidr.map(Into::into))?;
            }
            Ok(ConfigPatchAction::Remove) => {
                let Some(cidr) = patch.cidr.map(Into::into) else {
                    tracing::warn!("ignored proxy-network remove without CIDR");
                    continue;
                };
                config.remove_proxy_cidr(cidr);
            }
            Ok(ConfigPatchAction::Clear) => config.clear_proxy_cidrs(),
            Err(_) => tracing::warn!(
                action = patch.action,
                "ignored invalid proxy-network action"
            ),
        }
    }
    Ok(())
}

fn patch_routes(
    config: &TomlConfig,
    patches: Vec<RoutePatch>,
    enable_manual_routes: Option<bool>,
) -> anyhow::Result<()> {
    if patches.is_empty() && enable_manual_routes.is_none() {
        return Ok(());
    }
    let mut current = config.get_routes().unwrap_or_default();
    let patches = patches.into_iter().map(Into::into).collect::<Vec<_>>();
    trace_patchables(&patches);
    config::patch_vec(&mut current, patches);
    // Mode and list form one configuration update. An explicit mode supports
    // empty manual routes; callers omitting it retain the released semantics.
    config.set_routes(
        enable_manual_routes
            .unwrap_or(!current.is_empty())
            .then_some(current),
    );
    Ok(())
}

fn patch_exit_nodes_config(
    config: &TomlConfig,
    patches: Vec<ExitNodePatch>,
) -> anyhow::Result<Vec<std::net::IpAddr>> {
    if patches.is_empty() {
        return Ok(config.get_exit_nodes());
    }
    let mut current = config.get_exit_nodes();
    let patches = patches.into_iter().map(Into::into).collect::<Vec<_>>();
    trace_patchables(&patches);
    config::patch_vec(&mut current, patches);
    config.set_exit_nodes(current.clone());
    Ok(current)
}

fn patch_mapped_listeners(config: &TomlConfig, patches: Vec<UrlPatch>) -> anyhow::Result<()> {
    if patches.is_empty() {
        return Ok(());
    }
    let mut current = config.get_mapped_listeners();
    let patches = patches.into_iter().map(Into::into).collect::<Vec<_>>();
    trace_patchables(&patches);
    config::patch_vec(&mut current, patches);
    config.set_mapped_listeners((!current.is_empty()).then_some(current));
    Ok(())
}

/// Applies VPN portal client patches to the candidate TOML model. The live
/// portal is updated by the caller after the candidate commits, so deep
/// validation runs against the final configuration state.
pub(super) fn apply_vpn_portal_client_patches(
    config: &TomlConfig,
    patches: Vec<VpnPortalClientPatch>,
) -> anyhow::Result<()> {
    if patches.is_empty() {
        return Ok(());
    }
    let mut portal = config
        .get_vpn_portal_config()
        .ok_or_else(|| anyhow::anyhow!("VPN portal is not configured; cannot patch its clients"))?;
    anyhow::ensure!(
        portal.enabled != Some(false),
        "VPN portal is disabled; cannot patch its clients"
    );
    for patch in patches {
        match ConfigPatchAction::try_from(patch.action) {
            Ok(ConfigPatchAction::Add) => {
                let Some(client) = patch.client else {
                    tracing::warn!("ignored VPN portal client add without client");
                    continue;
                };
                let virtual_ip =
                    client
                        .virtual_ip
                        .parse::<cidr::Ipv4Inet>()
                        .with_context(|| {
                            format!(
                                "invalid VPN portal client virtual CIDR: {}",
                                client.virtual_ip
                            )
                        })?;
                portal
                    .clients
                    .push(crate::config::toml::VpnPortalClientConfig {
                        name: client.name,
                        virtual_ip,
                        groups: client.groups,
                    });
            }
            Ok(ConfigPatchAction::Remove) => {
                let Some(client) = patch.client else {
                    tracing::warn!("ignored VPN portal client remove without client");
                    continue;
                };
                let before = portal.clients.len();
                portal
                    .clients
                    .retain(|existing| existing.name != client.name);
                if portal.clients.len() == before {
                    anyhow::bail!("VPN portal client not found: {}", client.name);
                }
            }
            Ok(ConfigPatchAction::Clear) => portal.clients.clear(),
            Err(_) => tracing::warn!(
                action = patch.action,
                "ignored invalid VPN portal client action"
            ),
        }
    }
    config.set_vpn_portal_config(portal);
    Ok(())
}

fn patch_connectors<H>(instance: &CoreInstance<H>, patches: Vec<UrlPatch>) -> anyhow::Result<()>
where
    H: CoreInstanceHost,
{
    for patch in patches {
        match ConfigPatchAction::try_from(patch.action) {
            Ok(ConfigPatchAction::Add) => {
                let Some(url) = patch.url.map(Into::<url::Url>::into) else {
                    tracing::warn!("ignored connector add without URL");
                    continue;
                };
                if !instance.host_config().accepts_runtime_url(&url) {
                    continue;
                }
                instance.add_connector(url)?;
            }
            Ok(ConfigPatchAction::Remove) => {
                let Some(url) = patch.url.map(Into::<url::Url>::into) else {
                    tracing::warn!("ignored connector remove without URL");
                    continue;
                };
                if !instance.host_config().accepts_runtime_url(&url) {
                    continue;
                }
                if !instance.remove_connector(&url) {
                    anyhow::bail!("connector not found: {url}");
                }
            }
            Ok(ConfigPatchAction::Clear) => instance.clear_connectors(),
            Err(_) => tracing::warn!(action = patch.action, "ignored invalid connector action"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::toml::{VpnPortalClientConfig, VpnPortalConfig};
    use easytier_proto::api::manage::VpnPortalClientConfig as ClientPb;

    fn portal_config() -> TomlConfig {
        let config = TomlConfig::default();
        config.set_vpn_portal_config(VpnPortalConfig {
            enabled: None,
            wireguard_listen: "0.0.0.0:51820".parse().unwrap(),
            wireguard_private_key: None,
            clients: vec![VpnPortalClientConfig {
                name: "alice".to_owned(),
                virtual_ip: "10.0.0.2/24".parse().unwrap(),
                groups: Vec::new(),
            }],
        });
        config
    }

    fn configured_names(config: &TomlConfig) -> Vec<String> {
        config
            .get_vpn_portal_config()
            .unwrap()
            .clients
            .into_iter()
            .map(|client| client.name)
            .collect()
    }

    fn add(name: &str, ip: &str) -> VpnPortalClientPatch {
        VpnPortalClientPatch {
            action: ConfigPatchAction::Add as i32,
            client: Some(ClientPb {
                name: name.to_owned(),
                virtual_ip: ip.to_owned(),
                groups: Vec::new(),
            }),
        }
    }

    fn remove(name: &str) -> VpnPortalClientPatch {
        VpnPortalClientPatch {
            action: ConfigPatchAction::Remove as i32,
            client: Some(ClientPb {
                name: name.to_owned(),
                virtual_ip: String::new(),
                groups: Vec::new(),
            }),
        }
    }

    #[test]
    fn vpn_portal_client_patches_add_remove_and_clear() {
        let config = portal_config();

        apply_vpn_portal_client_patches(&config, vec![add("bob", "10.0.0.3/24")]).unwrap();
        assert_eq!(configured_names(&config), ["alice", "bob"]);

        apply_vpn_portal_client_patches(&config, vec![remove("alice")]).unwrap();
        assert_eq!(configured_names(&config), ["bob"]);

        apply_vpn_portal_client_patches(
            &config,
            vec![VpnPortalClientPatch {
                action: ConfigPatchAction::Clear as i32,
                client: None,
            }],
        )
        .unwrap();
        assert!(configured_names(&config).is_empty());
    }

    #[test]
    fn vpn_portal_client_patches_preserve_disabled_configuration() {
        let config = portal_config();
        let mut portal = config.get_vpn_portal_config().unwrap();
        portal.enabled = Some(false);
        config.set_vpn_portal_config(portal.clone());
        let error = apply_vpn_portal_client_patches(&config, vec![remove("alice")]).unwrap_err();
        assert!(error.to_string().contains("disabled"));
        assert_eq!(config.get_vpn_portal_config(), Some(portal));
    }

    #[test]
    fn vpn_portal_client_patches_reject_missing_prerequisites() {
        let bare = TomlConfig::default();
        let error =
            apply_vpn_portal_client_patches(&bare, vec![add("alice", "10.0.0.2")]).unwrap_err();
        assert!(error.to_string().contains("not configured"));

        let config = portal_config();
        let error = apply_vpn_portal_client_patches(&config, vec![remove("ghost")]).unwrap_err();
        assert!(error.to_string().contains("not found"));

        let error =
            apply_vpn_portal_client_patches(&config, vec![add("bob", "not-an-ip")]).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("invalid VPN portal client virtual CIDR")
        );
    }
}

#[cfg(test)]
mod dns_tests {
    use super::*;

    #[test]
    fn dns_patch_preserves_omissions_and_replaces_complete_zone_list() {
        use easytier_proto::core_config::DnsConfigRaw;

        let absent = TomlConfig::default();
        patch_dns(&absent, &DnsConfigRaw::default()).unwrap();
        assert!(absent.get_dns().is_none());

        let config = TomlConfig::new_from_str(
            "[dns]\ndomain = 'mesh.test'\n[[dns.zone]]\norigin = 'records.test'\nrecords = [{name = 'host', type = 'A', value = '10.0.0.1'}]",
        )
        .unwrap();
        let original = config.get_dns().unwrap();
        patch_dns(&config, &DnsConfigRaw::default()).unwrap();
        assert_eq!(config.get_dns(), Some(original.clone()));
        patch_dns(
            &config,
            &DnsConfigRaw {
                domain: Some("new.test".to_owned()),
                zone: None,
            },
        )
        .unwrap();
        assert_eq!(config.get_dns().unwrap().zone, original.zone);
        let replacement = easytier_proto::core_config::DnsZoneConfigRaw {
            origin: "new-origin.test".to_owned(),
            ..Default::default()
        };
        patch_dns(
            &config,
            &DnsConfigRaw {
                domain: None,
                zone: Some(vec![replacement.clone()].into()),
            },
        )
        .unwrap();
        assert_eq!(config.get_dns().unwrap().zone.unwrap().items, [replacement]);
        patch_dns(
            &config,
            &DnsConfigRaw {
                domain: None,
                zone: Some(Default::default()),
            },
        )
        .unwrap();
        let cleared = config.get_dns().unwrap();
        assert_eq!(cleared.domain.as_deref(), Some("new.test"));
        assert!(cleared.zone.as_ref().unwrap().items.is_empty());
        for domain in ["", "."] {
            assert!(
                patch_dns(
                    &config,
                    &DnsConfigRaw {
                        domain: Some(domain.to_owned()),
                        zone: None,
                    }
                )
                .is_err()
            );
            assert_eq!(config.get_dns(), Some(cleared.clone()));
        }
        assert!(
            patch_dns(
                &config,
                &DnsConfigRaw {
                    domain: None,
                    zone: Some(
                        vec![easytier_proto::core_config::DnsZoneConfigRaw {
                            origin: "bad.test".to_owned(),
                            records: Some(
                                vec![easytier_proto::core_config::DnsRecordRaw {
                                    name: "host".to_owned(),
                                    r#type: easytier_proto::core_config::DnsRecordType::A as i32,
                                    value: Some("not-an-ip".to_owned()),
                                    ..Default::default()
                                }]
                                .into(),
                            ),
                            ..Default::default()
                        }]
                        .into()
                    ),
                }
            )
            .is_err()
        );
        assert_eq!(config.get_dns(), Some(cleared));
    }
}

/// Giga's ACL patch contract (ae2f368, d532974, e295f5c), ported from the
/// 2.6.3 `instance.rs` tests to the 2.7 config-patch path.
#[cfg(test)]
mod acl_patch_tests {
    use std::{
        net::{IpAddr, Ipv4Addr},
        sync::{
            Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };

    use easytier_proto::{
        acl::{Acl, AclV1, Action, Chain, ChainType, Protocol},
        api::config::StringPatch,
    };

    use super::*;
    use crate::{
        host::testkit::{TestDns, TestHost},
        instance::CoreHostAdapters,
        peers::acl::processor::PacketInfo,
        process_runtime::CoreProcessRuntime,
    };

    const BASE_CONFIG: &str = r#"
instance_name = "giga-acl-patch"

[network_identity]
network_name = "giga-acl-network"
network_secret = "network-secret"
"#;

    #[derive(Default)]
    struct RecordingPersistence {
        writes: Mutex<Vec<String>>,
        fail: AtomicBool,
    }

    #[async_trait::async_trait]
    impl ConfigPatchPersistence for RecordingPersistence {
        async fn persist(
            &self,
            _instance_id: uuid::Uuid,
            config: &TomlConfig,
        ) -> anyhow::Result<()> {
            if self.fail.load(Ordering::Relaxed) {
                anyhow::bail!("injected config persistence failure");
            }
            self.writes.lock().unwrap().push(config.dump());
            Ok(())
        }
    }

    impl RecordingPersistence {
        fn last_write(&self) -> Option<String> {
            self.writes.lock().unwrap().last().cloned()
        }

        fn write_count(&self) -> usize {
            self.writes.lock().unwrap().len()
        }
    }

    fn build_instance(toml: &str) -> Arc<CoreInstance<TestHost>> {
        let (packet_sink, packet_receiver) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        // The receiver only has to outlive the test.
        std::mem::forget(packet_receiver);
        let adapters = CoreHostAdapters::new(
            Arc::new(TestHost::default()),
            Arc::new(TestDns),
            Arc::new(packet_sink),
            CoreProcessRuntime::new(),
        );
        CoreInstance::from_toml(TomlConfig::new_from_str(toml).unwrap(), adapters).unwrap()
    }

    async fn running_instance(toml: &str) -> Arc<CoreInstance<TestHost>> {
        let instance = build_instance(toml);
        instance.start().await.unwrap();
        instance
    }

    fn a09_drop_inbound_acl() -> Acl {
        Acl {
            acl_v1: Some(AclV1 {
                chains: vec![Chain {
                    name: "a09_inbound".to_string(),
                    chain_type: ChainType::Inbound as i32,
                    enabled: true,
                    default_action: Action::Drop as i32,
                    ..Default::default()
                }],
                group: None,
            }),
        }
    }

    fn a09_tcp_add(value: &str) -> StringPatch {
        StringPatch {
            action: ConfigPatchAction::Add as i32,
            value: value.to_string(),
        }
    }

    fn a09_acl_patch(revision: u64, acl: Option<Acl>, tcp_whitelist: Vec<StringPatch>) -> AclPatch {
        AclPatch {
            acl,
            tcp_whitelist,
            udp_whitelist: vec![],
            revision: Some(revision),
        }
    }

    fn acl_only(acl: AclPatch) -> InstanceConfigPatch {
        InstanceConfigPatch {
            acl: Some(acl),
            ..Default::default()
        }
    }

    fn inbound_tcp_packet() -> PacketInfo {
        PacketInfo {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 93, 0, 2)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 93, 0, 3)),
            src_port: Some(45_000),
            dst_port: Some(17_890),
            protocol: Protocol::Tcp,
            packet_size: 64,
            src_groups: Arc::new(vec!["easytier:direct-tcp".to_string()]),
            dst_groups: Arc::new(Vec::new()),
        }
    }

    /// What the running packet filter does with an inbound TCP packet.
    fn live_inbound_action(instance: &CoreInstance<TestHost>) -> Action {
        instance
            .peer_manager
            .acl_filter()
            .get_processor()
            .process_packet(&inbound_tcp_packet(), ChainType::Inbound)
            .action
    }

    fn toml_of(instance: &CoreInstance<TestHost>) -> TomlConfig {
        instance.toml_config().unwrap()
    }

    #[tokio::test]
    async fn acl_patch_returns_revision_and_hash_receipt() {
        let instance = running_instance(BASE_CONFIG).await;
        assert_ne!(live_inbound_action(&instance), Action::Drop);

        let receipt = apply_config_patch(
            &instance,
            acl_only(a09_acl_patch(42, Some(a09_drop_inbound_acl()), vec![])),
            None,
        )
        .await
        .unwrap();

        assert!(receipt.applied);
        assert_eq!(receipt.acl_requested_revision, 42);
        assert_eq!(receipt.acl_applied_revision, 42);
        assert_eq!(receipt.acl_sha256.len(), 64);
        assert!(
            receipt
                .acl_sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        assert!(!receipt.acl_rolled_back);
        assert_eq!(receipt.acl_sha256, acl_config_hash(&toml_of(&instance)));
        assert_eq!(toml_of(&instance).get_acl_revision(), Some(42));
        assert_eq!(
            toml_of(&instance).get_acl().unwrap().acl_v1.unwrap().chains[0].default_action,
            Action::Drop as i32
        );
        // The receipt describes the ACL that the packet filter enforces.
        assert_eq!(live_inbound_action(&instance), Action::Drop);
        instance.stop().await;
    }

    #[tokio::test]
    async fn acl_patch_rejects_stale_revision_without_mutating_config() {
        let instance = running_instance(BASE_CONFIG).await;
        let persistence = RecordingPersistence::default();

        let baseline = apply_config_patch(
            &instance,
            acl_only(a09_acl_patch(2, Some(a09_drop_inbound_acl()), vec![])),
            Some(&persistence),
        )
        .await
        .unwrap();
        let baseline_hash = baseline.acl_sha256;
        let writes = persistence.write_count();

        let stale = apply_config_patch(
            &instance,
            acl_only(a09_acl_patch(1, None, vec![a09_tcp_add("443")])),
            Some(&persistence),
        )
        .await
        .unwrap();

        assert!(!stale.applied);
        assert_eq!(stale.acl_requested_revision, 1);
        assert_eq!(stale.acl_applied_revision, 2);
        assert_eq!(stale.acl_sha256, baseline_hash);
        assert!(!stale.acl_rolled_back);
        assert_eq!(toml_of(&instance).get_tcp_whitelist(), Vec::<String>::new());
        assert_eq!(acl_config_hash(&toml_of(&instance)), baseline_hash);
        assert_eq!(toml_of(&instance).get_acl_revision(), Some(2));
        assert_eq!(
            persistence.write_count(),
            writes,
            "stale patch was persisted"
        );
        assert!(instance.acl_whitelist_snapshot().tcp_ports.is_empty());
        instance.stop().await;
    }

    #[tokio::test]
    async fn acl_patch_repeated_revision_is_idempotent() {
        let instance = running_instance(BASE_CONFIG).await;

        let first = apply_config_patch(
            &instance,
            acl_only(a09_acl_patch(3, None, vec![a09_tcp_add("443")])),
            None,
        )
        .await
        .unwrap();
        let first_hash = first.acl_sha256.clone();

        let replay = apply_config_patch(
            &instance,
            acl_only(a09_acl_patch(3, None, vec![a09_tcp_add("443")])),
            None,
        )
        .await
        .unwrap();

        assert!(first.applied);
        assert_eq!(first.acl_applied_revision, 3);
        assert!(!replay.applied);
        assert_eq!(replay.acl_requested_revision, 3);
        assert_eq!(replay.acl_applied_revision, 3);
        assert_eq!(replay.acl_sha256, first_hash);
        assert!(!replay.acl_rolled_back);
        // Applied once: the add patch did not run a second time.
        assert_eq!(
            toml_of(&instance).get_tcp_whitelist(),
            vec!["443".to_string()]
        );
        assert_eq!(instance.acl_whitelist_snapshot().tcp_ports, vec!["443"]);
        assert_eq!(toml_of(&instance).get_acl_revision(), Some(3));
        instance.stop().await;
    }

    #[tokio::test]
    async fn acl_patch_without_revision_takes_the_next_revision() {
        let instance = running_instance(BASE_CONFIG).await;

        let receipt = apply_config_patch(
            &instance,
            acl_only(AclPatch {
                acl: Some(a09_drop_inbound_acl()),
                ..Default::default()
            }),
            None,
        )
        .await
        .unwrap();
        assert!(receipt.applied);
        assert_eq!(receipt.acl_requested_revision, 1);
        assert_eq!(receipt.acl_applied_revision, 1);

        let error = apply_config_patch(
            &instance,
            acl_only(a09_acl_patch(u64::MAX, None, vec![])),
            None,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("exceeds the supported maximum"));
        assert_eq!(toml_of(&instance).get_acl_revision(), Some(1));
        instance.stop().await;
    }

    #[tokio::test]
    async fn apply_patch_rejects_mixed_acl_and_config_sections() {
        let instance = running_instance(BASE_CONFIG).await;
        let original_hash = acl_config_hash(&toml_of(&instance));
        let original_hostname = toml_of(&instance).get_hostname();

        for mixed in [
            InstanceConfigPatch {
                hostname: Some("mixed-hostname".to_string()),
                ..acl_only(a09_acl_patch(1, Some(a09_drop_inbound_acl()), vec![]))
            },
            InstanceConfigPatch {
                // A section added after Giga 2.6.3 is covered as well.
                dns: Some(easytier_proto::core_config::DnsConfigRaw {
                    domain: Some("mixed.test".to_owned()),
                    ..Default::default()
                }),
                ..acl_only(a09_acl_patch(1, Some(a09_drop_inbound_acl()), vec![]))
            },
        ] {
            let err = apply_config_patch(&instance, mixed, None)
                .await
                .unwrap_err();

            assert!(
                err.to_string()
                    .contains("ACL patch must not be mixed with other config patch sections")
            );
        }
        assert_eq!(toml_of(&instance).get_hostname(), original_hostname);
        assert_eq!(toml_of(&instance).get_dns(), None);
        assert_eq!(toml_of(&instance).get_acl(), None);
        assert_eq!(acl_config_hash(&toml_of(&instance)), original_hash);
        assert_eq!(toml_of(&instance).get_acl_revision(), None);
        assert_ne!(live_inbound_action(&instance), Action::Drop);
        instance.stop().await;
    }

    #[tokio::test]
    async fn acl_patch_returns_rollback_receipt_when_generated_acl_is_invalid() {
        let instance = running_instance(BASE_CONFIG).await;
        let persistence = RecordingPersistence::default();

        let original_receipt = apply_config_patch(
            &instance,
            acl_only(a09_acl_patch(1, Some(a09_drop_inbound_acl()), vec![])),
            Some(&persistence),
        )
        .await
        .unwrap();
        let original_hash = original_receipt.acl_sha256;
        let writes = persistence.write_count();

        let receipt = apply_config_patch(
            &instance,
            acl_only(a09_acl_patch(2, None, vec![a09_tcp_add("not-a-port")])),
            Some(&persistence),
        )
        .await
        .unwrap();

        assert!(!receipt.applied);
        assert_eq!(receipt.acl_requested_revision, 2);
        assert_eq!(receipt.acl_applied_revision, 1);
        assert_eq!(receipt.acl_sha256, original_hash);
        assert!(receipt.acl_rolled_back);
        assert_eq!(toml_of(&instance).get_tcp_whitelist(), Vec::<String>::new());
        assert_eq!(acl_config_hash(&toml_of(&instance)), original_hash);
        assert_eq!(toml_of(&instance).get_acl_revision(), Some(1));
        assert_eq!(
            persistence.write_count(),
            writes,
            "rejected ACL was persisted"
        );
        assert_eq!(live_inbound_action(&instance), Action::Drop);
        instance.stop().await;
    }

    #[tokio::test]
    async fn acl_patch_persists_revision_with_the_acl_and_survives_restart() {
        // Trap T-e: upstream persists ACL patches to disk. The revision is
        // written in the same configuration file, so a restarted instance
        // still rejects older patches.
        let instance = running_instance(BASE_CONFIG).await;
        let persistence = RecordingPersistence::default();

        let applied = apply_config_patch(
            &instance,
            acl_only(a09_acl_patch(5, Some(a09_drop_inbound_acl()), vec![])),
            Some(&persistence),
        )
        .await
        .unwrap();
        assert!(applied.applied);
        assert_eq!(
            persistence.write_count(),
            1,
            "ACL and revision are one write"
        );
        let saved = persistence.last_write().unwrap();
        assert!(saved.contains("acl_revision = 5"), "{saved}");
        assert!(saved.contains("a09_inbound"), "{saved}");
        instance.stop().await;

        // Restart from the saved file.
        let restarted = build_instance(&saved);
        assert_eq!(live_inbound_action(&restarted), Action::Drop);
        restarted.start().await.unwrap();
        let stale = apply_config_patch(
            &restarted,
            acl_only(a09_acl_patch(4, None, vec![a09_tcp_add("443")])),
            Some(&persistence),
        )
        .await
        .unwrap();
        assert!(!stale.applied);
        assert!(!stale.acl_rolled_back);
        assert_eq!(stale.acl_applied_revision, 5);
        assert_eq!(stale.acl_sha256, applied.acl_sha256);
        assert_eq!(
            toml_of(&restarted).get_tcp_whitelist(),
            Vec::<String>::new()
        );
        assert_eq!(persistence.write_count(), 1);

        let newer = apply_config_patch(
            &restarted,
            acl_only(a09_acl_patch(6, None, vec![a09_tcp_add("443")])),
            Some(&persistence),
        )
        .await
        .unwrap();
        assert!(newer.applied);
        assert!(
            persistence
                .last_write()
                .unwrap()
                .contains("acl_revision = 6")
        );
        restarted.stop().await;
    }

    #[tokio::test]
    async fn acl_patch_persistence_failure_changes_nothing() {
        let instance = running_instance(BASE_CONFIG).await;
        let persistence = RecordingPersistence::default();
        persistence.fail.store(true, Ordering::Relaxed);

        let error = apply_config_patch(
            &instance,
            acl_only(a09_acl_patch(1, Some(a09_drop_inbound_acl()), vec![])),
            Some(&persistence),
        )
        .await
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("injected config persistence failure")
        );
        assert_eq!(toml_of(&instance).get_acl(), None);
        assert_eq!(toml_of(&instance).get_acl_revision(), None);
        assert_ne!(live_inbound_action(&instance), Action::Drop);
        instance.stop().await;
    }

    #[tokio::test]
    async fn non_acl_patch_reports_the_acl_in_effect() {
        let instance = running_instance(BASE_CONFIG).await;
        let applied = apply_config_patch(
            &instance,
            acl_only(a09_acl_patch(7, Some(a09_drop_inbound_acl()), vec![])),
            None,
        )
        .await
        .unwrap();

        let receipt = apply_config_patch(
            &instance,
            InstanceConfigPatch {
                hostname: Some("renamed".to_owned()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();

        assert_eq!(
            receipt,
            ConfigPatchReceipt {
                applied: true,
                acl_requested_revision: 0,
                acl_applied_revision: 7,
                acl_sha256: applied.acl_sha256,
                acl_rolled_back: false,
            }
        );
        assert_eq!(toml_of(&instance).get_hostname(), "renamed");
        instance.stop().await;
    }

    #[tokio::test]
    async fn configured_acl_is_active_before_instance_run() {
        // Giga e295f5c loaded the configured ACL before networking started.
        // 2.7 builds and loads it in `PeerManagerCore::new`, before `start`.
        let config = TomlConfig::new_from_str(BASE_CONFIG).unwrap();
        config.set_acl(Some(a09_drop_inbound_acl()));
        let instance = build_instance(&config.dump());

        assert_eq!(
            instance.state(),
            crate::instance::CoreInstanceState::Created
        );
        assert_eq!(live_inbound_action(&instance), Action::Drop);
        assert_eq!(toml_of(&instance).get_acl_revision(), None);
    }
}
