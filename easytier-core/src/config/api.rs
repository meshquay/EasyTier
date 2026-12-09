//! Portable conversion between the shared TOML model and management schema.

use easytier_proto::api::manage::{
    self, NetworkConfig, NetworkingMethod, PortForwardConfig as ApiPortForwardConfig,
};

use optionize::Optionizable as _;

use super::{
    REDACTED_SECRET,
    api_input::set_network_flags,
    toml::{ConfigLoader as _, TomlConfig},
};

pub fn network_config_from_toml(config: &TomlConfig) -> NetworkConfig {
    let default_config = TomlConfig::default();
    let mut result = NetworkConfig {
        dns: config.get_dns(),
        instance_id: Some(config.get_id().to_string()),
        dhcp: Some(config.get_dhcp()),
        dhcp_ipv4_cidr: config.get_dhcp_config().cidr().map(|cidr| cidr.to_string()),
        dhcpv6: Some(config.get_dhcpv6()),
        dhcp_ipv6_cidr: config
            .get_dhcpv6_config()
            .cidr()
            .map(|cidr| cidr.to_string()),
        ..Default::default()
    };

    if config.get_hostname() != default_config.get_hostname() {
        result.hostname = Some(config.get_hostname());
    }

    let network_identity = config.get_network_identity();
    result.network_name = Some(network_identity.network_name);
    result.network_secret = network_identity.network_secret;

    if let Some(ipv4) = config.get_ipv4() {
        result.virtual_ipv4 = Some(ipv4.address().to_string());
        result.network_length = Some(ipv4.network_length() as i32);
    }

    if config.get_ipv6_public_addr_provider() != default_config.get_ipv6_public_addr_provider() {
        result.ipv6_public_addr_provider = Some(config.get_ipv6_public_addr_provider());
    }
    if config.get_ipv6_public_addr_auto() != default_config.get_ipv6_public_addr_auto() {
        result.ipv6_public_addr_auto = Some(config.get_ipv6_public_addr_auto());
    }
    result.ipv6_public_addr_prefix = config
        .get_ipv6_public_addr_prefix()
        .map(|prefix| prefix.to_string());

    let peers = config.get_peers();
    result.networking_method = Some(NetworkingMethod::Manual as i32);
    if !peers.is_empty() {
        result.peer_urls = peers.iter().map(|peer| peer.uri.to_string()).collect();
        result.peers = peers
            .iter()
            .map(|peer| manage::NetworkPeerConfig {
                uri: peer.uri.to_string(),
                peer_public_key: peer.peer_public_key.clone(),
            })
            .collect();
    }

    result.listener_urls = config
        .get_listeners()
        .unwrap_or_default()
        .iter()
        .map(ToString::to_string)
        .collect();
    result.proxy_cidrs = config
        .get_proxy_cidrs()
        .iter()
        .map(|proxy| match proxy.mapped_cidr {
            Some(mapped) => format!("{}->{}", proxy.cidr, mapped),
            None => proxy.cidr.to_string(),
        })
        .collect();

    let port_forwards = config.get_port_forwards();
    if !port_forwards.is_empty() {
        result.port_forwards = port_forwards
            .iter()
            .map(|forward| ApiPortForwardConfig {
                proto: forward.proto.clone(),
                bind_ip: forward.bind_addr.ip().to_string(),
                bind_port: forward.bind_addr.port() as u32,
                dst_ip: forward.dst_addr.ip().to_string(),
                dst_port: forward.dst_addr.port() as u32,
            })
            .collect();
    }

    if let Some(vpn_config) = config.get_vpn_portal_config() {
        result.vpn_portal_config = Some(manage::VpnPortalConfig {
            enabled: vpn_config.enabled,
            wireguard_listen: vpn_config.wireguard_listen.to_string(),
            wireguard_private_key: vpn_config.wireguard_private_key,
            clients: vpn_config
                .clients
                .into_iter()
                .map(|client| manage::VpnPortalClientConfig {
                    name: client.name,
                    virtual_ip: client.virtual_ip.to_string(),
                    groups: client.groups,
                })
                .collect(),
        });
    }

    if let Some(routes) = config.get_routes() {
        result.enable_manual_routes = Some(true);
        result.routes = routes.iter().map(ToString::to_string).collect();
    }
    let exit_nodes = config.get_exit_nodes();
    if !exit_nodes.is_empty() {
        result.exit_nodes = exit_nodes.iter().map(ToString::to_string).collect();
    }
    if let Some(socks5_portal) = config.get_socks5_portal() {
        result.enable_socks5 = Some(true);
        result.socks5_port = socks5_portal.port().map(|port| port as i32);
    }
    let mapped_listeners = config.get_mapped_listeners();
    if !mapped_listeners.is_empty() {
        result.mapped_listeners = mapped_listeners.iter().map(ToString::to_string).collect();
    }

    result.secure_mode = config.get_secure_mode();
    result.credential_file = config
        .get_credential_file()
        .map(|path| path.to_string_lossy().into_owned());
    result.managed_credentials = config
        .get_managed_credentials()
        .into_iter()
        .map(|credential| credential.downgrade())
        .collect();

    set_network_flags(&mut result, config.get_flags_patch());
    result.acl = config.get_acl();

    result
}

/// [`network_config_from_toml`] for management responses: every authority
/// secret is replaced by [`REDACTED_SECRET`]. The live configuration is not
/// changed.
pub fn redacted_network_config_from_toml(config: &TomlConfig) -> NetworkConfig {
    let mut result = network_config_from_toml(config);
    redact_network_config_secrets(&mut result);
    result
}

fn redact(secret: &mut String) {
    if !secret.is_empty() {
        *secret = REDACTED_SECRET.to_owned();
    }
}

/// Replaces every authority secret in a management configuration with
/// [`REDACTED_SECRET`]: the network secret, the secure-mode private key, the
/// VPN portal's WireGuard private key, managed credential secrets and ACL
/// group secrets. Public keys and all other fields are kept. An absent or
/// empty secret stays as it is, so credential mode remains recognisable.
pub fn redact_network_config_secrets(config: &mut NetworkConfig) {
    if let Some(secret) = config.network_secret.as_mut() {
        redact(secret);
    }
    if let Some(private_key) = config
        .secure_mode
        .as_mut()
        .and_then(|secure_mode| secure_mode.local_private_key.as_mut())
    {
        redact(private_key);
    }
    if let Some(private_key) = config
        .vpn_portal_config
        .as_mut()
        .and_then(|portal| portal.wireguard_private_key.as_mut())
    {
        redact(private_key);
    }
    for credential in &mut config.managed_credentials {
        redact(&mut credential.credential_secret);
    }
    if let Some(group) = config
        .acl
        .as_mut()
        .and_then(|acl| acl.acl_v1.as_mut())
        .and_then(|acl| acl.group.as_mut())
    {
        for declaration in &mut group.declares {
            redact(&mut declaration.group_secret);
        }
    }
}

/// Whether `config` holds a secret that a core replaced by [`REDACTED_SECRET`].
/// Such a configuration is a readback and must not be stored or run.
pub fn network_config_has_redacted_secrets(config: &NetworkConfig) -> bool {
    let is_redacted = |value: &str| value == REDACTED_SECRET;
    config.network_secret.as_deref().is_some_and(is_redacted)
        || config
            .secure_mode
            .as_ref()
            .and_then(|secure_mode| secure_mode.local_private_key.as_deref())
            .is_some_and(is_redacted)
        || config
            .vpn_portal_config
            .as_ref()
            .and_then(|portal| portal.wireguard_private_key.as_deref())
            .is_some_and(is_redacted)
        || config
            .managed_credentials
            .iter()
            .any(|credential| is_redacted(&credential.credential_secret))
        || config
            .acl
            .as_ref()
            .and_then(|acl| acl.acl_v1.as_ref())
            .and_then(|acl| acl.group.as_ref())
            .is_some_and(|group| {
                group
                    .declares
                    .iter()
                    .any(|declaration| is_redacted(&declaration.group_secret))
            })
}

fn secure_mode_public_key_of(private_key: &str) -> Option<String> {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};

    let private_key: [u8; 32] = BASE64_STANDARD.decode(private_key).ok()?.try_into().ok()?;
    let public_key = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private_key));
    Some(BASE64_STANDARD.encode(public_key.as_bytes()))
}

/// Prepares a configuration read back from a core that redacts secrets (see
/// [`redact_network_config_secrets`]) for comparison with `reference`, the
/// configuration the caller applied.
///
/// A redacted secret that `reference` also holds is assumed unchanged and
/// copied from `reference`: the readback cannot show a different value. The
/// secure-mode private key is the exception, because its public key is not
/// redacted: it is restored only when `reference`'s private key derives the
/// public key the core reported. A redacted secret that cannot be restored
/// stays [`REDACTED_SECRET`], so a comparison sees a difference and
/// [`network_config_has_redacted_secrets`] still reports the readback.
pub fn restore_redacted_network_config_secrets(
    observed: &mut NetworkConfig,
    reference: &NetworkConfig,
) {
    let is_redacted = |value: &str| value == REDACTED_SECRET;

    if observed.network_secret.as_deref().is_some_and(is_redacted)
        && reference.network_secret.is_some()
    {
        observed.network_secret = reference.network_secret.clone();
    }

    if let Some(secure_mode) = observed.secure_mode.as_mut()
        && secure_mode
            .local_private_key
            .as_deref()
            .is_some_and(is_redacted)
    {
        let reference_private_key = reference
            .secure_mode
            .as_ref()
            .and_then(|reference| reference.local_private_key.clone())
            .filter(|key| !is_redacted(key));
        let matches_observed_public_key = reference_private_key
            .as_deref()
            .and_then(secure_mode_public_key_of)
            .is_some_and(|public_key| {
                secure_mode.local_public_key.as_deref() == Some(public_key.as_str())
            });
        if matches_observed_public_key {
            secure_mode.local_private_key = reference_private_key;
        }
    }

    if let Some(portal) = observed.vpn_portal_config.as_mut()
        && portal
            .wireguard_private_key
            .as_deref()
            .is_some_and(is_redacted)
        && let Some(reference_key) = reference
            .vpn_portal_config
            .as_ref()
            .and_then(|reference| reference.wireguard_private_key.clone())
    {
        portal.wireguard_private_key = Some(reference_key);
    }

    for credential in &mut observed.managed_credentials {
        if is_redacted(&credential.credential_secret)
            && let Some(reference) = reference
                .managed_credentials
                .iter()
                .find(|reference| reference.credential_id == credential.credential_id)
        {
            credential.credential_secret = reference.credential_secret.clone();
        }
    }

    let reference_groups = reference
        .acl
        .as_ref()
        .and_then(|acl| acl.acl_v1.as_ref())
        .and_then(|acl| acl.group.as_ref())
        .map(|group| group.declares.as_slice())
        .unwrap_or_default();
    if let Some(group) = observed
        .acl
        .as_mut()
        .and_then(|acl| acl.acl_v1.as_mut())
        .and_then(|acl| acl.group.as_mut())
    {
        for declaration in &mut group.declares {
            if is_redacted(&declaration.group_secret)
                && let Some(reference) = reference_groups
                    .iter()
                    .find(|reference| reference.group_name == declaration.group_name)
            {
                declaration.group_secret = reference.group_secret.clone();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::toml::ManagedCredentialConfig;
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    use easytier_proto::{
        acl::{Acl, AclV1, GroupIdentity, GroupInfo},
        common::SecureModeConfig,
    };

    fn key_pair(seed: u8) -> (String, String) {
        let private_key = x25519_dalek::StaticSecret::from([seed; 32]);
        (
            BASE64_STANDARD.encode(private_key.as_bytes()),
            BASE64_STANDARD.encode(x25519_dalek::PublicKey::from(&private_key).as_bytes()),
        )
    }

    fn config_with_every_secret(seed: u8) -> NetworkConfig {
        let (private_key, public_key) = key_pair(seed);
        NetworkConfig {
            network_name: Some("network-a".to_owned()),
            network_secret: Some(format!("network-secret-{seed}")),
            secure_mode: Some(SecureModeConfig {
                enabled: true,
                local_private_key: Some(private_key),
                local_public_key: Some(public_key),
            }),
            vpn_portal_config: Some(manage::VpnPortalConfig {
                wireguard_listen: "0.0.0.0:51820".to_owned(),
                wireguard_private_key: Some(format!("wireguard-key-{seed}")),
                ..Default::default()
            }),
            managed_credentials: vec![manage::ManagedCredentialConfig {
                credential_id: "managed-a".to_owned(),
                credential_secret: format!("credential-secret-{seed}"),
                ..Default::default()
            }],
            acl: Some(Acl {
                acl_v1: Some(AclV1 {
                    chains: Vec::new(),
                    group: Some(GroupInfo {
                        declares: vec![GroupIdentity {
                            group_name: "staff".to_owned(),
                            group_secret: format!("group-secret-{seed}"),
                        }],
                        members: Vec::new(),
                    }),
                }),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn redaction_replaces_every_authority_secret_and_keeps_public_fields() {
        let original = config_with_every_secret(1);
        let mut redacted = original.clone();
        redact_network_config_secrets(&mut redacted);

        let text = format!("{redacted:?}");
        for secret in [
            "network-secret-1",
            "wireguard-key-1",
            "credential-secret-1",
            "group-secret-1",
            original
                .secure_mode
                .as_ref()
                .unwrap()
                .local_private_key
                .as_deref()
                .unwrap(),
        ] {
            assert!(!text.contains(secret), "{secret} leaked: {text}");
        }
        assert_eq!(redacted.network_secret.as_deref(), Some(REDACTED_SECRET));
        let secure_mode = redacted.secure_mode.as_ref().unwrap();
        assert_eq!(
            secure_mode.local_private_key.as_deref(),
            Some(REDACTED_SECRET)
        );
        assert_eq!(
            secure_mode.local_public_key,
            original.secure_mode.as_ref().unwrap().local_public_key
        );
        assert_eq!(
            redacted
                .vpn_portal_config
                .as_ref()
                .unwrap()
                .wireguard_private_key
                .as_deref(),
            Some(REDACTED_SECRET)
        );
        assert_eq!(
            redacted.managed_credentials[0].credential_secret,
            REDACTED_SECRET
        );
        assert_eq!(redacted.managed_credentials[0].credential_id, "managed-a");
        let group = redacted.acl.as_ref().unwrap().acl_v1.as_ref().unwrap();
        let declaration = &group.group.as_ref().unwrap().declares[0];
        assert_eq!(declaration.group_name, "staff");
        assert_eq!(declaration.group_secret, REDACTED_SECRET);
        assert_eq!(redacted.network_name, original.network_name);

        assert!(network_config_has_redacted_secrets(&redacted));
        assert!(!network_config_has_redacted_secrets(&original));
        // Each redacted field on its own marks the config as a readback.
        let redact_one: [fn(&mut NetworkConfig); 5] = [
            |config| config.network_secret = Some(REDACTED_SECRET.to_owned()),
            |config| {
                config.secure_mode.as_mut().unwrap().local_private_key =
                    Some(REDACTED_SECRET.to_owned())
            },
            |config| {
                config
                    .vpn_portal_config
                    .as_mut()
                    .unwrap()
                    .wireguard_private_key = Some(REDACTED_SECRET.to_owned())
            },
            |config| config.managed_credentials[0].credential_secret = REDACTED_SECRET.to_owned(),
            |config| {
                let acl = config.acl.as_mut().unwrap().acl_v1.as_mut().unwrap();
                acl.group.as_mut().unwrap().declares[0].group_secret = REDACTED_SECRET.to_owned()
            },
        ];
        for redact_field in redact_one {
            let mut config = original.clone();
            redact_field(&mut config);
            assert!(network_config_has_redacted_secrets(&config));
        }
    }

    #[test]
    fn redaction_keeps_absent_and_empty_secrets_recognisable() {
        let mut credential_mode = NetworkConfig {
            network_name: Some("credential-network".to_owned()),
            secure_mode: Some(SecureModeConfig {
                enabled: true,
                local_private_key: None,
                local_public_key: None,
            }),
            ..Default::default()
        };
        let expected = credential_mode.clone();
        redact_network_config_secrets(&mut credential_mode);
        assert_eq!(credential_mode, expected);

        let mut open_network = NetworkConfig {
            network_secret: Some(String::new()),
            ..Default::default()
        };
        redact_network_config_secrets(&mut open_network);
        assert_eq!(open_network.network_secret.as_deref(), Some(""));
    }

    #[test]
    fn redacted_projection_does_not_mutate_the_live_config() {
        let config = TomlConfig::default();
        config.set_network_identity(crate::config::toml::NetworkIdentity::new(
            "network-a".to_owned(),
            "network-secret".to_owned(),
        ));

        let projected = redacted_network_config_from_toml(&config);

        assert_eq!(projected.network_secret.as_deref(), Some(REDACTED_SECRET));
        assert_eq!(
            config.get_network_identity().network_secret.as_deref(),
            Some("network-secret")
        );
    }

    #[test]
    fn restore_fills_redacted_secrets_from_the_applied_config() {
        let applied = config_with_every_secret(1);
        let mut observed = applied.clone();
        redact_network_config_secrets(&mut observed);

        restore_redacted_network_config_secrets(&mut observed, &applied);

        assert_eq!(observed, applied);
    }

    #[test]
    fn restore_never_reports_a_private_key_the_core_does_not_hold() {
        let applied = config_with_every_secret(1);
        let mut observed = config_with_every_secret(2);
        redact_network_config_secrets(&mut observed);

        restore_redacted_network_config_secrets(&mut observed, &applied);

        // The reported public key belongs to another private key, so the
        // applied private key is not copied into the readback.
        let secure_mode = observed.secure_mode.as_ref().unwrap();
        let reported = config_with_every_secret(2).secure_mode.unwrap();
        assert_eq!(
            secure_mode.local_private_key.as_deref(),
            Some(REDACTED_SECRET)
        );
        assert_eq!(secure_mode.local_public_key, reported.local_public_key);
        assert_ne!(observed.secure_mode, applied.secure_mode);
        assert!(network_config_has_redacted_secrets(&observed));
    }

    #[test]
    fn restore_leaves_secrets_without_a_counterpart_redacted() {
        let mut observed = config_with_every_secret(1);
        redact_network_config_secrets(&mut observed);
        let applied = NetworkConfig {
            network_name: Some("network-a".to_owned()),
            ..Default::default()
        };

        restore_redacted_network_config_secrets(&mut observed, &applied);

        assert_eq!(observed.network_secret.as_deref(), Some(REDACTED_SECRET));
        assert_eq!(
            observed
                .vpn_portal_config
                .as_ref()
                .unwrap()
                .wireguard_private_key
                .as_deref(),
            Some(REDACTED_SECRET)
        );
        assert_eq!(
            observed.managed_credentials[0].credential_secret,
            REDACTED_SECRET
        );
        assert_eq!(
            observed
                .secure_mode
                .as_ref()
                .unwrap()
                .local_private_key
                .as_deref(),
            Some(REDACTED_SECRET)
        );
        assert!(network_config_has_redacted_secrets(&observed));
    }

    #[test]
    fn includes_managed_credentials() {
        let config = TomlConfig::default();
        config.set_managed_credentials(vec![ManagedCredentialConfig {
            credential_id: "managed-a".to_owned(),
            credential_secret: "credential-secret".to_owned(),
            groups: vec!["ops".to_owned()],
            allow_relay: true,
            allowed_proxy_cidrs: vec!["10.0.0.0/24".to_owned()],
            expiry_unix: 2_000_000_000,
            reusable: false,
        }]);

        let projected = network_config_from_toml(&config);

        assert_eq!(
            projected.managed_credentials,
            vec![manage::ManagedCredentialConfig {
                credential_id: "managed-a".to_owned(),
                credential_secret: "credential-secret".to_owned(),
                groups: vec!["ops".to_owned()],
                allow_relay: true,
                allowed_proxy_cidrs: vec!["10.0.0.0/24".to_owned()],
                expiry_unix: 2_000_000_000,
                reusable: Some(false),
            }]
        );
    }
}
