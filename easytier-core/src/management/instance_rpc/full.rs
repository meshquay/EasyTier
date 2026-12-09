use std::{sync::Arc, time::Duration};

use easytier_proto::{
    api::{
        config::ConfigRpc,
        instance::{
            AclManageRpc, ConnectorManageRpc, CredentialInfo, CredentialManageRpc,
            GenerateCredentialRequest, GenerateCredentialResponse, GetAclStatsRequest,
            GetAclStatsResponse, GetPrometheusStatsRequest, GetPrometheusStatsResponse,
            GetStatsRequest, GetStatsResponse, GetVpnPortalInfoRequest, GetVpnPortalInfoResponse,
            GetWhitelistRequest, GetWhitelistResponse, ListCredentialsRequest,
            ListCredentialsResponse, ListMappedListenerRequest, ListMappedListenerResponse,
            ListPortForwardRequest, ListPortForwardResponse, MappedListener,
            MappedListenerManageRpc, MetricSnapshot, PeerManageRpc, PortForwardManageRpc,
            RevokeCredentialRequest, RevokeCredentialResponse, StatsRpc, UpsertCredentialRequest,
            UpsertCredentialResponse, VpnPortalClientInfo, VpnPortalClientState, VpnPortalInfo,
            VpnPortalRpc,
        },
    },
    common::PortForwardConfigPb,
    peer_rpc::{
        GetGlobalPeerMapRequest, GetGlobalPeerMapResponse, PeerCenterRpc, ReportPeersRequest,
        ReportPeersResponse,
    },
    rpc_types::{self, controller::BaseController},
};

use crate::{
    config::{PeerId, toml::ConfigLoader as _},
    gateway::vpn_portal::{PortalClientState, PortalInfoSnapshot},
    instance::{
        CoreInstance, CoreInstanceHost,
        manager::{InstanceFactory, InstanceManager},
    },
    peers::credential_manager::{
        CredentialCreateOptions, CredentialInfo as CoreCredentialInfo, CredentialUpsertOptions,
    },
};

use super::InstanceManagementRpc;
use crate::management::{full::packet_proxy, resolve_instance};

/// Dispatches the JSON form of an Instance-targeted management RPC without
/// introducing a second, Host-owned set of service implementations.
pub async fn call_instance_json_rpc<F, H>(
    manager: &Arc<InstanceManager<F>>,
    service_name: &str,
    method_name: &str,
    domain_name: Option<&str>,
    payload: serde_json::Value,
) -> rpc_types::error::Result<serde_json::Value>
where
    F: InstanceFactory<Instance = CoreInstance<H>>,
    H: CoreInstanceHost,
{
    let payload =
        match packet_proxy::call_json(manager, service_name, method_name, domain_name, payload)
            .await
        {
            Ok(response) => return response,
            Err(payload) => payload,
        };
    let ctrl = BaseController::default();
    let rpc = InstanceManagementRpc::<F>::new(manager.clone());

    match service_name {
        "api.instance.PeerManageRpcService" => {
            PeerManageRpc::json_call_method(&rpc, ctrl, method_name, payload).await
        }
        "api.instance.PeerCenterManageRpcService" => {
            PeerCenterRpc::json_call_method(&rpc, ctrl, method_name, payload).await
        }
        "api.instance.ConnectorManageRpcService" => {
            ConnectorManageRpc::json_call_method(&rpc, ctrl, method_name, payload).await
        }
        "api.instance.MappedListenerManageRpcService" => {
            MappedListenerManageRpc::json_call_method(&rpc, ctrl, method_name, payload).await
        }
        "api.instance.VpnPortalRpcService" => {
            VpnPortalRpc::json_call_method(&rpc, ctrl, method_name, payload).await
        }
        "api.instance.AclManageRpcService" => {
            AclManageRpc::json_call_method(&rpc, ctrl, method_name, payload).await
        }
        "api.instance.PortForwardManageRpcService" => {
            PortForwardManageRpc::json_call_method(&rpc, ctrl, method_name, payload).await
        }
        "api.instance.StatsRpcService" => {
            StatsRpc::json_call_method(&rpc, ctrl, method_name, payload).await
        }
        "api.instance.CredentialManageRpcService" => {
            CredentialManageRpc::json_call_method(&rpc, ctrl, method_name, payload).await
        }
        "api.config.ConfigRpcService" => {
            ConfigRpc::json_call_method(&rpc, ctrl, method_name, payload).await
        }
        _ => Err(rpc_types::error::Error::InvalidServiceKey(
            service_name.to_owned(),
            service_name.to_owned(),
        )),
    }
}

/// Whether a credential authority RPC comes from another peer.
///
/// The authority RPCs serve local callers only. A call is remote when it
/// names a sending peer that is neither this node nor the peer it addressed.
/// Every RPC transport (`rpc::server::Server`: the RPC portal, the config
/// server's reverse RPC, the peer RPC) records both ids from the packet; the
/// management clients (CLI, config server) send `(1, 1)`. Only in-process
/// callers (FFI/JNI JSON RPC, direct calls) carry no ids, and they are local.
fn authority_rpc_is_remote(ctrl: &BaseController, local_peer_id: PeerId) -> bool {
    let Some(from_peer) = ctrl.source_peer_id() else {
        return false;
    };
    from_peer != local_peer_id && ctrl.destination_peer_id() != Some(from_peer)
}

fn reject_remote_authority_rpc(
    ctrl: &BaseController,
    local_peer_id: PeerId,
) -> rpc_types::error::Result<()> {
    if authority_rpc_is_remote(ctrl, local_peer_id) {
        return Err(rpc_types::error::Error::ExecutionError(anyhow::anyhow!(
            "credential authority RPC is local-only"
        )));
    }
    Ok(())
}

fn credential_info_to_api(info: CoreCredentialInfo) -> CredentialInfo {
    CredentialInfo {
        credential_id: info.credential_id,
        groups: info.groups,
        allow_relay: info.allow_relay,
        expiry_unix: info.expiry_unix,
        allowed_proxy_cidrs: info.allowed_proxy_cidrs,
        reusable: info.reusable,
        public_key_fingerprint: info.public_key_fingerprint,
    }
}

#[async_trait::async_trait]
impl<F, H> MappedListenerManageRpc for InstanceManagementRpc<F>
where
    F: InstanceFactory<Instance = CoreInstance<H>>,
    H: CoreInstanceHost,
{
    type Controller = BaseController;

    async fn list_mapped_listener(
        &self,
        _: BaseController,
        request: ListMappedListenerRequest,
    ) -> rpc_types::error::Result<ListMappedListenerResponse> {
        let config = self
            .instance(request.instance.as_ref())?
            .toml_config()
            .ok_or_else(|| anyhow::anyhow!("shared TOML configuration is not available"))?;
        Ok(ListMappedListenerResponse {
            mappedlisteners: config
                .get_mapped_listeners()
                .into_iter()
                .map(|url| MappedListener {
                    url: Some(url.into()),
                })
                .collect(),
        })
    }
}

fn vpn_portal_info_to_proto(info: PortalInfoSnapshot) -> VpnPortalInfo {
    let client_config = info
        .clients
        .first()
        .map(|client| client.client_config.clone())
        .unwrap_or_default();
    let connected_clients = info
        .clients
        .iter()
        .filter(|client| client.state == PortalClientState::Online)
        .filter_map(|client| client.endpoint.clone())
        .collect();
    #[allow(deprecated)]
    VpnPortalInfo {
        vpn_type: info.vpn_type,
        client_config,
        connected_clients,
        clients: info
            .clients
            .into_iter()
            .map(|client| VpnPortalClientInfo {
                name: client.name,
                virtual_ip: client.virtual_ip.to_string(),
                groups: client.groups,
                state: match client.state {
                    PortalClientState::Offline => VpnPortalClientState::Offline as i32,
                    PortalClientState::Connecting => VpnPortalClientState::Connecting as i32,
                    PortalClientState::Online => VpnPortalClientState::Online as i32,
                    PortalClientState::Error => VpnPortalClientState::Error as i32,
                },
                peer_id: client.peer_id,
                endpoint: client.endpoint,
                tunnel_ip: client.tunnel_ip.map(|address| address.to_string()),
                client_config: client.client_config,
                error: client.error,
            })
            .collect(),
        listener: info.listener,
    }
}

#[async_trait::async_trait]
impl<F, H> VpnPortalRpc for InstanceManagementRpc<F>
where
    F: InstanceFactory<Instance = CoreInstance<H>>,
    H: CoreInstanceHost,
{
    type Controller = BaseController;

    async fn get_vpn_portal_info(
        &self,
        _: BaseController,
        request: GetVpnPortalInfoRequest,
    ) -> rpc_types::error::Result<GetVpnPortalInfoResponse> {
        let info = self
            .instance(request.instance.as_ref())?
            .vpn_portal_info()
            .await;
        Ok(GetVpnPortalInfoResponse {
            vpn_portal_info: Some(vpn_portal_info_to_proto(info)),
        })
    }
}

#[async_trait::async_trait]
impl<F, H> AclManageRpc for InstanceManagementRpc<F>
where
    F: InstanceFactory<Instance = CoreInstance<H>>,
    H: CoreInstanceHost,
{
    type Controller = BaseController;

    async fn get_acl_stats(
        &self,
        _: BaseController,
        request: GetAclStatsRequest,
    ) -> rpc_types::error::Result<GetAclStatsResponse> {
        Ok(GetAclStatsResponse {
            acl_stats: Some(self.instance(request.instance.as_ref())?.acl_stats()),
        })
    }

    async fn get_whitelist(
        &self,
        _: BaseController,
        request: GetWhitelistRequest,
    ) -> rpc_types::error::Result<GetWhitelistResponse> {
        let whitelist = self
            .instance(request.instance.as_ref())?
            .acl_whitelist_snapshot();
        Ok(GetWhitelistResponse {
            tcp_ports: whitelist.tcp_ports,
            udp_ports: whitelist.udp_ports,
        })
    }
}

#[async_trait::async_trait]
impl<F, H> PortForwardManageRpc for InstanceManagementRpc<F>
where
    F: InstanceFactory<Instance = CoreInstance<H>>,
    H: CoreInstanceHost,
{
    type Controller = BaseController;

    async fn list_port_forward(
        &self,
        _: BaseController,
        request: ListPortForwardRequest,
    ) -> rpc_types::error::Result<ListPortForwardResponse> {
        let config = self
            .instance(request.instance.as_ref())?
            .toml_config()
            .ok_or_else(|| anyhow::anyhow!("shared TOML configuration is not available"))?;
        Ok(ListPortForwardResponse {
            cfgs: config
                .get_port_forwards()
                .into_iter()
                .map(PortForwardConfigPb::from)
                .collect(),
        })
    }
}

#[async_trait::async_trait]
impl<F, H> StatsRpc for InstanceManagementRpc<F>
where
    F: InstanceFactory<Instance = CoreInstance<H>>,
    H: CoreInstanceHost,
{
    type Controller = BaseController;

    async fn get_stats(
        &self,
        _: BaseController,
        request: GetStatsRequest,
    ) -> rpc_types::error::Result<GetStatsResponse> {
        Ok(GetStatsResponse {
            metrics: self
                .instance(request.instance.as_ref())?
                .metric_snapshots()
                .into_iter()
                .map(|snapshot| MetricSnapshot {
                    name: snapshot.name_str(),
                    value: snapshot.value,
                    labels: snapshot
                        .labels
                        .labels()
                        .iter()
                        .map(|label| (label.key.clone(), label.value.clone()))
                        .collect(),
                })
                .collect(),
        })
    }

    async fn get_prometheus_stats(
        &self,
        _: BaseController,
        request: GetPrometheusStatsRequest,
    ) -> rpc_types::error::Result<GetPrometheusStatsResponse> {
        Ok(GetPrometheusStatsResponse {
            prometheus_text: self
                .instance(request.instance.as_ref())?
                .prometheus_metrics(),
        })
    }
}

#[async_trait::async_trait]
impl<F, H> CredentialManageRpc for InstanceManagementRpc<F>
where
    F: InstanceFactory<Instance = CoreInstance<H>>,
    H: CoreInstanceHost,
{
    type Controller = BaseController;

    async fn generate_credential(
        &self,
        ctrl: BaseController,
        request: GenerateCredentialRequest,
    ) -> rpc_types::error::Result<GenerateCredentialResponse> {
        let instance = self.instance(request.instance.as_ref())?;
        reject_remote_authority_rpc(&ctrl, instance.peer_id())?;
        if request.ttl_seconds <= 0 {
            return Err(anyhow::anyhow!("ttl_seconds must be positive").into());
        }
        let generated = instance.generate_credential(CredentialCreateOptions {
            groups: request.groups,
            allow_relay: request.allow_relay,
            allowed_proxy_cidrs: request.allowed_proxy_cidrs,
            ttl: Duration::from_secs(request.ttl_seconds as u64),
            credential_id: request.credential_id,
            reusable: request.reusable.unwrap_or(true),
        })?;
        Ok(GenerateCredentialResponse {
            credential_id: generated.credential_id,
            credential_secret: generated.secret,
            expiry_unix: generated.expiry_unix,
        })
    }

    async fn upsert_credential(
        &self,
        ctrl: BaseController,
        request: UpsertCredentialRequest,
    ) -> rpc_types::error::Result<UpsertCredentialResponse> {
        let instance = self.instance(request.instance.as_ref())?;
        reject_remote_authority_rpc(&ctrl, instance.peer_id())?;
        let changed = instance.upsert_credential(CredentialUpsertOptions {
            credential_id: request.credential_id,
            credential_secret: request.credential_secret,
            groups: request.groups,
            allow_relay: request.allow_relay,
            allowed_proxy_cidrs: request.allowed_proxy_cidrs,
            expiry_unix: request.expiry_unix,
            reusable: request.reusable.unwrap_or(true),
        })?;
        Ok(UpsertCredentialResponse { changed })
    }

    async fn revoke_credential(
        &self,
        ctrl: BaseController,
        request: RevokeCredentialRequest,
    ) -> rpc_types::error::Result<RevokeCredentialResponse> {
        let instance = self.instance(request.instance.as_ref())?;
        reject_remote_authority_rpc(&ctrl, instance.peer_id())?;
        Ok(RevokeCredentialResponse {
            success: instance.revoke_credential(&request.credential_id)?,
        })
    }

    async fn list_credentials(
        &self,
        ctrl: BaseController,
        request: ListCredentialsRequest,
    ) -> rpc_types::error::Result<ListCredentialsResponse> {
        let instance = self.instance(request.instance.as_ref())?;
        reject_remote_authority_rpc(&ctrl, instance.peer_id())?;
        Ok(ListCredentialsResponse {
            credentials: instance
                .credential_snapshots()
                .into_iter()
                .map(credential_info_to_api)
                .collect(),
        })
    }
}

#[async_trait::async_trait]
impl<F, H> PeerCenterRpc for InstanceManagementRpc<F>
where
    F: InstanceFactory<Instance = CoreInstance<H>>,
    H: CoreInstanceHost,
{
    type Controller = BaseController;

    async fn get_global_peer_map(
        &self,
        _: BaseController,
        _: GetGlobalPeerMapRequest,
    ) -> rpc_types::error::Result<GetGlobalPeerMapResponse> {
        let instance = resolve_instance(self.manager(), None).map_err(|error| {
            if error.to_string().contains("please specify the instance ID") {
                anyhow::anyhow!(
                    "PeerCenter management RPC cannot select an instance automatically when \
                     multiple instances are running; please use an API that allows specifying \
                     an instance identifier."
                )
            } else {
                error
            }
        })?;
        Ok(instance.global_peer_map_snapshot())
    }

    async fn report_peers(
        &self,
        _: BaseController,
        _: ReportPeersRequest,
    ) -> rpc_types::error::Result<ReportPeersResponse> {
        Err(anyhow::anyhow!("not implemented for management API").into())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::gateway::vpn_portal::PortalClientInfoSnapshot;

    #[test]
    #[allow(deprecated)]
    fn vpn_portal_info_to_proto_preserves_per_client_status() {
        let info = vpn_portal_info_to_proto(PortalInfoSnapshot {
            vpn_type: "wireguard".to_owned(),
            clients: vec![
                PortalClientInfoSnapshot {
                    name: "alice".to_owned(),
                    virtual_ip: Ipv4Addr::new(10, 82, 0, 2),
                    groups: vec!["ops".to_owned()],
                    state: PortalClientState::Online,
                    peer_id: Some(42),
                    endpoint: Some("198.51.100.2:51820".to_owned()),
                    tunnel_ip: Some(Ipv4Addr::new(10, 82, 0, 2)),
                    client_config: "[Interface]\nPrivateKey = secret\n".to_owned(),
                    error: None,
                },
                PortalClientInfoSnapshot {
                    name: "bob".to_owned(),
                    virtual_ip: Ipv4Addr::new(10, 82, 0, 3),
                    groups: vec!["guests".to_owned()],
                    state: PortalClientState::Error,
                    peer_id: None,
                    endpoint: None,
                    tunnel_ip: None,
                    client_config: String::new(),
                    error: Some("activation failed".to_owned()),
                },
            ],
            listener: Some("udp://0.0.0.0:51820".to_owned()),
        });

        assert_eq!(info.vpn_type, "wireguard");
        assert_eq!(info.listener.as_deref(), Some("udp://0.0.0.0:51820"));
        assert_eq!(info.client_config, "[Interface]\nPrivateKey = secret\n");
        assert_eq!(info.connected_clients, ["198.51.100.2:51820"]);
        assert_eq!(info.clients.len(), 2);

        let online = &info.clients[0];
        assert_eq!(online.name, "alice");
        assert_eq!(online.virtual_ip, "10.82.0.2");
        assert_eq!(online.groups, ["ops"]);
        assert_eq!(online.state, VpnPortalClientState::Online as i32);
        assert_eq!(online.peer_id, Some(42));
        assert_eq!(online.endpoint.as_deref(), Some("198.51.100.2:51820"));
        assert_eq!(online.tunnel_ip.as_deref(), Some("10.82.0.2"));
        assert_eq!(online.client_config, "[Interface]\nPrivateKey = secret\n");
        assert_eq!(online.error, None);

        let failed = &info.clients[1];
        assert_eq!(failed.name, "bob");
        assert_eq!(failed.state, VpnPortalClientState::Error as i32);
        assert_eq!(failed.peer_id, None);
        assert_eq!(failed.endpoint, None);
        assert_eq!(failed.tunnel_ip, None);
        assert_eq!(failed.error.as_deref(), Some("activation failed"));
    }
}

#[cfg(test)]
mod authority_rpc_tests {
    use easytier_proto::{
        api::instance::{
            CredentialManageRpcClientFactory, CredentialManageRpcDescriptor,
            PeerManageRpcDescriptor,
        },
        common::RpcDescriptor,
        rpc_types::descriptor::{MethodDescriptor as _, ServiceDescriptor as _},
    };

    use super::*;
    use crate::{
        config::toml::TomlConfig,
        host::testkit::{TestDns, TestHost},
        instance::CoreHostAdapters,
        management::{UnsupportedConfigFileStorage, register_instance_management_rpc},
        process_runtime::CoreProcessRuntime,
        rpc::{bidirect::BidirectRpcManager, service_registry::ServiceRegistry},
    };

    const NETWORK_NAME: &str = "authority-rpc-test";

    #[test]
    fn standalone_and_local_authority_rpc_are_not_remote() {
        let mut standalone = BaseController::default();
        standalone.set_peer_ids(1, 1);
        assert!(!authority_rpc_is_remote(&standalone, 42));

        let mut local_peer = BaseController::default();
        local_peer.set_peer_ids(42, 42);
        assert!(!authority_rpc_is_remote(&local_peer, 42));
        assert!(!authority_rpc_is_remote(&BaseController::default(), 42));
    }

    #[test]
    fn remote_authority_rpc_remains_denied() {
        let mut remote = BaseController::default();
        remote.set_peer_ids(41, 42);
        assert!(authority_rpc_is_remote(&remote, 42));

        let mut remote_to_other = BaseController::default();
        remote_to_other.set_peer_ids(41, 43);
        assert!(authority_rpc_is_remote(&remote_to_other, 42));
    }

    struct AuthorityTestFactory;

    impl InstanceFactory for AuthorityTestFactory {
        type Instance = CoreInstance<TestHost>;
        type CreateContext = ();
        type Error = anyhow::Error;

        fn create(
            &self,
            config: crate::config::toml::TomlConfig,
            (): Self::CreateContext,
        ) -> Result<Arc<Self::Instance>, Self::Error> {
            let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
            CoreInstance::from_toml(
                config,
                CoreHostAdapters::new(
                    Arc::new(TestHost::default()),
                    Arc::new(TestDns),
                    Arc::new(packet_sink),
                    CoreProcessRuntime::new(),
                ),
            )
        }
    }

    fn authority_instances() -> (
        Arc<InstanceManager<AuthorityTestFactory>>,
        Arc<CoreInstance<TestHost>>,
    ) {
        let config = TomlConfig::new_from_str(&format!(
            r#"
listeners = []

[network_identity]
network_name = "{NETWORK_NAME}"
network_secret = "authority-rpc-test-secret"
"#
        ))
        .unwrap();
        let instances = Arc::new(InstanceManager::new(
            AuthorityTestFactory,
            Some(tokio::runtime::Handle::current()),
        ));
        let instance = instances.create(config, ()).unwrap();
        (instances, instance)
    }

    fn generate_request(credential_id: &str) -> GenerateCredentialRequest {
        GenerateCredentialRequest {
            groups: vec!["easytier:direct-tcp".to_owned()],
            ttl_seconds: 3600,
            credential_id: Some(credential_id.to_owned()),
            reusable: Some(false),
            ..Default::default()
        }
    }

    fn assert_local_only(result: rpc_types::error::Result<impl std::fmt::Debug>) {
        let error = result.unwrap_err().to_string();
        assert!(error.contains("local-only"), "{error}");
    }

    /// The credential RPCs reached through the real RPC transport (the one
    /// behind the RPC portal, the config server's reverse RPC and the peer
    /// RPC) see the packet's peer ids: a caller naming another peer is
    /// denied, the management clients' `(1, 1)` is served. If the transport
    /// dropped the ids, the remote calls below would be served.
    #[tokio::test]
    async fn credential_rpcs_over_the_rpc_transport_deny_remote_callers() {
        let (instances, instance) = authority_instances();
        let local_peer_id = instance.peer_id();
        let remote_peer_id = local_peer_id.wrapping_add(1);

        let server = BidirectRpcManager::new();
        register_instance_management_rpc(
            instances.clone(),
            server.rpc_server().registry(),
            Arc::new(UnsupportedConfigFileStorage),
        );
        let client = BidirectRpcManager::new();
        client.run_with_tunnel(server.run_and_create_tunnel());
        let scoped = |from: PeerId, to: PeerId| {
            client
                .rpc_client()
                .scoped_client::<CredentialManageRpcClientFactory<BaseController>>(
                    from,
                    to,
                    String::new(),
                )
        };

        for (from, to) in [(remote_peer_id, local_peer_id), (remote_peer_id, 1)] {
            let remote = scoped(from, to);
            assert_local_only(
                remote
                    .generate_credential(BaseController::default(), generate_request("remote"))
                    .await,
            );
            assert_local_only(
                remote
                    .upsert_credential(
                        BaseController::default(),
                        UpsertCredentialRequest {
                            credential_id: "remote-import".to_owned(),
                            credential_secret: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                                .to_owned(),
                            expiry_unix: i64::MAX,
                            ..Default::default()
                        },
                    )
                    .await,
            );
            assert_local_only(
                remote
                    .revoke_credential(
                        BaseController::default(),
                        RevokeCredentialRequest {
                            credential_id: "local".to_owned(),
                            ..Default::default()
                        },
                    )
                    .await,
            );
            assert_local_only(
                remote
                    .list_credentials(BaseController::default(), ListCredentialsRequest::default())
                    .await,
            );
        }
        assert!(instance.credential_snapshots().is_empty());

        for (from, to) in [(1, 1), (local_peer_id, local_peer_id)] {
            let local = scoped(from, to);
            let issued = local
                .generate_credential(BaseController::default(), generate_request("local"))
                .await
                .unwrap();
            assert_eq!(issued.credential_id, "local");
            let listed = local
                .list_credentials(BaseController::default(), ListCredentialsRequest::default())
                .await
                .unwrap();
            assert_eq!(listed.credentials.len(), 1);
        }

        let cli = scoped(1, 1);
        assert!(
            cli.revoke_credential(
                BaseController::default(),
                RevokeCredentialRequest {
                    credential_id: "local".to_owned(),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .success
        );
        // The tombstone: the revoked authority ID is not issued again.
        assert!(
            cli.generate_credential(BaseController::default(), generate_request("local"))
                .await
                .is_err()
        );

        client.stop().await;
        server.stop().await;
    }

    /// In-process management calls (FFI/JNI JSON RPC) carry no peer ids and
    /// are local, as in Giga 2.6.3.
    #[tokio::test]
    async fn in_process_json_rpc_is_local() {
        let (instances, _instance) = authority_instances();
        let response = call_instance_json_rpc(
            &instances,
            "api.instance.CredentialManageRpcService",
            "list_credentials",
            None,
            serde_json::json!({}),
        )
        .await
        .unwrap();
        assert!(response.is_object(), "{response}");
    }

    fn registers_credential_rpc(registry: &ServiceRegistry, domain_name: &str) -> bool {
        let descriptor = CredentialManageRpcDescriptor;
        descriptor.methods().iter().any(|method| {
            registry
                .get_method_name(&RpcDescriptor {
                    domain_name: domain_name.to_owned(),
                    service_name: descriptor.name().to_owned(),
                    proto_name: descriptor.proto_name().to_owned(),
                    method_index: method.index().into(),
                })
                .is_some()
        })
    }

    /// The credential authority RPCs are management services only: a
    /// started instance does not offer them to other peers over the peer
    /// RPC, so the peer-id check above is defence in depth.
    #[tokio::test]
    async fn peer_rpc_does_not_offer_credential_rpcs() {
        let (instances, instance) = authority_instances();
        let management = ServiceRegistry::new();
        register_instance_management_rpc(
            instances.clone(),
            &management,
            Arc::new(UnsupportedConfigFileStorage),
        );
        assert!(registers_credential_rpc(&management, ""));

        instance.start().await.unwrap();
        let peer_rpc = instance.peer_manager().get_peer_rpc_mgr();
        for domain_name in ["", NETWORK_NAME] {
            assert!(!registers_credential_rpc(
                peer_rpc.rpc_server().registry(),
                domain_name
            ));
        }
        instance.stop().await;
    }

    /// The WASI management surface forwards a fixed set of services to the
    /// host; the credential authority RPCs are not among them.
    #[tokio::test]
    async fn wasi_forwarded_management_does_not_offer_credential_rpcs() {
        use crate::management::forwarded_rpc::{
            ManagementRpcForwarder, register_forwarded_instance_management_rpc,
        };

        #[derive(Clone)]
        struct RefusingForwarder;

        #[async_trait::async_trait]
        impl ManagementRpcForwarder for RefusingForwarder {
            async fn forward(
                &self,
                _full_method_name: String,
                _input: bytes::Bytes,
            ) -> rpc_types::error::Result<bytes::Bytes> {
                Err(anyhow::anyhow!("not forwarded in this test").into())
            }
        }

        let registry = ServiceRegistry::new();
        register_forwarded_instance_management_rpc(RefusingForwarder, &registry);
        let peer_manage = PeerManageRpcDescriptor;
        assert!(
            registry
                .resolve_method(
                    "",
                    &format!(
                        "{}.{}.ListPeer",
                        peer_manage.package(),
                        peer_manage.proto_name()
                    )
                )
                .is_some()
        );
        assert!(!registers_credential_rpc(&registry, ""));
    }
}
