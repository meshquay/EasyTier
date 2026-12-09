use easytier_proto::{
    api::config::{
        ConfigRpc, GetConfigRequest, GetConfigResponse, PatchConfigRequest, PatchConfigResponse,
    },
    rpc_types::{self, controller::BaseController},
};

use crate::{
    config::{PeerId, api::network_config_from_toml, toml::ConfigLoader as _},
    management::apply_config_patch,
};

use super::{ReadOnlyInstanceResolver, ResolvedInstanceManagementRpc};

/// Giga d532974: the config patch RPC is for local management only.
///
/// A request is remote when it carries RPC peer ids, was sent by a peer other
/// than this instance, and was not sent by a peer to itself. Local management
/// clients (CLI and config server over the management transport) send
/// `from == to` (1, 1); in-process callers (FFI JSON-RPC, the WASI operation
/// session) carry no ids.
///
/// A missing id is treated as local. That is sound only because no transport
/// that a remote overlay peer can reach dispatches without ids: the peer RPC
/// server always records them (`rpc::server` -> `rpc::dispatch`), and the
/// config service is not registered on the peer RPC registry at all. Both are
/// pinned by tests below.
pub(super) fn config_rpc_is_remote(ctrl: &BaseController, local_peer_id: PeerId) -> bool {
    let Some(from_peer) = ctrl.source_peer_id() else {
        return false;
    };
    from_peer != local_peer_id && ctrl.destination_peer_id() != Some(from_peer)
}

#[async_trait::async_trait]
impl<R> ConfigRpc for ResolvedInstanceManagementRpc<R>
where
    R: ReadOnlyInstanceResolver,
{
    type Controller = BaseController;

    async fn patch_config(
        &self,
        ctrl: BaseController,
        request: PatchConfigRequest,
    ) -> rpc_types::error::Result<PatchConfigResponse> {
        let instance = self.instance(request.instance.as_ref())?;
        if config_rpc_is_remote(&ctrl, instance.peer_id()) {
            return Err(rpc_types::error::Error::ExecutionError(anyhow::anyhow!(
                "config patch RPC is local-only"
            )));
        }
        let Some(patch) = request.patch else {
            return Ok(PatchConfigResponse::default());
        };
        let receipt =
            apply_config_patch(&instance, patch, self.config_patch_persistence.as_deref()).await?;
        Ok(receipt.into())
    }

    async fn get_config(
        &self,
        _: BaseController,
        request: GetConfigRequest,
    ) -> rpc_types::error::Result<GetConfigResponse> {
        let config = self
            .instance(request.instance.as_ref())?
            .toml_config()
            .ok_or_else(|| anyhow::anyhow!("shared TOML configuration is not available"))?;
        Ok(GetConfigResponse {
            config: Some(network_config_from_toml(&config)),
            toml_config: config.dump(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use easytier_proto::{
        acl::{Acl, AclV1, Action, Chain, ChainType},
        api::config::{
            AclPatch, ConfigRpc, ConfigRpcClientFactory, ConfigRpcServer, InstanceConfigPatch,
            PatchConfigRequest,
        },
        rpc_types::controller::BaseController,
    };

    use super::config_rpc_is_remote;
    use crate::{
        config::toml::{ConfigLoader as _, TomlConfig},
        host::testkit::{TestDns, TestHost},
        instance::{
            CoreHostAdapters, CoreInstance,
            manager::{InstanceFactory, InstanceManager},
        },
        management::InstanceManagementRpc,
        process_runtime::CoreProcessRuntime,
        rpc::{bidirect::BidirectRpcManager, service_registry::ServiceRegistry},
    };

    #[test]
    fn standalone_and_local_config_rpc_are_not_remote() {
        let mut standalone = BaseController::default();
        standalone.set_peer_ids(1, 1);
        assert!(!config_rpc_is_remote(&standalone, 42));

        let mut local = BaseController::default();
        local.set_peer_ids(42, 7);
        assert!(!config_rpc_is_remote(&local, 42));

        let mut remote = BaseController::default();
        remote.set_peer_ids(7, 42);
        assert!(config_rpc_is_remote(&remote, 42));
    }

    #[test]
    fn in_process_config_rpc_without_peer_ids_is_local() {
        // FFI JSON-RPC and the WASI operation session dispatch with
        // `BaseController::default()`; no remote transport does (see below).
        assert!(!config_rpc_is_remote(&BaseController::default(), 42));
    }

    struct TestFactory;

    impl InstanceFactory for TestFactory {
        type Instance = CoreInstance<TestHost>;
        type CreateContext = ();
        type Error = anyhow::Error;

        fn create(
            &self,
            config: TomlConfig,
            (): Self::CreateContext,
        ) -> Result<Arc<Self::Instance>, Self::Error> {
            let (packet_sink, packet_receiver) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
            std::mem::forget(packet_receiver);
            let adapters = CoreHostAdapters::new(
                Arc::new(TestHost::default()),
                Arc::new(TestDns),
                Arc::new(packet_sink),
                CoreProcessRuntime::new(),
            );
            CoreInstance::from_toml(config, adapters)
        }
    }

    async fn managed_instance() -> (
        Arc<CoreInstance<TestHost>>,
        InstanceManagementRpc<TestFactory>,
    ) {
        let manager = Arc::new(InstanceManager::new(TestFactory, None));
        let config = TomlConfig::new_from_str(
            r#"
instance_name = "giga-config-rpc"

[network_identity]
network_name = "giga-config-rpc-network"
network_secret = "network-secret"
"#,
        )
        .unwrap();
        let instance = manager.create(config, ()).unwrap();
        instance.start().await.unwrap();
        (instance, InstanceManagementRpc::<TestFactory>::new(manager))
    }

    fn drop_inbound_acl_patch(revision: u64) -> PatchConfigRequest {
        PatchConfigRequest {
            patch: Some(InstanceConfigPatch {
                acl: Some(AclPatch {
                    acl: Some(Acl {
                        acl_v1: Some(AclV1 {
                            chains: vec![Chain {
                                name: "remote_test".to_owned(),
                                chain_type: ChainType::Inbound as i32,
                                enabled: true,
                                default_action: Action::Drop as i32,
                                ..Default::default()
                            }],
                            group: None,
                        }),
                    }),
                    revision: Some(revision),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            instance: None,
        }
    }

    #[tokio::test]
    async fn remote_peer_config_patch_is_denied_without_mutation() {
        let (instance, rpc) = managed_instance().await;
        let local_peer_id = instance.peer_id();

        let mut remote = BaseController::default();
        remote.set_peer_ids(local_peer_id.wrapping_add(1), local_peer_id);
        let error = rpc
            .patch_config(remote, drop_inbound_acl_patch(3))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("config patch RPC is local-only"));
        assert_eq!(instance.toml_config().unwrap().get_acl(), None);
        assert_eq!(instance.toml_config().unwrap().get_acl_revision(), None);

        // The same request from a local management client is applied and
        // answered with Giga's receipt.
        let mut local = BaseController::default();
        local.set_peer_ids(1, 1);
        let response = rpc
            .patch_config(local, drop_inbound_acl_patch(3))
            .await
            .unwrap();
        assert!(response.applied);
        assert_eq!(response.acl_requested_revision, 3);
        assert_eq!(response.acl_applied_revision, 3);
        assert_eq!(response.acl_sha256.len(), 64);
        assert!(!response.acl_rolled_back);
        instance.stop().await;
    }

    #[tokio::test]
    async fn rpc_server_records_peer_ids_so_remote_callers_are_denied() {
        // `rpc::server::Server` serves the peer RPC overlay as well as the
        // management transports. Drive it end to end: the ids a client puts
        // in the RPC packet reach the config service and decide the outcome.
        let (instance, rpc) = managed_instance().await;
        let local_peer_id = instance.peer_id();

        let server = BidirectRpcManager::new();
        server
            .rpc_server()
            .registry()
            .register(ConfigRpcServer::new(rpc), "");
        let client = BidirectRpcManager::new();
        client.run_with_tunnel(server.run_and_create_tunnel());

        let remote = client
            .rpc_client()
            .scoped_client::<ConfigRpcClientFactory<BaseController>>(
                local_peer_id.wrapping_add(1),
                local_peer_id,
                String::new(),
            );
        let error = remote
            .patch_config(BaseController::default(), drop_inbound_acl_patch(4))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("local-only"), "{error}");
        assert_eq!(instance.toml_config().unwrap().get_acl(), None);

        // What the CLI and the config server send.
        let local = client
            .rpc_client()
            .scoped_client::<ConfigRpcClientFactory<BaseController>>(1, 1, String::new());
        let response = local
            .patch_config(BaseController::default(), drop_inbound_acl_patch(4))
            .await
            .unwrap();
        assert!(response.applied);
        assert_eq!(response.acl_applied_revision, 4);
        instance.stop().await;
    }

    #[tokio::test]
    async fn config_rpc_is_not_served_on_the_peer_rpc_overlay() {
        // Remote overlay peers reach only the services registered on the
        // instance's peer RPC registry. The config service must not be one of
        // them, whatever peer ids a remote peer puts in its packets.
        let (instance, _rpc) = managed_instance().await;
        let peer_rpc = instance.peer_manager.get_peer_rpc_mgr();
        let registry: &ServiceRegistry = peer_rpc.rpc_server().registry();
        let network_name = "giga-config-rpc-network";

        // The probe sees services that are registered there.
        assert!(
            registry
                .resolve_method(network_name, "peer_rpc.OspfRouteRpc.SyncRouteInfo")
                .is_some()
        );
        for domain in ["", network_name] {
            for method in [
                "api.config.ConfigRpc.PatchConfig",
                "api.config.ConfigRpc.GetConfig",
            ] {
                assert!(
                    registry.resolve_method(domain, method).is_none(),
                    "{method} is reachable from peers in domain {domain:?}"
                );
            }
        }
        instance.stop().await;
    }
}
