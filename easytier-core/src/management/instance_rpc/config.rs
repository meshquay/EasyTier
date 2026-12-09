use easytier_proto::{
    api::config::{
        ConfigRpc, GetConfigRequest, GetConfigResponse, PatchConfigRequest, PatchConfigResponse,
    },
    rpc_types::{self, controller::BaseController},
};

use crate::{
    config::{PeerId, api::redacted_network_config_from_toml, toml::ConfigLoader as _},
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
        // Authority secrets never leave the core through this RPC.
        Ok(GetConfigResponse {
            config: Some(redacted_network_config_from_toml(&config)),
            toml_config: config.dump_redacted(),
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

    /// Giga R2: the runner launches the core with `--config-file -` (a
    /// bootstrap deny-all ACL on stdin) and applies its ACL with
    /// `easytier-cli acl apply-canary`. These tests drive that through the
    /// process-level config RPC with durable storage, as the core binary has it.
    mod stdin_config_acl {
        use std::{
            net::{IpAddr, Ipv4Addr},
            path::{Path, PathBuf},
            sync::atomic::{AtomicUsize, Ordering},
            time::Duration,
        };

        use easytier_proto::{
            acl::Protocol,
            api::manage::{ManagedCredentialConfig, ManagedCredentialSet},
            core_config::DnsConfigRaw,
        };

        use super::*;
        use crate::{
            instance::{
                CoreInstanceState,
                manager::{ConfigFileControl, ConfigFilePermission},
            },
            management::ConfigFileStorage,
            peers::acl::processor::PacketInfo,
        };

        /// The runner's stdin TOML (Portal `v2_core.rs` `BOOTSTRAP_ACL_TOML`),
        /// with the identity its command-line options merge in.
        const RUNNER_BOOTSTRAP_TOML: &str = r#"
instance_name = "giga-canary-gateway"

[network_identity]
network_name = "giga-stdin-network"
network_secret = "network-secret"

[[acl.acl_v1.chains]]
name = "giga_v2_canary_bootstrap_inbound"
chain_type = 1
description = "Deny inbound traffic until a Portal ACL revision is applied"
enabled = true
default_action = 2
"#;

        /// Counts every file operation; the tests expect none.
        #[derive(Default)]
        struct FileOperations(AtomicUsize);

        impl FileOperations {
            fn count(&self) -> usize {
                self.0.load(Ordering::Relaxed)
            }
        }

        #[async_trait::async_trait]
        impl ConfigFileStorage for FileOperations {
            async fn inspect(&self, path: &Path) -> ConfigFileControl {
                self.0.fetch_add(1, Ordering::Relaxed);
                ConfigFileControl::new(Some(path.to_owned()), ConfigFilePermission::default())
            }

            async fn read(&self, _path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(None)
            }

            async fn write(&self, _path: &Path, _contents: &[u8]) -> anyhow::Result<()> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }

            async fn remove(&self, _path: &Path) -> anyhow::Result<()> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }

        /// The control `run_main` gives the runner's core: `--config-file -`
        /// (`STATIC_CONFIG`, no file path), then the runner's command-line
        /// network options merged in, which sets read-only and no-delete.
        fn runner_stdin_control() -> ConfigFileControl {
            let mut control = ConfigFileControl::STATIC_CONFIG;
            control.set_read_only(true);
            control.set_no_delete(true);
            control
        }

        struct Runner {
            manager: Arc<InstanceManager<TestFactory>>,
            storage: Arc<FileOperations>,
            rpc: InstanceManagementRpc<TestFactory>,
        }

        impl Runner {
            fn new() -> Self {
                let manager = Arc::new(InstanceManager::new(TestFactory, None));
                let storage = Arc::new(FileOperations::default());
                let rpc = InstanceManagementRpc::<TestFactory>::new_with_config_storage(
                    manager.clone(),
                    storage.clone(),
                );
                Self {
                    manager,
                    storage,
                    rpc,
                }
            }

            async fn start(&self, control: ConfigFileControl) -> Arc<CoreInstance<TestHost>> {
                let config = TomlConfig::new_from_str(RUNNER_BOOTSTRAP_TOML).unwrap();
                let id = self.manager.run_network_instance(config, control).unwrap();
                let instance = self.manager.instance(id).unwrap();
                for _ in 0..500 {
                    if instance.state() == CoreInstanceState::Running {
                        return instance;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                panic!("the instance did not start");
            }

            async fn patch(
                &self,
                patch: InstanceConfigPatch,
            ) -> easytier_proto::rpc_types::error::Result<
                easytier_proto::api::config::PatchConfigResponse,
            > {
                // What `easytier-cli` sends.
                let mut local = BaseController::default();
                local.set_peer_ids(1, 1);
                self.rpc
                    .patch_config(
                        local,
                        PatchConfigRequest {
                            patch: Some(patch),
                            instance: None,
                        },
                    )
                    .await
            }
        }

        fn inbound_acl(revision: u64, action: Action) -> InstanceConfigPatch {
            InstanceConfigPatch {
                acl: Some(AclPatch {
                    acl: Some(Acl {
                        acl_v1: Some(AclV1 {
                            chains: vec![Chain {
                                name: "portal_inbound".to_owned(),
                                chain_type: ChainType::Inbound as i32,
                                enabled: true,
                                default_action: action as i32,
                                ..Default::default()
                            }],
                            group: None,
                        }),
                    }),
                    revision: Some(revision),
                    ..Default::default()
                }),
                ..Default::default()
            }
        }

        /// What the running packet filter does with an inbound TCP packet.
        fn live_inbound_action(instance: &CoreInstance<TestHost>) -> Action {
            let packet = PacketInfo {
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 93, 0, 2)),
                dst_ip: IpAddr::V4(Ipv4Addr::new(10, 93, 0, 3)),
                src_port: Some(45_000),
                dst_port: Some(17_890),
                protocol: Protocol::Tcp,
                packet_size: 64,
                src_groups: Arc::new(vec!["easytier:direct-tcp".to_owned()]),
                dst_groups: Arc::new(Vec::new()),
            };
            instance
                .peer_manager
                .acl_filter()
                .get_processor()
                .process_packet(&packet, ChainType::Inbound)
                .action
        }

        fn revision_of(instance: &CoreInstance<TestHost>) -> Option<u64> {
            instance.toml_config().unwrap().get_acl_revision()
        }

        fn dump_of(instance: &CoreInstance<TestHost>) -> String {
            instance.toml_config().unwrap().dump()
        }

        #[tokio::test]
        async fn stdin_config_takes_an_acl_only_patch_in_memory_without_writing() {
            let runner = Runner::new();
            let instance = runner.start(runner_stdin_control()).await;
            assert_eq!(live_inbound_action(&instance), Action::Drop);

            let response = runner.patch(inbound_acl(3, Action::Allow)).await.unwrap();

            assert!(response.applied);
            assert_eq!(response.acl_applied_revision, 3);
            assert!(!response.acl_rolled_back);
            // In effect, and nothing was inspected, read, written or removed.
            assert_eq!(live_inbound_action(&instance), Action::Allow);
            assert_eq!(revision_of(&instance), Some(3));
            assert_eq!(runner.storage.count(), 0);
            instance.stop().await;
        }

        #[tokio::test]
        async fn stdin_config_keeps_the_acl_revision_monotonic() {
            let runner = Runner::new();
            let instance = runner.start(runner_stdin_control()).await;
            assert!(
                runner
                    .patch(inbound_acl(3, Action::Allow))
                    .await
                    .unwrap()
                    .applied
            );

            for stale in [inbound_acl(3, Action::Drop), inbound_acl(2, Action::Drop)] {
                let response = runner.patch(stale).await.unwrap();
                assert!(!response.applied);
                assert_eq!(response.acl_applied_revision, 3);
                assert_eq!(live_inbound_action(&instance), Action::Allow);
                assert_eq!(revision_of(&instance), Some(3));
            }
            assert_eq!(runner.storage.count(), 0);
            instance.stop().await;
        }

        #[tokio::test]
        async fn stdin_config_still_refuses_every_patch_but_an_acl_only_one() {
            let runner = Runner::new();
            let instance = runner.start(runner_stdin_control()).await;
            assert!(
                runner
                    .patch(inbound_acl(3, Action::Allow))
                    .await
                    .unwrap()
                    .applied
            );
            let before = dump_of(&instance);

            let other_patches = [
                InstanceConfigPatch {
                    hostname: Some("patched".to_owned()),
                    ..Default::default()
                },
                InstanceConfigPatch {
                    dns: Some(DnsConfigRaw {
                        domain: Some("patched.test".to_owned()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                InstanceConfigPatch {
                    managed_credentials: Some(ManagedCredentialSet {
                        entries: vec![ManagedCredentialConfig {
                            credential_id: "patched".to_owned(),
                            credential_secret: "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk="
                                .to_owned(),
                            expiry_unix: i64::MAX,
                            ..Default::default()
                        }],
                    }),
                    ..Default::default()
                },
            ];
            for patch in other_patches {
                let error = runner.patch(patch).await.unwrap_err();
                assert!(
                    error
                        .to_string()
                        .contains("configuration file is read-only"),
                    "{error}"
                );
                assert!(
                    dump_of(&instance) == before,
                    "a refused patch changed the config"
                );
                assert_eq!(live_inbound_action(&instance), Action::Allow);
            }

            // An ACL mixed with anything else is refused as a whole, including
            // a present but empty section and an option set to its default.
            let mixed_patches = [
                InstanceConfigPatch {
                    hostname: Some("patched".to_owned()),
                    ..inbound_acl(9, Action::Drop)
                },
                InstanceConfigPatch {
                    managed_credentials: Some(ManagedCredentialSet::default()),
                    ..inbound_acl(9, Action::Drop)
                },
                InstanceConfigPatch {
                    disable_relay_data: Some(false),
                    ..inbound_acl(9, Action::Drop)
                },
            ];
            for patch in mixed_patches {
                let error = runner.patch(patch).await.unwrap_err();
                assert!(error.to_string().contains("must not be mixed"), "{error}");
                assert!(
                    dump_of(&instance) == before,
                    "a refused patch changed the config"
                );
                assert_eq!(live_inbound_action(&instance), Action::Allow);
                assert_eq!(revision_of(&instance), Some(3));
            }
            assert_eq!(runner.storage.count(), 0);
            instance.stop().await;
        }

        #[tokio::test]
        async fn a_restart_from_the_stdin_config_drops_back_to_the_bootstrap_deny() {
            let runner = Runner::new();
            let first = runner.start(runner_stdin_control()).await;
            assert!(
                runner
                    .patch(inbound_acl(5, Action::Allow))
                    .await
                    .unwrap()
                    .applied
            );
            assert_eq!(live_inbound_action(&first), Action::Allow);
            runner
                .manager
                .delete_network_instances([first.instance_id()])
                .await
                .unwrap();

            // A new process gets the same stdin: the bootstrap deny-all, with
            // no applied revision, until the runner applies its ACL again.
            let second = runner.start(runner_stdin_control()).await;
            assert_eq!(live_inbound_action(&second), Action::Drop);
            assert_eq!(revision_of(&second), None);
            assert!(
                runner
                    .patch(inbound_acl(5, Action::Allow))
                    .await
                    .unwrap()
                    .applied
            );
            assert_eq!(live_inbound_action(&second), Action::Allow);
            assert_eq!(runner.storage.count(), 0);
            second.stop().await;
        }

        #[tokio::test]
        async fn a_read_only_config_file_still_refuses_an_acl_patch() {
            let runner = Runner::new();
            let control = ConfigFileControl::new(
                Some(PathBuf::from("bootstrap.toml")),
                ConfigFilePermission::from(ConfigFilePermission::READ_ONLY)
                    .with_flag(ConfigFilePermission::NO_DELETE),
            );
            let instance = runner.start(control).await;

            let error = runner
                .patch(inbound_acl(3, Action::Allow))
                .await
                .unwrap_err();

            assert!(
                error
                    .to_string()
                    .contains("configuration file is read-only"),
                "{error}"
            );
            assert_eq!(live_inbound_action(&instance), Action::Drop);
            assert_eq!(revision_of(&instance), None);
            assert_eq!(runner.storage.count(), 0);
            instance.stop().await;
        }
    }
}

#[cfg(all(test, feature = "management"))]
mod redaction_tests {
    use std::sync::Arc;

    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    use easytier_proto::{
        api::{
            config::{ConfigRpc as _, GetConfigRequest},
            instance::{
                InstanceIdentifier, PeerManageRpc as _, ShowNodeInfoRequest,
                instance_identifier::{InstanceSelector, Selector},
            },
            manage::{
                GetNetworkInstanceConfigRequest, NetworkConfig, NetworkingMethod,
                RunNetworkInstanceRequest, ValidateConfigRequest, WebClientService as _,
            },
        },
        rpc_types::controller::BaseController,
    };

    use crate::{
        config::{
            REDACTED_SECRET,
            toml::{ConfigLoader as _, TomlConfig},
        },
        host::testkit::{TestDns, TestHost},
        instance::{CoreHostAdapters, CoreInstance, manager::InstanceFactory},
        management::{
            InstanceManagementRpc, InstanceManager, ProcessManagementRpc,
            UnsupportedConfigFileStorage,
        },
        process_runtime::CoreProcessRuntime,
    };

    const NETWORK_SECRET: &str = "super-secret-network-value";
    const GROUP_SECRET: &str = "super-secret-group-value";

    struct RedactionTestFactory(Arc<CoreProcessRuntime>);

    impl InstanceFactory for RedactionTestFactory {
        type Instance = CoreInstance<TestHost>;
        type CreateContext = ();
        type Error = anyhow::Error;

        fn create(
            &self,
            config: TomlConfig,
            (): Self::CreateContext,
        ) -> Result<Arc<Self::Instance>, Self::Error> {
            let (packet_sink, _packet_receiver) = tokio::sync::mpsc::channel(16);
            CoreInstance::from_toml(
                config,
                CoreHostAdapters::new(
                    Arc::new(TestHost::default()),
                    Arc::new(TestDns),
                    Arc::new(packet_sink),
                    self.0.clone(),
                ),
            )
        }
    }

    impl crate::management::ProcessRuntimeProvider for RedactionTestFactory {
        fn process_runtime(&self) -> Arc<CoreProcessRuntime> {
            self.0.clone()
        }
    }

    fn manager() -> Arc<InstanceManager<RedactionTestFactory>> {
        Arc::new(InstanceManager::new(
            RedactionTestFactory(CoreProcessRuntime::new()),
            Some(tokio::runtime::Handle::current()),
        ))
    }

    /// Secrets of every kind a configuration can hold, as base64 key material
    /// where the core validates it.
    struct Secrets {
        private_key: String,
        public_key: String,
        credential_secret: String,
    }

    fn secrets() -> Secrets {
        let private_key = x25519_dalek::StaticSecret::from([0x5a_u8; 32]);
        Secrets {
            private_key: BASE64_STANDARD.encode(private_key.as_bytes()),
            public_key: BASE64_STANDARD
                .encode(x25519_dalek::PublicKey::from(&private_key).as_bytes()),
            credential_secret: BASE64_STANDARD.encode([0x33_u8; 32]),
        }
    }

    fn assert_text_is_redacted(text: &str, secrets: &Secrets) {
        assert!(text.contains(REDACTED_SECRET), "{text}");
        for secret in [
            NETWORK_SECRET,
            GROUP_SECRET,
            secrets.private_key.as_str(),
            secrets.credential_secret.as_str(),
        ] {
            assert!(!text.contains(secret), "secret leaked: {text}");
        }
        assert!(text.contains(&secrets.public_key), "{text}");
    }

    fn assert_network_config_is_redacted(config: &NetworkConfig, secrets: &Secrets) {
        assert_eq!(config.network_secret.as_deref(), Some(REDACTED_SECRET));
        let secure_mode = config.secure_mode.as_ref().unwrap();
        assert_eq!(
            secure_mode.local_private_key.as_deref(),
            Some(REDACTED_SECRET)
        );
        assert_eq!(
            secure_mode.local_public_key.as_deref(),
            Some(secrets.public_key.as_str())
        );
        assert_eq!(config.managed_credentials.len(), 1);
        assert_eq!(config.managed_credentials[0].credential_id, "managed-a");
        assert_eq!(
            config.managed_credentials[0].credential_secret,
            REDACTED_SECRET
        );
        let declares = &config
            .acl
            .as_ref()
            .and_then(|acl| acl.acl_v1.as_ref())
            .and_then(|acl| acl.group.as_ref())
            .unwrap()
            .declares;
        assert_eq!(declares[0].group_name, "staff");
        assert_eq!(declares[0].group_secret, REDACTED_SECRET);
    }

    fn assert_live_config_keeps_secrets(config: &TomlConfig, secrets: &Secrets) {
        assert_eq!(
            config.get_network_identity().network_secret.as_deref(),
            Some(NETWORK_SECRET)
        );
        assert_eq!(
            config.get_secure_mode().unwrap().local_private_key,
            Some(secrets.private_key.clone())
        );
        assert_eq!(
            config.get_managed_credentials()[0].credential_secret,
            secrets.credential_secret
        );
        let dumped = config.dump();
        assert!(dumped.contains(NETWORK_SECRET));
        assert!(dumped.contains(GROUP_SECRET));
    }

    fn secret_toml(secrets: &Secrets) -> String {
        format!(
            r#"
instance_name = "redaction-test"

[network_identity]
network_name = "redaction-network"
network_secret = "{NETWORK_SECRET}"

[secure_mode]
enabled = true
local_private_key = "{}"

[[managed_credentials]]
credential_id = "managed-a"
credential_secret = "{}"
expiry_unix = 9223372036854775807

[acl.acl_v1.group]

[[acl.acl_v1.group.declares]]
group_name = "staff"
group_secret = "{GROUP_SECRET}"
"#,
            secrets.private_key, secrets.credential_secret
        )
    }

    fn by_name() -> Option<InstanceIdentifier> {
        Some(InstanceIdentifier {
            selector: Some(Selector::InstanceSelector(InstanceSelector {
                name: Some("redaction-test".to_owned()),
            })),
        })
    }

    #[tokio::test]
    async fn get_config_redacts_authority_secrets_without_mutating_config() {
        let secrets = secrets();
        let manager = manager();
        let instance = manager
            .create(
                TomlConfig::new_from_str(&secret_toml(&secrets)).unwrap(),
                (),
            )
            .unwrap();
        instance.start().await.unwrap();
        let rpc = InstanceManagementRpc::<RedactionTestFactory>::new(manager);

        let response = rpc
            .get_config(
                BaseController::default(),
                GetConfigRequest {
                    instance: by_name(),
                },
            )
            .await
            .unwrap();

        assert_network_config_is_redacted(response.config.as_ref().unwrap(), &secrets);
        assert_text_is_redacted(&response.toml_config, &secrets);
        assert_live_config_keeps_secrets(&instance.toml_config().unwrap(), &secrets);
    }

    #[tokio::test]
    async fn show_node_info_redacts_authority_secrets_in_node_config() {
        let secrets = secrets();
        let manager = manager();
        let instance = manager
            .create(
                TomlConfig::new_from_str(&secret_toml(&secrets)).unwrap(),
                (),
            )
            .unwrap();
        instance.start().await.unwrap();
        let rpc = InstanceManagementRpc::<RedactionTestFactory>::new(manager);

        let node = rpc
            .show_node_info(
                BaseController::default(),
                ShowNodeInfoRequest {
                    instance: by_name(),
                },
            )
            .await
            .unwrap()
            .node_info
            .unwrap();

        assert!(node.config.contains("instance_name = \"redaction-test\""));
        assert_text_is_redacted(&node.config, &secrets);
        assert_live_config_keeps_secrets(&instance.toml_config().unwrap(), &secrets);
    }

    fn secret_network_config(secrets: &Secrets) -> NetworkConfig {
        let mut config = crate::config::api::network_config_from_toml(
            &TomlConfig::new_from_str(&secret_toml(secrets)).unwrap(),
        );
        config.networking_method = Some(NetworkingMethod::Standalone as i32);
        config
    }

    #[tokio::test]
    async fn web_client_config_rpcs_redact_authority_secrets() {
        let secrets = secrets();
        let instances = manager();
        let rpc = ProcessManagementRpc::<RedactionTestFactory>::new(
            instances.clone(),
            Arc::new(()),
            Arc::new(UnsupportedConfigFileStorage),
        );
        let inst_id = rpc
            .run_network_instance(
                BaseController::default(),
                RunNetworkInstanceRequest {
                    config: Some(secret_network_config(&secrets)),
                    overwrite: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .inst_id
            .unwrap();

        let response = rpc
            .get_network_instance_config(
                BaseController::default(),
                GetNetworkInstanceConfigRequest {
                    inst_id: Some(inst_id),
                },
            )
            .await
            .unwrap();
        assert_network_config_is_redacted(response.config.as_ref().unwrap(), &secrets);
        assert_live_config_keeps_secrets(&instances.config(inst_id.into()).unwrap(), &secrets);

        let validated = rpc
            .validate_config(
                BaseController::default(),
                ValidateConfigRequest {
                    config: Some(secret_network_config(&secrets)),
                },
            )
            .await
            .unwrap();
        assert_text_is_redacted(&validated.toml_config, &secrets);
    }
}
