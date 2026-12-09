use easytier_proto::{
    api::config::{
        ConfigRpc, GetConfigRequest, GetConfigResponse, PatchConfigRequest, PatchConfigResponse,
    },
    rpc_types::{self, controller::BaseController},
};

use crate::{
    config::{api::redacted_network_config_from_toml, toml::ConfigLoader as _},
    management::apply_config_patch,
};

use super::{ReadOnlyInstanceResolver, ResolvedInstanceManagementRpc};

#[async_trait::async_trait]
impl<R> ConfigRpc for ResolvedInstanceManagementRpc<R>
where
    R: ReadOnlyInstanceResolver,
{
    type Controller = BaseController;

    async fn patch_config(
        &self,
        _: BaseController,
        request: PatchConfigRequest,
    ) -> rpc_types::error::Result<PatchConfigResponse> {
        let instance = self.instance(request.instance.as_ref())?;
        if let Some(patch) = request.patch {
            apply_config_patch(&instance, patch, self.config_patch_persistence.as_deref()).await?;
        }
        Ok(PatchConfigResponse::default())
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
