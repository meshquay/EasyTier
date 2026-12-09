use super::{CoreInstance, CoreInstanceHost, CoreInstanceHostConfig};

impl<H> CoreInstance<H>
where
    H: CoreInstanceHost,
{
    pub fn toml_config(&self) -> Option<crate::config::toml::TomlConfig> {
        self.management.toml_config()
    }

    pub(crate) fn host_config(&self) -> &CoreInstanceHostConfig {
        self.management.host_config()
    }

    /// Turns direct connections off or on without restarting the instance.
    /// Connectors stop punching on their next round, and the changed feature
    /// flag reaches peers with the next route sync so they stop as well.
    pub async fn set_p2p_disabled(&self, disabled: bool) -> anyhow::Result<()> {
        use crate::config::toml::ConfigLoader as _;

        let _operation = self.operation.lock().await;
        if let Some(config) = self.toml_config() {
            let mut flags = config.get_flags();
            flags.disable_p2p = disabled;
            config.set_flags(flags);
        }
        let mut next = self.runtime_config.snapshot().as_ref().clone();
        let peer = std::sync::Arc::make_mut(&mut next.peer);
        peer.flags.disable_p2p = disabled;
        peer.runtime.feature_flags.disable_p2p = disabled;
        peer.runtime.core.peer_policy.p2p_enabled = !disabled;
        self.update_runtime_config_under_operation(next).await?;
        if !disabled {
            self.peer_manager.p2p_demand_notify().notify();
        }
        Ok(())
    }
}
