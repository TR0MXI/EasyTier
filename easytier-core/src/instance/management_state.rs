use crate::{config::toml::TomlConfig, instance::CoreInstanceHostConfig};

pub(super) struct ManagementState {
    toml_config: Option<TomlConfig>,
    host_config: CoreInstanceHostConfig,
}

impl ManagementState {
    pub(super) fn new(
        toml_config: Option<TomlConfig>,
        host_config: CoreInstanceHostConfig,
    ) -> Self {
        Self {
            toml_config,
            host_config,
        }
    }

    pub(super) fn toml_config(&self) -> Option<TomlConfig> {
        self.toml_config.clone()
    }

    pub(super) fn host_config(&self) -> &CoreInstanceHostConfig {
        &self.host_config
    }
}
