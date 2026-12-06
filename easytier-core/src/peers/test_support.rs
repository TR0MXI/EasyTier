//! 测试通过真实的配置仓库创建节点，只替换测试需要的宿主能力。
use super::context::{CorePeerContext, CorePeerContextAdapters, NetworkIdentity};
use crate::config::{
    peers::PeerRuntimeSnapshot,
    runtime::{CoreRuntimeConfig, CoreRuntimeConfigStore},
};
use easytier_proto::common::{Flags, SecureModeConfig};
use std::sync::Arc;

#[derive(Default)]
pub(crate) struct TestPeerConfig(pub(crate) PeerRuntimeSnapshot);

impl TestPeerConfig {
    pub(crate) fn new(identity: NetworkIdentity) -> Self {
        let mut config = Self::default();
        config.0.runtime.network_identity = identity;
        config
    }
    pub(crate) fn with_flags(mut self, flags: Flags) -> Self {
        self.0.flags = flags;
        self
    }
    pub(crate) fn with_secure_mode(mut self, secure_mode: SecureModeConfig) -> Self {
        self.0.flags.encryption_algorithm = "aes-gcm".to_owned();
        self.0.runtime.secure_mode = Some(secure_mode);
        self
    }
    pub(crate) fn build(self) -> CorePeerContext {
        CorePeerContext::new(
            CoreRuntimeConfigStore::new(CoreRuntimeConfig::default(), Arc::new(self.0)),
            Arc::new(()),
            CorePeerContextAdapters {
                stun_info_source: None,
                events: Arc::new(()),
                credential_storage: None,
                aead_factory: None,
            },
        )
    }
}
