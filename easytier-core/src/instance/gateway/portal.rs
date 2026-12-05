/// 当前构建使用的宿主适配器。
#[cfg(feature = "vpn-portal")]
pub type Host = Option<std::sync::Arc<dyn crate::gateway::vpn_portal::PortalHost>>;
/// 服务停用时的零大小配置。
#[cfg(not(feature = "vpn-portal"))]
pub type Host = ();
#[cfg(feature = "vpn-portal")]
mod implementation {
    use super::super::*;
    use crate::gateway::vpn_portal::PortalModule;
    pub(in crate::instance) type VpnPortal = Arc<PortalModule<PeerManagerCore>>;
    pub(in crate::instance) fn assemble<H: CoreInstanceHost>(
        services: &ServiceContext<H>,
        config: Option<PortalRuntimeConfig>,
        adapters: &mut GatewayAdapters,
    ) -> anyhow::Result<VpnPortal> {
        PortalModule::new(
            services.peers.clone(),
            services.peers.stats_manager(),
            services.config.clone(),
            config,
            adapters.vpn_portal.take(),
            services.events.clone(),
        )
    }
}

#[cfg(not(feature = "vpn-portal"))]
mod implementation {
    use super::super::*;
    pub(in crate::instance) struct VpnPortal;
    pub(in crate::instance) fn assemble<H: CoreInstanceHost>(
        _: &ServiceContext<H>,
        _: Option<PortalRuntimeConfig>,
        _: &mut GatewayAdapters,
    ) -> anyhow::Result<VpnPortal> {
        Ok(VpnPortal)
    }
    impl VpnPortal {
        pub(in crate::instance) async fn start(&self) -> anyhow::Result<()> {
            Ok(())
        }
        pub(in crate::instance) async fn stop(&self) {}
        pub(in crate::instance) fn validate_runtime_config(
            &self,
            _: &CoreInstanceRuntimeConfig,
        ) -> anyhow::Result<()> {
            Ok(())
        }
    }
}
pub(in crate::instance) use implementation::{VpnPortal, assemble};
