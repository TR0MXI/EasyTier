#[cfg(feature = "web-client")]
use crate::{
    config::runtime::CoreInstanceRuntimeConfig,
    gateway::vpn_portal::PortalClientConfig,
    instance::{CoreInstance, CoreInstanceHost},
};

#[cfg(feature = "web-client")]
impl<H> CoreInstance<H>
where
    H: CoreInstanceHost,
{
    /// 热替换入口客户端集合，保留未修改客户端的会话。合并配置补丁时，使用调用方提供的最终运行快照校验。
    pub(crate) async fn update_vpn_portal_clients(
        &self,
        clients: Vec<PortalClientConfig>,
        runtime: &CoreInstanceRuntimeConfig,
    ) -> anyhow::Result<Vec<PortalClientConfig>> {
        self.gateway
            .vpn_portal
            .update_clients(clients, runtime)
            .await
    }
}
