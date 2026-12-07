use crate::instance::{CoreInstance, CoreInstanceHost};

impl<H> CoreInstance<H>
where
    H: CoreInstanceHost,
{
    /// 根据当前路由和配置同步公网 IPv6 前缀。
    #[cfg(feature = "web-client")]
    pub(crate) async fn reconcile_public_ipv6_provider(&self) -> bool {
        self.public_ipv6_provider.reconcile().await
    }
}
