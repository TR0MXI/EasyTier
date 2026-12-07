/// 当前构建使用的宿主适配器。
#[cfg(feature = "wrapped-transport")]
pub type Engines = crate::gateway::proxy::wrapped_transport::WrappedTransportEngines;
/// 服务停用时的零大小配置。
#[cfg(not(feature = "wrapped-transport"))]
pub type Engines = ();
#[cfg(feature = "wrapped-transport")]
mod implementation {
    use super::super::*;
    use crate::gateway::proxy::wrapped_transport::{
        WrappedTransportPacketPlane, WrappedTransportProxyModule,
    };
    pub(in crate::instance) struct WrappedTransport {
        pub(in crate::instance) module: Option<Arc<WrappedTransportProxyModule>>,
    }
    impl WrappedTransport {
        pub(in crate::instance) fn new<H: CoreInstanceHost>(
            services: &ServiceContext<H>,
            adapters: &mut GatewayAdapters,
            plane: WrappedTransportPacketPlane,
        ) -> Self {
            Self {
                module: WrappedTransportProxyModule::new(
                    services.peers.packet_io(),
                    services.config.clone(),
                    std::mem::take(&mut adapters.wrapped_transports),
                    plane,
                ),
            }
        }
        pub(in crate::instance) async fn start(&self) -> anyhow::Result<()> {
            if let Some(module) = &self.module {
                module.start().await?;
            }
            Ok(())
        }
        pub(in crate::instance) async fn stop(&self) {
            if let Some(module) = &self.module {
                module.stop().await;
            }
        }
    }
}

#[cfg(not(feature = "wrapped-transport"))]
mod implementation {
    use super::super::*;
    use crate::gateway::proxy::wrapped_transport::WrappedTransportPacketPlane;
    pub(in crate::instance) struct WrappedTransport;
    impl WrappedTransport {
        pub(in crate::instance) fn new<H: CoreInstanceHost>(
            _: &ServiceContext<H>,
            _: &mut GatewayAdapters,
            _: WrappedTransportPacketPlane,
        ) -> Self {
            Self
        }
        pub(in crate::instance) async fn start(&self) -> anyhow::Result<()> {
            Ok(())
        }
        pub(in crate::instance) async fn stop(&self) {}
    }
}
pub(in crate::instance) use implementation::WrappedTransport;
