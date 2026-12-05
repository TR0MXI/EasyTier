#[cfg(feature = "proxy-smoltcp-stack")]
mod implementation {
    use super::super::*;
    use crate::gateway::{
        DataPlaneRuntime, DataPlaneSession, PortForwardAdapter, Socks5GatewayAdapter,
    };
    pub(in crate::instance) struct StackGateways<H: CoreInstanceHost> {
        pub(in crate::instance) data_plane_runtime: Arc<DataPlaneRuntime<H>>,
        pub(in crate::instance) data_plane_session: Arc<DataPlaneSession<H>>,
        pub(in crate::instance) port_forward_adapter: Arc<PortForwardAdapter<H>>,
        socks5_adapter: Arc<Socks5GatewayAdapter<H>>,
        gateway_enabled: bool,
    }
    pub(crate) struct PortForwardUpdate<H: CoreInstanceHost>(
        Option<crate::gateway::PreparedPortForwards<H>>,
    );
    impl<H: CoreInstanceHost> PortForwardUpdate<H> {
        pub(in crate::instance) fn commit(self) -> Option<tokio::task::JoinHandle<()>> {
            self.0.map(|prepared| prepared.commit())
        }
    }
    impl<H: CoreInstanceHost> StackGateways<H> {
        pub(in crate::instance) async fn prepare(
            &self,
            config: &CoreInstanceRuntimeConfig,
        ) -> anyhow::Result<PortForwardUpdate<H>> {
            self.port_forward_adapter
                .prepare(&config.services.gateway.port_forwards)
                .await
                .map(PortForwardUpdate)
        }
        pub(in crate::instance) fn new(
            services: &ServiceContext<H>,
            runtime_host: &dyn InstanceRuntimeHost,
            connectivity: &CoreConnectivityConfig,
            wrapped: &WrappedTransport,
        ) -> Self {
            let data_plane_runtime = DataPlaneRuntime::new(
                services.config.clone(),
                services.peers.packet_io(),
                wrapped.module.as_ref(),
                services.platform.host.clone(),
                connectivity.direct.tcp_bind.context.clone(),
            );
            let data_plane_session = DataPlaneSession::new(&data_plane_runtime);
            let socks5_adapter = Socks5GatewayAdapter::new(
                services.config.clone(),
                data_plane_runtime.clone(),
                services.platform.host.clone(),
                services.platform.dns.clone(),
                connectivity.direct.tcp_bind.context.clone(),
            );
            let port_forward_adapter = PortForwardAdapter::new(
                services.config.clone(),
                data_plane_runtime.clone(),
                services.platform.host.clone(),
                connectivity.direct.tcp_bind.context.clone(),
                services.events.clone(),
                runtime_host.runtime_handle(),
            );

            Self {
                data_plane_runtime,
                data_plane_session,
                port_forward_adapter,
                socks5_adapter,
                gateway_enabled: connectivity.startup_plan.gateway,
            }
        }
        pub(in crate::instance) async fn start(&self) -> anyhow::Result<()> {
            self.data_plane_runtime.start_runtime().await?;
            self.data_plane_session
                .start()
                .map_err(anyhow::Error::new)?;
            if self.gateway_enabled {
                self.socks5_adapter.start().await?;
                self.port_forward_adapter.start().await?;
            }
            Ok(())
        }

        pub(in crate::instance) async fn stop(&self) {
            self.port_forward_adapter.stop().await;
            self.socks5_adapter.stop().await;
            self.data_plane_session.stop();
            self.data_plane_runtime.stop_runtime().await;
        }
    }
}

#[cfg(not(feature = "proxy-smoltcp-stack"))]
mod implementation {
    use super::super::*;
    pub(in crate::instance) struct StackGateways<H>(std::marker::PhantomData<fn() -> H>);
    pub(crate) struct PortForwardUpdate<H>(std::marker::PhantomData<fn() -> H>);
    impl<H> PortForwardUpdate<H> {
        pub(in crate::instance) fn commit(self) -> Option<tokio::task::JoinHandle<()>> {
            None
        }
    }
    impl<H: CoreInstanceHost> StackGateways<H> {
        pub(in crate::instance) async fn prepare(
            &self,
            _: &CoreInstanceRuntimeConfig,
        ) -> anyhow::Result<PortForwardUpdate<H>> {
            Ok(PortForwardUpdate(std::marker::PhantomData))
        }
        pub(in crate::instance) fn new(
            _: &ServiceContext<H>,
            _: &dyn InstanceRuntimeHost,
            _: &CoreConnectivityConfig,
            _: &WrappedTransport,
        ) -> Self {
            Self(std::marker::PhantomData)
        }
        pub(in crate::instance) async fn start(&self) -> anyhow::Result<()> {
            Ok(())
        }
        pub(in crate::instance) async fn stop(&self) {}
    }
}
pub(in crate::instance) use implementation::StackGateways;

pub(crate) use implementation::PortForwardUpdate;
