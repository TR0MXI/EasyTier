/// 当前构建使用的宿主适配器。
#[cfg(feature = "proxy-packet")]
pub type IcmpHost = Option<std::sync::Arc<dyn crate::gateway::proxy::icmp_host::IcmpProxyHost>>;
/// 服务停用时的零大小配置。
#[cfg(not(feature = "proxy-packet"))]
pub type IcmpHost = ();
#[cfg(feature = "proxy-packet")]
mod implementation {
    use super::super::*;
    use crate::gateway::proxy::{
        cidr_table::{ProxyCidrSnapshot, ProxyCidrTable},
        service::{CoreProxyModule, ProxyNetwork},
        wrapped_transport::WrappedTransportPacketPlane,
    };
    pub(in crate::instance) struct PacketProxy<H: CoreInstanceHost> {
        pub(in crate::instance) module: Arc<CoreProxyModule<H>>,
        pub(in crate::instance) cidrs: Arc<ProxyCidrTable>,
        enabled: bool,
    }
    impl<H: CoreInstanceHost> PacketProxy<H> {
        pub(in crate::instance) fn new(
            services: &ServiceContext<H>,
            adapters: &mut GatewayAdapters,
            connectivity: &CoreConnectivityConfig,
            running_listeners: &Arc<RunningListenerRegistry>,
        ) -> (Self, WrappedTransportPacketPlane) {
            let cidrs = Arc::new(ProxyCidrTable::from_snapshot(Self::cidr_snapshot(
                &services.config.snapshot(),
            )));
            let proxy_network = ProxyNetwork {
                packets: services.peers.packet_io(),
                stats: services.peers.stats_manager(),
                acl: services.peers.acl_filter(),
                route: services.peers.get_route(),
                host: services.platform.host.clone(),
                protected_tcp_ports: services.platform.process_runtime.protected_tcp_ports(),
                running_listeners: running_listeners.clone(),
                config: services.config.clone(),
                cidr_table: cidrs.clone(),
                tcp_socket_context: connectivity.direct.tcp_bind.context.clone(),
            };
            let packet_proxy = CoreProxyModule::new(
                &proxy_network,
                connectivity.direct.udp_bind.context.clone(),
                adapters.icmp_proxy_host.take(),
            );

            let plane =
                WrappedTransportPacketPlane::new(&proxy_network, &adapters.wrapped_transports);
            (
                Self {
                    module: packet_proxy,
                    cidrs,
                    enabled: connectivity.startup_plan.packet_proxy,
                },
                plane,
            )
        }
        fn cidr_snapshot(config: &CoreInstanceRuntimeConfig) -> ProxyCidrSnapshot {
            ProxyCidrSnapshot::from_proxy_networks(&config.peer.runtime.core.routes.proxy_networks)
        }
        pub(in crate::instance) fn update_proxy_cidrs(&self, config: &CoreInstanceRuntimeConfig) {
            self.cidrs.update_snapshot(Self::cidr_snapshot(config));
        }
        pub(in crate::instance) async fn start(
            &self,
            config: &CoreRuntimeConfigStore,
            host: &dyn InstanceRuntimeHost,
        ) -> anyhow::Result<()> {
            if !self.enabled {
                return Ok(());
            }
            let config = config.snapshot();
            let has_proxy_networks = !config.peer.runtime.core.routes.proxy_networks.is_empty();
            if config.services.proxy.should_start(has_proxy_networks) {
                if let Some(runtime) = host.runtime_handle() {
                    let proxy = self.module.clone();
                    tokio_util::task::AbortOnDropHandle::new(
                        runtime.spawn(async move { proxy.start().await }),
                    )
                    .await
                    .map_err(|error| {
                        anyhow::anyhow!("packet proxy start task failed: {error}")
                    })??;
                } else {
                    self.module.start().await.map_err(anyhow::Error::new)?;
                }
            }
            Ok(())
        }

        pub(in crate::instance) async fn stop(&self) {
            self.module.stop().await;
        }
    }
}

#[cfg(not(feature = "proxy-packet"))]
mod implementation {
    use super::super::*;
    use crate::gateway::proxy::wrapped_transport::WrappedTransportPacketPlane;
    pub(in crate::instance) struct PacketProxy<H>(std::marker::PhantomData<fn() -> H>);
    impl<H: CoreInstanceHost> PacketProxy<H> {
        pub(in crate::instance) fn new(
            _: &ServiceContext<H>,
            _: &mut GatewayAdapters,
            _: &CoreConnectivityConfig,
            _: &Arc<RunningListenerRegistry>,
        ) -> (Self, WrappedTransportPacketPlane) {
            (Self(std::marker::PhantomData), WrappedTransportPacketPlane)
        }
        pub(in crate::instance) fn update_proxy_cidrs(&self, _: &CoreInstanceRuntimeConfig) {}
        pub(in crate::instance) async fn start(
            &self,
            _: &CoreRuntimeConfigStore,
            _: &dyn InstanceRuntimeHost,
        ) -> anyhow::Result<()> {
            Ok(())
        }
        pub(in crate::instance) async fn stop(&self) {}
    }
}
pub(in crate::instance) use implementation::PacketProxy;
