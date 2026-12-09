//! 组装网关并按资源依赖顺序启停各服务。
pub(super) mod packet_proxy;
pub(super) mod portal;
mod stack;
pub(super) mod wrapped;

use super::{
    CoreConnectivityConfig, CoreInstanceHost, GatewayAdapters, InstanceRuntimeHost, ServiceContext,
};
use crate::{
    config::runtime::{CoreInstanceRuntimeConfig, CoreRuntimeConfigStore},
    gateway::{
        dhcp::DhcpRuntime, proxy::cidr_monitor::ProxyCidrMonitorRuntime,
        vpn_portal::PortalRuntimeConfig,
    },
    listener::RunningListenerRegistry,
    peers::peer_manager::PeerManagerCore,
};
use packet_proxy::PacketProxy;
pub(crate) use stack::PortForwardUpdate;
use std::sync::Arc;
use wrapped::WrappedTransport;

pub(super) struct GatewayRuntime<H: CoreInstanceHost> {
    pub(super) wrapped_transport: WrappedTransport,
    pub(super) stack: stack::StackGateways<H>,
    pub(super) packet_proxy: PacketProxy<H>,
    proxy_cidr_monitor: ProxyCidrMonitorRuntime,
    pub(super) dhcp: DhcpRuntime,
    pub(super) vpn_portal: portal::VpnPortal,
}
impl<H: CoreInstanceHost> GatewayRuntime<H> {
    pub(super) fn new(
        services: &ServiceContext<H>,
        mut adapters: GatewayAdapters,
        runtime_host: &dyn InstanceRuntimeHost,
        connectivity: &CoreConnectivityConfig,
        running_listeners: &Arc<RunningListenerRegistry>,
        vpn_portal_config: Option<PortalRuntimeConfig>,
    ) -> anyhow::Result<Self> {
        let (packet_proxy, plane) =
            PacketProxy::new(services, &mut adapters, connectivity, running_listeners);
        let wrapped_transport = WrappedTransport::new(services, &mut adapters, plane);
        let stack =
            stack::StackGateways::new(services, runtime_host, connectivity, &wrapped_transport);
        let vpn_portal = portal::assemble(services, vpn_portal_config, &mut adapters)?;
        #[cfg(feature = "proxy-cidr-monitor")]
        let proxy_cidr_monitor =
            ProxyCidrMonitorRuntime::new(adapters.proxy_cidr_monitor_enabled, services.events);
        #[cfg(not(feature = "proxy-cidr-monitor"))]
        let proxy_cidr_monitor = ProxyCidrMonitorRuntime::new((), services.events);
        Ok(Self {
            packet_proxy,
            wrapped_transport,
            stack,
            vpn_portal,
            proxy_cidr_monitor,
            dhcp: DhcpRuntime::new(),
        })
    }
    pub(super) fn proxy_cidr_monitor_available(&self) -> bool {
        self.proxy_cidr_monitor.is_enabled()
    }
    pub(super) async fn start_proxies(
        &self,
        config: &CoreRuntimeConfigStore,
        host: &dyn InstanceRuntimeHost,
    ) -> anyhow::Result<()> {
        self.wrapped_transport.start().await?;
        self.packet_proxy.start(config, host).await
    }
    pub(super) async fn start_gateways(
        &self,
        peers: &PeerManagerCore,
        config: &CoreRuntimeConfigStore,
    ) -> anyhow::Result<()> {
        self.proxy_cidr_monitor
            .start(|| peers.get_route(), config)
            .await;
        self.vpn_portal.start().await?;
        self.stack.start().await
    }
    pub(super) async fn stop_address_services(&self) {
        self.dhcp.stop().await;
        self.proxy_cidr_monitor.stop().await;
    }
    pub(super) async fn stop_forwarding(&self) {
        self.stack.stop().await;
        self.wrapped_transport.stop().await;
        self.packet_proxy.stop().await;
    }
}
