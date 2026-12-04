//! 组装网关服务，管理宿主数据面、封装传输及代理的资源。
#[cfg(feature = "proxy-packet")]
use super::{CoreConnectivityConfig, CoreInstanceStartupPlan};
use super::{CoreInstanceHost, GatewayAdapters, ServiceContext};
#[cfg(any(
    feature = "proxy-packet",
    feature = "proxy-cidr-monitor",
    feature = "dhcp-ipv4",
    feature = "dhcp-ipv6"
))]
use crate::config::runtime::CoreRuntimeConfigStore;
#[cfg(any(feature = "dhcp-ipv4", feature = "dhcp-ipv6"))]
use crate::gateway::dhcp::DhcpRuntime;
#[cfg(feature = "proxy-cidr-monitor")]
use crate::gateway::proxy::cidr_monitor::ProxyCidrMonitorRuntime;
#[cfg(feature = "proxy-packet")]
use crate::gateway::proxy::service::{CoreProxyModule, ProxyNetwork};
#[cfg(feature = "wrapped-transport")]
use crate::gateway::proxy::wrapped_transport::{
    WrappedTransportPacketPlane, WrappedTransportProxyModule,
};
#[cfg(feature = "vpn-portal")]
use crate::gateway::vpn_portal::PortalModule;
#[cfg(feature = "vpn-portal")]
use crate::gateway::vpn_portal::PortalRuntimeConfig;
#[cfg(feature = "proxy-smoltcp-stack")]
use crate::gateway::{
    DataPlaneRuntime, DataPlaneSession, PortForwardAdapter, Socks5GatewayAdapter,
};
#[cfg(feature = "proxy-packet")]
use crate::listener::RunningListenerRegistry;
use crate::{
    config::runtime::CoreInstanceRuntimeConfig,
    gateway::proxy::cidr_table::{ProxyCidrSnapshot, ProxyCidrTable},
};
use std::sync::Arc;
fn proxy_cidr_snapshot(config: &CoreInstanceRuntimeConfig) -> ProxyCidrSnapshot {
    ProxyCidrSnapshot::from_proxy_networks(&config.peer.runtime.core.routes.proxy_networks)
}

pub(super) struct GatewayRuntime<H: CoreInstanceHost> {
    #[cfg(not(feature = "proxy-packet"))]
    host_type: std::marker::PhantomData<fn() -> H>,
    #[cfg(feature = "wrapped-transport")]
    pub(super) wrapped_transport: Option<Arc<WrappedTransportProxyModule>>,
    #[cfg(feature = "proxy-smoltcp-stack")]
    pub(super) data_plane_runtime: Arc<DataPlaneRuntime<H>>,
    #[cfg(feature = "proxy-smoltcp-stack")]
    pub(super) data_plane_session: Arc<DataPlaneSession<H>>,
    #[cfg(feature = "proxy-smoltcp-stack")]
    socks5_adapter: Arc<Socks5GatewayAdapter<H>>,
    #[cfg(feature = "proxy-smoltcp-stack")]
    pub(super) port_forward_adapter: Arc<PortForwardAdapter<H>>,
    pub(super) proxy_cidr_table: Arc<ProxyCidrTable>,
    #[cfg(feature = "proxy-packet")]
    pub(super) packet_proxy: Arc<CoreProxyModule<H>>,
    #[cfg(feature = "proxy-cidr-monitor")]
    proxy_cidr_monitor: ProxyCidrMonitorRuntime,
    #[cfg(any(feature = "dhcp-ipv4", feature = "dhcp-ipv6"))]
    dhcp: DhcpRuntime,
    #[cfg(feature = "vpn-portal")]
    pub(super) vpn_portal: Arc<PortalModule<crate::peers::peer_manager::PeerManagerCore>>,
    #[cfg(feature = "proxy-packet")]
    pub(super) startup_plan: CoreInstanceStartupPlan,
}

impl<H: CoreInstanceHost> GatewayRuntime<H> {
    pub(super) fn new(
        services: &ServiceContext<H>,
        adapters: GatewayAdapters,
        #[cfg(feature = "proxy-packet")] connectivity: &CoreConnectivityConfig,
        #[cfg(feature = "proxy-packet")] running_listeners: &Arc<RunningListenerRegistry>,
        #[cfg(feature = "vpn-portal")] vpn_portal_config: Option<PortalRuntimeConfig>,
    ) -> anyhow::Result<Self> {
        let runtime_config = services.config;
        #[cfg(not(any(
            feature = "proxy-packet",
            feature = "wrapped-transport",
            feature = "proxy-cidr-monitor",
            feature = "vpn-portal"
        )))]
        let _ = adapters;
        let proxy_cidr_table = Arc::new(ProxyCidrTable::from_snapshot(proxy_cidr_snapshot(
            runtime_config.snapshot().as_ref(),
        )));
        #[cfg(feature = "proxy-packet")]
        let proxy_network = ProxyNetwork {
            packets: services.peers.packet_io(),
            stats: services.peers.stats_manager(),
            acl: services.peers.acl_filter(),
            route: services.peers.get_route(),
            host: services.platform.host.clone(),
            protected_tcp_ports: services.platform.process_runtime.protected_tcp_ports(),
            running_listeners: running_listeners.clone(),
            config: runtime_config.clone(),
            cidr_table: proxy_cidr_table.clone(),
            tcp_socket_context: connectivity.direct.tcp_bind.context.clone(),
        };
        #[cfg(feature = "proxy-packet")]
        let packet_proxy = CoreProxyModule::new(
            &proxy_network,
            connectivity.direct.udp_bind.context.clone(),
            adapters.icmp_proxy_host,
        );
        #[cfg(feature = "wrapped-transport")]
        let wrapped_transport = {
            #[cfg(feature = "proxy-packet")]
            let packet_plane =
                WrappedTransportPacketPlane::new(&proxy_network, &adapters.wrapped_transports);
            #[cfg(not(feature = "proxy-packet"))]
            let packet_plane = WrappedTransportPacketPlane;
            WrappedTransportProxyModule::new(
                services.peers.packet_io(),
                runtime_config.clone(),
                adapters.wrapped_transports,
                packet_plane,
            )
        };
        #[cfg(feature = "proxy-smoltcp-stack")]
        let data_plane_runtime = DataPlaneRuntime::new(
            runtime_config.clone(),
            services.peers.packet_io(),
            wrapped_transport.as_ref(),
            services.platform.host.clone(),
            connectivity.direct.tcp_bind.context.clone(),
        );
        #[cfg(feature = "proxy-smoltcp-stack")]
        let data_plane_session = DataPlaneSession::new(&data_plane_runtime);
        #[cfg(feature = "proxy-smoltcp-stack")]
        let socks5_adapter = Socks5GatewayAdapter::new(
            runtime_config.clone(),
            data_plane_runtime.clone(),
            services.platform.host.clone(),
            services.platform.dns.clone(),
            connectivity.direct.tcp_bind.context.clone(),
        );
        #[cfg(feature = "proxy-smoltcp-stack")]
        let port_forward_adapter = PortForwardAdapter::new(
            runtime_config.clone(),
            data_plane_runtime.clone(),
            services.platform.host.clone(),
            connectivity.direct.tcp_bind.context.clone(),
            services.events.clone(),
            services.executor.clone(),
        );
        #[cfg(feature = "vpn-portal")]
        let vpn_portal = PortalModule::new(
            services.peers.clone(),
            services.peers.stats_manager(),
            runtime_config.clone(),
            vpn_portal_config,
            adapters.vpn_portal,
            services.events.clone(),
        )?;
        #[cfg(feature = "proxy-cidr-monitor")]
        let proxy_cidr_monitor = ProxyCidrMonitorRuntime::new(
            adapters.proxy_cidr_monitor_enabled,
            services.events.clone(),
        );
        Ok(Self {
            #[cfg(not(feature = "proxy-packet"))]
            host_type: std::marker::PhantomData,
            #[cfg(feature = "wrapped-transport")]
            wrapped_transport,
            #[cfg(feature = "proxy-smoltcp-stack")]
            data_plane_runtime,
            #[cfg(feature = "proxy-smoltcp-stack")]
            data_plane_session,
            #[cfg(feature = "proxy-smoltcp-stack")]
            socks5_adapter,
            #[cfg(feature = "proxy-smoltcp-stack")]
            port_forward_adapter,
            proxy_cidr_table,
            #[cfg(feature = "proxy-packet")]
            packet_proxy,
            #[cfg(feature = "proxy-cidr-monitor")]
            proxy_cidr_monitor,
            #[cfg(any(feature = "dhcp-ipv4", feature = "dhcp-ipv6"))]
            dhcp: DhcpRuntime::new(),
            #[cfg(feature = "vpn-portal")]
            vpn_portal,
            #[cfg(feature = "proxy-packet")]
            startup_plan: connectivity.startup_plan,
        })
    }
    pub(super) fn proxy_cidr_monitor_available(&self) -> bool {
        #[cfg(feature = "proxy-cidr-monitor")]
        {
            self.proxy_cidr_monitor.is_enabled()
        }
        #[cfg(not(feature = "proxy-cidr-monitor"))]
        {
            false
        }
    }

    pub(super) fn update_proxy_cidrs(&self, config: &CoreInstanceRuntimeConfig) {
        self.proxy_cidr_table
            .update_snapshot(proxy_cidr_snapshot(config));
    }
    #[cfg(feature = "proxy-packet")]
    pub(super) async fn start_packet_proxy(
        &self,
        config: &CoreRuntimeConfigStore,
        executor: Option<tokio::runtime::Handle>,
    ) -> anyhow::Result<()> {
        let config = config.snapshot();
        let has_proxy_networks = !config.peer.runtime.core.routes.proxy_networks.is_empty();
        if config.services.proxy.should_start(has_proxy_networks) {
            if let Some(runtime) = executor {
                let proxy = self.packet_proxy.clone();
                tokio_util::task::AbortOnDropHandle::new(
                    runtime.spawn(async move { proxy.start().await }),
                )
                .await
                .map_err(|error| anyhow::anyhow!("packet proxy start task failed: {error}"))??;
            } else {
                self.packet_proxy
                    .start()
                    .await
                    .map_err(anyhow::Error::new)?;
            }
        }
        Ok(())
    }

    pub(super) async fn start_proxies(
        &self,
        #[cfg(feature = "proxy-packet")] config: &CoreRuntimeConfigStore,
        #[cfg(feature = "proxy-packet")] executor: Option<tokio::runtime::Handle>,
    ) -> anyhow::Result<()> {
        #[cfg(feature = "wrapped-transport")]
        if let Some(wrapped_transport) = &self.wrapped_transport {
            wrapped_transport.start().await?;
        }
        #[cfg(feature = "proxy-packet")]
        if self.startup_plan.packet_proxy {
            self.start_packet_proxy(config, executor).await?;
        }
        Ok(())
    }
    #[cfg(any(feature = "dhcp-ipv4", feature = "dhcp-ipv6"))]
    pub(super) async fn start_dhcp(
        &self,
        host: Option<Arc<dyn crate::gateway::dhcp::DhcpHost>>,
        runtime_config: &CoreRuntimeConfigStore,
        route_source: Arc<dyn crate::gateway::dhcp::DhcpRouteSource>,
    ) -> anyhow::Result<()> {
        let config = runtime_config.snapshot();
        if !config.services.dhcp_ipv4 && !config.services.dhcp_ipv6 {
            return Ok(());
        }
        let host = host
            .ok_or_else(|| anyhow::anyhow!("DHCP is enabled but no host adapter was provided"))?;
        self.dhcp
            .start(route_source, runtime_config.clone(), host)
            .await;
        Ok(())
    }

    pub(super) async fn start_gateways(
        &self,
        #[cfg(feature = "proxy-cidr-monitor")] route: crate::peers::route::ArcRoute,
        #[cfg(feature = "proxy-cidr-monitor")] config: &CoreRuntimeConfigStore,
    ) -> anyhow::Result<()> {
        #[cfg(feature = "proxy-cidr-monitor")]
        self.proxy_cidr_monitor.start(&route, config.clone()).await;
        #[cfg(feature = "vpn-portal")]
        self.vpn_portal.start().await?;
        #[cfg(feature = "proxy-smoltcp-stack")]
        self.data_plane_runtime.start_runtime().await?;
        #[cfg(feature = "proxy-smoltcp-stack")]
        self.data_plane_session
            .start()
            .map_err(anyhow::Error::new)?;
        #[cfg(feature = "proxy-smoltcp-stack")]
        if self.startup_plan.gateway {
            self.socks5_adapter.start().await?;
            self.port_forward_adapter.start().await?;
        }
        Ok(())
    }

    pub(super) async fn stop_address_services(&self) {
        #[cfg(any(feature = "dhcp-ipv4", feature = "dhcp-ipv6"))]
        self.dhcp.stop().await;
        #[cfg(feature = "proxy-cidr-monitor")]
        self.proxy_cidr_monitor.stop().await;
    }

    pub(super) async fn stop_forwarding(&self) {
        #[cfg(feature = "proxy-smoltcp-stack")]
        self.port_forward_adapter.stop().await;
        #[cfg(feature = "proxy-smoltcp-stack")]
        self.socks5_adapter.stop().await;
        #[cfg(feature = "proxy-smoltcp-stack")]
        self.data_plane_session.stop();
        #[cfg(feature = "proxy-smoltcp-stack")]
        self.data_plane_runtime.stop_runtime().await;
        #[cfg(feature = "wrapped-transport")]
        if let Some(wrapped_transport) = &self.wrapped_transport {
            wrapped_transport.stop().await;
        }
        #[cfg(feature = "proxy-packet")]
        self.packet_proxy.stop().await;
    }
}
