use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use cidr::Ipv4Inet;
use tokio::sync::Mutex;

use crate::{
    config::runtime::{CoreInstanceRuntimeConfig, CoreRuntimeConfigStore},
    foundation::stats::{LabelSet, LabelType, MetricName, StatsManager},
    host::connector::{DirectConnectorHost, TcpHolePunchHost},
    listener::RunningListenerRegistry,
    peers::peer_manager::PeerPacketIo,
    socket::{IpVersion, SocketContext, tcp::ProtectedTcpPortRegistry, udp::UdpBindOptions},
    tunnel::protocol::protocol_uses_udp,
};

use super::{
    cidr_table::ProxyCidrTable,
    icmp_proxy_service::IcmpProxyService,
    tcp_proxy_engine::TcpNatEntrySnapshot,
    tcp_proxy_service::TcpProxyService,
    tcp_socket_connector::TcpSocketProxyConnector,
    traits::{
        IcmpProxyHost, IcmpProxyRuntime, IcmpProxySocket, ProxyRuntimeError, ProxyRuntimeInfo,
        ProxyRuntimeSnapshot, TcpProxyConnectContext, TcpProxyRuntime, UdpProxyPolicy,
        WrappedTcpDestinationRuntime,
    },
    udp_proxy_service::UdpProxyService,
    udp_socket_runtime::UdpSocketProxyRuntime,
};

const UDP_PROXY_SOCKET_IDLE_TIMEOUT: Duration = Duration::from_secs(185);
const PROXY_FRAGMENT_TIMEOUT: Duration = Duration::from_secs(10);

fn udp_proxy_bind_options(context: SocketContext) -> UdpBindOptions {
    UdpBindOptions::proxy_nat().with_context(context.with_ip_version(IpVersion::V4))
}

fn smoltcp_proxy_inet() -> Ipv4Inet {
    Ipv4Inet::new(Ipv4Addr::new(192, 88, 99, 254), 24)
        .expect("smoltcp proxy address must be a valid IPv4 interface")
}

fn runtime_snapshot(
    config: &CoreInstanceRuntimeConfig,
    smoltcp_enabled: bool,
) -> ProxyRuntimeSnapshot {
    let virtual_inet = config.peer.runtime.core.routes.ipv4;
    ProxyRuntimeSnapshot {
        local_inet: smoltcp_enabled.then(smoltcp_proxy_inet).or(virtual_inet),
        virtual_ipv4: virtual_inet.map(|inet| inet.address()),
        no_tun: config.services.proxy.no_tun,
        enable_exit_node: config.services.proxy.enable_exit_node,
        smoltcp_enabled,
        latency_first: config.peer.flags.latency_first && !config.peer.flags.p2p_only,
        #[cfg(feature = "proxy-smoltcp-stack")]
        overlay_mtu: crate::packet::mss::effective_overlay_mtu(&config.peer.flags, true),
    }
}

pub(crate) struct ProxyNetwork<H>
where
    H: DirectConnectorHost,
{
    pub packets: Arc<PeerPacketIo>,
    pub stats: Arc<StatsManager>,
    pub acl: Arc<crate::peers::acl::AclFilter>,
    pub route: crate::peers::route::ArcRoute,
    pub host: Arc<H>,
    pub protected_tcp_ports: Arc<ProtectedTcpPortRegistry>,
    pub running_listeners: Arc<RunningListenerRegistry>,
    pub config: CoreRuntimeConfigStore,
    pub cidr_table: Arc<ProxyCidrTable>,
    pub tcp_socket_context: SocketContext,
}

pub(crate) struct CoreProxyRuntime<H>
where
    H: DirectConnectorHost,
{
    packets: Arc<PeerPacketIo>,
    host: Arc<H>,
    protected_tcp_ports: Arc<ProtectedTcpPortRegistry>,
    running_listeners: Arc<RunningListenerRegistry>,
    config: CoreRuntimeConfigStore,
    stats: Arc<StatsManager>,
    protocol_label: &'static str,
    smoltcp_enabled: AtomicBool,
}

impl<H> CoreProxyRuntime<H>
where
    H: DirectConnectorHost,
{
    pub(super) fn new(network: &ProxyNetwork<H>, protocol_label: &'static str) -> Arc<Self> {
        Arc::new(Self {
            stats: network.stats.clone(),
            packets: network.packets.clone(),
            host: network.host.clone(),
            protected_tcp_ports: network.protected_tcp_ports.clone(),
            running_listeners: network.running_listeners.clone(),
            config: network.config.clone(),
            protocol_label,
            smoltcp_enabled: AtomicBool::new(false),
        })
    }

    pub(crate) fn latch_smoltcp(&self) {
        self.smoltcp_enabled.store(
            self.config.snapshot().services.proxy.force_smoltcp,
            Ordering::Release,
        );
    }

    fn should_deny_proxy(&self, destination: SocketAddr, is_udp: bool) -> bool {
        let destination_is_local = self.host.is_local_ip(&destination.ip())
            || self.packets.is_local_virtual_ip(&destination.ip());
        if !destination_is_local {
            return false;
        }

        self.running_listeners
            .running_listeners()
            .iter()
            .any(|listener| {
                listener.port() == Some(destination.port())
                    && protocol_uses_udp(listener.scheme()) == is_udp
            })
            || (!is_udp && self.protected_tcp_ports.contains(destination.port()))
    }
}

impl<H> ProxyRuntimeInfo for CoreProxyRuntime<H>
where
    H: DirectConnectorHost,
{
    fn proxy_runtime_snapshot(&self) -> ProxyRuntimeSnapshot {
        let smoltcp_enabled = self.smoltcp_enabled.load(Ordering::Acquire);
        self.config
            .with_snapshot(|config| runtime_snapshot(config, smoltcp_enabled))
    }

    fn is_ip_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        self.packets.is_local_virtual_ip(ip)
    }
}

impl<H> TcpProxyRuntime for CoreProxyRuntime<H>
where
    H: DirectConnectorHost,
{
    fn should_deny_tcp_proxy(&self, destination: SocketAddr) -> bool {
        self.should_deny_proxy(destination, false)
    }

    fn record_tcp_proxy_connect(&self, context: TcpProxyConnectContext, socket_dst: SocketAddr) {
        self.stats
            .get_counter(
                MetricName::TcpProxyConnect,
                LabelSet::new()
                    .with_label_type(LabelType::Protocol(self.protocol_label.to_owned()))
                    .with_label_type(LabelType::DstIp(socket_dst.ip().to_string()))
                    .with_label_type(LabelType::MappedDstIp(context.mapped_dst.ip().to_string())),
            )
            .inc();
    }
}

impl<H> WrappedTcpDestinationRuntime for CoreProxyRuntime<H>
where
    H: DirectConnectorHost,
{
    fn is_ip_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        ProxyRuntimeInfo::is_ip_local_virtual_ip(self, ip)
    }

    fn no_tun(&self) -> bool {
        self.proxy_runtime_snapshot().no_tun
    }

    fn should_deny_tcp_proxy(&self, dst: SocketAddr) -> bool {
        TcpProxyRuntime::should_deny_tcp_proxy(self, dst)
    }
}

impl<H> UdpProxyPolicy for CoreProxyRuntime<H>
where
    H: DirectConnectorHost,
{
    fn should_deny_udp_proxy(&self, destination: SocketAddr) -> bool {
        self.should_deny_proxy(destination, true)
    }

    fn udp_response_ipv4_mtu(&self) -> usize {
        self.config
            .with_snapshot(|config| config.services.proxy.udp_response_ipv4_mtu)
    }
}

struct CoreIcmpProxyRuntime<H>
where
    H: DirectConnectorHost,
{
    policy: Arc<CoreProxyRuntime<H>>,
    host: Arc<dyn IcmpProxyHost>,
    socket: parking_lot::Mutex<Option<Arc<dyn IcmpProxySocket>>>,
    context: SocketContext,
}

impl<H> ProxyRuntimeInfo for CoreIcmpProxyRuntime<H>
where
    H: DirectConnectorHost,
{
    fn proxy_runtime_snapshot(&self) -> ProxyRuntimeSnapshot {
        self.policy.proxy_runtime_snapshot()
    }

    fn is_ip_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        ProxyRuntimeInfo::is_ip_local_virtual_ip(self.policy.as_ref(), ip)
    }
}

#[async_trait::async_trait]
impl<H> IcmpProxyRuntime for CoreIcmpProxyRuntime<H>
where
    H: DirectConnectorHost,
{
    type Socket = dyn IcmpProxySocket;

    async fn start_icmp(&self) -> Result<Arc<Self::Socket>, ProxyRuntimeError> {
        let socket = self.host.open_icmp_v4(self.context.clone()).await?;
        self.socket.lock().replace(socket.clone());
        Ok(socket)
    }

    fn stop_icmp(&self) {
        if let Some(socket) = self.socket.lock().take() {
            socket.close();
        }
    }
}

type CoreTcpProxy<H> = TcpProxyService<CoreProxyRuntime<H>, H, TcpSocketProxyConnector<H>>;
type CoreUdpProxyRuntime<H> = UdpSocketProxyRuntime<H, CoreProxyRuntime<H>>;
type CoreUdpProxy<H> = UdpProxyService<PeerPacketIo, CoreUdpProxyRuntime<H>>;
type CoreIcmpProxy<H> = IcmpProxyService<PeerPacketIo, CoreIcmpProxyRuntime<H>>;

/// 实例持有的可移植代理服务。宿主提供套接字和可选的原始 ICMP 能力，核心维护代理策略、网段、包过滤链、NAT 映射和服务生命周期。
pub(crate) struct CoreProxyModule<H>
where
    H: DirectConnectorHost + TcpHolePunchHost,
{
    operation: Mutex<()>,
    runtime: Arc<CoreProxyRuntime<H>>,
    tcp: Arc<CoreTcpProxy<H>>,
    icmp: Option<Arc<CoreIcmpProxy<H>>>,
    udp_runtime: Arc<CoreUdpProxyRuntime<H>>,
    udp: Arc<CoreUdpProxy<H>>,
    tcp_started: AtomicBool,
    icmp_started: AtomicBool,
    udp_started: AtomicBool,
}

impl<H> CoreProxyModule<H>
where
    H: DirectConnectorHost + TcpHolePunchHost,
{
    pub(crate) fn new(
        network: &ProxyNetwork<H>,
        datagram_context: SocketContext,
        icmp_host: Option<Arc<dyn IcmpProxyHost>>,
    ) -> Arc<Self> {
        let runtime = CoreProxyRuntime::new(network, "TCP");
        let packets = &network.packets;
        let host = &network.host;
        let cidr_table = &network.cidr_table;
        let tcp_socket_context = &network.tcp_socket_context;
        let tcp_connector = Arc::new(
            TcpSocketProxyConnector::new(host.clone())
                .with_socket_context(tcp_socket_context.clone()),
        );
        let tcp = TcpProxyService::new_with_socket_context(
            packets.clone(),
            runtime.clone(),
            host.clone(),
            tcp_connector,
            cidr_table.clone(),
            tcp_socket_context.clone(),
        );
        let icmp = icmp_host.map(|host| {
            IcmpProxyService::new(
                packets.clone(),
                Arc::new(CoreIcmpProxyRuntime {
                    policy: runtime.clone(),
                    host,
                    socket: parking_lot::Mutex::new(None),
                    context: datagram_context.clone().with_ip_version(IpVersion::V4),
                }),
                cidr_table.clone(),
                PROXY_FRAGMENT_TIMEOUT,
            )
        });
        let udp_runtime = Arc::new(UdpSocketProxyRuntime::new(
            host.clone(),
            runtime.clone(),
            udp_proxy_bind_options(datagram_context),
            UDP_PROXY_SOCKET_IDLE_TIMEOUT,
        ));
        let udp = UdpProxyService::new(
            packets.clone(),
            udp_runtime.clone(),
            cidr_table.clone(),
            PROXY_FRAGMENT_TIMEOUT,
        );

        Arc::new(Self {
            operation: Mutex::new(()),
            runtime,
            tcp,
            icmp,
            udp_runtime,
            udp,
            tcp_started: AtomicBool::new(false),
            icmp_started: AtomicBool::new(false),
            udp_started: AtomicBool::new(false),
        })
    }

    pub(crate) fn tcp_entry_snapshots(&self) -> Vec<TcpNatEntrySnapshot> {
        self.tcp.engine().list_entries()
    }

    fn stop_started(&self) {
        if self.udp_started.swap(false, Ordering::AcqRel) {
            self.udp.stop();
            self.udp_runtime.close_all();
        }
        if self.icmp_started.swap(false, Ordering::AcqRel)
            && let Some(icmp) = &self.icmp
        {
            icmp.stop();
        }
        if self.tcp_started.swap(false, Ordering::AcqRel) {
            self.tcp.stop();
        }
    }

    pub(crate) async fn start(&self) -> Result<(), ProxyRuntimeError> {
        let _operation = self.operation.lock().await;
        if self.tcp_started.load(Ordering::Acquire) {
            return Ok(());
        }

        // 等待宿主操作期间运行配置可能被取消。回滚启动标志及资源，使后续更新可以重试。
        let rollback = guarden::guard! { self.stop_started(); };
        self.runtime.latch_smoltcp();
        self.tcp_started.store(true, Ordering::Release);
        self.tcp.start(true).await?;

        if let Some(icmp) = &self.icmp {
            self.icmp_started.store(true, Ordering::Release);
            if let Err(error) = icmp.start().await {
                self.icmp_started.store(false, Ordering::Release);
                if self
                    .runtime
                    .config
                    .snapshot()
                    .services
                    .proxy
                    .icmp_failure_is_fatal
                {
                    return Err(error);
                }
                tracing::warn!(?error, "optional ICMP proxy runtime failed to start");
            }
        }

        self.udp_started.store(true, Ordering::Release);
        self.udp.start();
        rollback.defuse();
        Ok(())
    }

    pub(crate) async fn stop(&self) {
        let _operation = self.operation.lock().await;
        self.stop_started();
        // 回滚只请求取消，正常关闭还需等待 TCP 任务释放监听器和字节流。
        self.tcp.stop_and_wait().await;
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use crate::{
        config::gateway::ProxyRuntimeConfig,
        config::peers::{PeerRuntimeConfig, PeerRuntimeSnapshot},
        config::runtime::{CoreInstanceRuntimeConfig, CoreRuntimeConfig},
        config::{CoreConfig, PeerPolicyConfig, ProxyNetworkConfig, RouteConfig},
    };

    use super::*;

    fn test_config() -> CoreInstanceRuntimeConfig {
        let mut peer = PeerRuntimeSnapshot::new(
            PeerRuntimeConfig {
                core: CoreConfig {
                    routes: RouteConfig {
                        ipv4: Some("10.1.2.3/24".parse().unwrap()),
                        proxy_networks: vec![ProxyNetworkConfig {
                            real: "192.0.2.0/24".parse().unwrap(),
                            mapped: Some("198.51.100.0/24".parse().unwrap()),
                        }],
                        ..Default::default()
                    },
                    peer_policy: PeerPolicyConfig {
                        latency_first: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                network_identity: Default::default(),
                stun_info: Default::default(),
                feature_flags: Default::default(),
                secure_mode: None,
                host_routing: Default::default(),
            },
            Default::default(),
        );
        peer.flags.latency_first = true;
        CoreInstanceRuntimeConfig {
            services: CoreRuntimeConfig {
                proxy: ProxyRuntimeConfig {
                    enable_exit_node: true,
                    no_tun: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            peer: Arc::new(peer),
        }
    }

    #[test]
    fn runtime_snapshot_uses_submitted_policy_and_latched_smoltcp() {
        let config = test_config();

        let kernel = runtime_snapshot(&config, false);
        assert_eq!(kernel.local_inet.unwrap().to_string(), "10.1.2.3/24");
        assert_eq!(kernel.virtual_ipv4, Some(Ipv4Addr::new(10, 1, 2, 3)));
        assert!(kernel.enable_exit_node);
        assert!(kernel.no_tun);
        assert!(kernel.latency_first);

        let smoltcp = runtime_snapshot(&config, true);
        assert_eq!(smoltcp.local_inet, Some(smoltcp_proxy_inet()));
        assert_eq!(smoltcp.virtual_ipv4, kernel.virtual_ipv4);
    }

    #[test]
    fn listener_protocol_classification_matches_native_proxy_guard() {
        for scheme in ["udp", "wg", "quic"] {
            assert!(protocol_uses_udp(scheme));
        }
        for scheme in ["tcp", "ws", "wss", "faketcp"] {
            assert!(!protocol_uses_udp(scheme));
        }
    }

    #[test]
    fn udp_proxy_bind_options_preserve_the_datagram_context() {
        let context = SocketContext::default()
            .with_socket_mark(Some(73))
            .with_netns(Some(crate::socket::NetNamespace::new("udp-proxy")));

        let options = udp_proxy_bind_options(context);

        assert_eq!(options.context.ip_version, IpVersion::V4);
        assert_eq!(options.context.socket_mark, Some(73));
        assert_eq!(
            options.context.netns.as_ref().map(|netns| netns.token()),
            Some("udp-proxy")
        );
        assert_eq!(
            options.purpose,
            crate::socket::udp::UdpSocketPurpose::ProxyNat
        );
    }
}
