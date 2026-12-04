//! 可移植 EasyTier 实例的构建、启动、停止和资源管理。

mod build_capabilities;
mod config;
#[cfg(feature = "proxy-smoltcp-stack")]
mod data_plane_extension;
mod lifecycle;
mod management;
#[cfg(feature = "web-client")]
mod management_extension;
mod management_state;
pub mod manager;
pub(crate) mod packet_io;
mod packet_plane;
#[cfg(feature = "proxy-packet")]
mod packet_proxy_extension;
#[cfg(feature = "public-ipv6-provider")]
mod public_ipv6_extension;
#[cfg(feature = "vpn-portal")]
mod vpn_portal_extension;

use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
#[cfg(feature = "test-utils")]
use std::sync::atomic::AtomicUsize;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use url::Url;

#[cfg(feature = "tcp-hole-punch")]
use crate::connectivity::hole_punch::tcp::TcpHolePunchConnector;
use crate::{
    config::runtime::{CoreInstanceRuntimeConfig, CoreRuntimeConfig, CoreRuntimeConfigStore},
    config::toml::TomlConfig,
    connectivity::hole_punch::port_mapping::UdpPortMappingPlatform,
    connectivity::hole_punch::tcp::TcpHolePunchHost,
    connectivity::stun::{
        StunDnsRuntime, StunInfoCollector, StunInfoProvider, StunServerConfig, StunSocketMapper,
    },
    connectivity::{
        direct::{
            DirectConnectorHost, DirectConnectorManager, DirectConnectorOptions,
            ForeignDirectConnectorRpcRegistrar,
        },
        hole_punch::udp::CoreUdpHolePunchService,
        manual::{
            ManualConnectorManager, ManualConnectorOptions,
            discovery::{CoreManualEndpointResolver, ManualEndpointDiscoveryConfig},
        },
        protocol::{
            ClientProtocolUpgrader, CoreClientProtocolConfig, CoreClientProtocolUpgrader,
            ServerProtocolUpgrader,
        },
    },
    events::CoreEventSink,
    gateway::dhcp::DhcpHost,
    host::{
        dns::{DnsRecordResolver, DnsResolver},
        packet::{HostPacketReceiver, PacketSink, host_packet_channel},
    },
    listener::{
        AcceptedSocketHandler, ExternalListenerFactory, ExternalListenerRequest,
        HostListenerRegistration, ListenerFactory, RunningListenerRegistry,
        plan::{ListenerRuntimeConfig, PreparedListenerPlan, prepare_listener_plan},
        transport::{
            AcceptedTransport, CoreListenerRuntime, HostAcceptedTcpSocket,
            ProtocolAcceptedTransportHandler,
        },
    },
    peers::peer_center::instance::PeerCenterInstance,
    peers::{
        admission::{PeerAcceptedTunnelHandler, RawAcceptedTransportHandler},
        context::PeerStunInfoSource,
        credential_manager::CredentialStorage,
        peer_manager::{PeerManagerCore, PortablePeerManagerConfig},
        public_ipv6::{CorePublicIpv6Runtime, PublicIpv6Host},
    },
    process_runtime::CoreProcessRuntime,
    socket::{tcp::VirtualTcpSocketFactory, udp::VirtualUdpSocketFactory},
};

use crate::gateway::proxy::cidr_table::{ProxyCidrSnapshot, ProxyCidrTable};
#[cfg(feature = "proxy-packet")]
use crate::gateway::proxy::icmp_host::IcmpProxyHost;
#[cfg(feature = "wrapped-transport")]
use crate::gateway::proxy::wrapped_transport::WrappedTransportEngines;
#[cfg(feature = "vpn-portal")]
use crate::gateway::vpn_portal::PortalHost;
use crate::gateway::vpn_portal::PortalRuntimeConfig;

#[cfg(feature = "public-ipv6-provider")]
use crate::peers::public_ipv6::provider::PublicIpv6ProviderPlatform;

#[cfg(any(feature = "dhcp-ipv4", feature = "dhcp-ipv6"))]
use crate::gateway::dhcp::DhcpRuntime;
#[cfg(feature = "proxy-cidr-monitor")]
use crate::gateway::proxy::cidr_monitor::ProxyCidrMonitorRuntime;
#[cfg(feature = "proxy-packet")]
use crate::gateway::proxy::service::CoreProxyModule;
#[cfg(feature = "wrapped-transport")]
use crate::gateway::proxy::wrapped_transport::WrappedTransportProxyModule;
#[cfg(feature = "vpn-portal")]
use crate::gateway::vpn_portal::PortalModule;
#[cfg(feature = "proxy-smoltcp-stack")]
use crate::gateway::{
    DataPlaneRuntime, DataPlaneSession, PortForwardAdapter, Socks5GatewayAdapter,
};
#[cfg(feature = "public-ipv6-provider")]
use crate::peers::public_ipv6::provider::PublicIpv6ProviderRuntime;
pub use config::CoreInstanceHostConfig;
use management_state::ManagementState;
pub use packet_io::PacketEgressHost;
use packet_io::PacketSinkEgress;
pub use packet_plane::CorePacketPlane;

/// 一个可移植实例所需的宿主连接能力。
pub trait CoreInstanceHost: DirectConnectorHost + TcpHolePunchHost {}

impl<T> CoreInstanceHost for T where T: DirectConnectorHost + TcpHolePunchHost {}

/// 核心实例的生命周期阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CoreInstanceState {
    /// 实例已创建。
    Created,
    /// 正在启动服务。
    Starting,
    /// 实例正在运行。
    Running,
    /// 正在停止并回收服务。
    Stopping,
    /// 实例已停止。
    Stopped,
}

impl CoreInstanceState {
    fn from_u8(value: u8) -> Self {
        match value {
            value if value == Self::Created as u8 => Self::Created,
            value if value == Self::Starting as u8 => Self::Starting,
            value if value == Self::Running as u8 => Self::Running,
            value if value == Self::Stopping as u8 => Self::Stopping,
            value if value == Self::Stopped as u8 => Self::Stopped,
            _ => unreachable!("invalid core instance state"),
        }
    }
}

fn default_true() -> bool {
    true
}

/// 指定实例启动时启用的服务和连接模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreInstanceStartupPlan {
    /// 启动网关服务。
    #[serde(default = "default_true")]
    pub gateway: bool,
    /// 启动数据包代理。
    #[serde(default = "default_true")]
    pub packet_proxy: bool,
    /// 实例使用的连接策略。
    #[serde(default)]
    pub connectivity: CoreConnectivityMode,
}

impl CoreInstanceStartupPlan {
    fn is_default(&self) -> bool {
        self == &Self::default()
    }
}

impl Default for CoreInstanceStartupPlan {
    fn default() -> Self {
        Self {
            gateway: true,
            packet_proxy: true,
            connectivity: CoreConnectivityMode::Full,
        }
    }
}

/// 指定实例启用哪些连接服务。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CoreConnectivityMode {
    /// 启用完整的连接管理。
    #[default]
    Full,
    /// 只向配置的节点拨号，跳过监听、发现和节点直连。
    OutboundOnly,
    /// 接受宿主注册的入站连接，省去出站套接字服务。
    InboundOnly,
}

/// 监听、发现和拨号所需的连接配置。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CoreConnectivityConfig {
    /// 启动时需要连接的端点。
    pub initial_peers: Vec<Url>,
    /// 需要启动的监听端点。
    pub listeners: Option<ListenerRuntimeConfig>,
    /// 连接运行参数。
    pub runtime: CoreRuntimeConfig,
    /// 实例的启动计划。
    #[serde(default, skip_serializing_if = "CoreInstanceStartupPlan::is_default")]
    pub startup_plan: CoreInstanceStartupPlan,
    /// STUN 探测服务器配置。
    pub stun: StunServerConfig,
    /// 手动端点发现参数。
    pub endpoint_discovery: ManualEndpointDiscoveryConfig,
    /// 手动拨号及重试参数。
    pub manual: ManualConnectorOptions,
    /// 节点直连策略。
    pub direct: DirectConnectorOptions,
}

/// 构建一个核心实例所需的完整配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreInstanceConfig {
    /// 管理接口显示的实例名。
    #[serde(default = "crate::config::toml::default_instance_name")]
    pub instance_name: String,
    /// 节点管理和路由配置。
    pub peer: PortablePeerManagerConfig,
    /// 实例使用的连接策略。
    pub connectivity: CoreConnectivityConfig,
    /// 可选的 VPN 入口配置。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_portal: Option<PortalRuntimeConfig>,
    /// 实例加载的受管凭证。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managed_credentials: Vec<crate::config::toml::ManagedCredentialConfig>,
}

#[cfg(any(test, feature = "test-utils"))]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerRelaySessionSnapshot {
    pub has_state: bool,
    pub has_session: bool,
}

fn proxy_cidr_snapshot(config: &CoreInstanceRuntimeConfig) -> ProxyCidrSnapshot {
    ProxyCidrSnapshot::from_proxy_networks(&config.peer.runtime.core.routes.proxy_networks)
}

/// 宿主在实例整个生命周期内维护的资源，例如原生虚拟网卡。
#[async_trait::async_trait]
pub trait InstanceRuntimeHost: std::any::Any + Send + Sync + 'static {
    /// 返回构建、生命周期和数据面任务使用的宿主执行器。未单独提供时沿用调用方的运行时。
    fn runtime_handle(&self) -> Option<tokio::runtime::Handle> {
        None
    }

    /// 为实例生命周期准备宿主资源。
    async fn prepare(
        &self,
        packet_plane: Arc<CorePacketPlane>,
    ) -> anyhow::Result<Option<Arc<dyn DhcpHost>>>;

    /// 释放该实例占用的宿主资源。
    async fn shutdown(&self);

    /// 实例所有者释放而无法等待 [`Self::shutdown`] 时，要求宿主尽快清理资源。
    fn request_shutdown(&self) {}

    /// 返回进程管理接口可读取的有界序列化事件记录。宿主默认提供空记录。
    fn management_events(&self) -> Vec<String> {
        Vec::new()
    }

    /// 将已提交到共享 TOML 的字段同步到宿主缓存。
    #[cfg(feature = "web-client")]
    fn synchronize_config(
        &self,
        _patch: &crate::proto::api::config::InstanceConfigPatch,
        _config: &CoreInstanceRuntimeConfig,
    ) {
    }

    /// 向宿主发布配置变更。
    #[cfg(feature = "web-client")]
    fn publish_config_patch(&self, _patch: crate::proto::api::config::InstanceConfigPatch) {}

    /// 关联宿主传入的 TUN 文件描述符。
    fn attach_tun_fd(&self, _fd: i32) -> anyhow::Result<()> {
        anyhow::bail!("external TUN attachment is not supported by this Host")
    }
}

#[async_trait::async_trait]
impl InstanceRuntimeHost for () {
    async fn prepare(
        &self,
        _packet_plane: Arc<CorePacketPlane>,
    ) -> anyhow::Result<Option<Arc<dyn DhcpHost>>> {
        Ok(None)
    }

    async fn shutdown(&self) {}
}

/// 创建实例时连同归一化的 [`CoreInstanceConfig`] 传给 [`CoreInstance::new`] 的宿主适配器及可选能力。核心据此构建并管理可移植服务。
pub struct CoreHostAdapters<H>
where
    H: CoreInstanceHost,
{
    host: Arc<H>,
    /// 归一化配置时所需的宿主策略和构建能力，独立于 TOML 输入。
    pub config: CoreInstanceHostConfig,
    #[cfg(any(test, feature = "test-utils"))]
    /// 构建时注入的可选 STUN 信息源，可用于确定性测试。
    stun_override: Option<Arc<dyn StunSocketMapper<<H as VirtualUdpSocketFactory>::Socket>>>,
    dns: Arc<dyn StunDnsRuntime>,
    process_runtime: Arc<CoreProcessRuntime>,
    /// 向宿主发送数据包的接口。
    pub packet_egress: Arc<dyn PacketEgressHost>,
    /// 管理宿主资源生命周期的适配器。
    pub instance_runtime: Arc<dyn InstanceRuntimeHost>,
    /// 接收实例事件的接口。
    pub events: Arc<dyn CoreEventSink>,
    /// 保存和加载凭证的宿主接口。
    pub credential_storage: Option<Arc<dyn CredentialStorage>>,
    /// 实例使用的封装传输引擎。
    #[cfg(feature = "wrapped-transport")]
    pub wrapped_transports: WrappedTransportEngines,
    /// 出站协议升级器。
    pub protocol: Option<Arc<dyn ClientProtocolUpgrader<<H as VirtualTcpSocketFactory>::Socket>>>,
    /// 创建外部协议监听器的工厂。
    pub external_listener_factory:
        Option<Arc<dyn ExternalListenerFactory<AcceptedTransport<HostAcceptedTcpSocket<H>>>>>,
    /// 由宿主提供的监听端点注册。
    pub host_listener_registrations: Vec<HostListenerRegistration>,
    /// 入站协议升级器。
    pub server_protocol: Option<Arc<dyn ServerProtocolUpgrader<HostAcceptedTcpSocket<H>>>>,
    /// 可选的宿主端口映射适配器。缺省时仍可使用 STUN 打洞。
    pub udp_hole_punch_platform: Option<Arc<dyn UdpPortMappingPlatform>>,
    /// 提供 ICMP 代理套接字的宿主。
    #[cfg(feature = "proxy-packet")]
    pub icmp_proxy_host: Option<Arc<dyn IcmpProxyHost>>,
    /// 启用代理网段变化监视。
    #[cfg(feature = "proxy-cidr-monitor")]
    pub proxy_cidr_monitor_enabled: bool,
    /// 应用公网 IPv6 地址的宿主。
    #[cfg(feature = "public-ipv6-provider")]
    pub public_ipv6_host: Option<Arc<dyn PublicIpv6Host>>,
    /// 公网 IPv6 前缀提供方。
    #[cfg(feature = "public-ipv6-provider")]
    pub public_ipv6_provider: Option<Arc<dyn PublicIpv6ProviderPlatform>>,
    /// 可选的 VPN 入口配置。
    #[cfg(feature = "vpn-portal")]
    pub vpn_portal: Option<Arc<dyn PortalHost>>,
}

impl<H> CoreHostAdapters<H>
where
    H: CoreInstanceHost,
{
    /// 创建最小宿主能力集合。构建实例前可按需安装额外适配器。
    pub fn new(
        host: Arc<H>,
        dns: Arc<dyn StunDnsRuntime>,
        packet_sink: Arc<dyn PacketSink>,
        process_runtime: Arc<CoreProcessRuntime>,
    ) -> Self {
        Self::new_with_packet_egress(
            host,
            dns,
            Arc::new(PacketSinkEgress::new(packet_sink)),
            process_runtime,
        )
    }

    /// 创建由宿主直接持有唯一有界出站接收端的适配器集合。
    pub fn new_with_packet_egress(
        host: Arc<H>,
        dns: Arc<dyn StunDnsRuntime>,
        packet_egress: Arc<dyn PacketEgressHost>,
        process_runtime: Arc<CoreProcessRuntime>,
    ) -> Self {
        Self {
            host,
            config: CoreInstanceHostConfig::default(),
            #[cfg(any(test, feature = "test-utils"))]
            stun_override: None,
            dns,
            process_runtime,
            packet_egress,
            instance_runtime: Arc::new(()),
            events: Arc::new(()),
            credential_storage: None,
            #[cfg(feature = "wrapped-transport")]
            wrapped_transports: WrappedTransportEngines::default(),
            protocol: None,
            external_listener_factory: None,
            host_listener_registrations: Vec::new(),
            server_protocol: None,
            udp_hole_punch_platform: None,
            #[cfg(feature = "proxy-packet")]
            icmp_proxy_host: None,
            #[cfg(feature = "proxy-cidr-monitor")]
            proxy_cidr_monitor_enabled: false,
            #[cfg(feature = "public-ipv6-provider")]
            public_ipv6_host: None,
            #[cfg(feature = "public-ipv6-provider")]
            public_ipv6_provider: None,
            #[cfg(feature = "vpn-portal")]
            vpn_portal: None,
        }
    }
}

struct CoreStunPeerInfoSource(Arc<dyn StunInfoProvider>);

impl PeerStunInfoSource for CoreStunPeerInfoSource {
    fn stun_info(&self) -> crate::proto::common::StunInfo {
        self.0.get_stun_info()
    }
}

/// 持有一个实例的节点与连接运行时。每个实例只启动一次，停止后应创建新实例以重新组网。
pub struct CoreInstance<H>
where
    H: CoreInstanceHost,
{
    instance_name: String,
    #[allow(dead_code)]
    management: ManagementState,
    pub(super) instance_runtime: Arc<dyn InstanceRuntimeHost>,
    state: AtomicU8,
    latest_error: RwLock<Option<String>>,
    pub(super) operation: Mutex<()>,
    pub(super) cancel: CancellationToken,
    pub(super) peer_manager: Arc<PeerManagerCore>,
    packet_plane: Arc<CorePacketPlane>,
    pub(super) manual: Option<ManualConnectorManager<H, PeerManagerCore>>,
    pub(super) direct: Option<DirectConnectorManager<H>>,
    #[cfg(feature = "tcp-hole-punch")]
    tcp_hole_punch: Option<TcpHolePunchConnector<H, PeerManagerCore>>,
    pub(super) listener: Option<Arc<CoreListenerRuntime<H>>>,
    running_listeners: Arc<RunningListenerRegistry>,
    pub(super) udp_hole_punch: Option<CoreUdpHolePunchService<H, PeerManagerCore>>,
    #[cfg(feature = "wrapped-transport")]
    wrapped_transport: Option<Arc<WrappedTransportProxyModule>>,
    #[cfg(feature = "proxy-smoltcp-stack")]
    data_plane_runtime: Arc<DataPlaneRuntime<H>>,
    #[cfg(feature = "proxy-smoltcp-stack")]
    data_plane_session: Arc<DataPlaneSession<H>>,
    #[cfg(feature = "proxy-smoltcp-stack")]
    socks5_adapter: Arc<Socks5GatewayAdapter<H>>,
    #[cfg(feature = "proxy-smoltcp-stack")]
    port_forward_adapter: Arc<PortForwardAdapter<H>>,
    proxy_cidr_table: Arc<ProxyCidrTable>,
    #[cfg(feature = "proxy-packet")]
    packet_proxy: Arc<CoreProxyModule<H>>,
    #[cfg(feature = "proxy-cidr-monitor")]
    proxy_cidr_monitor: ProxyCidrMonitorRuntime,
    #[cfg(any(feature = "dhcp-ipv4", feature = "dhcp-ipv6"))]
    dhcp: DhcpRuntime,
    pub(super) packet_egress: Arc<dyn PacketEgressHost>,
    pub(super) packet_receiver: Mutex<Option<HostPacketReceiver>>,
    pub(super) peer_center: Arc<PeerCenterInstance>,
    #[cfg(feature = "public-ipv6-provider")]
    public_ipv6_provider: PublicIpv6ProviderRuntime,
    #[cfg(feature = "vpn-portal")]
    vpn_portal: Arc<PortalModule>,
    #[cfg(feature = "proxy-packet")]
    pub(super) startup_plan: CoreInstanceStartupPlan,
    pub(super) runtime_config: CoreRuntimeConfigStore,
    #[cfg(feature = "test-utils")]
    acl_reload_count: AtomicUsize,
}

impl<H> CoreInstance<H>
where
    H: CoreInstanceHost,
{
    fn prepare_stun(
        adapters: &CoreHostAdapters<H>,
        config: &CoreConnectivityConfig,
    ) -> Arc<dyn StunSocketMapper<<H as VirtualUdpSocketFactory>::Socket>> {
        #[cfg(any(test, feature = "test-utils"))]
        if let Some(stun_override) = &adapters.stun_override {
            return stun_override.clone();
        }
        Arc::new(StunInfoCollector::new_with_server_config(
            adapters.host.clone(),
            adapters.dns.clone(),
            config.direct.udp_bind.context.clone(),
            config.direct.tcp_bind.context.clone(),
            config.stun.clone(),
        ))
    }

    /// 使用归一化配置及宿主适配器构建实例的全部运行服务。创建后以该配置作为实例状态的依据。
    pub fn new(
        config: CoreInstanceConfig,
        adapters: CoreHostAdapters<H>,
    ) -> anyhow::Result<Arc<Self>> {
        let host_config = adapters.config.clone();
        Self::new_inner(config, None, host_config, adapters)
    }

    /// 从共享 TOML 模型创建实例，并将该模型作为管理操作的配置来源。
    pub fn from_toml(
        toml_config: TomlConfig,
        adapters: CoreHostAdapters<H>,
    ) -> anyhow::Result<Arc<Self>> {
        let host_config = adapters.config.clone();
        let config = CoreInstanceConfig::from_toml_with_host(&toml_config, &host_config)?;
        Self::new_inner(config, Some(toml_config), host_config, adapters)
    }

    fn new_inner(
        config: CoreInstanceConfig,
        toml_config: Option<TomlConfig>,
        host_config: CoreInstanceHostConfig,
        mut adapters: CoreHostAdapters<H>,
    ) -> anyhow::Result<Arc<Self>> {
        build_capabilities::validate(&config)?;
        let connectivity_mode = config.connectivity.startup_plan.connectivity;
        let instance_name = config.instance_name;
        #[cfg(feature = "vpn-portal")]
        let vpn_portal_config = config.vpn_portal.clone();
        let (packet_tx, packet_rx) = host_packet_channel();
        let runtime_config = CoreRuntimeConfigStore::new(
            config.connectivity.runtime.clone(),
            Arc::new(config.peer.snapshot.clone()),
        );
        let events = adapters.events.clone();
        #[cfg(feature = "public-ipv6-provider")]
        let public_ipv6_host: Arc<dyn PublicIpv6Host> = adapters
            .public_ipv6_host
            .take()
            .unwrap_or_else(|| Arc::new(()));
        #[cfg(not(feature = "public-ipv6-provider"))]
        let public_ipv6_host: Arc<dyn PublicIpv6Host> = Arc::new(());
        #[cfg(feature = "public-ipv6-provider")]
        let public_ipv6_events = events.clone();
        #[cfg(not(feature = "public-ipv6-provider"))]
        let public_ipv6_events: Arc<dyn CoreEventSink> = Arc::new(());
        let public_ipv6_runtime = CorePublicIpv6Runtime::new(
            runtime_config.clone(),
            public_ipv6_host,
            public_ipv6_events,
        );
        let running_listeners = Arc::new(RunningListenerRegistry::default());
        let stun = (connectivity_mode == CoreConnectivityMode::Full)
            .then(|| Self::prepare_stun(&adapters, &config.connectivity));
        let (peer_stun, foreign_rpc_registrar): (
            Arc<dyn PeerStunInfoSource>,
            Arc<dyn crate::peers::foreign_network::ForeignNetworkRpcRegistrar>,
        ) = match &stun {
            Some(stun) => (
                Arc::new(CoreStunPeerInfoSource(stun.clone())),
                Arc::new(ForeignDirectConnectorRpcRegistrar::new(
                    adapters.host.clone(),
                    stun.clone(),
                    running_listeners.clone(),
                )),
            ),
            None => (Arc::new(()), Arc::new(())),
        };
        let peer_manager = Arc::new(PeerManagerCore::new(
            config.peer,
            config.managed_credentials,
            runtime_config.clone(),
            peer_stun,
            packet_tx,
            public_ipv6_runtime.clone(),
            events.clone(),
            adapters.credential_storage.take(),
            foreign_rpc_registrar,
        )?);
        let config = config.connectivity;
        let configured_listeners = (connectivity_mode != CoreConnectivityMode::OutboundOnly)
            .then_some(config.listeners.as_ref())
            .flatten();
        let listener_plan = prepare_listener_plan(
            configured_listeners,
            peer_manager.instance_id(),
            adapters.server_protocol.as_deref(),
            adapters.external_listener_factory.as_deref(),
        )?;
        let CoreHostAdapters {
            host,
            config: _,
            #[cfg(any(test, feature = "test-utils"))]
                stun_override: _,
            dns,
            process_runtime,
            packet_egress,
            instance_runtime,
            events,
            credential_storage: _,
            #[cfg(feature = "wrapped-transport")]
            wrapped_transports,
            protocol,
            external_listener_factory,
            host_listener_registrations,
            server_protocol,
            udp_hole_punch_platform,
            #[cfg(feature = "proxy-packet")]
            icmp_proxy_host,
            #[cfg(feature = "proxy-cidr-monitor")]
            proxy_cidr_monitor_enabled,
            #[cfg(feature = "public-ipv6-provider")]
                public_ipv6_host: _,
            #[cfg(feature = "public-ipv6-provider")]
            public_ipv6_provider,
            #[cfg(feature = "vpn-portal")]
            vpn_portal,
        } = adapters;
        let host_listener_registrations = if connectivity_mode == CoreConnectivityMode::OutboundOnly
        {
            Vec::new()
        } else {
            host_listener_registrations
        };
        let dns_records: Arc<dyn DnsRecordResolver> = dns.clone();
        let dns: Arc<dyn DnsResolver> = dns;
        let ring_registry = process_runtime.ring_registry();
        let protected_tcp_ports = process_runtime.protected_tcp_ports();
        let CoreConnectivityConfig {
            initial_peers,
            listeners: _,
            runtime: _,
            startup_plan,
            stun: _,
            endpoint_discovery,
            manual: manual_options,
            direct: direct_options,
        } = config;
        #[cfg(not(feature = "proxy-packet"))]
        let _ = startup_plan;
        if connectivity_mode == CoreConnectivityMode::InboundOnly && !initial_peers.is_empty() {
            anyhow::bail!("inbound-only connectivity does not support outbound peers");
        }
        let accepted_tunnel_handler = PeerAcceptedTunnelHandler::new(&peer_manager, events.clone());
        let accepted_transport_handler: Arc<
            dyn AcceptedSocketHandler<AcceptedTransport<HostAcceptedTcpSocket<H>>>,
        > = match server_protocol {
            Some(server_protocol) => Arc::new(ProtocolAcceptedTransportHandler::new(
                &accepted_tunnel_handler,
                server_protocol,
            )),
            None => Arc::new(RawAcceptedTransportHandler::new(
                accepted_tunnel_handler.clone(),
            )),
        };
        let PreparedListenerPlan {
            transports,
            external,
            failures,
        } = listener_plan;
        let mut external_factories =
            Vec::with_capacity(external.len() + host_listener_registrations.len());
        if (!external.is_empty() || !host_listener_registrations.is_empty())
            && external_listener_factory.is_none()
        {
            anyhow::bail!("listener plan requires an external listener factory");
        }
        for (listener, socket_context) in external {
            let factory = external_listener_factory.clone().unwrap();
            let request = ExternalListenerRequest {
                url: listener.url,
                socket_context,
            };
            external_factories.push(ListenerFactory::new(
                move || factory.create(request.clone()),
                listener.must_succeed,
            ));
        }
        for request in host_listener_registrations {
            let factory = external_listener_factory.clone().unwrap();
            if !factory.supports_scheme(request.url.scheme()) {
                anyhow::bail!(
                    "external listener factory does not support Host listener scheme {}",
                    request.url.scheme()
                );
            }
            external_factories.push(ListenerFactory::new(
                move || factory.create(request.clone()),
                true,
            ));
        }
        let has_listener_work =
            !transports.is_empty() || !external_factories.is_empty() || !failures.is_empty();
        let listener = has_listener_work.then(|| {
            Arc::new(CoreListenerRuntime::new_with_events(
                host.clone(),
                dns.clone(),
                ring_registry.clone(),
                transports,
                external_factories,
                failures,
                accepted_transport_handler,
                events.clone(),
                running_listeners.clone(),
            ))
        });
        let protocol = (connectivity_mode != CoreConnectivityMode::InboundOnly).then(|| {
            protocol.unwrap_or_else(|| {
                Arc::new(CoreClientProtocolUpgrader::new(
                    CoreClientProtocolConfig::default(),
                ))
            })
        });
        let manual = if let Some(protocol) = &protocol {
            let endpoint_resolver = Arc::new(CoreManualEndpointResolver::new(
                host.clone(),
                dns.clone(),
                dns_records,
                endpoint_discovery,
            ));
            let manual = ManualConnectorManager::new(
                Arc::downgrade(&peer_manager),
                host.clone(),
                dns.clone(),
                endpoint_resolver,
                protocol.clone(),
                ring_registry,
                manual_options,
                events.clone(),
            );
            for url in initial_peers {
                manual.add_connector(url)?;
            }
            Some(manual)
        } else {
            None
        };
        let udp_hole_punch = stun
            .as_ref()
            .zip(protocol.as_ref())
            .map(|(stun, protocol)| {
                CoreUdpHolePunchService::new(
                    peer_manager.clone(),
                    host.clone(),
                    stun.clone(),
                    udp_hole_punch_platform,
                    events.clone(),
                    direct_options.udp_bind.context.clone(),
                    protocol.clone(),
                )
            });
        let proxy_cidr_table = Arc::new(ProxyCidrTable::from_snapshot(proxy_cidr_snapshot(
            runtime_config.snapshot().as_ref(),
        )));
        #[cfg(feature = "wrapped-transport")]
        let tcp_proxy_socket_context = direct_options.tcp_bind.context.clone();
        #[cfg(feature = "proxy-packet")]
        let packet_proxy = CoreProxyModule::new(
            peer_manager.clone(),
            host.clone(),
            protected_tcp_ports.clone(),
            running_listeners.clone(),
            runtime_config.clone(),
            proxy_cidr_table.clone(),
            tcp_proxy_socket_context.clone(),
            direct_options.udp_bind.context.clone(),
            // 原始 ICMP 使用数据报的网络层路由上下文。
            direct_options.udp_bind.context.clone(),
            icmp_proxy_host,
        );
        #[cfg(feature = "wrapped-transport")]
        let wrapped_transport = {
            let WrappedTransportEngines { kcp, quic } = wrapped_transports;
            WrappedTransportProxyModule::new(
                peer_manager.clone(),
                runtime_config.clone(),
                kcp,
                quic,
                host.clone(),
                protected_tcp_ports.clone(),
                running_listeners.clone(),
                proxy_cidr_table.clone(),
                tcp_proxy_socket_context,
            )
        };
        #[cfg(feature = "proxy-smoltcp-stack")]
        let data_plane_runtime = DataPlaneRuntime::new(
            runtime_config.clone(),
            peer_manager.clone(),
            wrapped_transport.as_ref(),
            host.clone(),
            direct_options.tcp_bind.context.clone(),
        );
        #[cfg(feature = "proxy-smoltcp-stack")]
        let data_plane_session = DataPlaneSession::new(&data_plane_runtime);
        #[cfg(feature = "proxy-smoltcp-stack")]
        let socks5_adapter = Socks5GatewayAdapter::new(
            runtime_config.clone(),
            data_plane_runtime.clone(),
            host.clone(),
            dns.clone(),
            direct_options.tcp_bind.context.clone(),
        );
        #[cfg(feature = "proxy-smoltcp-stack")]
        let port_forward_adapter = PortForwardAdapter::new(
            runtime_config.clone(),
            data_plane_runtime.clone(),
            host.clone(),
            direct_options.tcp_bind.context.clone(),
            events.clone(),
            instance_runtime.runtime_handle(),
        );
        #[cfg(feature = "tcp-hole-punch")]
        let tcp_hole_punch = stun
            .as_ref()
            .zip(protocol.as_ref())
            .map(|(stun, protocol)| {
                TcpHolePunchConnector::new(
                    peer_manager.clone(),
                    host.clone(),
                    stun.clone(),
                    direct_options.tcp_bind.context.clone(),
                    protocol.clone(),
                    Arc::new(crate::connectivity::protocol::CoreServerProtocolUpgrader::<
                        HostAcceptedTcpSocket<H>,
                    >::new(
                        crate::connectivity::protocol::CoreServerProtocolConfig::default(),
                    )),
                )
            });
        let direct = match (stun, protocol) {
            (Some(stun), Some(protocol)) => {
                Some(DirectConnectorManager::new_with_running_listeners(
                    peer_manager.clone(),
                    host.clone(),
                    protected_tcp_ports,
                    stun,
                    running_listeners.clone(),
                    dns,
                    protocol,
                    direct_options,
                ))
            }
            _ => None,
        };
        let peer_center = Arc::new(PeerCenterInstance::new(peer_manager.clone()));
        #[cfg(feature = "public-ipv6-provider")]
        let public_ipv6_provider = PublicIpv6ProviderRuntime::new(
            public_ipv6_provider,
            runtime_config.clone(),
            public_ipv6_runtime,
        );
        #[cfg(feature = "vpn-portal")]
        let vpn_portal = PortalModule::new(
            peer_manager.clone(),
            runtime_config.clone(),
            vpn_portal_config,
            vpn_portal,
            events.clone(),
        )?;
        #[cfg(feature = "proxy-cidr-monitor")]
        let proxy_cidr_monitor =
            ProxyCidrMonitorRuntime::new(proxy_cidr_monitor_enabled, events.clone());
        #[cfg(feature = "proxy-cidr-monitor")]
        let proxy_cidr_monitor_available = proxy_cidr_monitor.is_enabled();
        #[cfg(not(feature = "proxy-cidr-monitor"))]
        let proxy_cidr_monitor_available = false;
        let packet_plane = Arc::new(CorePacketPlane::new(
            peer_manager.clone(),
            runtime_config.clone(),
            proxy_cidr_monitor_available,
        ));

        Ok(Arc::new(Self {
            instance_name,
            management: ManagementState::new(toml_config, host_config),
            instance_runtime,
            state: AtomicU8::new(CoreInstanceState::Created as u8),
            latest_error: RwLock::new(None),
            operation: Mutex::new(()),
            cancel: CancellationToken::new(),
            peer_manager,
            packet_plane,
            manual,
            direct,
            #[cfg(feature = "tcp-hole-punch")]
            tcp_hole_punch,
            listener,
            running_listeners,
            udp_hole_punch,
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
            packet_egress,
            packet_receiver: Mutex::new(Some(packet_rx)),
            peer_center,
            #[cfg(feature = "public-ipv6-provider")]
            public_ipv6_provider,
            #[cfg(feature = "vpn-portal")]
            vpn_portal,
            #[cfg(feature = "proxy-packet")]
            startup_plan,
            runtime_config,
            #[cfg(feature = "test-utils")]
            acl_reload_count: AtomicUsize::new(0),
        }))
    }

    /// 读取当前实例的生命周期状态。
    pub fn state(&self) -> CoreInstanceState {
        CoreInstanceState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// 为常规监听器以外接受的隧道取得节点管理器，例如共享 Web 监听器接入的连接。
    pub fn peer_manager(&self) -> &Arc<PeerManagerCore> {
        &self.peer_manager
    }

    fn set_state(&self, state: CoreInstanceState) {
        self.state.store(state as u8, Ordering::Release);
    }

    /// 提交完整实例配置的新版本。宿主修改在提交后才对实例生效。
    pub async fn update_runtime_config(
        &self,
        config: CoreInstanceRuntimeConfig,
    ) -> anyhow::Result<()> {
        let _operation = self.operation.lock().await;
        self.update_runtime_config_under_operation(config).await
    }

    pub(crate) async fn update_runtime_config_under_operation(
        &self,
        config: CoreInstanceRuntimeConfig,
    ) -> anyhow::Result<()> {
        if matches!(
            self.state(),
            CoreInstanceState::Stopping | CoreInstanceState::Stopped
        ) {
            anyhow::bail!("runtime config cannot update while instance is stopping or stopped");
        }
        self.validate_runtime_config_capabilities(&config)?;
        #[cfg(feature = "proxy-smoltcp-stack")]
        let prepared = self.prepare_port_forwards(&config).await?;
        self.commit_runtime_config_under_operation(
            config,
            #[cfg(feature = "proxy-smoltcp-stack")]
            prepared,
            || (),
        )
        .await
    }

    #[cfg(feature = "proxy-smoltcp-stack")]
    pub(crate) async fn prepare_port_forwards(
        &self,
        config: &CoreInstanceRuntimeConfig,
    ) -> anyhow::Result<Option<crate::gateway::PreparedPortForwards<H>>> {
        self.port_forward_adapter
            .prepare(&config.services.gateway.port_forwards)
            .await
    }

    pub(crate) async fn commit_runtime_config_under_operation(
        &self,
        config: CoreInstanceRuntimeConfig,
        #[cfg(feature = "proxy-smoltcp-stack")] prepared: Option<
            crate::gateway::PreparedPortForwards<H>,
        >,
        commit_config: impl FnOnce(),
    ) -> anyhow::Result<()> {
        #[cfg(feature = "test-utils")]
        let reload_acl = self.runtime_config.snapshot().services.acl != config.services.acl;
        let (published, cleanup) = self
            .peer_manager
            .update_runtime_config_with(config, || {
                #[cfg(feature = "proxy-smoltcp-stack")]
                let cleanup = prepared.map(|prepared| prepared.commit());
                #[cfg(not(feature = "proxy-smoltcp-stack"))]
                let cleanup: Option<tokio::task::JoinHandle<()>> = None;
                commit_config();
                cleanup
            })
            .await?;
        #[cfg(feature = "test-utils")]
        if reload_acl {
            self.acl_reload_count.fetch_add(1, Ordering::Relaxed);
        }
        self.proxy_cidr_table
            .update_snapshot(proxy_cidr_snapshot(&published));
        if let Some(cleanup) = cleanup {
            let _ = cleanup.await;
        }
        #[cfg(feature = "proxy-packet")]
        if self.state() == CoreInstanceState::Running && self.startup_plan.packet_proxy {
            // 运行中的实例可能在此获得首个代理网段。与初次启动一样，从已发布配置创建资源。
            self.start_packet_proxy().await?;
        }
        Ok(())
    }

    pub(crate) fn validate_runtime_config_capabilities(
        &self,
        config: &CoreInstanceRuntimeConfig,
    ) -> anyhow::Result<()> {
        build_capabilities::validate_runtime(config)?;
        #[cfg(feature = "vpn-portal")]
        self.vpn_portal.validate_runtime_config(config)?;
        Ok(())
    }

    /// 等待实例任务结束。
    pub async fn wait(&self) {
        self.peer_manager.wait().await;
    }
}

impl<H> Drop for CoreInstance<H>
where
    H: CoreInstanceHost,
{
    fn drop(&mut self) {
        self.cancel.cancel();
        self.instance_runtime.request_shutdown();
        self.packet_egress.request_stop();
    }
}

#[cfg(any(test, feature = "test-utils"))]
mod test_utils;

#[cfg(test)]
mod tests;
