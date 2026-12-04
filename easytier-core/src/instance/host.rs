//! 宿主集成接口。连接器和网关各自声明所需的可选能力。

use super::{
    CoreInstanceHostConfig, CorePacketPlane, PacketEgressHost, packet_io::PacketSinkEgress,
};
#[cfg(feature = "web-client")]
use crate::config::runtime::CoreInstanceRuntimeConfig;
#[cfg(feature = "proxy-packet")]
use crate::gateway::proxy::icmp_host::IcmpProxyHost;
#[cfg(feature = "wrapped-transport")]
use crate::gateway::proxy::wrapped_transport::WrappedTransportEngines;
#[cfg(feature = "vpn-portal")]
use crate::gateway::vpn_portal::PortalHost;
#[cfg(feature = "public-ipv6-provider")]
use crate::peers::public_ipv6::{PublicIpv6Host, provider::PublicIpv6ProviderPlatform};
use crate::{
    connectivity::{
        direct::DirectConnectorHost,
        hole_punch::port_mapping::UdpPortMappingPlatform,
        manual::ManualEndpointResolver,
        protocol::{ClientProtocolUpgrader, ServerProtocolUpgrader},
        stun::{StunDnsRuntime, StunSocketMapper},
    },
    events::CoreEventSink,
    gateway::dhcp::DhcpHost,
    host::packet::PacketSink,
    listener::{
        ExternalListenerFactory, HostListenerRegistration,
        transport::{AcceptedTransport, HostAcceptedTcpSocket},
    },
    peers::credential_manager::CredentialStorage,
    process_runtime::CoreProcessRuntime,
    socket::{
        tcp::{VirtualTcpListenerFactory, VirtualTcpSocketFactory},
        udp::VirtualUdpSocketFactory,
    },
};
use std::sync::Arc;

/// 一个可移植实例所需的宿主连接能力。
pub trait CoreInstanceHost: DirectConnectorHost + VirtualTcpListenerFactory {}

impl<T> CoreInstanceHost for T where T: DirectConnectorHost + VirtualTcpListenerFactory {}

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

pub(super) struct InstancePlatform<H> {
    pub(super) host: Arc<H>,
    pub(super) dns: Arc<dyn StunDnsRuntime>,
    pub(super) process_runtime: Arc<CoreProcessRuntime>,
}

/// 监听、发现和拨号时调用的适配器。
pub struct ConnectivityAdapters<H: CoreInstanceHost> {
    /// 替换默认 STUN 探测器，同时为连接发现和节点通告提供一致的观测值。
    pub stun: Option<Arc<dyn StunSocketMapper<<H as VirtualUdpSocketFactory>::Socket>>>,
    /// 手动拨号的发现端点解析器。缺省时使用配置中的 DNS 和 HTTP 发现策略。
    pub endpoint_resolver: Option<Arc<dyn ManualEndpointResolver>>,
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
}

impl<H: CoreInstanceHost> Default for ConnectivityAdapters<H> {
    fn default() -> Self {
        Self {
            stun: None,
            endpoint_resolver: None,
            protocol: None,
            external_listener_factory: None,
            host_listener_registrations: Vec::new(),
            server_protocol: None,
            udp_hole_punch_platform: None,
        }
    }
}

/// 实例启用的网关服务所需的宿主资源。
#[derive(Default)]
pub struct GatewayAdapters {
    /// 实例使用的封装传输引擎。
    #[cfg(feature = "wrapped-transport")]
    pub wrapped_transports: WrappedTransportEngines,
    /// 提供 ICMP 代理套接字的宿主。
    #[cfg(feature = "proxy-packet")]
    pub icmp_proxy_host: Option<Arc<dyn IcmpProxyHost>>,
    /// 启用代理网段变化监视。
    #[cfg(feature = "proxy-cidr-monitor")]
    pub proxy_cidr_monitor_enabled: bool,
    /// 可选的 VPN 入口配置。
    #[cfg(feature = "vpn-portal")]
    pub vpn_portal: Option<Arc<dyn PortalHost>>,
}

/// 创建实例时连同归一化的 [`super::CoreInstanceConfig`] 传给 [`super::CoreInstance::new`] 的宿主适配器及可选能力。核心据此构建并管理可移植服务。
pub struct CoreHostAdapters<H>
where
    H: CoreInstanceHost,
{
    pub(super) platform: InstancePlatform<H>,
    /// 归一化配置时所需的宿主策略和构建能力，独立于 TOML 输入。
    pub config: CoreInstanceHostConfig,
    /// 向宿主发送数据包的接口。
    pub packet_egress: Arc<dyn PacketEgressHost>,
    /// 管理宿主资源生命周期的适配器。
    pub instance_runtime: Arc<dyn InstanceRuntimeHost>,
    /// 接收实例事件的接口。
    pub events: Arc<dyn CoreEventSink>,
    /// 保存和加载凭证的宿主接口。
    pub credential_storage: Option<Arc<dyn CredentialStorage>>,
    /// 网关、转发和代理的宿主能力。
    pub gateway: GatewayAdapters,
    /// 连接发现、拨号和监听的宿主能力。
    pub connectivity: ConnectivityAdapters<H>,
    /// 应用公网 IPv6 地址的宿主。
    #[cfg(feature = "public-ipv6-provider")]
    pub public_ipv6_host: Option<Arc<dyn PublicIpv6Host>>,
    /// 公网 IPv6 前缀提供方。
    #[cfg(feature = "public-ipv6-provider")]
    pub public_ipv6_provider: Option<Arc<dyn PublicIpv6ProviderPlatform>>,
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
            platform: InstancePlatform {
                host,
                dns,
                process_runtime,
            },
            config: CoreInstanceHostConfig::default(),
            packet_egress,
            instance_runtime: Arc::new(()),
            events: Arc::new(()),
            credential_storage: None,
            connectivity: ConnectivityAdapters::default(),
            gateway: GatewayAdapters::default(),
            #[cfg(feature = "public-ipv6-provider")]
            public_ipv6_host: None,
            #[cfg(feature = "public-ipv6-provider")]
            public_ipv6_provider: None,
        }
    }
}
