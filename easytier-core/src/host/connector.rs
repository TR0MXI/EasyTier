//! 连接器用于选择源地址、拨号和打洞的宿主接口。

use crate::{
    proto::peer_rpc::GetIpListResponse,
    socket::{
        SocketContext,
        tcp::{VirtualTcpListenerFactory, VirtualTcpSocketFactory},
        udp::{PreferredIpv6Source, VirtualUdpSocketFactory},
    },
    tunnel::Tunnel,
};
use async_trait::async_trait;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use url::Url;

/// 带宿主端点信息的非 IP 字节流。Unix 和进程内传输采用 TCP 的分帧方式，用 URL 表示其端点。
pub struct ConnectedByteStream<S> {
    socket: S,
    local_url: Option<Url>,
    remote_url: Url,
    resolved_remote_url: Option<Url>,
}

impl<S> ConnectedByteStream<S> {
    /// 将已连接字节流与其端点信息关联。
    pub fn new(
        socket: S,
        local_url: Option<Url>,
        remote_url: Url,
        resolved_remote_url: Option<Url>,
    ) -> Self {
        Self {
            socket,
            local_url,
            remote_url,
            resolved_remote_url,
        }
    }

    /// 取出字节流、本地地址、远端地址和解析后的远端地址。
    pub fn into_parts(self) -> (S, Option<Url>, Url, Option<Url>) {
        (
            self.socket,
            self.local_url,
            self.remote_url,
            self.resolved_remote_url,
        )
    }
}

/// 手动拨号可使用的接口地址。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualInterfaceAddrs {
    /// 本机接口的 IPv4 地址。
    pub interface_ipv4s: Vec<Ipv4Addr>,
    /// 本机接口的 IPv6 地址。
    pub interface_ipv6s: Vec<Ipv6Addr>,
    /// 已知的公网 IPv6 地址。
    pub public_ipv6: Option<Ipv6Addr>,
}

/// 为手动连接提供拨号、接口和地址选择能力。
#[async_trait]
pub trait ManualConnectorHost: VirtualTcpSocketFactory + VirtualUdpSocketFactory {
    /// 判断宿主是否支持指定隧道协议。
    fn supports_external_tunnel(&self, _scheme: &str) -> bool {
        false
    }

    /// 尝试交由宿主拨号，未接管该协议时返回 `None`。
    async fn connect_external_tunnel(&self, _url: &Url) -> anyhow::Result<Option<Box<dyn Tunnel>>> {
        Ok(None)
    }

    /// 查询连接目标对应的本地源地址。
    async fn local_addr_for_remote(
        &self,
        remote_addr: SocketAddr,
        context: SocketContext,
    ) -> anyhow::Result<SocketAddr>;

    /// 列出可用于拨号的接口地址。
    async fn interface_addrs(&self) -> anyhow::Result<ManualInterfaceAddrs>;

    /// 尝试通过宿主建立到指定端点的字节流连接。
    async fn connect_byte_stream(
        &self,
        url: &Url,
    ) -> anyhow::Result<ConnectedByteStream<<Self as VirtualTcpSocketFactory>::Socket>> {
        anyhow::bail!("host does not support external byte stream: {url}")
    }
}

/// 提供直连探测和拨号所需的宿主能力。
#[async_trait]
pub trait DirectConnectorHost: ManualConnectorHost {
    /// 收集可用于直连的候选地址。
    async fn collect_ip_addrs(&self, context: &SocketContext) -> GetIpListResponse;

    /// 收集可用于外部网络直连的地址。
    async fn collect_foreign_ip_addrs(&self, context: &SocketContext) -> GetIpListResponse {
        self.collect_ip_addrs(context).await
    }

    /// 返回已映射到外部网络的监听端点。
    fn mapped_listeners(&self) -> Vec<Url>;

    /// 判断候选地址是否属于本机。
    fn is_local_ip(&self, ip: &IpAddr) -> bool;

    /// 查询目标对应的首选 IPv6 源地址。
    async fn preferred_ipv6_source(
        &self,
        ip: Ipv6Addr,
        context: SocketContext,
    ) -> Option<PreferredIpv6Source>;

    /// 查询连接外部网络节点时的首选 IPv6 源地址。
    async fn preferred_foreign_ipv6_source(
        &self,
        ip: Ipv6Addr,
        context: SocketContext,
    ) -> Option<PreferredIpv6Source> {
        self.preferred_ipv6_source(ip, context).await
    }
}

/// TCP 打洞使用的监听与拨号能力。
pub trait TcpHolePunchHost: VirtualTcpListenerFactory + VirtualTcpSocketFactory {}

impl<T> TcpHolePunchHost for T where T: VirtualTcpListenerFactory + VirtualTcpSocketFactory {}
