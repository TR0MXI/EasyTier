use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Weak};

use bytes::Bytes;
use cidr::Ipv4Inet;
use tokio::io::{AsyncRead, AsyncWrite};

use super::cidr_table::ProxyPeerRoutingContext;
use super::tcp_proxy_engine::TcpProxyMode;
use super::udp_proxy_engine::UdpNatEntryId;

pub use super::icmp_host::{IcmpProxyHost, IcmpProxySocket, ProxyRuntimeError};

#[derive(Clone, Copy, Debug)]
pub(crate) struct ProxyRuntimeSnapshot {
    pub local_inet: Option<Ipv4Inet>,
    pub virtual_ipv4: Option<Ipv4Addr>,
    pub no_tun: bool,
    pub enable_exit_node: bool,
    pub smoltcp_enabled: bool,
    pub latency_first: bool,
    #[cfg(feature = "proxy-smoltcp-stack")]
    pub overlay_mtu: u16,
}

impl Default for ProxyRuntimeSnapshot {
    fn default() -> Self {
        Self {
            local_inet: None,
            virtual_ipv4: None,
            no_tun: false,
            enable_exit_node: false,
            smoltcp_enabled: false,
            latency_first: false,
            #[cfg(feature = "proxy-smoltcp-stack")]
            overlay_mtu: 1280,
        }
    }
}

impl ProxyRuntimeSnapshot {
    pub(crate) fn peer_routing(&self) -> ProxyPeerRoutingContext {
        ProxyPeerRoutingContext {
            virtual_ipv4: self.virtual_ipv4,
            enable_exit_node: self.enable_exit_node,
            no_tun: self.no_tun,
        }
    }
}

pub(crate) trait ProxyRuntimeInfo: Send + Sync {
    fn proxy_runtime_snapshot(&self) -> ProxyRuntimeSnapshot;
    fn is_ip_local_virtual_ip(&self, ip: &IpAddr) -> bool;
}

#[async_trait::async_trait]
pub(crate) trait IcmpProxyRuntime: ProxyRuntimeInfo {
    type Socket: IcmpProxySocket + ?Sized;

    async fn start_icmp(&self) -> Result<Arc<Self::Socket>, ProxyRuntimeError>;

    fn stop_icmp(&self);
}

#[async_trait::async_trait]
pub(crate) trait UdpProxyResponseSink: Send + Sync {
    async fn handle_socket_response(
        &self,
        entry_id: UdpNatEntryId,
        src: SocketAddr,
        payload: Bytes,
    );
}

pub(crate) trait UdpProxyPolicy: ProxyRuntimeInfo {
    fn should_deny_udp_proxy(&self, dst: SocketAddr) -> bool;
    fn udp_response_ipv4_mtu(&self) -> usize;
}

#[async_trait::async_trait]
pub(crate) trait UdpProxyRuntime: UdpProxyPolicy {
    async fn send_udp_to_socket(
        &self,
        entry_id: UdpNatEntryId,
        dst: SocketAddr,
        payload: Bytes,
        response_sink: Weak<dyn UdpProxyResponseSink>,
    ) -> Result<(), ProxyRuntimeError>;

    fn close_udp_socket(&self, entry_id: UdpNatEntryId);
    fn maintain_socket_capacity(&self);
}

/// TCP 代理可双向异步读写的流。
pub trait TcpProxyStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> TcpProxyStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

#[derive(Debug, Clone, Copy)]
pub(crate) struct TcpProxyConnectContext {
    pub src: SocketAddr,
    pub real_dst: SocketAddr,
    pub mapped_dst: SocketAddr,
}

pub(crate) trait TcpProxyRuntime: ProxyRuntimeInfo {
    fn should_deny_tcp_proxy(&self, dst: SocketAddr) -> bool;

    fn record_tcp_proxy_connect(&self, ctx: TcpProxyConnectContext, socket_dst: SocketAddr);
}

#[async_trait::async_trait]
pub(crate) trait TcpProxyDestinationConnector: Send + Sync + 'static {
    type DstStream: TcpProxyStream + 'static;

    async fn connect(&self, src: SocketAddr, dst: SocketAddr) -> anyhow::Result<Self::DstStream>;

    fn proxy_mode(&self) -> TcpProxyMode;
}
