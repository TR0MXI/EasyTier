#[cfg(feature = "proxy-packet")]
use std::net::SocketAddr;

use async_trait::async_trait;
use bytes::Bytes;

#[cfg(feature = "proxy-packet")]
use crate::gateway::proxy::{
    traits::TcpProxyStream, wrapped_transport_destination::WrappedTransportDestinationIngress,
};

use super::{WrappedTransportDatagram, WrappedTransportDirections, WrappedTransportRole};

/// 启动封装传输引擎所需的上下文。
#[derive(Clone)]
pub struct WrappedTransportEngineStart {
    /// 启用的代理方向。
    pub directions: WrappedTransportDirections,
    /// 本地节点标识。
    pub my_peer_id: u32,
    /// 覆盖网有效 MTU（已扣除加密与 FEC 预留开销）。
    pub overlay_mtu: u16,
    /// 承载封装协议数据报的接口。
    pub datagrams: tokio::sync::mpsc::Sender<WrappedTransportDatagram>,
    /// 向目标侧交付入站连接的接口。
    #[cfg(feature = "proxy-packet")]
    pub destination_ingress: Option<WrappedTransportDestinationIngress>,
}

/// 发起源侧封装连接所需的信息。
#[cfg(feature = "proxy-packet")]
#[derive(Debug, Clone, Copy)]
pub struct WrappedTransportConnect {
    /// 本地节点标识。
    pub my_peer_id: u32,
    /// 目标节点标识。
    pub dst_peer_id: u32,
    /// 原始连接的源地址。
    pub src: SocketAddr,
    /// 原始连接的目标地址。
    pub dst: SocketAddr,
}

/// 引擎已接受的代理字节流。
#[cfg(feature = "proxy-packet")]
pub struct WrappedTransportAcceptedStream {
    /// 原始连接的源地址。
    pub src: SocketAddr,
    /// 原始连接的目标地址。
    pub dst: SocketAddr,
    /// 用于首次 ACL 检查的数据长度。
    pub initial_acl_packet_size: usize,
    /// 已接受的双向字节流。
    pub stream: Box<dyn TcpProxyStream>,
}

/// 宿主实现的封装传输协议引擎。
#[async_trait]
pub trait WrappedTransportEngine: Send + Sync + 'static {
    /// 准备引擎所需的资源。
    async fn prepare(&self, options: WrappedTransportEngineStart) -> anyhow::Result<()>;
    /// 激活已准备的引擎。
    async fn activate(&self) -> anyhow::Result<()>;
    /// 向引擎交付来自节点的数据报。
    async fn inject_peer_datagram(
        &self,
        role: WrappedTransportRole,
        from_peer_id: u32,
        payload: Bytes,
    ) -> anyhow::Result<()>;
    /// 为源侧代理建立流连接。
    #[cfg(feature = "proxy-packet")]
    async fn connect_source(
        &self,
        request: WrappedTransportConnect,
    ) -> anyhow::Result<Box<dyn TcpProxyStream>>;
    /// 停止引擎并释放资源。
    async fn stop(&self);
}
