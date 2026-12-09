use std::{future::Future, net::SocketAddr, sync::Arc};

use crate::{
    host::connector::ConnectedByteStream,
    socket::{
        tcp::{TcpBindOptions, TcpSocketPurpose, VirtualTcpSocketFactory},
        udp::{UdpBindOptions, UdpSessionMode, VirtualUdpSocketFactory},
    },
    tunnel::protocol::{ProtocolTransport, protocol_transport},
};
use futures::{StreamExt, stream::FuturesUnordered};

mod tcp;
mod udp;

pub(crate) use tcp::connect_tcp;
pub use udp::{ConnectedUdpSession, connect_udp};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IpTransport {
    Tcp(TcpSocketPurpose),
    Udp(UdpSessionMode),
}

impl IpTransport {
    pub(crate) fn from_scheme(scheme: &str, tcp_purpose: TcpSocketPurpose) -> Option<Self> {
        match protocol_transport(scheme)? {
            ProtocolTransport::Tcp => Some(Self::Tcp(tcp_purpose)),
            ProtocolTransport::FakeTcp => Some(Self::Tcp(TcpSocketPurpose::FakeTcp)),
            ProtocolTransport::Udp(mode) => Some(Self::Udp(mode)),
        }
    }

    pub(crate) fn is_udp(self) -> bool {
        matches!(self, Self::Udp(_))
    }

    pub(crate) fn supports_interface_bind(self) -> bool {
        !matches!(self, Self::Tcp(TcpSocketPurpose::FakeTcp))
    }
}

pub(crate) async fn connect_ip_transport<H>(
    host: Arc<H>,
    transport: IpTransport,
    remote_addr: SocketAddr,
    bind_addrs: Vec<SocketAddr>,
    tcp_bind: TcpBindOptions,
    udp_bind: UdpBindOptions,
) -> anyhow::Result<ConnectedTransport<<H as VirtualTcpSocketFactory>::Socket>>
where
    H: VirtualTcpSocketFactory + VirtualUdpSocketFactory,
{
    match transport {
        IpTransport::Tcp(purpose) => connect_tcp(host, remote_addr, bind_addrs, tcp_bind, purpose)
            .await
            .map(ConnectedTransport::Tcp),
        IpTransport::Udp(mode) => connect_udp(host, remote_addr, bind_addrs, udp_bind, mode)
            .await
            .map(ConnectedTransport::Udp),
    }
}

/// 手动拨号、直连或打洞建立的底层端点。协议层接管端点并将其升级为 EasyTier 隧道。
pub enum ConnectedTransport<TcpSocket> {
    /// 已连接的 TCP 套接字。
    Tcp(TcpSocket),
    /// 已建立的 UDP 会话。
    Udp(ConnectedUdpSession),
    /// 携带端点信息的宿主字节流。
    ByteStream(ConnectedByteStream<TcpSocket>),
}

async fn first_success<F, T>(mut futures: FuturesUnordered<F>) -> anyhow::Result<T>
where
    F: Future<Output = anyhow::Result<T>> + Send,
{
    let mut last_error = None;
    while let Some(result) = futures.next().await {
        match result {
            Ok(value) => return Ok(value),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no transport candidates")))
}
