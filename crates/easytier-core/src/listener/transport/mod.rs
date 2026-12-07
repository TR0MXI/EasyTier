mod listeners;
mod runtime;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use async_trait::async_trait;
use url::Url;

use crate::{
    connectivity::protocol::{ServerProtocolUpgrade, ServerProtocolUpgrader, raw},
    listener::AcceptedSocketHandler,
    socket::{
        tcp::{TcpListenOptions, VirtualTcpListener, VirtualTcpListenerFactory},
        udp::{UdpSession, UdpSessionAcceptKind, UdpSessionListenRequest},
    },
    tunnel::Tunnel,
};
use tokio::sync::OwnedSemaphorePermit;

pub(crate) use runtime::CoreListenerRuntime;

/// 宿主交付的已连接 TCP 套接字。
pub type HostAcceptedTcpSocket<H> =
    <<H as VirtualTcpListenerFactory>::Listener as VirtualTcpListener>::Socket;

/// 监听器接受的底层传输。宿主负责创建和绑定套接字，协议层可从一次接收中产生一个或多个 EasyTier 隧道。
#[allow(clippy::large_enum_variant)]
pub enum AcceptedTransport<TcpSocket> {
    /// 已完成协议升级的隧道。
    Tunnel {
        /// 可直接交给节点层的隧道。
        tunnel: Box<dyn Tunnel>,
        /// 本地监听端点。
        local_url: Url,
    },
    /// 等待协议升级的 TCP 连接。
    Tcp {
        /// 底层已连接的套接字。
        socket: TcpSocket,
        /// 本地监听端点。
        local_url: Url,
        /// 限制并发协议升级的许可。
        upgrade_permit: Option<OwnedSemaphorePermit>,
    },
    /// 已接收的 UDP 会话。
    Udp {
        /// 等待升级的 UDP 会话。
        session: UdpSession,
        /// 本地监听端点。
        local_url: Url,
        /// 可选的协议准入资源。
        admission: Option<crate::connectivity::protocol::ServerProtocolAdmission>,
    },
    /// 宿主提供的入站字节流。
    ByteStream {
        /// 底层已连接的套接字。
        socket: TcpSocket,
        /// 本地监听端点。
        local_url: Url,
        /// 对端的地址元数据。
        remote_url: Option<Url>,
    },
}

impl<TcpSocket> AcceptedTransport<TcpSocket> {
    /// 本地监听端点。
    pub fn local_url(&self) -> &Url {
        match self {
            Self::Tunnel { local_url, .. }
            | Self::Tcp { local_url, .. }
            | Self::Udp { local_url, .. }
            | Self::ByteStream { local_url, .. } => local_url,
        }
    }
}

/// 将升级后的隧道交给节点层的接口。
#[async_trait]
pub trait AcceptedTunnelHandler: Send + Sync + 'static {
    /// 接收一条已升级的隧道。
    async fn handle_tunnel(&self, tunnel: Box<dyn crate::tunnel::Tunnel>) -> anyhow::Result<()>;
}

/// 在节点接入前将已接受的套接字或会话升级为隧道。
pub struct ProtocolAcceptedTransportHandler<TcpSocket, H> {
    tunnel_handler: Arc<H>,
    protocol: Arc<dyn ServerProtocolUpgrader<TcpSocket>>,
}

impl<TcpSocket, H> ProtocolAcceptedTransportHandler<TcpSocket, H> {
    /// 使用指定依赖构造入站传输处理器。
    pub fn new(
        tunnel_handler: &Arc<H>,
        protocol: Arc<dyn ServerProtocolUpgrader<TcpSocket>>,
    ) -> Self {
        Self {
            tunnel_handler: tunnel_handler.clone(),
            protocol,
        }
    }
}

impl<TcpSocket, H> ProtocolAcceptedTransportHandler<TcpSocket, H>
where
    H: AcceptedTunnelHandler,
{
    async fn handle_tunnel(&self, tunnel: Box<dyn crate::tunnel::Tunnel>) -> anyhow::Result<()> {
        self.tunnel_handler.handle_tunnel(tunnel).await
    }

    async fn handle_upgrade(&self, upgrade: ServerProtocolUpgrade) -> anyhow::Result<()> {
        match upgrade {
            ServerProtocolUpgrade::Tunnel(tunnel) => self.handle_tunnel(tunnel).await,
            ServerProtocolUpgrade::Acceptor(mut acceptor) => loop {
                let tunnel = acceptor.accept().await?;
                let _ = self.handle_tunnel(tunnel).await;
            },
        }
    }
}

#[async_trait]
impl<TcpSocket, H> AcceptedSocketHandler<AcceptedTransport<TcpSocket>>
    for ProtocolAcceptedTransportHandler<TcpSocket, H>
where
    TcpSocket: crate::socket::tcp::VirtualTcpSocket,
    H: AcceptedTunnelHandler,
{
    async fn handle_accepted_socket(
        &self,
        accepted: AcceptedTransport<TcpSocket>,
    ) -> anyhow::Result<()> {
        let (upgrade, tcp_upgrade_permit) = match accepted {
            AcceptedTransport::Tunnel { tunnel, .. } => {
                return self.handle_tunnel(tunnel).await;
            }
            AcceptedTransport::Tcp {
                socket,
                local_url,
                upgrade_permit,
            } => (
                self.protocol.upgrade_tcp(socket, local_url).await?,
                upgrade_permit,
            ),
            AcceptedTransport::Udp {
                session,
                local_url,
                admission,
            } => (
                self.protocol
                    .upgrade_udp(session, local_url, admission)
                    .await?,
                None,
            ),
            AcceptedTransport::ByteStream {
                socket,
                local_url,
                remote_url,
            } if local_url.scheme() == "unix" => {
                let tunnel = raw::upgrade_accepted_byte_stream(socket, local_url, remote_url)?;
                return self.handle_tunnel(tunnel).await;
            }
            AcceptedTransport::ByteStream {
                socket,
                local_url,
                remote_url,
            } => (
                self.protocol
                    .upgrade_byte_stream(socket, local_url, remote_url)
                    .await?,
                None,
            ),
        };
        drop(tcp_upgrade_permit);
        self.handle_upgrade(upgrade).await
    }
}

#[derive(Debug, Clone)]
pub(crate) enum TransportListenerConfig {
    Ring {
        url: Url,
        must_succeed: bool,
    },
    Tcp {
        url: Url,
        options: TcpListenOptions,
        max_pending_upgrades: Option<std::num::NonZeroUsize>,
        must_succeed: bool,
    },
    Udp {
        url: Url,
        request: UdpSessionListenRequest,
        accept_kind: UdpSessionAcceptKind,
        must_succeed: bool,
    },
}

impl TransportListenerConfig {
    pub(crate) fn must_succeed(&self) -> bool {
        match self {
            Self::Ring { must_succeed, .. }
            | Self::Tcp { must_succeed, .. }
            | Self::Udp { must_succeed, .. } => *must_succeed,
        }
    }

    pub(crate) fn url(&self) -> &Url {
        match self {
            Self::Ring { url, .. } | Self::Tcp { url, .. } | Self::Udp { url, .. } => url,
        }
    }

    pub(crate) fn supports_raw_handler(&self) -> bool {
        matches!(self, Self::Ring { url, .. } if url.scheme() == "ring")
            || matches!(self, Self::Tcp { url, .. } if url.scheme() == "tcp")
            || matches!(
                self,
                Self::Udp {
                    url,
                    accept_kind: UdpSessionAcceptKind::EasyTierMux,
                    ..
                } if url.scheme() == "udp"
            )
    }
}
