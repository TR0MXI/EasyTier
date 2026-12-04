use std::future::Future;

use futures::{StreamExt, stream::FuturesUnordered};
use url::Url;

mod tcp;
mod udp;

pub(crate) use tcp::connect_tcp;
pub use udp::{ConnectedUdpSession, UdpSessionMode, connect_udp};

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
