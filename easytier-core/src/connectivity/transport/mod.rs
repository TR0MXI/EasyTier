use std::future::Future;

use crate::host::connector::ConnectedByteStream;
use futures::{StreamExt, stream::FuturesUnordered};

mod tcp;
mod udp;

pub(crate) use tcp::connect_tcp;
pub use udp::{ConnectedUdpSession, connect_udp};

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
