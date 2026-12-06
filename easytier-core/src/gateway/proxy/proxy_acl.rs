use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use easytier_proto::acl::{Action, ChainType};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional_with_sizes};

use crate::peers::acl::{filter::AclFilter, processor::PacketInfo};

const PROXY_COPY_BUF_SIZE: usize = 64 * 1024;

#[derive(Clone)]
pub struct ProxyAclHandler {
    pub acl_filter: Arc<AclFilter>,
    pub packet_info: PacketInfo,
    pub chain_type: ChainType,
}

impl ProxyAclHandler {
    pub fn handle_packet_size(&self, packet_size: usize) -> anyhow::Result<()> {
        let mut packet_info = self.packet_info.clone();
        packet_info.packet_size = packet_size;
        let processor = self.acl_filter.get_processor();
        let ret = processor.process_packet(&packet_info, self.chain_type);
        self.acl_filter
            .handle_acl_result(&ret, &packet_info, self.chain_type, &processor);
        if !matches!(ret.action, Action::Allow) {
            anyhow::bail!("acl denied");
        }

        Ok(())
    }

    pub async fn copy_bidirection_with_acl(
        &self,
        src: impl AsyncRead + AsyncWrite + Unpin,
        mut dst: impl AsyncRead + AsyncWrite + Unpin,
    ) -> anyhow::Result<()> {
        let mut src = AclCheckedStream {
            inner: src,
            acl: self,
        };
        copy_bidirectional_with_sizes(&mut src, &mut dst, PROXY_COPY_BUF_SIZE, PROXY_COPY_BUF_SIZE)
            .await?;
        Ok(())
    }
}

/// 在不拆流（无 `BiLock`）的前提下对读方向流量执行 ACL 检查，被拒时立即返回 `PermissionDenied`。
struct AclCheckedStream<'a, S> {
    inner: S,
    acl: &'a ProxyAclHandler,
}

impl<S: AsyncRead + Unpin> AsyncRead for AclCheckedStream<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let read_len = buf.filled().len() - before;
                if read_len > 0
                    && let Err(err) = this.acl.handle_packet_size(read_len)
                {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::PermissionDenied, err)));
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AclCheckedStream<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
