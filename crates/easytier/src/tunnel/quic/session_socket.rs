use std::{
    fmt,
    io::{self, IoSliceMut},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::Bytes;
use easytier_core::{
    connectivity::transport::ConnectedUdpSession,
    socket::udp::{UdpSession, UdpSessionDirectIo, UdpSessionSendPoller},
};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};

/// 直接桥接 `UdpSessionDirectIo` 环形队列的 QUIC `AsyncUdpSocket` 实现：
/// 无中间 `mpsc(1024)` 通道、无额外转发任务、无每包 `Vec` 拷贝、支持批量 `poll_recv` 与 GSO 透传。
pub(crate) struct QuicUdpSessionSocket {
    io: Arc<UdpSessionDirectIo>,
    _session_guard: Box<dyn Send + Sync>,
}

impl fmt::Debug for QuicUdpSessionSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("QuicUdpSessionSocket")
            .field("local_addr", &self.io.local_addr())
            .field("peer_addr", &self.io.peer_addr())
            .finish_non_exhaustive()
    }
}

impl QuicUdpSessionSocket {
    pub(crate) fn new(connected: ConnectedUdpSession) -> io::Result<Self> {
        let (session, session_guard) = connected.into_parts();
        Ok(Self {
            io: Arc::new(session.into_direct_io()?),
            _session_guard: session_guard,
        })
    }

    pub(crate) fn from_accepted<T>(session: UdpSession, session_guard: T) -> io::Result<Self>
    where
        T: Send + Sync + 'static,
    {
        Ok(Self {
            io: Arc::new(session.into_direct_io()?),
            _session_guard: Box::new(session_guard),
        })
    }

    pub(crate) fn peer_addr(&self) -> std::net::SocketAddr {
        self.io.peer_addr()
    }
}

struct QuicUdpSessionPoller {
    poller: UdpSessionSendPoller,
}

impl fmt::Debug for QuicUdpSessionPoller {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("QuicUdpSessionPoller")
            .finish_non_exhaustive()
    }
}

impl UdpPoller for QuicUdpSessionPoller {
    fn poll_writable(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poller.poll_ready(context)
    }
}

impl AsyncUdpSocket for QuicUdpSessionSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(QuicUdpSessionPoller {
            poller: self.io.send_poller(),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let peer_addr = self.io.peer_addr();
        if transmit.destination != peer_addr {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!(
                    "QUIC UDP session is connected to {peer_addr}, not {}",
                    transmit.destination
                ),
            ));
        }
        self.io.try_send_datagram(
            Bytes::copy_from_slice(transmit.contents),
            transmit.segment_size,
        )
    }

    fn poll_recv(
        &self,
        context: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let limit = buffers.len().min(meta.len()).min(32);
        if limit == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "QUIC UDP recv buffers are empty",
            )));
        }
        let mut raw_meta = [(0usize, None); 32];
        let count = futures::ready!(self.io.poll_recv_datagrams(
            context,
            &mut buffers[..limit],
            &mut raw_meta[..limit],
        ))?;
        let peer_addr = self.io.peer_addr();
        for idx in 0..count {
            let (len, dst_ip) = raw_meta[idx];
            meta[idx] = RecvMeta {
                addr: peer_addr,
                len,
                stride: len,
                ecn: None,
                dst_ip,
            };
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        Ok(self.io.local_addr())
    }

    fn max_transmit_segments(&self) -> usize {
        self.io.max_gso_segments().min(16)
    }

    fn may_fragment(&self) -> bool {
        false
    }
}
