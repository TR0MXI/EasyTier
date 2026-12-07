use std::{
    future::Future,
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures::Stream;
use parking_lot::Mutex as StdMutex;
use tokio::sync::{Notify, futures::OwnedNotified, watch};

use crate::socket::ring::{RingSocketReceiver, RingSocketSendError, RingSocketSender};

use super::{
    UdpSessionCleanup, UdpSessionCodec, UdpSessionDatagram, UdpSessionOutbound,
    ring_socket_error_to_io, udp_session_closed_error,
};

/// 直接访问底层会话环形缓冲区的非阻塞收发句柄，免除中间通道与每包 `oneshot` 等待。
#[derive(Debug)]
pub struct UdpSessionDirectIo {
    pub(super) local_addr: SocketAddr,
    pub(super) peer_addr: SocketAddr,
    pub(super) codec: UdpSessionCodec,
    pub(super) max_gso_segments: usize,
    pub(super) incoming: StdMutex<RingSocketReceiver<UdpSessionDatagram>>,
    pub(super) outgoing: StdMutex<RingSocketSender<UdpSessionOutbound>>,
    pub(super) send_ready_notify: Arc<Notify>,
    pub(super) closed: watch::Receiver<bool>,
    pub(super) _cleanup: UdpSessionCleanup,
}

/// 支持多并发等待者的直连发送可写轮询器（避免多个 QUIC 连接共享底层 SPSC 环时相互覆盖 waker）。
#[derive(Debug)]
pub struct UdpSessionSendPoller {
    io: Arc<UdpSessionDirectIo>,
    notified: Option<Pin<Box<OwnedNotified>>>,
}

impl UdpSessionSendPoller {
    /// 轮询底层发送环形队列是否有可用槽位。
    pub fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if *self.io.closed.borrow() {
                self.notified = None;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "udp session closed",
                )));
            }
            if self.io.has_send_capacity() {
                self.notified = None;
                return Poll::Ready(Ok(()));
            }
            // 先在 Notify 等待队列登记 waker，再二次检查槽位与关闭状态，防止与发送任务出队并发丢唤醒。
            let fut = self.notified.get_or_insert_with(|| {
                Box::pin(self.io.send_ready_notify.clone().notified_owned())
            });
            if fut.as_mut().poll(cx).is_ready() {
                self.notified = None;
                continue;
            }
            if *self.io.closed.borrow() || self.io.has_send_capacity() {
                self.notified = None;
                continue;
            }
            return Poll::Pending;
        }
    }
}

impl UdpSessionDirectIo {
    /// 返回会话本地地址。
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// 返回会话对端地址。
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// 返回底层套接字单次 GSO 允许的最大分段数。
    pub fn max_gso_segments(&self) -> usize {
        self.max_gso_segments
    }

    /// 创建可并发轮询发送槽位就绪的句柄。
    pub fn send_poller(self: &Arc<Self>) -> UdpSessionSendPoller {
        UdpSessionSendPoller {
            io: self.clone(),
            notified: None,
        }
    }

    fn has_send_capacity(&self) -> bool {
        self.outgoing.lock().has_vacant_slot()
    }

    /// 非阻塞入队单个数据报或 GSO 聚合载荷（仅支持 `Identity` 透传会话）。
    pub fn try_send_datagram(&self, payload: Bytes, segment_size: Option<usize>) -> io::Result<()> {
        if !matches!(self.codec, UdpSessionCodec::Identity) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "direct UDP session I/O only supports Identity codec",
            ));
        }
        if *self.closed.borrow() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "udp session closed",
            ));
        }
        if let Some(stride) = segment_size {
            if stride == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP GSO segment size cannot be zero",
                ));
            }
            self.codec.validate_datagram_size(stride)?;
        } else {
            self.codec.validate_datagram_size(payload.len())?;
        }
        let outbound = UdpSessionOutbound {
            bytes: payload,
            segment_size,
            completion: None,
        };
        let mut outgoing = self.outgoing.lock();
        outgoing.force_send(outbound).map_err(|err| match err {
            RingSocketSendError::Full(_) => {
                io::Error::new(io::ErrorKind::WouldBlock, "udp session send ring full")
            }
            RingSocketSendError::Closed(_) => {
                io::Error::new(io::ErrorKind::BrokenPipe, "udp session closed")
            }
        })
    }

    /// 批量轮询并取出已到达的 UDP 数据报，填入调用方提供的多块接收缓冲区。
    pub fn poll_recv_datagrams(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [(usize, Option<IpAddr>)],
    ) -> Poll<io::Result<usize>> {
        let limit = buffers.len().min(meta.len());
        if limit == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "udp recv buffers are empty",
            )));
        }
        if *self.closed.borrow() {
            return Poll::Ready(Err(udp_session_closed_error()));
        }
        let mut incoming = self.incoming.lock();
        let mut count = 0usize;
        while count < limit {
            let datagram = if count == 0 {
                match Pin::new(&mut *incoming).poll_next(cx) {
                    Poll::Ready(Some(Ok(datagram))) => datagram,
                    Poll::Ready(Some(Err(err))) => {
                        return Poll::Ready(Err(ring_socket_error_to_io(err)));
                    }
                    Poll::Ready(None) => return Poll::Ready(Err(udp_session_closed_error())),
                    Poll::Pending => {
                        if *self.closed.borrow() {
                            return Poll::Ready(Err(udp_session_closed_error()));
                        }
                        return Poll::Pending;
                    }
                }
            } else {
                let Some(datagram) = incoming.try_recv() else {
                    break;
                };
                datagram
            };
            let payload = datagram.payload();
            if buffers[count].len() < payload.len() {
                tracing::debug!(
                    payload_len = payload.len(),
                    recv_buf_len = buffers[count].len(),
                    peer_addr = ?self.peer_addr,
                    "drop oversized direct UDP session datagram"
                );
                continue;
            }
            buffers[count][..payload.len()].copy_from_slice(payload);
            meta[count] = (payload.len(), datagram.dst_ip);
            count += 1;
        }
        Poll::Ready(Ok(count))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Wake, Waker};

    use super::*;
    use crate::socket::udp::session::{UdpSessionCleanup, create_udp_session_rings};

    struct CountWaker(AtomicUsize);

    impl Wake for CountWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn multiple_send_pollers_all_wake_when_slot_frees() {
        let rings = create_udp_session_rings();
        let notify = Arc::new(Notify::new());
        let io = Arc::new(UdpSessionDirectIo {
            local_addr: SocketAddr::from(([127, 0, 0, 1], 1000)),
            peer_addr: SocketAddr::from(([127, 0, 0, 1], 2000)),
            codec: UdpSessionCodec::Identity,
            max_gso_segments: 1,
            incoming: StdMutex::new(rings.session_recv_rx),
            outgoing: StdMutex::new(rings.session_send_tx),
            send_ready_notify: notify.clone(),
            closed: rings.close_rx,
            _cleanup: UdpSessionCleanup::empty(),
        });
        let mut send_rx = rings.session_send_rx;

        // Fill the TX ring completely.
        while io.try_send_datagram(Bytes::from_static(b"x"), None).is_ok() {}
        assert_eq!(
            io.try_send_datagram(Bytes::from_static(b"y"), None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );

        let mut poller1 = io.send_poller();
        let mut poller2 = io.send_poller();
        let w1 = Arc::new(CountWaker(AtomicUsize::new(0)));
        let w2 = Arc::new(CountWaker(AtomicUsize::new(0)));
        let waker1 = Waker::from(w1.clone());
        let waker2 = Waker::from(w2.clone());
        let mut cx1 = Context::from_waker(&waker1);
        let mut cx2 = Context::from_waker(&waker2);

        assert!(matches!(poller1.poll_ready(&mut cx1), Poll::Pending));
        assert!(matches!(poller2.poll_ready(&mut cx2), Poll::Pending));

        // Free one slot and notify waiters (as send_task does).
        assert!(send_rx.try_recv().is_some());
        notify.notify_waiters();

        assert_eq!(w1.0.load(Ordering::SeqCst), 1);
        assert_eq!(w2.0.load(Ordering::SeqCst), 1);
        assert!(matches!(poller1.poll_ready(&mut cx1), Poll::Ready(Ok(()))));
        assert!(matches!(poller2.poll_ready(&mut cx2), Poll::Ready(Ok(()))));
    }

    #[test]
    fn poll_recv_datagrams_skips_oversized_and_drains_batch() {
        let rings = create_udp_session_rings();
        let notify = Arc::new(Notify::new());
        let io = Arc::new(UdpSessionDirectIo {
            local_addr: SocketAddr::from(([127, 0, 0, 1], 1000)),
            peer_addr: SocketAddr::from(([127, 0, 0, 1], 2000)),
            codec: UdpSessionCodec::Identity,
            max_gso_segments: 1,
            incoming: StdMutex::new(rings.session_recv_rx),
            outgoing: StdMutex::new(rings.session_send_tx),
            send_ready_notify: notify,
            closed: rings.close_rx,
            _cleanup: UdpSessionCleanup::empty(),
        });

        {
            let mut tx = rings.session_recv_tx.lock();
            tx.force_send(bytes::BytesMut::from(&[0xaa; 32][..]).into())
                .unwrap();
            tx.force_send(bytes::BytesMut::from(&b"ok1"[..]).into())
                .unwrap();
            tx.force_send(bytes::BytesMut::from(&b"ok2"[..]).into())
                .unwrap();
        }

        let w = Arc::new(CountWaker(AtomicUsize::new(0)));
        let waker = Waker::from(w);
        let mut cx = Context::from_waker(&waker);
        let mut b0 = [0u8; 8];
        let mut b1 = [0u8; 8];
        let mut bufs = [IoSliceMut::new(&mut b0), IoSliceMut::new(&mut b1)];
        let mut meta = [(0usize, None); 2];

        let count = match io.poll_recv_datagrams(&mut cx, &mut bufs, &mut meta) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("unexpected poll result: {other:?}"),
        };
        assert_eq!(count, 2);
        assert_eq!(&b0[..meta[0].0], b"ok1");
        assert_eq!(&b1[..meta[1].0], b"ok2");
    }
}
