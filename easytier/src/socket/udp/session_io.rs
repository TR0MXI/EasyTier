use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
};

use easytier_core::socket::udp::{MAX_UDP_DATAGRAM_SIZE, UdpSocketRecvMeta};
use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use tokio::{io::Interest, net::UdpSocket, sync::Mutex};

use super::fragmentation::FragmentationPolicy;

pub(super) struct SessionIo {
    state: UdpSocketState,
    recv: Mutex<ReceiveBuffer>,
}

impl SessionIo {
    pub(super) fn new(socket: &UdpSocket) -> io::Result<Self> {
        let policy = FragmentationPolicy::capture(socket)?;
        let state = UdpSocketState::new(socket.into());
        // Even an unsuccessful initialization can change multiple socket options.
        policy.restore(socket)?;
        Ok(Self {
            state: state?,
            recv: Mutex::new(ReceiveBuffer::new()),
        })
    }

    pub(super) async fn send(
        &self,
        socket: &UdpSocket,
        contents: &[u8],
        destination: SocketAddr,
    ) -> io::Result<usize> {
        let transmit = Transmit {
            destination,
            contents,
            src_ip: None,
            ecn: None,
            segment_size: None,
        };
        socket
            .async_io(Interest::WRITABLE, || {
                self.state.try_send(socket.into(), &transmit)
            })
            .await?;
        Ok(contents.len())
    }

    pub(super) async fn recv<T>(
        &self,
        socket: &UdpSocket,
        max_len: usize,
        consume: impl FnOnce(&[u8], SocketAddr, UdpSocketRecvMeta) -> T,
    ) -> io::Result<T> {
        let mut recv = self.recv.lock().await;
        loop {
            while let Some((segment, meta)) = recv.next_segment() {
                if segment.len() <= max_len {
                    return Ok(consume(
                        segment,
                        meta.addr,
                        UdpSocketRecvMeta {
                            dst_ip: meta.dst_ip,
                        },
                    ));
                }
            }
            let mut meta = RecvMeta::default();
            let result = socket
                .async_io(Interest::READABLE, || {
                    self.state.recv(
                        socket.into(),
                        &mut [IoSliceMut::new(&mut recv.bytes)],
                        std::slice::from_mut(&mut meta),
                    )
                })
                .await;
            match result {
                #[cfg(windows)]
                Err(e)
                    if e.raw_os_error()
                        == Some(windows::Win32::Networking::WinSock::WSAEMSGSIZE.0) =>
                {
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
                Ok(1) if meta.len < recv.bytes.len() && (meta.len == 0 || meta.stride > 0) => {
                    recv.pending = Some(meta)
                }
                Ok(_) => continue,
            }
        }
    }
}

// Linux UDP GRO aggregates and Windows URO buffers are bounded by 64 KiB.
// Keep the buffer and cursor with the socket so a returned candidate can drain
// the remaining segments. Only the delivered bytes escape this allocation.
struct ReceiveBuffer {
    bytes: Box<[u8]>,
    pending: Option<RecvMeta>,
    offset: usize,
}

impl ReceiveBuffer {
    fn new() -> Self {
        Self {
            bytes: vec![0; MAX_UDP_DATAGRAM_SIZE + 1].into_boxed_slice(),
            pending: None,
            offset: 0,
        }
    }

    fn next_segment(&mut self) -> Option<(&[u8], RecvMeta)> {
        let meta = self.pending?;
        let start = self.offset;
        let end = start.saturating_add(meta.stride).min(meta.len);
        if end == meta.len {
            self.pending = None;
            self.offset = 0;
        } else {
            self.offset = end;
        }
        Some((&self.bytes[start..end], meta))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::udp::RuntimeUdpSocket;
    use easytier_core::socket::udp::{MAX_UDP_SESSION_DATAGRAM_SIZE, VirtualUdpSocket};
    use std::sync::Arc;

    #[tokio::test]
    async fn candidate_handoff_drains_pending_gro_segments_in_order() {
        let raw = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = raw.local_addr().unwrap();
        let socket = RuntimeUdpSocket::new(raw);
        socket.prepare_session().unwrap();
        let session = socket.session_io().unwrap().unwrap();
        let stride = MAX_UDP_SESSION_DATAGRAM_SIZE;
        {
            let mut batch = session.recv.lock().await;
            batch.bytes[..stride].fill(1);
            batch.bytes[stride..2 * stride].fill(2);
            batch.bytes[2 * stride..2 * stride + 4].copy_from_slice(b"tail");
            batch.pending = Some(RecvMeta {
                addr,
                dst_ip: Some(addr.ip()),
                len: 2 * stride + 4,
                stride,
                ..Default::default()
            });
        }

        let first = socket.recv_datagram(stride).await.unwrap();
        let mut buf = [0; 16];
        let (len, from) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!((len, from, buf), (16, addr, [2; 16]));
        socket.prepare_session().unwrap();
        let last = socket.recv_datagram(stride).await.unwrap();
        assert_eq!(first.remote_addr, addr);
        assert_eq!(first.meta.dst_ip, Some(addr.ip()));
        assert_eq!(last.meta, first.meta);
        assert_eq!(last.payload.as_ref(), b"tail");
        assert_eq!(first.payload.as_ref(), vec![1; stride]);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_udp_segmentation_preserves_each_received_datagram() {
        let socket = RuntimeUdpSocket::new(Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()));
        socket.prepare_session().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = SessionIo::new(&peer).unwrap();
        if sender.state.max_gso_segments() < 9 {
            return;
        }
        let stride = 1200;
        let mut payload = Vec::new();
        for n in 0..8 {
            payload.extend(std::iter::repeat_n(n, stride));
        }
        payload.extend_from_slice(b"short tail");
        let transmit = Transmit {
            destination: socket.local_addr().unwrap(),
            contents: &payload,
            src_ip: None,
            ecn: None,
            segment_size: Some(stride),
        };
        peer.async_io(Interest::WRITABLE, || {
            sender.state.try_send((&peer).into(), &transmit)
        })
        .await
        .unwrap();
        for expected in payload.chunks(stride) {
            let received = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                socket.recv_datagram(MAX_UDP_SESSION_DATAGRAM_SIZE),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(received.payload.as_ref(), expected);
            assert_eq!(received.remote_addr, peer.local_addr().unwrap());
        }
    }
}
