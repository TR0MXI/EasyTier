use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
};

use bytes::BytesMut;
use easytier_core::{
    packet::TAIL_RESERVED_SIZE,
    socket::udp::{MAX_UDP_DATAGRAM_SIZE, UdpSocketDatagram, UdpSocketRecvMeta},
};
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

    pub(super) fn max_gso_segments(&self) -> usize {
        if cfg!(target_vendor = "apple") {
            // TODO: Enable batched sends after quinn-rs/quinn#2748 lands in our dependency.
            // try_send() currently discards sendmsg_x's count of submitted datagrams.
            1
        } else {
            self.state.max_gso_segments()
        }
    }

    pub(super) async fn send(
        &self,
        socket: &UdpSocket,
        contents: &[u8],
        destination: SocketAddr,
        segment_size: Option<usize>,
    ) -> io::Result<usize> {
        if let Some(stride) = segment_size {
            if stride == 0 || stride > u16::MAX as usize || stride >= contents.len() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            if contents.len().div_ceil(stride) > self.max_gso_segments() {
                return Err(io::ErrorKind::Unsupported.into());
            }
        }
        #[cfg(target_vendor = "apple")]
        if contents.is_empty() {
            // quinn-udp 0.5.16 uses the payload length as the chunk size on Apple.
            return socket.send_to(contents, destination).await;
        }
        socket
            .async_io(Interest::WRITABLE, || {
                self.try_send(socket, destination, contents, segment_size)
            })
            .await
            .map_err(|err| {
                if segment_size.is_some() && segmentation_rejected(&err) {
                    io::Error::new(io::ErrorKind::Unsupported, err)
                } else {
                    err
                }
            })?;
        Ok(contents.len())
    }

    pub(super) fn try_send(
        &self,
        socket: &UdpSocket,
        destination: SocketAddr,
        contents: &[u8],
        segment_size: Option<usize>,
    ) -> io::Result<()> {
        self.state.try_send(
            socket.into(),
            &Transmit {
                destination,
                contents,
                src_ip: None,
                ecn: None,
                segment_size,
            },
        )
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
            let result = socket
                .async_io(Interest::READABLE, || recv.fill(&self.state, socket))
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
                Ok(()) => {}
            }
        }
    }

    pub(super) async fn recv_batch(
        &self,
        socket: &UdpSocket,
        max_len: usize,
        max_batch: usize,
        out: &mut Vec<UdpSocketDatagram>,
    ) -> io::Result<usize> {
        if max_batch == 0 {
            return Ok(0);
        }
        let mut recv = self.recv.lock().await;
        loop {
            let mut pushed = 0usize;
            while pushed < max_batch {
                let Some((segment, meta)) = recv.next_segment() else {
                    break;
                };
                if segment.len() <= max_len {
                    let mut payload = BytesMut::with_capacity(segment.len() + TAIL_RESERVED_SIZE);
                    payload.extend_from_slice(segment);
                    out.push(UdpSocketDatagram {
                        payload,
                        remote_addr: meta.addr,
                        meta: UdpSocketRecvMeta {
                            dst_ip: meta.dst_ip,
                        },
                    });
                    pushed += 1;
                }
            }
            if pushed > 0 {
                return Ok(pushed);
            }
            let result = socket
                .async_io(Interest::READABLE, || recv.fill(&self.state, socket))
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
                Ok(()) => {}
            }
        }
    }
}

// Only classify errors for which retrying the entire submission is safe.
fn segmentation_rejected(error: &io::Error) -> bool {
    #[cfg(unix)]
    {
        use nix::libc::*;
        matches!(
            error.raw_os_error(),
            Some(EINVAL | EIO | EMSGSIZE | ENOPROTOOPT | EOPNOTSUPP)
        )
    }
    #[cfg(windows)]
    {
        use windows::Win32::Networking::WinSock::*;
        [WSAEINVAL, WSAEMSGSIZE, WSAENOPROTOOPT, WSAEOPNOTSUPP]
            .iter()
            .any(|code| error.raw_os_error() == Some(code.0))
    }
    #[cfg(not(any(unix, windows)))]
    {
        error.kind() == io::ErrorKind::Unsupported
    }
}

// Darwin's recvmsg_x and FreeBSD's recvmmsg fill one slot per datagram.
// Linux/Windows slots can each hold a full GRO/URO aggregate or multiple peers via recvmmsg.
const RECV_SLOTS: usize = if cfg!(any(target_vendor = "apple", target_os = "freebsd")) {
    16
} else {
    4
};
const RECV_CAPACITY: usize = MAX_UDP_DATAGRAM_SIZE + 1;

struct ReceiveBuffer {
    bytes: [Box<[u8]>; RECV_SLOTS],
    meta: [RecvMeta; RECV_SLOTS],
    pending: std::ops::Range<usize>,
    offset: usize,
}

impl ReceiveBuffer {
    fn new() -> Self {
        Self {
            bytes: std::array::from_fn(|_| vec![0; RECV_CAPACITY].into_boxed_slice()),
            meta: [RecvMeta::default(); RECV_SLOTS],
            pending: 0..0,
            offset: 0,
        }
    }

    fn fill(&mut self, state: &UdpSocketState, socket: &UdpSocket) -> io::Result<()> {
        let mut bufs = self.bytes.each_mut().map(|b| IoSliceMut::new(b));
        let count = state.recv(socket.into(), &mut bufs, &mut self.meta)?;
        self.pending = 0..count;
        Ok(())
    }

    fn next_segment(&mut self) -> Option<(&[u8], RecvMeta)> {
        while !self.pending.is_empty() {
            let slot = self.pending.start;
            let meta = self.meta[slot];
            if meta.len >= RECV_CAPACITY || (meta.len > 0 && meta.stride == 0) {
                self.pending.start += 1;
                continue;
            }
            let start = self.offset;
            let end = start.saturating_add(meta.stride).min(meta.len);
            if end == meta.len {
                self.pending.start += 1;
                self.offset = 0;
            } else {
                self.offset = end;
            }
            return Some((&self.bytes[slot][start..end], meta));
        }
        None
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
            batch.bytes[0][..stride].fill(1);
            batch.bytes[0][stride..2 * stride].fill(2);
            batch.bytes[0][2 * stride..2 * stride + 4].copy_from_slice(b"tail");
            batch.pending = 0..1;
            batch.meta[0] = RecvMeta {
                addr,
                dst_ip: Some(addr.ip()),
                len: 2 * stride + 4,
                stride,
                ..Default::default()
            };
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

    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn apple_rejects_segmented_sends() {
        let socket = RuntimeUdpSocket::new(Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()));
        socket.prepare_session().unwrap();
        assert_eq!(socket.max_gso_segments(), 1);
        let err = socket
            .send_session_datagram(b"AB", socket.local_addr().unwrap(), Some(1))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    }

    #[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
    #[tokio::test]
    async fn handoff_keeps_prefetched_datagrams_and_their_addresses() {
        let raw = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = raw.local_addr().unwrap();
        let socket = RuntimeUdpSocket::new(raw);
        socket.prepare_session().unwrap();
        let a = RuntimeUdpSocket::new(Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()));
        a.prepare_session().unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        a.send_session_datagram(b"skip", addr, None).await.unwrap();
        b.send_to(b"B", addr).await.unwrap();
        assert_eq!(a.send_session_datagram(b"", addr, None).await.unwrap(), 0);
        assert_eq!(
            a.send_session_datagram(b"last", addr, None).await.unwrap(),
            4
        );

        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let first = socket.recv_datagram(1).await.unwrap();
            assert_eq!(first.payload.as_ref(), b"B");
            assert_eq!(first.remote_addr, b.local_addr().unwrap());
            assert_eq!(first.meta.dst_ip, Some(addr.ip()));
            let io = socket.session_io().unwrap().unwrap();
            assert_eq!(io.recv.lock().await.pending.len(), 2);

            let mut buf = [0; 4];
            assert_eq!(
                socket.recv_from(&mut buf).await.unwrap(),
                (0, a.local_addr().unwrap())
            );
            socket.prepare_session().unwrap();
            let last = socket.recv_datagram(4).await.unwrap();
            assert_eq!(last.payload.as_ref(), b"last");
            assert_eq!(last.remote_addr, a.local_addr().unwrap());
            assert_eq!(last.meta.dst_ip, first.meta.dst_ip);

            b.send_to(b"solo", addr).await.unwrap();
            let solo = socket.recv_datagram(4).await.unwrap();
            assert_eq!(solo.payload.as_ref(), b"solo");
            assert_eq!(solo.remote_addr, b.local_addr().unwrap());
            assert!(io.recv.lock().await.pending.is_empty());
        })
        .await
        .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn segmented_writes_preserve_datagrams_and_receive_metadata() {
        let socket = RuntimeUdpSocket::new(Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()));
        socket.prepare_session().unwrap();
        let peer = RuntimeUdpSocket::new(Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()));
        peer.prepare_session().unwrap();
        if peer.max_gso_segments() < 9 {
            return;
        }
        let addr = socket.local_addr().unwrap();
        let stride = 1200;
        let mut payload = Vec::new();
        for n in 0..8 {
            payload.extend(std::iter::repeat_n(n, stride));
        }
        payload.extend_from_slice(b"short tail");
        let len = peer
            .send_session_datagram(&payload, addr, Some(stride))
            .await
            .unwrap();
        assert_eq!(len, payload.len());
        peer.send_session_datagram(&[], addr, None).await.unwrap();
        for expected in payload.chunks(stride).chain(std::iter::once(&[][..])) {
            let received = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                socket.recv_datagram(MAX_UDP_SESSION_DATAGRAM_SIZE),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(received.payload.as_ref(), expected);
            assert_eq!(received.remote_addr, peer.local_addr().unwrap());
            assert_eq!(received.meta.dst_ip, Some(addr.ip()));
        }
    }
}
