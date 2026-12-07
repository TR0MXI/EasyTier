mod fragmentation;
mod session_io;

use std::{
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{Arc, OnceLock},
};

use async_trait::async_trait;
use bytes::BytesMut;
#[cfg(any(feature = "wireguard", test))]
use easytier_core::socket::{
    NetNamespace,
    udp::{UdpSessionAcceptKind, UdpSessionListenRequest, UdpSessionSocketListener},
};
use easytier_core::socket::{
    SocketContext,
    udp::{
        UdpBindOptions, UdpSocketDatagram, UdpSocketPurpose, UdpSocketRecvMeta, UdpSocketSendMeta,
        VirtualUdpSocket, VirtualUdpSocketFactory,
    },
};
use parking_lot::Mutex;
use session_io::SessionIo;
use tokio::{io::Interest, net::UdpSocket};

#[cfg(any(feature = "wireguard", test))]
use crate::host_runtime::{NativeHostRuntime, native_host_runtime};
use crate::{
    common::netns::NetNS,
    tunnel::common::{BindDev, bind, configure_udp_buffers},
};

use super::udp_src;

#[cfg(any(feature = "wireguard", test))]
pub(crate) type RuntimeUdpSessionSocketListener = UdpSessionSocketListener<NativeHostRuntime>;

#[cfg(any(feature = "wireguard", test))]
pub(crate) fn new_runtime_udp_session_listener(
    url: url::Url,
    mut request: UdpSessionListenRequest,
    accept_kind: UdpSessionAcceptKind,
    net_ns: NetNS,
) -> RuntimeUdpSessionSocketListener {
    request.bind.context.netns = net_ns.name().map(NetNamespace::new);
    let runtime = native_host_runtime();
    UdpSessionSocketListener::new_with_request(url, request, accept_kind, runtime)
}

pub struct RuntimeUdpSocket {
    socket: Arc<UdpSocket>,
    context: SocketContext,
    session: OnceLock<Result<SessionIo, Arc<io::Error>>>,
    // Serializes option changes with a native probe's nonblocking send syscall.
    configure: Mutex<()>,
}

impl RuntimeUdpSocket {
    #[cfg(test)]
    fn new(socket: Arc<UdpSocket>) -> Self {
        Self::new_with_context(socket, SocketContext::default())
    }

    pub(crate) fn new_with_context(socket: Arc<UdpSocket>, context: SocketContext) -> Self {
        if let Err(err) = udp_src::enable_recv_pktinfo(&socket) {
            tracing::debug!(?err, "enable udp pktinfo failed");
        }
        Self {
            socket,
            context,
            session: OnceLock::new(),
            configure: Mutex::new(()),
        }
    }

    fn session_io(&self) -> io::Result<Option<&SessionIo>> {
        self.session
            .get()
            .map(|result| {
                result
                    .as_ref()
                    .map_err(|e| io::Error::new(e.kind(), e.clone()))
            })
            .transpose()
    }

    fn prepared_session(&self) -> io::Result<&SessionIo> {
        self.session_io()?
            .ok_or_else(|| io::Error::other("UDP session socket is unprepared"))
    }

    #[cfg(target_os = "windows")]
    pub(crate) fn socket(&self) -> Arc<UdpSocket> {
        self.socket.clone()
    }
}

impl VirtualUdpSocket for RuntimeUdpSocket {
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn socket_context(&self) -> SocketContext {
        self.context.clone()
    }

    fn prepare_session(&self) -> io::Result<()> {
        let _guard = self.configure.lock();
        self.session
            .get_or_init(|| SessionIo::new(&self.socket).map_err(Arc::new));
        self.session_io().map(|_| ())
    }

    fn max_gso_segments(&self) -> usize {
        self.session
            .get()
            .and_then(|io| io.as_ref().ok())
            .map_or(1, SessionIo::max_gso_segments)
    }

    async fn send_session_datagram(
        &self,
        data: &[u8],
        addr: SocketAddr,
        segment_size: Option<usize>,
    ) -> io::Result<usize> {
        self.prepared_session()?
            .send(&self.socket, data, addr, segment_size)
            .await
    }

    async fn send_session_burst(
        &self,
        addr: SocketAddr,
        burst: &mut easytier_core::socket::udp::UdpSessionSendBurst<'_>,
    ) -> io::Result<()> {
        let session = self.prepared_session()?;
        self.socket
            .async_io(Interest::WRITABLE, || {
                burst.try_send_with(|data| {
                    #[cfg(target_vendor = "apple")]
                    if data.is_empty() {
                        return self.socket.try_send_to(data, addr).map(|_| ());
                    }
                    session.try_send(&self.socket, addr, data, None)
                })
            })
            .await
    }

    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
        self.send_to_with_meta(data, addr, UdpSocketSendMeta::default())
            .await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        if self.session_io()?.is_none() {
            return self.socket.recv_from(buf).await;
        }
        let (len, addr, _) = self.recv_from_with_meta(buf).await?;
        Ok((len, addr))
    }

    async fn send_to_with_meta(
        &self,
        data: &[u8],
        addr: SocketAddr,
        meta: UdpSocketSendMeta,
    ) -> io::Result<usize> {
        let send = || udp_src::send_to(&self.socket, data, addr, meta);
        self.socket
            .async_io(Interest::WRITABLE, || {
                if self.session_io()?.is_some() {
                    return send();
                }
                let _guard = self.configure.lock();
                // Preparation may have failed while this send waited for the lock.
                self.session_io()?;
                send()
            })
            .await
    }

    async fn recv_from_with_meta(
        &self,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, UdpSocketRecvMeta)> {
        if let Some(session) = self.session_io()? {
            return session
                .recv(&self.socket, usize::MAX, |bytes, addr, meta| {
                    let len = bytes.len().min(buf.len());
                    buf[..len].copy_from_slice(&bytes[..len]);
                    (len, addr, meta)
                })
                .await;
        }
        let (len, addr, dst_ip) = udp_src::recv_from_with_dst_ip(&self.socket, buf).await?;
        Ok((len, addr, UdpSocketRecvMeta { dst_ip }))
    }

    async fn recv_datagram(&self, max_len: usize) -> io::Result<UdpSocketDatagram> {
        if let Some(session) = self.session_io()? {
            return session
                .recv(&self.socket, max_len, |bytes, remote_addr, meta| {
                    UdpSocketDatagram {
                        payload: BytesMut::from(bytes),
                        remote_addr,
                        meta,
                    }
                })
                .await;
        }
        let max_len = max_len.min(easytier_core::socket::udp::MAX_UDP_DATAGRAM_SIZE);
        #[cfg(unix)]
        let (payload, remote_addr, dst_ip) =
            udp_src::recv_datagram_with_dst_ip(&self.socket, max_len).await?;
        #[cfg(not(unix))]
        let (payload, remote_addr, dst_ip) = {
            let mut buf = BytesMut::zeroed(max_len + 1);
            loop {
                let (len, addr, dst_ip) =
                    udp_src::recv_from_with_dst_ip(&self.socket, &mut buf).await?;
                if len <= max_len {
                    buf.truncate(len);
                    break (buf, addr, dst_ip);
                }
            }
        };
        Ok(UdpSocketDatagram {
            payload,
            remote_addr,
            meta: UdpSocketRecvMeta { dst_ip },
        })
    }

    async fn recv_datagrams(
        &self,
        max_len: usize,
        max_batch: usize,
        out: &mut Vec<UdpSocketDatagram>,
    ) -> io::Result<usize> {
        if let Some(session) = self.session_io()? {
            return session
                .recv_batch(&self.socket, max_len, max_batch, out)
                .await;
        }
        if max_batch == 0 {
            return Ok(0);
        }
        let datagram = self.recv_datagram(max_len).await?;
        out.push(datagram);
        Ok(1)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RuntimeUdpSocketFactory;

impl RuntimeUdpSocketFactory {
    pub(crate) fn new() -> Self {
        Self
    }

    fn bind_device_for(&self, options: &UdpBindOptions) -> BindDev {
        if let Some(bind_device) = &options.bind_device {
            return BindDev::from(bind_device.as_str());
        }

        if matches!(
            options.purpose,
            UdpSocketPurpose::DirectConnect
                | UdpSocketPurpose::PortBoundListener
                | UdpSocketPurpose::PortForward
        ) {
            return BindDev::Auto;
        }

        BindDev::Disabled
    }
}

/// Creates a host-owned UDP socket, including any required protection, before
/// it can be used by DNS, a route probe, or a virtual socket adapter.
pub(crate) async fn create_udp_socket(options: &UdpBindOptions) -> anyhow::Result<UdpSocket> {
    let factory = RuntimeUdpSocketFactory::new();
    let bind_addr = options
        .local_addr
        .unwrap_or_else(|| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)));
    let socket = bind::<UdpSocket>()
        .addr(bind_addr)
        .dev(factory.bind_device_for(options))
        .net_ns(NetNS::from_socket_context(&options.context))
        .only_v6(options.only_v6)
        // Independent UDP receivers must not share a bound endpoint, including
        // kernel-assigned ports. Only an explicit request may enable reuse.
        .reuse_addr(options.reuse_addr)
        .reuse_port(options.reuse_port)
        .maybe_socket_mark(options.context.socket_mark)
        .need_protect(options.need_protect)
        .call()
        .await?;
    match options.purpose {
        UdpSocketPurpose::DirectConnect
        | UdpSocketPurpose::PortBoundListener
        | UdpSocketPurpose::ProxyNat
        | UdpSocketPurpose::Socks5
        | UdpSocketPurpose::PortForward => {
            configure_udp_buffers(&socket2::SockRef::from(&socket));
        }
        UdpSocketPurpose::HolePunchControl
        | UdpSocketPurpose::HolePunchCandidate
        | UdpSocketPurpose::StunProbe
        | UdpSocketPurpose::PortLease => {}
    }
    Ok(socket)
}

#[async_trait]
impl VirtualUdpSocketFactory for RuntimeUdpSocketFactory {
    type Socket = RuntimeUdpSocket;

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        let socket = create_udp_socket(&options).await?;
        Ok(Arc::new(RuntimeUdpSocket::new_with_context(
            Arc::new(socket),
            options.context,
        )))
    }
}

#[cfg(test)]
mod tests {
    use easytier_core::socket::udp::{MAX_UDP_DATAGRAM_SIZE, MAX_UDP_SESSION_DATAGRAM_SIZE};
    use easytier_core::{
        socket::SocketListener,
        socket::udp::{
            UdpSessionListenRequest, send_v4_hole_punch_control_packet,
            send_v6_hole_punch_control_packet,
        },
    };
    use std::net::IpAddr;

    use crate::host_runtime::native_host_runtime;

    use super::*;

    #[cfg(target_os = "freebsd")]
    #[tokio::test]
    async fn freebsd_session_burst_delivers_mixed_lengths_in_order() {
        use easytier_core::socket::udp::{UdpSessionLayer, UdpSessionSocket};

        let bind = || async {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            UdpSessionLayer::new(Arc::new(RuntimeUdpSocket::new(Arc::new(socket)))).unwrap()
        };
        let client = bind().await;
        let server = bind().await;
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let sender = client.connect(server.local_addr().unwrap()).await.unwrap();
            let receiver = server.accept().await.unwrap();
            let packets = [b"a".as_slice(), b"", b"longer", b"b", b"tail"];
            let sent = futures::future::join_all(packets.map(|p| sender.send(p))).await;
            let mut buf = [0; 16];
            for (packet, result) in packets.into_iter().zip(sent) {
                assert_eq!(result.unwrap(), packet.len());
                let n = receiver.recv(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], packet);
            }
        })
        .await
        .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn runtime_udp_bind_rejects_occupied_port() {
        for local_addr in ["0.0.0.0:0", "[::]:0"] {
            let local_addr = local_addr.parse().unwrap();
            for bind in [
                UdpBindOptions::port_bound_listener(local_addr),
                UdpBindOptions::proxy_nat().with_local_addr(Some(local_addr)),
                UdpBindOptions::port_forward(local_addr),
            ] {
                let bind = bind.with_only_v6(true);
                let listener = create_udp_socket(&bind).await.unwrap();
                let occupied = bind.with_local_addr(Some(listener.local_addr().unwrap()));

                for reuse_addr in [false, true] {
                    let error = create_udp_socket(&occupied.clone().with_reuse_addr(reuse_addr))
                        .await
                        .expect_err("another socket must not share a bound receive endpoint");
                    assert!(matches!(
                        error.downcast_ref::<easytier_core::tunnel::TunnelError>(),
                        Some(easytier_core::tunnel::TunnelError::IOError(error))
                            if error.kind() == std::io::ErrorKind::AddrInUse
                    ));
                }

                drop(listener);
                create_udp_socket(&occupied).await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn runtime_udp_listeners_keep_ephemeral_ports_and_packets_separate() {
        for (bind_addr, loopback) in [
            ("0.0.0.0:0", "127.0.0.1".parse::<IpAddr>().unwrap()),
            ("[::]:0", "::1".parse::<IpAddr>().unwrap()),
        ] {
            let bind_addr = bind_addr.parse().unwrap();
            let binds = [
                UdpBindOptions::port_bound_listener(bind_addr),
                UdpBindOptions::proxy_nat().with_local_addr(Some(bind_addr)),
                UdpBindOptions::port_forward(bind_addr),
            ];
            let mut listeners = Vec::new();
            let mut ports = std::collections::HashSet::new();
            for index in 0..128 {
                let bind = binds[index % binds.len()].clone().with_only_v6(true);
                let listener = create_udp_socket(&bind).await.unwrap();
                assert!(ports.insert(listener.local_addr().unwrap().port()));
                listeners.push(listener);
            }

            let sender = UdpSocket::bind(SocketAddr::new(loopback, 0)).await.unwrap();
            for (index, listener) in listeners.iter().enumerate() {
                let destination = SocketAddr::new(loopback, listener.local_addr().unwrap().port());
                sender.send_to(&[index as u8], destination).await.unwrap();
            }
            for (index, listener) in listeners.iter().enumerate() {
                let mut packet = [0; 16];
                let (len, source) = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    listener.recv_from(&mut packet),
                )
                .await
                .expect("listener did not receive its packet")
                .unwrap();
                assert_eq!(&packet[..len], &[index as u8]);
                assert_eq!(source, sender.local_addr().unwrap());
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn runtime_udp_socket_reports_ipv4_destination_ip() {
        let socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap());
        let runtime_socket = RuntimeUdpSocket::new(socket.clone());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(
                b"pktinfo",
                SocketAddr::from(([127, 0, 0, 1], socket.local_addr().unwrap().port())),
            )
            .await
            .unwrap();

        let mut buf = [0; 32];
        let (len, _peer, meta) = runtime_socket.recv_from_with_meta(&mut buf).await.unwrap();

        assert_eq!(&buf[..len], b"pktinfo");
        assert_eq!(meta.dst_ip, Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn runtime_udp_socket_receives_owned_datagram_with_destination_ip() {
        let socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await.unwrap());
        let runtime_socket = RuntimeUdpSocket::new(socket.clone());
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(
                b"owned-pktinfo",
                SocketAddr::from(([127, 0, 0, 1], socket.local_addr().unwrap().port())),
            )
            .await
            .unwrap();

        let datagram = runtime_socket
            .recv_datagram(MAX_UDP_DATAGRAM_SIZE)
            .await
            .unwrap();

        assert_eq!(datagram.payload, b"owned-pktinfo".as_slice());
        assert_eq!(
            datagram.meta.dst_ip,
            Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
    }

    #[tokio::test]
    async fn session_keeps_endpoint_fragmentation_policy_and_datagram_boundaries() {
        use super::fragmentation::FragmentationPolicy;

        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let socket = Arc::new(UdpSocket::bind(addr).await.unwrap());
            let peer = UdpSocket::bind(addr).await.unwrap();
            let local = socket.local_addr().unwrap();
            let remote = peer.local_addr().unwrap();
            let runtime = RuntimeUdpSocket::new(socket.clone());
            let policy = FragmentationPolicy::capture(&socket).unwrap();

            // The raw probe and subsequent session datagrams must use the same port.
            runtime.send_to(b"probe", remote).await.unwrap();
            assert!(runtime.session.get().is_none());
            runtime.prepare_session().unwrap();
            runtime.prepare_session().unwrap();
            assert_eq!(FragmentationPolicy::capture(&socket).unwrap(), policy);
            runtime
                .send_session_datagram(b"session", remote, None)
                .await
                .unwrap();
            let mut buf = [0; 32];
            for expected in [b"probe".as_slice(), b"session"] {
                let (n, from) = peer.recv_from(&mut buf).await.unwrap();
                assert_eq!((&buf[..n], from), (expected, local));
            }

            let limit = MAX_UDP_SESSION_DATAGRAM_SIZE;
            for len in [0, limit, limit + 1, 3] {
                peer.send_to(&vec![42; len], local).await.unwrap();
            }
            for len in [0, limit, 3] {
                let packet = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    runtime.recv_datagram(limit),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(packet.payload.as_ref(), vec![42; len]);
                assert_eq!(packet.remote_addr, remote);
                assert_eq!(packet.meta.dst_ip, Some(local.ip()));
            }

            assert!(
                runtime
                    .send_session_datagram(&vec![0; 65536], remote, None)
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn prepared_native_send_skips_configuration_lock() {
        let peer = std::net::UdpSocket::bind("[::1]:0").unwrap();
        peer.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let dst = peer.local_addr().unwrap();
        let socket = Arc::new(RuntimeUdpSocket::new(Arc::new(
            UdpSocket::bind("[::1]:0").await.unwrap(),
        )));
        socket.prepare_session().unwrap();

        let (locked, acquired) = tokio::sync::oneshot::channel();
        let holder = socket.clone();
        let task = tokio::task::spawn_blocking(move || {
            let _guard = holder.configure.lock();
            locked.send(()).unwrap();
            let mut buf = [0; 8];
            let (len, from) = peer
                .recv_from(&mut buf)
                .expect("prepared native send must complete while the configuration lock is held");
            assert_eq!(
                (&buf[..len], from),
                (b"identity".as_slice(), holder.local_addr().unwrap())
            );
        });
        acquired.await.unwrap();
        assert_eq!(socket.send_to(b"identity", dst).await.unwrap(), 8);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn failed_session_preparation_rejects_native_send() {
        let peer = UdpSocket::bind("[::1]:0").await.unwrap();
        let socket = RuntimeUdpSocket::new(Arc::new(UdpSocket::bind("[::1]:0").await.unwrap()));
        let error = io::Error::new(io::ErrorKind::PermissionDenied, "failed to configure UDP");
        assert!(socket.session.set(Err(Arc::new(error))).is_ok());

        let err = socket
            .send_to(b"probe", peer.local_addr().unwrap())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn dual_stack_session_reports_ipv4_destination() {
        let raw = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).unwrap();
        raw.set_only_v6(false).unwrap();
        raw.set_nonblocking(true).unwrap();
        raw.bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
        let socket = RuntimeUdpSocket::new(Arc::new(UdpSocket::from_std(raw.into()).unwrap()));
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination =
            SocketAddr::from((Ipv4Addr::LOCALHOST, socket.local_addr().unwrap().port()));
        let check_destination = async || {
            peer.send_to(b"dual", destination).await.unwrap();
            let received =
                tokio::time::timeout(std::time::Duration::from_secs(2), socket.recv_datagram(4))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(received.payload.as_ref(), b"dual");
            assert_eq!(
                received.remote_addr.ip().to_canonical(),
                peer.local_addr().unwrap().ip()
            );
            assert_eq!(
                received.meta.dst_ip.map(|ip| ip.to_canonical()),
                Some(destination.ip())
            );
        };
        check_destination().await;
        socket.prepare_session().unwrap();
        check_destination().await;
    }

    #[cfg(all(unix, not(target_env = "ohos")))]
    #[tokio::test]
    async fn active_session_shares_port_with_interface_selected_ipv6_probe() {
        use std::net::Ipv6Addr;
        let peer = UdpSocket::bind("[::1]:0").await.unwrap();
        let dst = peer.local_addr().unwrap();
        let socket = RuntimeUdpSocket::new(Arc::new(UdpSocket::bind("[::]:0").await.unwrap()));
        socket.prepare_session().unwrap();
        // Resolve the live loopback interface rather than assuming its index.
        let ifindex = nix::ifaddrs::getifaddrs()
            .unwrap()
            .find_map(|ifa| {
                let address = ifa.address?.as_sockaddr_in6()?.ip();
                (address == Ipv6Addr::LOCALHOST)
                    .then(|| nix::net::if_::if_nametoindex(ifa.interface_name.as_str()).unwrap())
            })
            .unwrap();
        let meta = UdpSocketSendMeta {
            src_ip: Some(Ipv6Addr::LOCALHOST.into()),
            src_ifindex: Some(ifindex),
        };
        let (probe, data) = tokio::join!(
            socket.send_to_with_meta(b"P", dst, meta),
            socket.send_session_datagram(b"D", dst, None)
        );
        assert_eq!((probe.unwrap(), data.unwrap()), (1, 1));
        let mut received = Vec::new();
        for _ in 0..2 {
            let mut buf = [0; 1];
            let (len, from) =
                tokio::time::timeout(std::time::Duration::from_secs(2), peer.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(len, 1);
            assert_eq!(from.port(), socket.local_addr().unwrap().port());
            assert_eq!(from.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
            received.push(buf[0]);
        }
        received.sort_unstable();
        assert_eq!(&received, b"DP");
    }

    #[tokio::test]
    async fn runtime_v4_hole_punch_control_packet_is_forwarded() {
        let local_addr = SocketAddr::from(([0, 0, 0, 0], 0));
        let mut listener = new_runtime_udp_session_listener(
            "udp://0.0.0.0:0".parse().unwrap(),
            UdpSessionListenRequest::new(UdpBindOptions::port_bound_listener(local_addr)),
            UdpSessionAcceptKind::EasyTierMux,
            NetNS::new(None),
        );
        listener.listen().await.unwrap();

        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let runtime = native_host_runtime();
        send_v4_hole_punch_control_packet(
            runtime.as_ref(),
            SocketContext::default(),
            listener.local_url().port().unwrap(),
            match receiver.local_addr().unwrap() {
                SocketAddr::V4(addr) => addr,
                SocketAddr::V6(_) => unreachable!(),
            },
        )
        .await
        .unwrap();

        let mut buf = [0; 128];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            receiver.recv_from(&mut buf),
        )
        .await
        .expect("timeout waiting for v4 hole-punch packet")
        .unwrap();
    }

    #[tokio::test]
    async fn runtime_v6_hole_punch_control_packet_is_forwarded() {
        let local_addr = "[::]:0".parse().unwrap();
        let mut listener = new_runtime_udp_session_listener(
            "udp://[::]:0".parse().unwrap(),
            UdpSessionListenRequest::new(UdpBindOptions::port_bound_listener(local_addr)),
            UdpSessionAcceptKind::EasyTierMux,
            NetNS::new(None),
        );
        listener.listen().await.unwrap();

        let receiver = UdpSocket::bind("[::1]:0").await.unwrap();
        let runtime = native_host_runtime();
        send_v6_hole_punch_control_packet(
            runtime.as_ref(),
            SocketContext::default(),
            listener.local_url().port().unwrap(),
            match receiver.local_addr().unwrap() {
                SocketAddr::V6(addr) => addr,
                SocketAddr::V4(_) => unreachable!(),
            },
            None,
        )
        .await
        .unwrap();

        let mut buf = [0; 128];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            receiver.recv_from(&mut buf),
        )
        .await
        .expect("timeout waiting for v6 hole-punch packet")
        .unwrap();
    }

    #[test]
    fn factory_interprets_bind_device_by_purpose() {
        let listener_addr = SocketAddr::from(([0, 0, 0, 0], 11010));
        let factory = RuntimeUdpSocketFactory::new();

        assert!(matches!(
            factory.bind_device_for(&UdpBindOptions::port_bound_listener(listener_addr)),
            BindDev::Auto
        ));
        assert!(matches!(
            factory.bind_device_for(&UdpBindOptions::direct_connect()),
            BindDev::Auto
        ));
        assert!(matches!(
            factory.bind_device_for(&UdpBindOptions::port_forward(listener_addr)),
            BindDev::Auto
        ));
        assert!(matches!(
            factory.bind_device_for(&UdpBindOptions::port_lease(listener_addr)),
            BindDev::Disabled
        ));
        assert!(matches!(
            factory.bind_device_for(&UdpBindOptions::hole_punch_control()),
            BindDev::Disabled
        ));
    }

    #[test]
    fn factory_applies_listener_bind_device_option() {
        let listener_addr = SocketAddr::from(([0, 0, 0, 0], 11010));
        let factory = RuntimeUdpSocketFactory::new();
        let options = UdpBindOptions::port_bound_listener(listener_addr)
            .with_bind_device(Some("eth0".to_owned()));

        match factory.bind_device_for(&options) {
            BindDev::Custom(dev) => assert_eq!(dev, "eth0"),
            bind_device => panic!("unexpected bind device: {bind_device:?}"),
        }
        assert!(matches!(
            factory.bind_device_for(&UdpBindOptions::hole_punch_control()),
            BindDev::Disabled
        ));
    }
}
