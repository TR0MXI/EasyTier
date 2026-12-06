use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU16, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use futures::{SinkExt as _, StreamExt as _};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    sync::{Mutex, Notify, Semaphore, mpsc},
};

use super::listeners::*;
use super::runtime::*;
use super::*;
use crate::{
    connectivity::protocol::ServerProtocolAdmissionController,
    events::{CoreEvent, CoreEventSink},
    listener::{
        RunningListenerRegistry,
        plan::{ListenerPlanFailure, TransportListenerPlan},
    },
    socket::{IpVersion, SocketContext, SocketListener as _, udp::VirtualUdpSocketFactory},
    tunnel::ring::RingTunnelRegistry,
};
use crate::{
    connectivity::protocol::{CoreServerProtocolUpgrader, ServerTunnelAcceptor},
    host::dns::{DnsQuery, DnsResolver},
    packet::ZCPacket,
    socket::{
        tcp::{VirtualTcpListener, VirtualTcpSocket},
        udp::{
            UdpBindOptions, UdpSessionKind, UdpSessionProtocol, UdpSessionSocket, VirtualUdpSocket,
            new_syn_packet,
        },
    },
};

struct MockDns;

#[async_trait]
impl DnsResolver for MockDns {
    async fn resolve(&self, _query: DnsQuery) -> anyhow::Result<Vec<std::net::IpAddr>> {
        Ok(vec!["127.0.0.1".parse().unwrap()])
    }
}

struct MockTcpSocket {
    stream: DuplexStream,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
}

impl AsyncRead for MockTcpSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for MockTcpSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl VirtualTcpSocket for MockTcpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.peer_addr)
    }
}

struct MockTcpListener {
    local_addr: SocketAddr,
    accepted_tx: mpsc::UnboundedSender<MockTcpSocket>,
    accepted_rx: Mutex<mpsc::UnboundedReceiver<MockTcpSocket>>,
}

impl MockTcpListener {
    fn new(local_addr: SocketAddr) -> Self {
        let (accepted_tx, accepted_rx) = mpsc::unbounded_channel();
        Self {
            local_addr,
            accepted_tx,
            accepted_rx: Mutex::new(accepted_rx),
        }
    }

    fn accept_from(&self, peer_addr: SocketAddr) {
        let (stream, _remote) = tokio::io::duplex(64);
        self.accepted_tx
            .send(MockTcpSocket {
                stream,
                local_addr: self.local_addr,
                peer_addr,
            })
            .unwrap();
    }
}

#[async_trait]
impl VirtualTcpListener for MockTcpListener {
    type Socket = MockTcpSocket;

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    async fn accept(&self) -> io::Result<(Self::Socket, SocketAddr)> {
        let socket = self
            .accepted_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "accept queue closed"))?;
        let peer_addr = socket.peer_addr;
        Ok((socket, peer_addr))
    }
}

struct MockUdpSocket {
    local_addr: SocketAddr,
    incoming: StdMutex<VecDeque<(Vec<u8>, SocketAddr)>>,
    incoming_notify: Notify,
}

impl MockUdpSocket {
    fn new(local_addr: SocketAddr) -> Self {
        Self {
            local_addr,
            incoming: StdMutex::new(VecDeque::new()),
            incoming_notify: Notify::new(),
        }
    }

    fn receive_from(&self, data: Vec<u8>, peer_addr: SocketAddr) {
        self.incoming.lock().unwrap().push_back((data, peer_addr));
        self.incoming_notify.notify_one();
    }
}

#[async_trait]
impl VirtualUdpSocket for MockUdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn prepare_session(&self) -> io::Result<()> {
        Ok(())
    }

    async fn send_to(&self, data: &[u8], _addr: SocketAddr) -> io::Result<usize> {
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            if let Some((data, peer_addr)) = self.incoming.lock().unwrap().pop_front() {
                let len = data.len().min(buf.len());
                buf[..len].copy_from_slice(&data[..len]);
                return Ok((len, peer_addr));
            }
            self.incoming_notify.notified().await;
        }
    }
}

struct MockHost {
    next_tcp_port: AtomicU16,
    next_udp_port: AtomicU16,
    tcp_bind_options: StdMutex<Vec<TcpListenOptions>>,
    udp_bind_options: StdMutex<Vec<UdpBindOptions>>,
    tcp_listeners: StdMutex<Vec<Arc<MockTcpListener>>>,
    udp_sockets: StdMutex<Vec<Arc<MockUdpSocket>>>,
}

impl MockHost {
    fn new() -> Self {
        Self {
            next_tcp_port: AtomicU16::new(21000),
            next_udp_port: AtomicU16::new(22000),
            tcp_bind_options: StdMutex::new(Vec::new()),
            udp_bind_options: StdMutex::new(Vec::new()),
            tcp_listeners: StdMutex::new(Vec::new()),
            udp_sockets: StdMutex::new(Vec::new()),
        }
    }

    fn tcp_listener(&self, index: usize) -> Arc<MockTcpListener> {
        self.tcp_listeners.lock().unwrap()[index].clone()
    }

    fn udp_socket(&self, index: usize) -> Arc<MockUdpSocket> {
        self.udp_sockets.lock().unwrap()[index].clone()
    }

    fn tcp_bind_options(&self, index: usize) -> TcpListenOptions {
        self.tcp_bind_options.lock().unwrap()[index].clone()
    }

    fn udp_bind_options(&self, index: usize) -> UdpBindOptions {
        self.udp_bind_options.lock().unwrap()[index].clone()
    }
}

fn assigned_addr(requested: Option<SocketAddr>, next_port: &AtomicU16) -> SocketAddr {
    let mut addr = requested.unwrap_or_else(|| "127.0.0.1:0".parse().unwrap());
    if addr.port() == 0 {
        addr.set_port(next_port.fetch_add(1, Ordering::Relaxed));
    }
    addr
}

#[async_trait]
impl VirtualTcpListenerFactory for MockHost {
    type Listener = MockTcpListener;

    async fn bind_tcp(&self, options: TcpListenOptions) -> anyhow::Result<Arc<Self::Listener>> {
        let local_addr = assigned_addr(options.bind.local_addr, &self.next_tcp_port);
        self.tcp_bind_options.lock().unwrap().push(options);
        let listener = Arc::new(MockTcpListener::new(local_addr));
        self.tcp_listeners.lock().unwrap().push(listener.clone());
        Ok(listener)
    }
}

#[async_trait]
impl VirtualUdpSocketFactory for MockHost {
    type Socket = MockUdpSocket;

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        let local_addr = assigned_addr(options.local_addr, &self.next_udp_port);
        self.udp_bind_options.lock().unwrap().push(options);
        let socket = Arc::new(MockUdpSocket::new(local_addr));
        self.udp_sockets.lock().unwrap().push(socket.clone());
        Ok(socket)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum AcceptedEvent {
    Tcp { port: u16 },
    Udp { port: u16, kind: UdpSessionKind },
}

struct ActiveHandlerGuard(Arc<AtomicUsize>);

impl ActiveHandlerGuard {
    fn new(active: Arc<AtomicUsize>) -> Self {
        active.fetch_add(1, Ordering::Relaxed);
        Self(active)
    }
}

impl Drop for ActiveHandlerGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct RecordingHandler {
    events: mpsc::UnboundedSender<AcceptedEvent>,
    blocked: Arc<Notify>,
    active: Arc<AtomicUsize>,
}

#[derive(Default)]
struct RecordingListenerEvents {
    events: StdMutex<Vec<CoreEvent>>,
}

impl CoreEventSink for RecordingListenerEvents {
    fn emit(&self, event: CoreEvent) {
        self.events.lock().unwrap().push(event);
    }
}

struct QueueTunnelAcceptor {
    tunnels: VecDeque<Box<dyn crate::tunnel::Tunnel>>,
}

#[async_trait]
impl ServerTunnelAcceptor for QueueTunnelAcceptor {
    async fn accept(&mut self) -> anyhow::Result<Box<dyn crate::tunnel::Tunnel>> {
        self.tunnels
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("server tunnel acceptor finished"))
    }
}

struct RecordingServerProtocolUpgrader {
    tcp_calls: AtomicUsize,
    udp_calls: AtomicUsize,
    byte_stream_calls: AtomicUsize,
}

impl RecordingServerProtocolUpgrader {
    fn new() -> Self {
        Self {
            tcp_calls: AtomicUsize::new(0),
            udp_calls: AtomicUsize::new(0),
            byte_stream_calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl ServerProtocolUpgrader<MockTcpSocket> for RecordingServerProtocolUpgrader {
    fn supports_scheme(&self, scheme: &str) -> bool {
        matches!(scheme, "tcp" | "udp")
    }

    async fn upgrade_tcp(
        &self,
        socket: MockTcpSocket,
        _local_url: Url,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        self.tcp_calls.fetch_add(1, Ordering::Relaxed);
        let first = raw::tests::upgrade_accepted_tcp(socket)?;
        let (stream, _remote) = tokio::io::duplex(64);
        let second = raw::tests::upgrade_accepted_tcp(MockTcpSocket {
            stream,
            local_addr: "127.0.0.1:21001".parse().unwrap(),
            peer_addr: "127.0.0.1:31001".parse().unwrap(),
        })?;
        Ok(ServerProtocolUpgrade::Acceptor(Box::new(
            QueueTunnelAcceptor {
                tunnels: VecDeque::from([first, second]),
            },
        )))
    }

    async fn upgrade_udp(
        &self,
        session: UdpSession,
        _local_url: Url,
        _admission: Option<crate::connectivity::protocol::ServerProtocolAdmission>,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        self.udp_calls.fetch_add(1, Ordering::Relaxed);
        Ok(ServerProtocolUpgrade::Tunnel(
            raw::tests::upgrade_accepted_udp(session)?,
        ))
    }

    async fn upgrade_byte_stream(
        &self,
        socket: MockTcpSocket,
        local_url: Url,
        remote_url: Option<Url>,
    ) -> anyhow::Result<ServerProtocolUpgrade> {
        self.byte_stream_calls.fetch_add(1, Ordering::Relaxed);
        Ok(ServerProtocolUpgrade::Tunnel(
            raw::upgrade_accepted_byte_stream(socket, local_url, remote_url)?,
        ))
    }
}

struct RecordingTunnelHandler {
    calls: AtomicUsize,
}

struct BlockingTunnelHandler {
    entered: Notify,
    release: Notify,
}

#[async_trait]
impl AcceptedTunnelHandler for RecordingTunnelHandler {
    async fn handle_tunnel(&self, _tunnel: Box<dyn crate::tunnel::Tunnel>) -> anyhow::Result<()> {
        let call = self.calls.fetch_add(1, Ordering::Relaxed);
        if call == 0 {
            anyhow::bail!("first admission rejected");
        }
        Ok(())
    }
}

#[async_trait]
impl AcceptedTunnelHandler for BlockingTunnelHandler {
    async fn handle_tunnel(&self, _tunnel: Box<dyn crate::tunnel::Tunnel>) -> anyhow::Result<()> {
        self.entered.notify_one();
        self.release.notified().await;
        Ok(())
    }
}

#[async_trait]
impl AcceptedSocketHandler<AcceptedTransport<MockTcpSocket>> for RecordingHandler {
    async fn handle_accepted_socket(
        &self,
        accepted: AcceptedTransport<MockTcpSocket>,
    ) -> anyhow::Result<()> {
        let _active = ActiveHandlerGuard::new(self.active.clone());
        match accepted {
            AcceptedTransport::Tunnel { tunnel, .. } => {
                drop(tunnel);
            }
            AcceptedTransport::Tcp {
                socket, local_url, ..
            } => {
                self.events.send(AcceptedEvent::Tcp {
                    port: local_url.port().unwrap(),
                })?;
                self.blocked.notified().await;
                drop(socket);
            }
            AcceptedTransport::Udp {
                session, local_url, ..
            } => {
                self.events.send(AcceptedEvent::Udp {
                    port: local_url.port().unwrap(),
                    kind: session.kind(),
                })?;
                self.blocked.notified().await;
                drop(session);
            }
            AcceptedTransport::ByteStream {
                socket, local_url, ..
            } => {
                self.events.send(AcceptedEvent::Tcp {
                    port: local_url.port().unwrap_or_default(),
                })?;
                self.blocked.notified().await;
                drop(socket);
            }
        }
        Ok(())
    }
}

fn wireguard_packet() -> Vec<u8> {
    let mut packet = vec![0; 32];
    packet[..4].copy_from_slice(&4u32.to_le_bytes());
    packet
}

fn quic_initial_packet(dcid: u8) -> Vec<u8> {
    let mut packet = vec![0; 1200];
    packet[0] = 0xc0;
    packet[4] = 1;
    packet[5] = 1;
    packet[6] = dcid;
    packet[7] = 0;
    packet[8] = 0;
    packet[9] = 1;
    packet
}

#[tokio::test]
async fn ring_listener_delivers_packet_native_tunnel() -> anyhow::Result<()> {
    let local_id = uuid::Uuid::new_v4();
    let registry = Arc::new(RingTunnelRegistry::default());
    let mut listener = RingTransportListener::<MockTcpSocket>::new(
        format!("ring://{local_id}").parse()?,
        registry.clone(),
    );
    listener.listen().await?;
    let client = registry.connect(local_id)?.into_tunnel();
    let AcceptedTransport::Tunnel { tunnel: server, .. } = listener.accept().await? else {
        anyhow::bail!("Ring listener did not produce a Tunnel");
    };
    let (_client_stream, mut client_sink) = client.split();
    let (mut server_stream, _server_sink) = server.split();

    client_sink
        .send(ZCPacket::new_with_payload(b"packet-native-listener"))
        .await?;
    let packet = server_stream.next().await.transpose()?.unwrap();
    assert_eq!(packet.payload(), b"packet-native-listener");
    Ok(())
}

#[tokio::test]
async fn ring_listener_rejects_non_ring_url() {
    let registry = Arc::new(RingTunnelRegistry::default());
    let mut listener = RingTransportListener::<MockTcpSocket>::new(
        format!("tcp://{}", uuid::Uuid::new_v4()).parse().unwrap(),
        registry,
    );

    assert!(listener.listen().await.is_err());
}

#[tokio::test]
async fn unresolved_listener_urls_use_core_dns_and_protocol_default_ports() -> anyhow::Result<()> {
    let host = Arc::new(MockHost::new());
    let mut tcp = TcpTransportListener::new(
        "tcp://listener.example".parse()?,
        super::super::plan::unresolved_tcp_listener_options(
            SocketContext::default().with_socket_mark(Some(7)),
        ),
        None,
        host.clone(),
        Arc::new(MockDns),
    );
    tcp.listen().await?;
    assert_eq!(host.tcp_listener(0).local_addr()?.port(), 11010);
    assert_eq!(
        host.tcp_bind_options(0).bind.context.ip_version,
        IpVersion::V4
    );
    assert!(!host.tcp_bind_options(0).bind.only_v6);

    let mut udp = UdpTransportListener::<MockHost, MockTcpSocket>::new(
        "wg://listener.example".parse()?,
        super::super::plan::unresolved_udp_session_listen_request(
            &"wg://listener.example".parse()?,
            SocketContext::default().with_socket_mark(Some(7)),
        ),
        UdpSessionAcceptKind::Classified(UdpSessionProtocol::WireGuard),
        host.clone(),
        Arc::new(MockDns),
    );
    udp.listen().await?;
    assert_eq!(host.udp_socket(0).local_addr()?.port(), 11011);
    assert_eq!(host.udp_bind_options(0).context.ip_version, IpVersion::V4);
    assert!(!host.udp_bind_options(0).only_v6);

    let mut tcp_v6 = TcpTransportListener::new(
        "tcp://[::1]:0".parse()?,
        super::super::plan::unresolved_tcp_listener_options(SocketContext::default()),
        None,
        host.clone(),
        Arc::new(MockDns),
    );
    tcp_v6.listen().await?;
    assert_eq!(
        host.tcp_bind_options(1).bind.context.ip_version,
        IpVersion::V6
    );
    assert!(host.tcp_bind_options(1).bind.only_v6);

    let udp_v6_url: Url = "udp://[::1]:0".parse()?;
    let mut udp_v6 = UdpTransportListener::<MockHost, MockTcpSocket>::new(
        udp_v6_url.clone(),
        super::super::plan::unresolved_udp_session_listen_request(
            &udp_v6_url,
            SocketContext::default(),
        ),
        UdpSessionAcceptKind::EasyTierMux,
        host.clone(),
        Arc::new(MockDns),
    );
    udp_v6.listen().await?;
    assert_eq!(host.udp_bind_options(1).context.ip_version, IpVersion::V6);
    assert!(host.udp_bind_options(1).only_v6);
    Ok(())
}

#[tokio::test]
async fn tcp_listener_applies_protocol_upgrade_limit() -> anyhow::Result<()> {
    let host = Arc::new(MockHost::new());
    let mut listener = TcpTransportListener::new(
        "tcp://127.0.0.1:0".parse()?,
        super::super::plan::unresolved_tcp_listener_options(SocketContext::default()),
        Some(std::num::NonZeroUsize::MIN),
        host.clone(),
        Arc::new(MockDns),
    );
    listener.listen().await?;
    let socket = host.tcp_listener(0);
    socket.accept_from("127.0.0.1:31000".parse()?);
    socket.accept_from("127.0.0.1:31001".parse()?);

    let first = listener.accept().await?;
    assert!(
        crate::foundation::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
    drop(first);
    crate::foundation::time::timeout(Duration::from_secs(1), listener.accept()).await??;
    Ok(())
}

#[tokio::test]
async fn tcp_upgrade_permit_is_released_before_peer_admission() -> anyhow::Result<()> {
    let tunnel_handler = Arc::new(BlockingTunnelHandler {
        entered: Notify::new(),
        release: Notify::new(),
    });
    let protocol = Arc::new(CoreServerProtocolUpgrader::new(Default::default()));
    let handler = ProtocolAcceptedTransportHandler::new(&tunnel_handler, protocol);
    let upgrade_slots = Arc::new(Semaphore::new(1));
    let permit = upgrade_slots.clone().acquire_owned().await?;
    let (stream, _remote) = tokio::io::duplex(64);

    let task = tokio::spawn(async move {
        handler
            .handle_accepted_socket(AcceptedTransport::Tcp {
                socket: MockTcpSocket {
                    stream,
                    local_addr: "127.0.0.1:21000".parse().unwrap(),
                    peer_addr: "127.0.0.1:31000".parse().unwrap(),
                },
                local_url: "tcp://127.0.0.1:21000".parse().unwrap(),
                upgrade_permit: Some(permit),
            })
            .await
    });

    tunnel_handler.entered.notified().await;
    let next_permit =
        crate::foundation::time::timeout(Duration::from_secs(1), upgrade_slots.acquire_owned())
            .await??;
    drop(next_permit);
    tunnel_handler.release.notify_one();
    task.await??;
    Ok(())
}

#[tokio::test]
async fn quic_admission_happens_before_transport_is_returned() -> anyhow::Result<()> {
    let host = Arc::new(MockHost::new());
    let mut listener = UdpTransportListener::<MockHost, MockTcpSocket>::new(
        "quic://127.0.0.1:0".parse()?,
        UdpSessionListenRequest::new(UdpBindOptions::port_bound_listener("127.0.0.1:0".parse()?)),
        UdpSessionAcceptKind::Classified(UdpSessionProtocol::Quic),
        host.clone(),
        Arc::new(MockDns),
    );
    listener.protocol_admission = Some(ServerProtocolAdmissionController::new(1, 1));
    listener.listen().await?;
    let socket = host.udp_socket(0);

    socket.receive_from(quic_initial_packet(1), "127.0.0.1:32001".parse()?);
    let first =
        crate::foundation::time::timeout(Duration::from_secs(1), listener.accept()).await??;
    assert!(matches!(
        &first,
        AcceptedTransport::Udp {
            admission: Some(_),
            ..
        }
    ));

    socket.receive_from(quic_initial_packet(2), "127.0.0.1:32002".parse()?);
    assert!(
        crate::foundation::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );

    drop(first);
    socket.receive_from(quic_initial_packet(3), "127.0.0.1:32003".parse()?);
    let third =
        crate::foundation::time::timeout(Duration::from_secs(1), listener.accept()).await??;
    assert!(matches!(
        third,
        AcceptedTransport::Udp {
            admission: Some(_),
            ..
        }
    ));
    Ok(())
}

#[tokio::test]
async fn protocol_handler_consumes_multi_tunnel_acceptors_and_udp_upgrades() -> anyhow::Result<()> {
    let tunnel_handler = Arc::new(RecordingTunnelHandler {
        calls: AtomicUsize::new(0),
    });
    let protocol = Arc::new(RecordingServerProtocolUpgrader::new());
    let handler = ProtocolAcceptedTransportHandler::new(&tunnel_handler, protocol.clone());

    let (stream, _remote) = tokio::io::duplex(64);
    let tcp_result = handler
        .handle_accepted_socket(AcceptedTransport::Tcp {
            socket: MockTcpSocket {
                stream,
                local_addr: "127.0.0.1:21000".parse().unwrap(),
                peer_addr: "127.0.0.1:31000".parse().unwrap(),
            },
            local_url: "tcp://127.0.0.1:21000".parse().unwrap(),
            upgrade_permit: None,
        })
        .await
        .unwrap_err();
    assert_eq!(tcp_result.to_string(), "server tunnel acceptor finished");
    assert_eq!(protocol.tcp_calls.load(Ordering::Relaxed), 1);
    assert_eq!(tunnel_handler.calls.load(Ordering::Relaxed), 2);

    let udp_socket = Arc::new(MockUdpSocket::new("127.0.0.1:22000".parse().unwrap()));
    let udp_session = UdpSession::identity_standalone(
        udp_socket,
        "127.0.0.1:32000".parse().unwrap(),
        UdpSessionKind::EasyTierMux,
    )?;
    handler
        .handle_accepted_socket(AcceptedTransport::Udp {
            session: udp_session,
            local_url: "udp://127.0.0.1:22000".parse().unwrap(),
            admission: None,
        })
        .await?;
    assert_eq!(protocol.udp_calls.load(Ordering::Relaxed), 1);
    assert_eq!(tunnel_handler.calls.load(Ordering::Relaxed), 3);

    let (stream, _remote) = tokio::io::duplex(64);
    handler
        .handle_accepted_socket(AcceptedTransport::ByteStream {
            socket: MockTcpSocket {
                stream,
                local_addr: "127.0.0.1:21002".parse()?,
                peer_addr: "127.0.0.1:31002".parse()?,
            },
            local_url: "external://local".parse()?,
            remote_url: Some("external://remote".parse()?),
        })
        .await?;
    assert_eq!(protocol.byte_stream_calls.load(Ordering::Relaxed), 1);
    assert_eq!(tunnel_handler.calls.load(Ordering::Relaxed), 4);

    Ok::<(), anyhow::Error>(())
}

#[tokio::test]
async fn core_builtin_server_upgrades_raw_udp_and_byte_streams() -> anyhow::Result<()> {
    let tunnel_handler = Arc::new(RecordingTunnelHandler {
        calls: AtomicUsize::new(0),
    });
    let protocol = Arc::new(CoreServerProtocolUpgrader::new(Default::default()));
    let handler = ProtocolAcceptedTransportHandler::new(&tunnel_handler, protocol);

    let udp_socket = Arc::new(MockUdpSocket::new("127.0.0.1:22000".parse()?));
    let udp_session = UdpSession::identity_standalone(
        udp_socket,
        "127.0.0.1:32000".parse()?,
        UdpSessionKind::EasyTierMux,
    )?;
    let admission_error = handler
        .handle_accepted_socket(AcceptedTransport::Udp {
            session: udp_session,
            local_url: "udp://127.0.0.1:22000".parse()?,
            admission: None,
        })
        .await
        .unwrap_err();
    assert_eq!(admission_error.to_string(), "first admission rejected");

    let (stream, _remote) = tokio::io::duplex(64);
    handler
        .handle_accepted_socket(AcceptedTransport::ByteStream {
            socket: MockTcpSocket {
                stream,
                local_addr: "127.0.0.1:21000".parse()?,
                peer_addr: "127.0.0.1:31000".parse()?,
            },
            local_url: "unix:///tmp/easytier.sock".parse()?,
            remote_url: Some("unix://anonymous/remote".parse()?),
        })
        .await?;
    assert_eq!(tunnel_handler.calls.load(Ordering::Relaxed), 2);
    Ok(())
}

#[tokio::test]
async fn service_preserves_transport_boundary_and_stops_blocked_handlers() {
    let host = Arc::new(MockHost::new());
    let (event_tx, mut event_rx) = mpsc::unbounded_channel();
    let active = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(RecordingHandler {
        events: event_tx,
        blocked: Arc::new(Notify::new()),
        active: active.clone(),
    });
    let service = CoreListenerRuntime::new_with_events(
        host.clone(),
        Arc::new(MockDns),
        Arc::new(RingTunnelRegistry::default()),
        TransportListenerPlan {
            transports: vec![
                TransportListenerConfig::Tcp {
                    url: "tcp://127.0.0.1:0".parse().unwrap(),
                    options: TcpListenOptions::manual_connect("127.0.0.1:0".parse().unwrap()),
                    max_pending_upgrades: None,
                    must_succeed: true,
                },
                TransportListenerConfig::Udp {
                    url: "udp://127.0.0.1:0".parse().unwrap(),
                    request: UdpSessionListenRequest::new(UdpBindOptions::port_bound_listener(
                        "127.0.0.1:0".parse().unwrap(),
                    )),
                    accept_kind: UdpSessionAcceptKind::EasyTierMux,
                    must_succeed: true,
                },
                TransportListenerConfig::Udp {
                    url: "wg://127.0.0.1:0".parse().unwrap(),
                    request: UdpSessionListenRequest::new(UdpBindOptions::port_bound_listener(
                        "127.0.0.1:0".parse().unwrap(),
                    )),
                    accept_kind: UdpSessionAcceptKind::Classified(UdpSessionProtocol::WireGuard),
                    must_succeed: true,
                },
            ],
            external_factories: Vec::new(),
            failures: Vec::new(),
        },
        handler,
        Arc::new(RecordingListenerEvents::default()),
        Arc::new(RunningListenerRegistry::default()),
    );

    service.start().await.unwrap();
    host.tcp_listener(0)
        .accept_from("127.0.0.1:31000".parse().unwrap());
    host.udp_socket(0).receive_from(
        new_syn_packet(1, 2).into_bytes().to_vec(),
        "127.0.0.1:32000".parse().unwrap(),
    );
    host.udp_socket(1)
        .receive_from(wireguard_packet(), "127.0.0.1:32001".parse().unwrap());

    let mut events = Vec::new();
    for _ in 0..3 {
        events.push(
            crate::foundation::time::timeout(Duration::from_secs(1), event_rx.recv())
                .await
                .expect("accepted transport was not handled")
                .expect("accepted transport event channel closed"),
        );
    }
    assert!(events.contains(&AcceptedEvent::Tcp { port: 21000 }));
    assert!(events.contains(&AcceptedEvent::Udp {
        port: 22000,
        kind: UdpSessionKind::EasyTierMux,
    }));
    assert!(events.contains(&AcceptedEvent::Udp {
        port: 22001,
        kind: UdpSessionKind::WireGuard,
    }));
    assert_eq!(active.load(Ordering::Relaxed), 3);

    crate::foundation::time::timeout(Duration::from_secs(1), service.stop())
        .await
        .expect("transport listener service did not stop");
    assert_eq!(active.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn runtime_publishes_plan_failures_before_starting_listeners() {
    let events = Arc::new(RecordingListenerEvents::default());
    let service = CoreListenerRuntime::new_with_events(
        Arc::new(MockHost::new()),
        Arc::new(MockDns),
        Arc::new(RingTunnelRegistry::default()),
        TransportListenerPlan {
            transports: Vec::new(),
            external_factories: Vec::new(),
            failures: vec![ListenerPlanFailure {
                url: "unsupported://listener".parse().unwrap(),
                message: "unsupported listener".to_owned(),
            }],
        },
        Arc::new(|_: AcceptedTransport<MockTcpSocket>| async { Ok(()) }),
        events.clone(),
        Arc::new(RunningListenerRegistry::default()),
    );

    service.start().await.unwrap();
    assert!(matches!(
        events.events.lock().unwrap().as_slice(),
        [CoreEvent::ListenerPlanFailed { url, error }]
            if url.as_str() == "unsupported://listener"
                && error == "unsupported listener"
    ));
    service.stop().await;
}
