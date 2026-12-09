use std::{
    collections::VecDeque,
    io,
    sync::{
        Mutex as StdMutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;

use prost::Message as _;

use super::{symmetric::send_symmetric_hole_punch_packet, *};
use crate::{
    connectivity::hole_punch::udp::{
        UdpPunchAcceptor, UdpPunchListener, UdpPunchSocket, UdpResolvedPublicAddr,
    },
    packet::{HOLE_PUNCH_PACKET_BODY_LEN, new_hole_punch_packet},
    proto::common::StunInfo,
    socket::{
        ListenerConnectionCounter,
        udp::{UdpBindOptions, UdpSession, UdpSessionKind, VirtualUdpSocket},
    },
};
use crossbeam_utils::atomic::AtomicCell;
use std::net::Ipv4Addr;

#[cfg(not(target_family = "wasm"))]
mod loopback;

struct MockSocket {
    local_addr: SocketAddr,
    sent: tokio::sync::Mutex<Vec<(Vec<u8>, SocketAddr)>>,
    fail_next_send: AtomicUsize,
    incoming: StdMutex<VecDeque<(Vec<u8>, SocketAddr)>>,
    incoming_notify: tokio::sync::Notify,
}

impl MockSocket {
    fn new(port: u16) -> Arc<Self> {
        Arc::new(Self {
            local_addr: SocketAddr::from(([127, 0, 0, 1], port)),
            sent: tokio::sync::Mutex::new(Vec::new()),
            fail_next_send: AtomicUsize::new(0),
            incoming: StdMutex::new(VecDeque::new()),
            incoming_notify: tokio::sync::Notify::new(),
        })
    }

    fn with_fail_next_send(port: u16, fail_count: usize) -> Arc<Self> {
        let socket = Self::new(port);
        socket.fail_next_send.store(fail_count, Ordering::Relaxed);
        socket
    }
}

impl VirtualUdpSocket for MockSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn prepare_session(&self) -> io::Result<()> {
        Ok(())
    }

    async fn send_to(&self, data: &[u8], _addr: SocketAddr) -> io::Result<usize> {
        if self.fail_next_send.load(Ordering::Relaxed) != 0 {
            self.fail_next_send.fetch_sub(1, Ordering::Relaxed);
            return Err(io::Error::other("mock send failure"));
        }
        self.sent.lock().await.push((data.to_vec(), _addr));
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            if let Some((data, addr)) = self.incoming.lock().unwrap().pop_front() {
                let len = data.len().min(buf.len());
                buf[..len].copy_from_slice(&data[..len]);
                return Ok((len, addr));
            }
            self.incoming_notify.notified().await;
        }
    }
}

#[derive(Debug, Default)]
struct MockCounter {
    count: AtomicCell<u32>,
}

impl ListenerConnectionCounter for MockCounter {
    fn get(&self) -> Option<u32> {
        Some(self.count.load())
    }
}

struct MockAcceptor {
    sockets: VecDeque<UdpPunchSocket>,
    _layer: Arc<crate::socket::udp::UdpSessionLayer<MockSocket>>,
}

#[async_trait]
impl UdpPunchAcceptor for MockAcceptor {
    async fn accept(&mut self) -> anyhow::Result<UdpPunchSocket> {
        let Some(socket) = self.sockets.pop_front() else {
            return std::future::pending().await;
        };
        Ok(socket)
    }
}

struct MockRuntime {
    listeners: StdMutex<VecDeque<UdpPunchListener<MockSocket>>>,
    create_calls: AtomicUsize,
}

impl MockRuntime {
    fn new(listeners: Vec<UdpPunchListener<MockSocket>>) -> Self {
        Self {
            listeners: StdMutex::new(listeners.into()),
            create_calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl UdpHolePunchRuntime for MockRuntime {
    type Socket = MockSocket;

    async fn bind_udp(&self, _options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        Ok(MockSocket::new(0))
    }

    async fn resolve_udp_public_addr(
        &self,
        socket: Arc<Self::Socket>,
    ) -> anyhow::Result<UdpResolvedPublicAddr> {
        Ok(UdpResolvedPublicAddr {
            mapped_addr: socket.local_addr()?,
            port_mapping_lease: None,
        })
    }

    async fn create_listener(&self) -> anyhow::Result<UdpPunchListener<Self::Socket>> {
        self.create_calls.fetch_add(1, Ordering::SeqCst);
        self.listeners
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("no listener"))
    }

    async fn connect_with_socket(
        &self,
        socket: Arc<Self::Socket>,
        remote: SocketAddr,
    ) -> anyhow::Result<UdpPunchSocket> {
        let session = UdpSession::identity_standalone(socket, remote, UdpSessionKind::EasyTierMux)?;
        Ok(UdpPunchSocket::new(session, remote, ()))
    }
}

struct MockStunInfoProvider;

#[async_trait]
impl StunInfoProvider for MockStunInfoProvider {
    fn get_stun_info(&self) -> StunInfo {
        StunInfo::default()
    }

    async fn get_udp_port_mapping(&self, _port: u16) -> anyhow::Result<SocketAddr> {
        Ok(SocketAddr::from(([203, 0, 113, 1], 10000)))
    }

    async fn get_tcp_port_mapping(&self, _port: u16) -> anyhow::Result<SocketAddr> {
        unreachable!("TCP mapping is not used by UDP hole-punch tests")
    }

    fn update_stun_info(&self) {}
}

fn mock_stun() -> Arc<dyn StunInfoProvider> {
    Arc::new(MockStunInfoProvider)
}

#[derive(Default)]
struct MockSink {
    server_tunnels: AtomicUsize,
}

#[async_trait]
impl UdpHolePunchTransportSink for MockSink {
    async fn add_client_transport(
        &self,
        _connected: crate::connectivity::transport::ConnectedUdpSession,
        _requested_url: url::Url,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    async fn add_server_transport(
        &self,
        _connected: crate::connectivity::transport::ConnectedUdpSession,
        _requested_url: url::Url,
    ) -> anyhow::Result<()> {
        self.server_tunnels.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

fn listener(port: u16, sockets: Vec<UdpPunchSocket>) -> UdpPunchListener<MockSocket> {
    let socket = MockSocket::new(port);
    let layer = Arc::new(crate::socket::udp::UdpSessionLayer::new(socket.clone()).unwrap());
    UdpPunchListener {
        socket,
        hole_punch_observers: layer.hole_punch_observers(),
        mapped_addr: SocketAddr::from(([203, 0, 113, 1], port)),
        conn_counter: Arc::new(MockCounter::default()),
        acceptor: Box::new(MockAcceptor {
            sockets: sockets.into(),
            _layer: layer,
        }),
        port_mapping_lease: None,
    }
}

async fn run_cone_sender(
    socket: Arc<MockSocket>,
    dest_addr: SocketAddr,
    request: &SendPunchPacketConeRequest,
) -> anyhow::Result<()> {
    let layer = crate::socket::udp::UdpSessionLayer::new(socket.clone()).unwrap();
    let observer = layer
        .hole_punch_observers()
        .observe(request.transaction_id)
        .unwrap();
    send_cone_hole_punch_packets(socket, dest_addr, request, observer).await
}

#[tokio::test]
async fn server_keeps_both_easy_sym_listener_pool_separate() {
    let runtime = Arc::new(MockRuntime::new(Vec::new()));
    let sink = Arc::new(MockSink::default());
    let server = UdpHolePunchServer::new(runtime, mock_stun(), sink, UdpSymPunchLock::default());

    assert!(!Arc::ptr_eq(
        &server.common,
        &server.both_easy_sym_server.common
    ));
}

#[test]
fn server_constructor_is_cold() {
    let runtime = Arc::new(MockRuntime::new(Vec::new()));
    let sink = Arc::new(MockSink::default());

    let _server = UdpHolePunchServer::new(runtime, mock_stun(), sink, UdpSymPunchLock::default());
}

#[tokio::test]
async fn common_lifecycle_joins_cleanup_and_listener_tasks() {
    let runtime = Arc::new(MockRuntime::new(vec![listener(10003, Vec::new())]));
    let sink = Arc::new(MockSink::default());
    let common = Arc::new(UdpHolePunchServerCommon::new(runtime, mock_stun(), sink));

    common.start().await;
    common.select_listener(false, false).await.unwrap();
    common.stop().await;

    assert!(common.cleanup_task.lock().await.is_none());
    assert!(common.listeners.lock().await.is_empty());
}

#[tokio::test]
async fn select_listener_creates_and_finds_listener() {
    let runtime = Arc::new(MockRuntime::new(vec![listener(10000, Vec::new())]));
    let sink = Arc::new(MockSink::default());
    let common = UdpHolePunchServerCommon::new(runtime, mock_stun(), sink);

    let mapped_addr = common.select_listener(false, true).await.unwrap();

    assert_eq!(mapped_addr, SocketAddr::from(([203, 0, 113, 1], 10000)));
    let socket = common.find_listener(&mapped_addr).await.unwrap();
    assert_eq!(
        socket.local_addr().unwrap(),
        SocketAddr::from(([127, 0, 0, 1], 10000))
    );
}

#[tokio::test]
async fn select_listener_does_not_retry_failed_create_back_to_back() {
    let runtime = Arc::new(MockRuntime::new(Vec::new()));
    let sink = Arc::new(MockSink::default());
    let common = UdpHolePunchServerCommon::new(runtime.clone(), mock_stun(), sink);

    assert!(common.select_listener(false, true).await.is_none());
    assert_eq!(runtime.create_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn accepted_tunnel_is_forwarded_to_sink() {
    let socket = MockSocket::new(10001);
    let remote_addr = SocketAddr::from(([127, 0, 0, 1], 20001));
    let session =
        UdpSession::identity_standalone(socket, remote_addr, UdpSessionKind::EasyTierMux).unwrap();
    let punched_socket = UdpPunchSocket::new(session, remote_addr, ());
    let runtime = Arc::new(MockRuntime::new(vec![listener(
        10001,
        vec![punched_socket],
    )]));
    let sink = Arc::new(MockSink::default());
    let common = UdpHolePunchServerCommon::new(runtime, mock_stun(), sink.clone());

    common.select_listener(false, false).await.unwrap();

    for _ in 0..10 {
        if sink.server_tunnels.load(Ordering::Relaxed) == 1 {
            return;
        }
        tokio::task::yield_now().await;
    }

    assert_eq!(sink.server_tunnels.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn selected_listener_observes_first_packet_before_cone_rpc_arrives() {
    let runtime = Arc::new(MockRuntime::new(vec![listener(10002, Vec::new())]));
    let server = UdpHolePunchServer::new(
        runtime,
        mock_stun(),
        Arc::new(MockSink::default()),
        UdpSymPunchLock::default(),
    );
    server.start().await;
    let selected = server
        .select_punch_listener(
            BaseController::default(),
            SelectPunchListenerRequest {
                force_new: false,
                prefer_port_mapping: false,
                transaction_id: Some(0),
            },
        )
        .await
        .unwrap();
    assert_eq!(selected.transaction_id, Some(0));
    let mapped_addr = SocketAddr::from(selected.listener_mapped_addr.unwrap());
    let socket = server.common.find_listener(&mapped_addr).await.unwrap();
    let source = SocketAddr::from(([198, 51, 100, 1], 33140));
    socket.incoming.lock().unwrap().push_back((
        new_hole_punch_packet(0, HOLE_PUNCH_PACKET_BODY_LEN)
            .into_bytes()
            .to_vec(),
        source,
    ));
    socket.incoming_notify.notify_one();
    tokio::time::timeout(Duration::from_secs(1), async {
        while !socket.incoming.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let dest_addr = SocketAddr::from(([198, 51, 100, 1], 33105));
    server
        .send_punch_packet_cone(
            BaseController::default(),
            SendPunchPacketConeRequest {
                listener_mapped_addr: Some(mapped_addr.into()),
                dest_addr: Some(dest_addr.into()),
                transaction_id: 0,
                packet_count_per_batch: 2,
                packet_batch_count: 1,
                packet_interval_ms: 0,
            },
        )
        .await
        .unwrap();
    let sent = socket.sent.lock().await;
    assert_eq!(sent.len(), 4);
    assert_eq!(
        sent.iter().filter(|(_, addr)| *addr == dest_addr).count(),
        2
    );
    assert_eq!(sent.iter().filter(|(_, addr)| *addr == source).count(), 2);
    drop(sent);
    server.stop().await;
}

#[tokio::test(start_paused = true)]
async fn cleanup_expires_abandoned_listener_registration() {
    let runtime = Arc::new(MockRuntime::new(vec![listener(10002, Vec::new())]));
    let server = UdpHolePunchServer::new(
        runtime,
        mock_stun(),
        Arc::new(MockSink::default()),
        UdpSymPunchLock::default(),
    );
    server.start().await;
    let selected = server
        .select_punch_listener(
            BaseController::default(),
            SelectPunchListenerRequest {
                force_new: false,
                prefer_port_mapping: false,
                transaction_id: Some(9),
            },
        )
        .await
        .unwrap();
    let mapped_addr = SocketAddr::from(selected.listener_mapped_addr.unwrap());
    assert!(
        server
            .common
            .prepare_hole_punch(&mapped_addr, 9)
            .await
            .is_err()
    );
    // 推进暂停的时钟，让现有的定时清理运行。
    crate::foundation::time::sleep(PREPARED_CONE_PUNCH_TIMEOUT + Duration::from_secs(5)).await;
    server
        .common
        .prepare_hole_punch(&mapped_addr, 9)
        .await
        .unwrap();
    server.stop().await;
}

#[tokio::test]
async fn cone_sender_adds_observed_source_during_last_batch_and_deduplicates() {
    let runtime = Arc::new(MockRuntime::new(vec![listener(10002, Vec::new())]));
    let server = UdpHolePunchServer::new(
        runtime,
        mock_stun(),
        Arc::new(MockSink::default()),
        UdpSymPunchLock::default(),
    );
    server.start().await;
    let selected = server
        .select_punch_listener(
            BaseController::default(),
            SelectPunchListenerRequest {
                force_new: false,
                prefer_port_mapping: false,
                transaction_id: None,
            },
        )
        .await
        .unwrap();
    let mapped_addr = SocketAddr::from(selected.listener_mapped_addr.unwrap());
    let socket = server.common.find_listener(&mapped_addr).await.unwrap();
    let dest_addr = SocketAddr::from(([198, 51, 100, 1], 33105));
    let request = SendPunchPacketConeRequest {
        listener_mapped_addr: Some(mapped_addr.into()),
        dest_addr: Some(dest_addr.into()),
        transaction_id: 9,
        packet_count_per_batch: 2,
        packet_batch_count: 1,
        packet_interval_ms: 100,
    };
    for observed_addr in [SocketAddr::from(([198, 51, 100, 1], 33140)), dest_addr] {
        socket.sent.lock().await.clear();
        let send = server.send_punch_packet_cone(BaseController::default(), request);
        let observe = async {
            loop {
                if socket.sent.lock().await.len() == 2 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            socket.incoming.lock().unwrap().push_back((
                new_hole_punch_packet(request.transaction_id, HOLE_PUNCH_PACKET_BODY_LEN)
                    .into_bytes()
                    .to_vec(),
                observed_addr,
            ));
            socket.incoming_notify.notify_one();
        };
        let (result, _) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(send, observe)
        })
        .await
        .unwrap();
        result.unwrap();
        let sent = socket.sent.lock().await;
        let expected_count = if observed_addr == dest_addr { 2 } else { 4 };
        assert_eq!(sent.len(), expected_count);
        assert_eq!(
            sent.iter().filter(|(_, addr)| *addr == dest_addr).count(),
            2
        );
        for (packet, _) in sent.iter() {
            assert_eq!(
                crate::packet::hole_punch_packet_tid(packet, HOLE_PUNCH_PACKET_BODY_LEN),
                Some(request.transaction_id)
            );
        }
        if observed_addr != dest_addr {
            assert_eq!(
                sent.iter()
                    .filter(|(_, addr)| *addr == observed_addr)
                    .count(),
                2
            );
        }
    }
    let (_, observer) = server
        .common
        .observe_hole_punch(&mapped_addr, request.transaction_id)
        .await
        .unwrap();
    assert_eq!(observer.source_addr(), None);
    drop(observer);
    server.stop().await;
}

#[tokio::test]
async fn cancelling_cone_sender_unregisters_observed_source() {
    let socket = MockSocket::new(10002);
    let layer = crate::socket::udp::UdpSessionLayer::new(socket.clone()).unwrap();
    let dest_addr = SocketAddr::from(([198, 51, 100, 1], 33105));
    let request = SendPunchPacketConeRequest {
        listener_mapped_addr: Some(SocketAddr::from(([203, 0, 113, 1], 10002)).into()),
        dest_addr: Some(dest_addr.into()),
        transaction_id: 9,
        packet_count_per_batch: 2,
        packet_batch_count: 5,
        packet_interval_ms: 400,
    };
    let observer = layer
        .hole_punch_observers()
        .observe(request.transaction_id)
        .unwrap();
    let send_socket = socket.clone();
    let task = tokio::spawn(async move {
        send_cone_hole_punch_packets(send_socket, dest_addr, &request, observer).await
    });
    while socket.sent.lock().await.is_empty() {
        tokio::task::yield_now().await;
    }
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(
        layer
            .hole_punch_observers()
            .observe(9)
            .unwrap()
            .source_addr(),
        None
    );
}

#[tokio::test]
async fn cone_packet_sender_keeps_old_batch_shape() {
    let socket = MockSocket::new(10002);
    let dest_addr = SocketAddr::from(([198, 51, 100, 1], 20000));
    let request = SendPunchPacketConeRequest {
        listener_mapped_addr: Some(SocketAddr::from(([203, 0, 113, 1], 10002)).into()),
        dest_addr: Some(dest_addr.into()),
        transaction_id: 9,
        packet_count_per_batch: 2,
        packet_batch_count: 3,
        packet_interval_ms: 0,
    };

    run_cone_sender(socket.clone(), dest_addr, &request)
        .await
        .unwrap();

    let sent = socket.sent.lock().await;
    assert_eq!(sent.len(), 6);
    assert!(sent.iter().all(|(_, addr)| *addr == dest_addr));
}

#[tokio::test]
async fn cone_packet_sender_rejects_malformed_dest_ip() {
    let socket = MockSocket::new(10004);
    let dest_addr = SocketAddr::from(([0, 0, 0, 0], 20000));
    let request = SendPunchPacketConeRequest {
        listener_mapped_addr: Some(SocketAddr::from(([203, 0, 113, 1], 10004)).into()),
        dest_addr: Some(dest_addr.into()),
        transaction_id: 9,
        packet_count_per_batch: 2,
        packet_batch_count: 3,
        packet_interval_ms: 0,
    };

    let err = run_cone_sender(socket.clone(), dest_addr, &request)
        .await
        .unwrap_err();

    assert!(err.to_string().contains("dest_ip is malformed"));
    assert!(socket.sent.lock().await.is_empty());
}

#[tokio::test]
async fn cone_packet_sender_continues_after_send_error() {
    let socket = MockSocket::with_fail_next_send(10005, 1);
    let dest_addr = SocketAddr::from(([198, 51, 100, 1], 20000));
    let request = SendPunchPacketConeRequest {
        listener_mapped_addr: Some(SocketAddr::from(([203, 0, 113, 1], 10005)).into()),
        dest_addr: Some(dest_addr.into()),
        transaction_id: 9,
        packet_count_per_batch: 2,
        packet_batch_count: 1,
        packet_interval_ms: 0,
    };

    run_cone_sender(socket.clone(), dest_addr, &request)
        .await
        .unwrap();

    let sent = socket.sent.lock().await;
    assert_eq!(sent.len(), 1);
}

#[tokio::test]
async fn predictable_sender_uses_valid_boundary_ports() {
    for (base_port_num, max_port_num, is_incremental, expected_ports) in [
        (10000, 4, true, vec![10001, 10002, 10003, 10004]),
        (10000, 4, false, vec![9996, 9997, 9998, 9999]),
        (65534, 50, true, vec![65535]),
        (2, 50, false, vec![1]),
        (65535, 50, true, vec![]),
        (1, 50, false, vec![]),
    ] {
        let public_ips = vec![Ipv4Addr::new(198, 51, 100, 1)];
        let listener = listener(10007, Vec::new());
        let socket = listener.socket.clone();
        let listener_mapped_addr = listener.mapped_addr;
        let server = UdpHolePunchServer::new(
            Arc::new(MockRuntime::new(vec![listener])),
            mock_stun(),
            Arc::new(MockSink::default()),
            UdpSymPunchLock::default(),
        );
        server.common.select_listener(false, false).await.unwrap();
        let result = server
            .send_punch_packet_easy_sym_inner(
                listener_mapped_addr,
                SendPunchPacketEasySymRequest {
                    listener_mapped_addr: Some(listener_mapped_addr.into()),
                    public_ips: public_ips.iter().copied().map(Into::into).collect(),
                    transaction_id: 9,
                    base_port_num,
                    max_port_num,
                    is_incremental,
                },
            )
            .await;
        assert_eq!(result.is_ok(), !expected_ports.is_empty());
        let sent = socket.sent.lock().await;
        assert_eq!(sent.len(), expected_ports.len() * public_ips.len() * 3 * 2);
        for ip in &public_ips {
            for port in &expected_ports {
                assert_eq!(
                    sent.iter()
                        .filter(|(_, addr)| *addr == SocketAddr::from((*ip, *port)))
                        .count(),
                    6
                );
            }
        }
    }
}

#[tokio::test]
async fn predictable_sender_keeps_packet_budget_with_multiple_public_ips() {
    let listener = listener(10007, Vec::new());
    let socket = listener.socket.clone();
    let listener_mapped_addr = listener.mapped_addr;
    let server = UdpHolePunchServer::new(
        Arc::new(MockRuntime::new(vec![listener])),
        mock_stun(),
        Arc::new(MockSink::default()),
        UdpSymPunchLock::default(),
    );
    server.common.select_listener(false, false).await.unwrap();
    let public_ips = vec![
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(198, 51, 100, 2),
    ];
    server
        .send_punch_packet_easy_sym_inner(
            listener_mapped_addr,
            SendPunchPacketEasySymRequest {
                listener_mapped_addr: Some(listener_mapped_addr.into()),
                public_ips: public_ips.iter().copied().map(Into::into).collect(),
                transaction_id: 9,
                base_port_num: 10000,
                max_port_num: 50,
                is_incremental: true,
            },
        )
        .await
        .unwrap();

    let sent = socket.sent.lock().await;
    assert_eq!(sent.len(), 300);
    for ip in public_ips {
        assert!(sent.iter().any(|(_, addr)| addr.ip() == ip));
    }
}

#[tokio::test]
async fn symmetric_packet_sender_returns_next_port_index() {
    let socket = MockSocket::new(10003);
    let next_idx = send_symmetric_hole_punch_packet(
        &[10, 11, 12],
        socket.clone(),
        9,
        &[Ipv4Addr::new(198, 51, 100, 1)],
        1,
        2,
    )
    .await
    .unwrap();

    assert_eq!(next_idx, 0);
    let sent = socket.sent.lock().await;
    assert_eq!(sent.len(), 6);
    assert_eq!(sent[0].1, SocketAddr::from(([198, 51, 100, 1], 11)));
    assert_eq!(sent[3].1, SocketAddr::from(([198, 51, 100, 1], 12)));
}

#[tokio::test]
async fn symmetric_packet_sender_returns_send_error() {
    let socket = MockSocket::with_fail_next_send(10006, 1);

    let err = send_symmetric_hole_punch_packet(
        &[10],
        socket.clone(),
        9,
        &[Ipv4Addr::new(198, 51, 100, 1)],
        0,
        1,
    )
    .await
    .unwrap_err();

    assert!(err.to_string().contains("mock send failure"));
    assert!(socket.sent.lock().await.is_empty());
}

#[tokio::test]
async fn both_easy_sym_server_reports_busy_while_task_running() {
    let runtime = Arc::new(MockRuntime::new(Vec::new()));
    let sink = Arc::new(MockSink::default());
    let common = Arc::new(UdpHolePunchServerCommon::new(runtime, mock_stun(), sink));
    let server = UdpBothEasySymPunchServer::new(common);
    let public_ip = Ipv4Addr::new(198, 51, 100, 1);
    let request = SendPunchPacketBothEasySymRequest {
        udp_socket_count: 1,
        public_ip: Some(public_ip.into()),
        transaction_id: 9,
        dst_port_num: 20000,
        wait_time_ms: 500,
    };

    let first_response = server
        .send_punch_packet_both_easy_sym(public_ip, request)
        .await
        .unwrap();
    assert!(!first_response.is_busy);
    assert_eq!(
        first_response.base_mapped_addr.map(SocketAddr::from),
        Some(SocketAddr::from(([203, 0, 113, 1], 10000)))
    );

    let busy_response = server
        .send_punch_packet_both_easy_sym(public_ip, request)
        .await
        .unwrap();
    assert!(busy_response.is_busy);
    assert!(busy_response.base_mapped_addr.is_none());
}

#[test]
fn listener_registration_fields_are_compatible_with_legacy_wire_messages() {
    #[derive(Clone, PartialEq, prost::Message)]
    struct LegacySelectPunchListenerRequest {
        #[prost(bool, tag = "1")]
        force_new: bool,
        #[prost(bool, tag = "2")]
        prefer_port_mapping: bool,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct LegacySelectPunchListenerResponse {
        #[prost(message, optional, tag = "1")]
        listener_mapped_addr: Option<crate::proto::common::SocketAddr>,
    }

    let request = SelectPunchListenerRequest {
        force_new: true,
        prefer_port_mapping: false,
        transaction_id: Some(0),
    };
    assert_eq!(
        SelectPunchListenerRequest::decode(request.encode_to_vec().as_slice())
            .unwrap()
            .transaction_id,
        Some(0)
    );
    let legacy_request =
        LegacySelectPunchListenerRequest::decode(request.encode_to_vec().as_slice()).unwrap();
    assert!(legacy_request.force_new);
    let request =
        SelectPunchListenerRequest::decode(legacy_request.encode_to_vec().as_slice()).unwrap();
    assert_eq!(request.transaction_id, None);

    let mapped_addr: SocketAddr = "198.51.100.1:31001".parse().unwrap();
    let response = SelectPunchListenerResponse {
        listener_mapped_addr: Some(mapped_addr.into()),
        transaction_id: Some(0),
    };
    let legacy_response =
        LegacySelectPunchListenerResponse::decode(response.encode_to_vec().as_slice()).unwrap();
    let response =
        SelectPunchListenerResponse::decode(legacy_response.encode_to_vec().as_slice()).unwrap();
    assert_eq!(
        response.listener_mapped_addr.map(SocketAddr::from),
        Some(mapped_addr)
    );
    assert_eq!(response.transaction_id, None);
}

#[tokio::test]
async fn inbound_rpc_rejects_missing_required_fields() {
    let server = UdpHolePunchServer::new(
        Arc::new(MockRuntime::new(Vec::new())),
        mock_stun(),
        Arc::new(MockSink::default()),
        UdpSymPunchLock::default(),
    );

    assert_eq!(
        server
            .send_punch_packet_cone(
                BaseController::default(),
                SendPunchPacketConeRequest::default(),
            )
            .await
            .unwrap_err()
            .to_string(),
        "Rust error: send_punch_packet_for_cone request missing listener_mapped_addr"
    );
    assert_eq!(
        server
            .send_punch_packet_cone(
                BaseController::default(),
                SendPunchPacketConeRequest {
                    listener_mapped_addr: Some(
                        "198.51.100.7:31007".parse::<SocketAddr>().unwrap().into()
                    ),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err()
            .to_string(),
        "Rust error: send_punch_packet_for_cone request missing dest_addr"
    );
    assert_eq!(
        server
            .send_punch_packet_hard_sym(
                BaseController::default(),
                SendPunchPacketHardSymRequest::default(),
            )
            .await
            .unwrap_err()
            .to_string(),
        "Rust error: try_punch_symmetric request missing listener_addr"
    );
    assert_eq!(
        server
            .send_punch_packet_easy_sym(
                BaseController::default(),
                SendPunchPacketEasySymRequest::default(),
            )
            .await
            .unwrap_err()
            .to_string(),
        "Rust error: send_punch_packet_easy_sym request missing listener_addr"
    );
    assert_eq!(
        server
            .send_punch_packet_both_easy_sym(
                BaseController::default(),
                SendPunchPacketBothEasySymRequest::default(),
            )
            .await
            .unwrap_err()
            .to_string(),
        "Rust error: public_ip is required"
    );
}
