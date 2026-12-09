use std::{io, sync::Weak};

use tokio::sync::{Notify, mpsc, oneshot};

use super::*;
use crate::{
    config::peers::PeerNetworkConfig,
    config::{peers::PeerRuntimeSnapshot, runtime::CoreRuntimeConfig},
    host::{
        packet::{HostPacketReceiver, host_packet_channel},
        testkit::TestHost,
    },
    peers::peer_manager::PeerManagerCore,
    socket::tcp::TcpConnectOptions,
};

type Datagram = (Vec<u8>, SocketAddr);

struct ReloadUdpSocket {
    address: SocketAddr,
    incoming: Option<Mutex<mpsc::UnboundedReceiver<io::Result<Datagram>>>>,
    sent: mpsc::UnboundedSender<Datagram>,
}

impl VirtualUdpSocket for ReloadUdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.address)
    }

    fn prepare_session(&self) -> io::Result<()> {
        Ok(())
    }

    async fn send_to(&self, data: &[u8], address: SocketAddr) -> io::Result<usize> {
        self.sent.send((data.to_vec(), address)).unwrap();
        Ok(data.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let Some(incoming) = &self.incoming else {
            return std::future::pending().await;
        };
        let (data, address) = incoming.lock().await.recv().await.unwrap()?;
        buf[..data.len()].copy_from_slice(&data);
        Ok((data.len(), address))
    }
}

struct ReloadUdpHost {
    incoming: std::sync::Mutex<Option<mpsc::UnboundedReceiver<io::Result<Datagram>>>>,
    upstream_incoming: std::sync::Mutex<Vec<mpsc::UnboundedReceiver<io::Result<Datagram>>>>,
    sent: mpsc::UnboundedSender<Datagram>,
    sockets: std::sync::Mutex<Vec<Weak<ReloadUdpSocket>>>,
    open_started: Notify,
    open_release: std::sync::Mutex<Option<oneshot::Receiver<()>>>,
}

#[async_trait::async_trait]
impl VirtualTcpSocketFactory for ReloadUdpHost {
    type Socket = <TestHost as VirtualTcpSocketFactory>::Socket;

    async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<Self::Socket> {
        TestHost::default().connect_tcp(options).await
    }
}

#[async_trait::async_trait]
impl VirtualTcpListenerFactory for ReloadUdpHost {
    type Listener = <TestHost as VirtualTcpListenerFactory>::Listener;

    async fn bind_tcp(&self, options: TcpListenOptions) -> anyhow::Result<Arc<Self::Listener>> {
        TestHost::default().bind_tcp(options).await
    }
}

#[async_trait::async_trait]
impl VirtualUdpSocketFactory for ReloadUdpHost {
    type Socket = ReloadUdpSocket;

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
        let address = options.local_addr.unwrap();
        let incoming = if address.port() != 0 {
            self.incoming.lock().unwrap().take().map(Mutex::new)
        } else {
            let release = self.open_release.lock().unwrap().take();
            if let Some(release) = release {
                self.open_started.notify_one();
                release.await.unwrap();
            }
            let mut queue = self.upstream_incoming.lock().unwrap();
            (!queue.is_empty()).then(|| Mutex::new(queue.remove(0)))
        };
        let socket = Arc::new(ReloadUdpSocket {
            address,
            incoming,
            sent: self.sent.clone(),
        });
        self.sockets.lock().unwrap().push(Arc::downgrade(&socket));
        Ok(socket)
    }
}

struct UdpReloadTest {
    adapter: Arc<PortForwardAdapter<ReloadUdpHost>>,
    host: Arc<ReloadUdpHost>,
    incoming: mpsc::UnboundedSender<io::Result<Datagram>>,
    sent: mpsc::UnboundedReceiver<Datagram>,
    _peer_manager: Arc<PeerManagerCore>,
    _packets: HostPacketReceiver,
}

impl UdpReloadTest {
    async fn new() -> Self {
        let mut runtime = PeerRuntimeSnapshot::default().runtime;
        runtime.core.routes.ipv4 = Some("10.144.0.2/24".parse().unwrap());
        let peer_config = PeerNetworkConfig::new(runtime);
        let runtime_config = CoreRuntimeConfigStore::new(
            CoreRuntimeConfig::default(),
            Arc::new(peer_config.snapshot.clone()),
        );
        let (packet_sender, packets) = host_packet_channel();
        let peer_manager =
            Arc::new(PeerManagerCore::new_portable_for_test(peer_config, packet_sender).unwrap());
        let (incoming, receiver) = mpsc::unbounded_channel();
        let (sent, sent_receiver) = mpsc::unbounded_channel();
        let host = Arc::new(ReloadUdpHost {
            incoming: std::sync::Mutex::new(Some(receiver)),
            upstream_incoming: std::sync::Mutex::new(Vec::new()),
            sent,
            sockets: std::sync::Mutex::new(Vec::new()),
            open_started: Notify::new(),
            open_release: std::sync::Mutex::new(None),
        });
        let data_plane = DataPlaneRuntime::new(
            runtime_config.clone(),
            peer_manager.packet_io(),
            None,
            host.clone(),
            SocketContext::default(),
        );
        data_plane.start_runtime().await.unwrap();
        let adapter = PortForwardAdapter::new(
            runtime_config,
            data_plane,
            host.clone(),
            SocketContext::default(),
            Arc::new(()),
            None,
        );
        adapter.start().await.unwrap();
        Self {
            adapter,
            host,
            incoming,
            sent: sent_receiver,
            _peer_manager: peer_manager,
            _packets: packets,
        }
    }

    async fn apply_configs(&self, configs: &[PortForwardConfig]) {
        self.adapter
            .prepare(configs)
            .await
            .unwrap()
            .unwrap()
            .commit()
            .await
            .unwrap();
    }

    async fn apply(&self, port: u16) -> PortForwardConfig {
        let config = PortForwardConfig {
            proto: "udp".to_owned(),
            bind_addr: "127.0.0.1:19491".parse().unwrap(),
            dst_addr: SocketAddr::from(([10, 144, 0, 2], port)),
        };
        self.apply_configs(std::slice::from_ref(&config)).await;
        config
    }

    fn send_from(&self, payload: &[u8], client_addr: SocketAddr) {
        self.incoming
            .send(Ok((payload.to_vec(), client_addr)))
            .unwrap();
    }

    fn send(&self, payload: &[u8]) {
        self.send_from(payload, "127.0.0.1:40000".parse().unwrap());
    }

    async fn receive(&mut self) -> Datagram {
        tokio::time::timeout(Duration::from_secs(2), self.sent.recv())
            .await
            .unwrap()
            .unwrap()
    }

    async fn stop(&self) {
        self.adapter.stop().await;
        self.adapter.data_plane.stop_runtime().await;
    }
}

#[tokio::test]
async fn udp_target_update_reuses_listener_and_releases_old_flow() {
    let mut test = UdpReloadTest::new().await;
    let first = test.apply(19381).await;
    test.send(b"first");
    assert_eq!(test.receive().await, (b"first".to_vec(), first.dst_addr));
    let second = test.apply(19382).await;
    assert!(test.adapter.udp_clients.is_empty());
    {
        let sockets = test.host.sockets.lock().unwrap();
        assert_eq!(
            sockets.len(),
            2,
            "target changes must not bind a new listener"
        );
        assert!(sockets[0].upgrade().is_some());
        assert!(sockets[1].upgrade().is_none(), "old flow must be released");
    }
    test.send(b"second");
    assert_eq!(test.receive().await, (b"second".to_vec(), second.dst_addr));
    assert_eq!(test.adapter.udp_clients.len(), 1);
    test.stop().await;
}

#[tokio::test]
async fn udp_target_update_during_open_discards_old_flow() {
    let mut test = UdpReloadTest::new().await;
    test.apply(19381).await;
    let (release, waiting) = oneshot::channel();
    *test.host.open_release.lock().unwrap() = Some(waiting);
    test.send(b"old");
    tokio::time::timeout(Duration::from_secs(2), test.host.open_started.notified())
        .await
        .unwrap();
    let next = test.apply(19382).await;
    release.send(()).unwrap();
    test.send(b"new");
    assert_eq!(test.receive().await, (b"new".to_vec(), next.dst_addr));
    assert!(test.adapter.udp_clients.iter().all(|entry| {
        entry.key().bind_addr == next.bind_addr && entry.key().dst_addr == next.dst_addr
    }));
    assert!(test.host.sockets.lock().unwrap()[1].upgrade().is_none());
    test.stop().await;
}

#[cfg(not(any(target_arch = "wasm32", target_os = "wasi")))]
#[tokio::test]
async fn udp_removal_waits_for_response_tasks_already_removed_from_map() {
    let test = UdpReloadTest::new().await;
    let forward = test.apply(19381).await;
    let socket = test.host.sockets.lock().unwrap()[0].upgrade().unwrap();
    let tracker = test
        .adapter
        .listeners
        .lock()
        .get(&(forward.proto.clone(), forward.bind_addr))
        .unwrap()
        .udp_tasks
        .clone();
    let (started, ready) = oneshot::channel();
    let (release, waiting) = std::sync::mpsc::channel();
    // 用阻塞任务控制取消到套接字释放之间的延迟，模拟正在执行的响应任务。
    let task = tracker.spawn_blocking(move || {
        started.send(()).unwrap();
        waiting.recv().unwrap();
        drop(socket);
    });
    let key = UdpClientKey {
        client_addr: "127.0.0.1:40000".parse().unwrap(),
        bind_addr: forward.bind_addr,
        dst_addr: forward.dst_addr,
    };
    let slot = test
        .adapter
        .udp_client_slots
        .clone()
        .try_acquire_owned()
        .unwrap();
    test.adapter.udp_clients.insert(
        key,
        UdpClientInfo {
            handle: Arc::new(UdpClientHandle {
                flow: PortForwardUdpFlow::Host(
                    test.host.sockets.lock().unwrap()[0].upgrade().unwrap(),
                ),
                _slot: slot,
            }),
            last_active: AtomicCell::new(Instant::now()),
            response_task: AbortOnDropHandle::new(task),
        },
    );
    ready.await.unwrap();
    test.adapter.udp_clients.clear();
    let cleanup = test.adapter.prepare(&[]).await.unwrap().unwrap().commit();
    drop(cleanup);
    let mut next = std::pin::pin!(test.adapter.prepare(&[]));
    let result = tokio::time::timeout(Duration::from_millis(20), &mut next).await;
    let pending = result.is_err();
    release.send(()).unwrap();
    let prepared = match result {
        Ok(prepared) => prepared,
        Err(_) => tokio::time::timeout(Duration::from_secs(2), next)
            .await
            .unwrap(),
    };
    prepared.unwrap().unwrap().commit().await.unwrap();
    assert!(
        pending,
        "dropping the cleanup waiter released the operation lock before the socket"
    );
    assert!(test.host.sockets.lock().unwrap()[0].upgrade().is_none());
    test.stop().await;
}

#[tokio::test]
async fn udp_response_task_exit_evicts_stale_client_and_recovers_on_next_packet() {
    let mut test = UdpReloadTest::new().await;
    let (first_tx, first_rx) = mpsc::unbounded_channel();
    let (second_tx, second_rx) = mpsc::unbounded_channel();
    test.host
        .upstream_incoming
        .lock()
        .unwrap()
        .extend([first_rx, second_rx]);

    let forward = test.apply(19385).await;
    let client_addr: SocketAddr = "127.0.0.1:41234".parse().unwrap();
    let key = UdpClientKey {
        client_addr,
        bind_addr: forward.bind_addr,
        dst_addr: forward.dst_addr,
    };

    test.send_from(b"first", client_addr);
    assert_eq!(test.receive().await.0, b"first");
    assert!(test.adapter.udp_clients.contains_key(&key));

    // 上游回包接收失败导致响应任务退出，必须立即清理失效的客户端条目与槽位许可。
    first_tx
        .send(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "upstream flow closed",
        )))
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while test.adapter.udp_clients.contains_key(&key)
            || test.adapter.udp_client_slots.available_permits() != MAX_ACTIVE_UDP_CLIENTS
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("response task exit must evict stale client entry and return slot permit");

    // 同一客户端再次发送报文，必须重建上游流并恢复回包转发。
    test.send_from(b"second", client_addr);
    assert_eq!(test.receive().await.0, b"second");
    second_tx
        .send(Ok((b"reply".to_vec(), forward.dst_addr)))
        .unwrap();
    assert_eq!(test.receive().await, (b"reply".to_vec(), client_addr));

    test.stop().await;
}

#[tokio::test]
async fn dropping_port_forward_adapter_aborts_pending_udp_response_task() {
    let mut test = UdpReloadTest::new().await;
    let (_upstream_tx, upstream_rx) = mpsc::unbounded_channel();
    test.host
        .upstream_incoming
        .lock()
        .unwrap()
        .push(upstream_rx);

    let _forward = test.apply(19386).await;
    test.send_from(b"hold-open", "127.0.0.1:41235".parse().unwrap());
    let _ = test.receive().await;

    let slots = test.adapter.udp_client_slots.clone();
    let sockets = test.host.sockets.lock().unwrap().clone();
    assert_eq!(slots.available_permits(), MAX_ACTIVE_UDP_CLIENTS - 1);

    // 不调用 stop() 直接 drop 适配器，必须中止挂起在 recv_from 的响应任务并释放槽位与套接字。
    drop(test);

    tokio::time::timeout(Duration::from_secs(1), async {
        while slots.available_permits() != MAX_ACTIVE_UDP_CLIENTS
            || sockets.iter().any(|socket| socket.upgrade().is_some())
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("dropping adapter must abort pending UDP response tasks without reference cycle");
}

#[tokio::test]
async fn tcp_reload_does_not_evict_coaddressed_udp_clients() {
    let mut test = UdpReloadTest::new().await;
    let udp = PortForwardConfig {
        proto: "udp".to_owned(),
        bind_addr: "127.0.0.1:19491".parse().unwrap(),
        dst_addr: "10.144.0.2:19388".parse().unwrap(),
    };
    let tcp = PortForwardConfig {
        proto: "tcp".to_owned(),
        ..udp.clone()
    };
    test.apply_configs(&[udp.clone(), tcp]).await;
    test.send(b"live");
    assert_eq!(test.receive().await, (b"live".to_vec(), udp.dst_addr));
    assert_eq!(test.adapter.udp_clients.len(), 1);

    // 移除同地址 TCP 监听器不得误清理同地址活跃 UDP 流。
    test.apply_configs(std::slice::from_ref(&udp)).await;
    assert_eq!(test.adapter.udp_clients.len(), 1);
    test.stop().await;
}
