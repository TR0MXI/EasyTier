//! 使用数据面运行时提供端口转发的宿主适配器。

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use crate::foundation::time::Instant;
use crossbeam_utils::atomic::AtomicCell;
use dashmap::{DashMap, mapref::entry::Entry};
use tokio::{
    select,
    sync::{Mutex, OwnedMutexGuard, OwnedSemaphorePermit, Semaphore},
    task::{JoinHandle, JoinSet},
};
use tokio_util::{
    sync::CancellationToken,
    task::{AbortOnDropHandle, TaskTracker},
};

use crate::{
    config::{gateway::PortForwardConfig, runtime::CoreRuntimeConfigStore},
    events::{CoreEvent, CoreEventSink},
    foundation::task::reap_joinset_background,
    gateway::dataplane::{
        DataPlaneConsumerLease, DataPlaneRuntime, DataPlaneTcpConnectOptions, DataPlaneTcpStream,
        DataPlaneUdpSocket,
    },
    socket::{
        SocketContext,
        tcp::{
            TcpListenOptions, TcpSocketPurpose, VirtualTcpListener, VirtualTcpListenerFactory,
            VirtualTcpSocket, VirtualTcpSocketFactory,
        },
        udp::{UdpBindOptions, VirtualUdpSocket, VirtualUdpSocketFactory},
    },
};

const MAX_UDP_PAYLOAD_SIZE: usize = 65_507;
const TCP_PORT_FORWARD_REBIND_DELAY: Duration = Duration::from_millis(100);
// 每条远端流的 smoltcp 和响应缓冲区约占 320 KiB。将每实例上限控制在约 80 MiB，限制源端口持续变化时的 WASM 堆占用。
const MAX_ACTIVE_UDP_CLIENTS: usize = 256;

#[derive(Debug, Eq, PartialEq, Hash, Clone, Copy)]
struct UdpClientKey {
    client_addr: SocketAddr,
    bind_addr: SocketAddr,
    dst_addr: SocketAddr,
}

enum PortForwardUdpFlow<H>
where
    H: VirtualUdpSocketFactory,
{
    Host(Arc<H::Socket>),
    DataPlane(Box<DataPlaneUdpSocket>),
}

impl<H> PortForwardUdpFlow<H>
where
    H: VirtualUdpSocketFactory,
{
    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        match self {
            Self::Host(socket) => socket.send_to(buf, addr).await,
            Self::DataPlane(socket) => socket.send_to(buf, addr).await,
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        match self {
            Self::Host(socket) => socket.recv_from(buf).await,
            Self::DataPlane(socket) => socket.recv_from(buf).await,
        }
    }
}

struct UdpClientHandle<H>
where
    H: VirtualUdpSocketFactory,
{
    // 先释放套接字再归还槽位许可。
    flow: PortForwardUdpFlow<H>,
    _slot: OwnedSemaphorePermit,
}

struct UdpClientInfo<H>
where
    H: VirtualUdpSocketFactory,
{
    handle: Arc<UdpClientHandle<H>>,
    last_active: AtomicCell<Instant>,
    response_task: AbortOnDropHandle<()>,
}

struct UdpClientReservation {
    slot: OwnedSemaphorePermit,
    admission: OwnedMutexGuard<()>,
}

struct PortForwardListener {
    config: Arc<parking_lot::Mutex<PortForwardConfig>>,
    cancel: CancellationToken,
    task: AbortOnDropHandle<()>,
    udp_tasks: TaskTracker,
}

enum PortForwardSocket<H: VirtualTcpListenerFactory + VirtualUdpSocketFactory> {
    Tcp(Arc<H::Listener>),
    Udp(Arc<<H as VirtualUdpSocketFactory>::Socket>),
}

/// 新绑定的监听器在持久化和校验成功后才发布。丢弃准备好的更新时保留原有监听器及其目标。
pub(crate) struct PreparedPortForwards<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    adapter: Arc<PortForwardAdapter<H>>,
    configs: HashMap<(String, SocketAddr), PortForwardConfig>,
    sockets: Vec<(PortForwardConfig, PortForwardSocket<H>)>,
    consumer_lease: Option<DataPlaneConsumerLease>,
    // 允许下一次更新绑定端口前先释放已准备的套接字。
    operation: OwnedMutexGuard<()>,
}

impl<H> PreparedPortForwards<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    /// 发布转发目标并启动已绑定的套接字，期间不会让出执行权。即使调用方停止等待，操作锁仍持有到被移除的套接字全部释放。
    pub(crate) fn commit(self) -> JoinHandle<()> {
        let Self {
            adapter,
            operation,
            configs,
            sockets,
            consumer_lease,
        } = self;
        let _runtime = adapter.runtime_handle.as_ref().map(|handle| handle.enter());
        let mut listeners = adapter.listeners.lock();
        let mut removed = Vec::new();
        let mut response_tasks = Vec::new();
        let removed_keys = listeners
            .keys()
            .filter(|key| !configs.contains_key(*key))
            .cloned()
            .collect::<Vec<_>>();
        for key in removed_keys {
            let listener = listeners.remove(&key).unwrap();
            listener.cancel.cancel();
            listener.task.abort();
            {
                let current = listener.config.lock();
                tracing::info!(?current, "port-forward removed by runtime config reload");
                adapter.remove_udp_clients(&current, &mut response_tasks);
            }
            removed.push(listener);
        }
        for (key, listener) in listeners.iter() {
            let mut current = listener.config.lock();
            if let Some(next) = configs.get(key)
                && *current != *next
            {
                adapter.remove_udp_clients(&current, &mut response_tasks);
                *current = next.clone();
                adapter
                    .events
                    .emit(CoreEvent::GatewayPortForwardAdded(next.clone()));
            }
        }
        for (cfg, socket) in sockets {
            let key = (cfg.proto.clone(), cfg.bind_addr);
            let listener = match socket {
                PortForwardSocket::Tcp(socket) => adapter.add_tcp_port_forward(&cfg, socket),
                PortForwardSocket::Udp(socket) => adapter.add_udp_port_forward(&cfg, socket),
            };
            listeners.insert(key, listener);
            adapter.events.emit(CoreEvent::GatewayPortForwardAdded(cfg));
        }
        drop(listeners);
        let mut lease = adapter.consumer_lease.lock();
        if let Some(consumer_lease) = consumer_lease {
            lease.replace(consumer_lease);
        }
        let released_lease = if configs.is_empty() {
            lease.take()
        } else {
            None
        };
        drop(lease);
        tokio::spawn(async move {
            let _operation = operation;
            for listener in removed {
                let _ = listener.task.await;
                listener.udp_tasks.close();
                listener.udp_tasks.wait().await;
            }
            for task in response_tasks {
                let _ = task.await;
            }
            drop(released_lease);
        })
    }
}

pub(crate) struct PortForwardAdapter<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    operation: Arc<Mutex<()>>,
    started: AtomicBool,
    runtime_handle: Option<tokio::runtime::Handle>,
    runtime_config: CoreRuntimeConfigStore,
    data_plane: Arc<DataPlaneRuntime<H>>,
    host: Arc<H>,
    socket_context: SocketContext,
    events: Arc<dyn CoreEventSink>,
    tasks: Arc<parking_lot::Mutex<JoinSet<()>>>,
    listeners: parking_lot::Mutex<HashMap<(String, SocketAddr), PortForwardListener>>,
    udp_clients: Arc<DashMap<UdpClientKey, UdpClientInfo<H>>>,
    udp_client_admission: Arc<Mutex<()>>,
    udp_client_slots: Arc<Semaphore>,
    consumer_lease: parking_lot::Mutex<Option<DataPlaneConsumerLease>>,
}

impl<H> PortForwardAdapter<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    pub(crate) fn new(
        runtime_config: CoreRuntimeConfigStore,
        data_plane: Arc<DataPlaneRuntime<H>>,
        host: Arc<H>,
        socket_context: SocketContext,
        events: Arc<dyn CoreEventSink>,
        runtime_handle: Option<tokio::runtime::Handle>,
    ) -> Arc<Self> {
        Arc::new(Self {
            operation: Arc::new(Mutex::new(())),
            started: AtomicBool::new(false),
            runtime_handle,
            runtime_config,
            data_plane,
            host,
            socket_context,
            events,
            tasks: Arc::new(parking_lot::Mutex::new(JoinSet::new())),
            listeners: parking_lot::Mutex::new(HashMap::new()),
            udp_clients: Arc::new(DashMap::new()),
            udp_client_admission: Arc::new(Mutex::new(())),
            udp_client_slots: Arc::new(Semaphore::new(MAX_ACTIVE_UDP_CLIENTS)),
            consumer_lease: parking_lot::Mutex::new(None),
        })
    }

    pub(crate) async fn start(self: &Arc<Self>) -> anyhow::Result<()> {
        let operation = self.operation.clone().lock_owned().await;
        if self.started.load(Ordering::Acquire) {
            return Ok(());
        }
        self.tasks.lock().spawn(reap_joinset_background(
            Arc::downgrade(&self.tasks),
            "port-forward adapter",
        ));
        self.start_udp_reaper();
        let cfgs = self
            .runtime_config
            .snapshot()
            .services
            .gateway
            .port_forwards
            .clone();
        let prepared = match self.prepare_inner(&cfgs, operation).await {
            Ok(prepared) => prepared,
            Err(error) => {
                self.stop_inner().await;
                return Err(error);
            }
        };
        let cleanup = prepared.commit();
        self.started.store(true, Ordering::Release);
        let _ = cleanup.await;
        Ok(())
    }

    pub(crate) async fn prepare(
        self: &Arc<Self>,
        cfgs: &[PortForwardConfig],
    ) -> anyhow::Result<Option<PreparedPortForwards<H>>> {
        if let Some(runtime) = &self.runtime_handle {
            let adapter = self.clone();
            let cfgs = cfgs.to_vec();
            // 始终在实例执行器上绑定套接字，包括管理接口触发的重载。
            return AbortOnDropHandle::new(
                runtime.spawn(async move { adapter.prepare_on_runtime(&cfgs).await }),
            )
            .await
            .map_err(|error| anyhow::anyhow!("port-forward prepare task failed: {error}"))?;
        }
        self.prepare_on_runtime(cfgs).await
    }

    async fn prepare_on_runtime(
        self: &Arc<Self>,
        cfgs: &[PortForwardConfig],
    ) -> anyhow::Result<Option<PreparedPortForwards<H>>> {
        let operation = self.operation.clone().lock_owned().await;
        if !self.started.load(Ordering::Acquire) {
            return Ok(None);
        }
        self.prepare_inner(cfgs, operation).await.map(Some)
    }

    async fn prepare_inner(
        self: &Arc<Self>,
        cfgs: &[PortForwardConfig],
        operation: OwnedMutexGuard<()>,
    ) -> anyhow::Result<PreparedPortForwards<H>> {
        let mut configs = HashMap::new();
        let mut unique = Vec::with_capacity(cfgs.len());
        for cfg in cfgs {
            let mut cfg = cfg.clone();
            cfg.proto.make_ascii_lowercase();
            if !matches!(cfg.proto.as_str(), "tcp" | "udp") {
                anyhow::bail!(
                    "unsupported protocol: {}, only support udp / tcp",
                    cfg.proto
                );
            }
            let key = (cfg.proto.clone(), cfg.bind_addr);
            if let Some(previous) = configs.get(&key) {
                anyhow::ensure!(
                    *previous == cfg,
                    "conflicting port-forward targets for {} {}",
                    cfg.proto,
                    cfg.bind_addr
                );
                continue;
            }
            configs.insert(key, cfg.clone());
            unique.push(cfg);
        }
        let consumer_lease = if !configs.is_empty() && self.consumer_lease.lock().is_none() {
            Some(self.data_plane.acquire_consumer_lease()?)
        } else {
            None
        };
        let mut sockets = Vec::new();
        for cfg in unique {
            let key = (cfg.proto.clone(), cfg.bind_addr);
            if self.listeners.lock().contains_key(&key) {
                continue;
            }
            let socket = if cfg.proto == "tcp" {
                PortForwardSocket::Tcp(
                    self.host
                        .bind_tcp(self.tcp_listen_options(cfg.bind_addr))
                        .await?,
                )
            } else {
                PortForwardSocket::Udp(
                    self.host
                        .bind_udp(
                            UdpBindOptions::port_forward(cfg.bind_addr)
                                .with_context(self.socket_context.clone()),
                        )
                        .await?,
                )
            };
            sockets.push((cfg, socket));
        }
        Ok(PreparedPortForwards {
            adapter: self.clone(),
            operation,
            configs,
            sockets,
            consumer_lease,
        })
    }

    fn tcp_listen_options(&self, bind_addr: SocketAddr) -> TcpListenOptions {
        let options = TcpListenOptions::port_forward(bind_addr);
        let bind = options
            .bind
            .clone()
            .with_context(self.socket_context.clone());
        options.with_bind(bind)
    }

    fn remove_udp_clients(&self, cfg: &PortForwardConfig, tasks: &mut Vec<AbortOnDropHandle<()>>) {
        if cfg.proto != "udp" {
            return;
        }
        let keys: Vec<_> = self
            .udp_clients
            .iter()
            .filter(|entry| {
                entry.key().bind_addr == cfg.bind_addr && entry.key().dst_addr == cfg.dst_addr
            })
            .map(|entry| *entry.key())
            .collect();
        for key in keys {
            if let Some((_, client)) = self.udp_clients.remove(&key) {
                client.response_task.abort();
                tasks.push(client.response_task);
            }
        }
    }

    fn add_tcp_port_forward(
        &self,
        cfg: &PortForwardConfig,
        listener: Arc<H::Listener>,
    ) -> PortForwardListener {
        let (bind_addr, dst_addr) = (cfg.bind_addr, cfg.dst_addr);
        let options = self.tcp_listen_options(bind_addr);
        tracing::info!(?bind_addr, ?dst_addr, "TCP port-forward listener bound");
        let cancel = CancellationToken::new();
        let config = Arc::new(parking_lot::Mutex::new(cfg.clone()));
        let task_cancel = cancel.clone();
        let task_config = config.clone();

        let data_plane = self.data_plane.clone();
        let connections = Arc::new(parking_lot::Mutex::new(JoinSet::new()));
        connections.lock().spawn(reap_joinset_background(
            Arc::downgrade(&connections),
            "TCP port-forward connections",
        ));
        let host = self.host.clone();
        let task = AbortOnDropHandle::new(tokio::spawn(async move {
            let cancel = task_cancel;
            let mut listener = Some(listener);
            loop {
                let Some((incoming, source_addr)) =
                    accept_tcp_port_forward(&host, &options, &mut listener, &cancel).await
                else {
                    break;
                };
                let dst_addr = task_config.lock().dst_addr;
                tracing::info!(
                    ?bind_addr,
                    ?source_addr,
                    ?dst_addr,
                    "port-forward accepted local connection"
                );
                let data_plane = data_plane.clone();
                connections.lock().spawn(async move {
                    tracing::info!(
                        ?source_addr,
                        ?dst_addr,
                        "port-forward data-plane connect started"
                    );
                    let options = DataPlaneTcpConnectOptions::gateway(
                        Duration::from_secs(10),
                        TcpSocketPurpose::PortForward,
                        source_addr,
                    );
                    let outgoing = match data_plane.connect_tcp(dst_addr, options).await {
                        Ok(stream) => stream,
                        Err(error) => {
                            tracing::error!(?error, ?dst_addr, "port-forward connect failed");
                            return;
                        }
                    };
                    tracing::info!(?source_addr, ?dst_addr, "port-forward data-plane connected");
                    copy_tcp(incoming, outgoing, dst_addr).await;
                });
            }
            tracing::info!(
                ?bind_addr,
                ?dst_addr,
                "TCP port-forward listener task stopped"
            );
        }));
        PortForwardListener {
            config,
            cancel,
            task,
            udp_tasks: TaskTracker::new(),
        }
    }

    fn add_udp_port_forward(
        &self,
        cfg: &PortForwardConfig,
        socket: Arc<<H as VirtualUdpSocketFactory>::Socket>,
    ) -> PortForwardListener {
        let bind_addr = cfg.bind_addr;
        let cancel = CancellationToken::new();
        let config = Arc::new(parking_lot::Mutex::new(cfg.clone()));
        let task_cancel = cancel.clone();
        let task_config = config.clone();
        let udp_tasks = TaskTracker::new();
        let response_tracker = udp_tasks.clone();

        let data_plane = self.data_plane.clone();
        let host = self.host.clone();
        let socket_context = self.socket_context.clone();
        let udp_clients = self.udp_clients.clone();
        let client_admission = self.udp_client_admission.clone();
        let client_slots = self.udp_client_slots.clone();
        let task = AbortOnDropHandle::new(tokio::spawn(async move {
            let cancel = task_cancel;
            let adapter = UdpFlowFactory {
                data_plane,
                host,
                socket_context,
            };
            let mut buf = vec![0u8; MAX_UDP_PAYLOAD_SIZE];
            loop {
                let (len, client_addr) = select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    result = socket.recv_from(&mut buf) => match result {
                        Ok(packet) => packet,
                        Err(error) => {
                            tracing::error!(?error, ?bind_addr, "UDP port-forward receive failed");
                            crate::socket::retry::wait().await;
                            continue;
                        }
                    },
                };
                let (cur_bind_addr, dst_addr) = {
                    let current = task_config.lock();
                    (current.bind_addr, current.dst_addr)
                };
                let key = UdpClientKey {
                    client_addr,
                    bind_addr: cur_bind_addr,
                    dst_addr,
                };
                let handle = if let Some(client) = udp_clients.get(&key) {
                    client.last_active.store(Instant::now());
                    client.handle.clone()
                } else {
                    let flow = match adapter.open(dst_addr).await {
                        Ok(flow) => flow,
                        Err(error) => {
                            tracing::error!(?error, ?dst_addr, "open UDP data-plane flow failed");
                            continue;
                        }
                    };
                    let Some(UdpClientReservation { slot, admission }) = reserve_udp_client_slot(
                        &cancel,
                        &client_admission,
                        &client_slots,
                        &udp_clients,
                    )
                    .await
                    else {
                        tracing::trace!(?client_addr, "UDP port-forward client limit remains full");
                        continue;
                    };
                    // 提交阶段用同一把锁替换目的地址并移除关联流。异步打开返回后仍须保证旧流不会重新发布。
                    let current = task_config.lock();
                    if current.bind_addr != cur_bind_addr
                        || current.dst_addr != dst_addr
                        || cancel.is_cancelled()
                    {
                        continue;
                    }
                    let handle = Arc::new(UdpClientHandle { flow, _slot: slot });
                    let inbound = socket.clone();
                    let response_handle = handle.clone();
                    let response_clients = Arc::downgrade(&udp_clients);
                    // 先占用分片锁再派生响应任务，保证任务即使立即退出也不会在条目发布前尝试清理。
                    let entry = udp_clients.entry(key);
                    let response_task =
                        AbortOnDropHandle::new(response_tracker.spawn(async move {
                            let mut buf = vec![0u8; MAX_UDP_PAYLOAD_SIZE];
                            loop {
                                match response_handle.flow.recv_from(&mut buf).await {
                                    Ok((len, remote)) => {
                                        tracing::trace!(
                                            ?remote,
                                            ?client_addr,
                                            len,
                                            "forwarding UDP data-plane response"
                                        );
                                        if let Err(error) =
                                            inbound.send_to(&buf[..len], client_addr).await
                                        {
                                            tracing::error!(?error, "send UDP response failed");
                                            break;
                                        }
                                    }
                                    Err(error) => {
                                        tracing::error!(?error, "receive UDP response failed");
                                        break;
                                    }
                                }
                            }
                            if let Some(clients) = response_clients.upgrade() {
                                clients.remove_if(&key, |_, existing| {
                                    Arc::ptr_eq(&existing.handle, &response_handle)
                                });
                            }
                        }));
                    let info = UdpClientInfo {
                        handle: handle.clone(),
                        last_active: AtomicCell::new(Instant::now()),
                        response_task,
                    };
                    match entry {
                        Entry::Vacant(vacant) => {
                            vacant.insert(info);
                        }
                        Entry::Occupied(mut occupied) => {
                            occupied.insert(info);
                        }
                    }
                    drop(current);
                    drop(admission);
                    handle
                };
                if let Err(error) = handle.flow.send_to(&buf[..len], dst_addr).await {
                    tracing::error!(?error, ?dst_addr, "send UDP data-plane packet failed");
                }
            }
        }));

        PortForwardListener {
            config,
            cancel,
            task,
            udp_tasks,
        }
    }

    fn start_udp_reaper(&self) {
        let udp_clients = self.udp_clients.clone();
        self.tasks.lock().spawn(async move {
            loop {
                crate::foundation::time::sleep(Duration::from_secs(30)).await;
                let now = Instant::now();
                udp_clients.retain(|_, client| {
                    now.duration_since(client.last_active.load()).as_secs() < 600
                });
                udp_clients.shrink_to_fit();
            }
        });
    }

    async fn stop_inner(&self) {
        self.started.store(false, Ordering::Release);
        let listeners = std::mem::take(&mut *self.listeners.lock());
        tracing::info!(
            forward_count = listeners.len(),
            "port-forward adapter stopping"
        );
        for listener in listeners.values() {
            listener.cancel.cancel();
            listener.task.abort();
        }
        // 先停止发布再移除客户端记录及响应句柄；跟踪器也包括已被清理或逐出的响应任务。
        let mut trackers = Vec::new();
        for (_, listener) in listeners {
            let _ = listener.task.await;
            trackers.push(listener.udp_tasks);
        }
        self.udp_clients.clear();
        for tracker in trackers {
            tracker.close();
            tracker.wait().await;
        }
        self.consumer_lease.lock().take();
        let mut tasks = {
            let mut tasks = self.tasks.lock();
            std::mem::replace(&mut *tasks, JoinSet::new())
        };
        tasks.shutdown().await;
    }

    pub(crate) async fn stop(&self) {
        let _operation = self.operation.lock().await;
        self.stop_inner().await;
    }
}

async fn accept_tcp_port_forward<H>(
    host: &Arc<H>,
    options: &TcpListenOptions,
    listener: &mut Option<Arc<H::Listener>>,
    cancel: &CancellationToken,
) -> Option<(<H::Listener as VirtualTcpListener>::Socket, SocketAddr)>
where
    H: VirtualTcpListenerFactory,
{
    loop {
        let current = listener
            .take()
            .expect("TCP port-forward listener must be bound before accepting");
        let accepted = select! {
            biased;
            _ = cancel.cancelled() => {
                tracing::info!(?options, "port-forward listener cancelled while accepting");
                return None;
            },
            result = current.accept() => result,
        };
        match accepted {
            Ok(accepted) => {
                listener.replace(current);
                return Some(accepted);
            }
            Err(error) => {
                tracing::error!(?error, ?options, "port-forward accept failed; rebinding");
            }
        }
        drop(current);

        loop {
            select! {
                biased;
                _ = cancel.cancelled() => {
                    tracing::info!(?options, "port-forward listener cancelled during rebind delay");
                    return None;
                },
                _ = crate::foundation::time::sleep(TCP_PORT_FORWARD_REBIND_DELAY) => {}
            }
            let rebound = select! {
                biased;
                _ = cancel.cancelled() => {
                    tracing::info!(?options, "port-forward listener cancelled while rebinding");
                    return None;
                },
                result = host.bind_tcp(options.clone()) => result,
            };
            match rebound {
                Ok(rebound) => {
                    tracing::info!(?options, "port-forward listener rebound");
                    listener.replace(rebound);
                    break;
                }
                Err(error) => {
                    tracing::error!(?error, ?options, "port-forward listener rebind failed");
                }
            }
        }
    }
}

async fn reserve_udp_client_slot<H>(
    cancel: &CancellationToken,
    admission: &Arc<Mutex<()>>,
    slots: &Arc<Semaphore>,
    clients: &DashMap<UdpClientKey, UdpClientInfo<H>>,
) -> Option<UdpClientReservation>
where
    H: VirtualUdpSocketFactory,
{
    // 在同一临界区完成逐出、许可移交和发布。
    let admission = select! {
        biased;
        _ = cancel.cancelled() => return None,
        admission = admission.clone().lock_owned() => admission,
    };
    loop {
        if let Ok(slot) = slots.clone().try_acquire_owned() {
            return Some(UdpClientReservation { slot, admission });
        }

        let oldest = clients
            .iter()
            .min_by_key(|entry| entry.value().last_active.load())
            .map(|entry| *entry.key())?;
        let Some(evicted) = clients.remove(&oldest) else {
            continue;
        };
        drop(evicted);
        let slot = select! {
            biased;
            _ = cancel.cancelled() => return None,
            slot = slots.clone().acquire_owned() => slot.ok()?,
        };
        return Some(UdpClientReservation { slot, admission });
    }
}

struct UdpFlowFactory<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    data_plane: Arc<DataPlaneRuntime<H>>,
    host: Arc<H>,
    socket_context: SocketContext,
}

impl<H> UdpFlowFactory<H>
where
    H: VirtualTcpSocketFactory + VirtualTcpListenerFactory + VirtualUdpSocketFactory,
{
    async fn open(&self, dst_addr: SocketAddr) -> anyhow::Result<PortForwardUdpFlow<H>> {
        if self.data_plane.is_local_virtual_ip(dst_addr.ip()) {
            let socket = self
                .host
                .bind_udp(
                    UdpBindOptions::port_lease(SocketAddr::from(([0, 0, 0, 0], 0)))
                        .with_context(self.socket_context.clone()),
                )
                .await?;
            Ok(PortForwardUdpFlow::Host(socket))
        } else {
            let socket = self
                .data_plane
                .data_plane_udp_bind(0, Duration::from_secs(10))
                .await?;
            Ok(PortForwardUdpFlow::DataPlane(Box::new(socket)))
        }
    }
}

async fn copy_tcp<S>(mut incoming: S, mut outgoing: DataPlaneTcpStream, dst_addr: SocketAddr)
where
    S: VirtualTcpSocket,
{
    match tokio::io::copy_bidirectional_with_sizes(
        &mut incoming,
        &mut outgoing,
        64 * 1024,
        64 * 1024,
    )
    .await
    {
        Ok((from_client, from_server)) => tracing::info!(
            ?dst_addr,
            from_client,
            from_server,
            "port-forward connection finished"
        ),
        Err(error) => tracing::error!(?error, ?dst_addr, "port-forward connection failed"),
    }
}

#[cfg(test)]
mod reload_tests;

#[cfg(test)]
mod tests {
    use std::{io, sync::atomic::AtomicUsize};

    use super::*;
    use crate::host::testkit::{TestHost, TestTcpSocket, TestUdpSocket};

    struct RecoveringTcpListener {
        accept_error: bool,
        active: Arc<AtomicUsize>,
        address: SocketAddr,
    }

    impl Drop for RecoveringTcpListener {
        fn drop(&mut self) {
            self.active.fetch_sub(1, Ordering::Relaxed);
        }
    }

    #[async_trait::async_trait]
    impl VirtualTcpListener for RecoveringTcpListener {
        type Socket = TestTcpSocket;

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.address)
        }

        async fn accept(&self) -> io::Result<(Self::Socket, SocketAddr)> {
            if self.accept_error {
                return Err(io::Error::other("listener is no longer usable"));
            }
            let (socket, _) = tokio::io::duplex(64);
            Ok((TestTcpSocket(socket), "127.0.0.1:40000".parse().unwrap()))
        }
    }

    #[derive(Default)]
    struct RecoveringTcpHost {
        binds: AtomicUsize,
        active: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl VirtualTcpListenerFactory for RecoveringTcpHost {
        type Listener = RecoveringTcpListener;

        async fn bind_tcp(&self, options: TcpListenOptions) -> anyhow::Result<Arc<Self::Listener>> {
            let bind_index = self.binds.fetch_add(1, Ordering::Relaxed);
            if bind_index > 0 && self.active.load(Ordering::Relaxed) != 0 {
                anyhow::bail!("previous listener is still active");
            }
            self.active.fetch_add(1, Ordering::Relaxed);
            Ok(Arc::new(RecoveringTcpListener {
                accept_error: bind_index == 0,
                active: self.active.clone(),
                address: options.bind.local_addr.unwrap(),
            }))
        }
    }

    #[tokio::test]
    async fn tcp_listener_rebinds_after_accept_error() {
        let host = Arc::new(RecoveringTcpHost::default());
        let options = TcpListenOptions::port_forward("127.0.0.1:5202".parse().unwrap());
        let mut listener = Some(host.bind_tcp(options.clone()).await.unwrap());

        let accepted = tokio::time::timeout(
            Duration::from_secs(1),
            accept_tcp_port_forward(&host, &options, &mut listener, &CancellationToken::new()),
        )
        .await
        .unwrap();

        assert!(accepted.is_some());
        assert_eq!(host.binds.load(Ordering::Relaxed), 2);
        assert_eq!(host.active.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn tcp_listener_rebind_stops_when_cancelled() {
        let host = Arc::new(RecoveringTcpHost::default());
        let options = TcpListenOptions::port_forward("127.0.0.1:5202".parse().unwrap());
        let mut listener = Some(host.bind_tcp(options.clone()).await.unwrap());
        let cancel = CancellationToken::new();
        let cancel_after_error = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            cancel_after_error.cancel();
        });

        let accepted = tokio::time::timeout(
            Duration::from_secs(1),
            accept_tcp_port_forward(&host, &options, &mut listener, &cancel),
        )
        .await
        .unwrap();

        assert!(accepted.is_none());
        assert_eq!(host.binds.load(Ordering::Relaxed), 1);
        assert_eq!(host.active.load(Ordering::Relaxed), 0);
    }

    fn udp_client_key(port: u16) -> UdpClientKey {
        UdpClientKey {
            client_addr: SocketAddr::from(([127, 0, 0, 1], port)),
            bind_addr: "127.0.0.1:5202".parse().unwrap(),
            dst_addr: "10.144.0.20:5201".parse().unwrap(),
        }
    }

    fn udp_client_info(
        slot: OwnedSemaphorePermit,
        last_active: Instant,
    ) -> (UdpClientInfo<TestHost>, Arc<UdpClientHandle<TestHost>>) {
        let handle = Arc::new(UdpClientHandle {
            flow: PortForwardUdpFlow::Host(Arc::new(TestUdpSocket(
                "127.0.0.1:20002".parse().unwrap(),
            ))),
            _slot: slot,
        });
        let task_handle = handle.clone();
        let response_task = AbortOnDropHandle::new(tokio::spawn(async move {
            let _keep = task_handle;
            std::future::pending().await
        }));
        (
            UdpClientInfo {
                handle: handle.clone(),
                last_active: AtomicCell::new(last_active),
                response_task,
            },
            handle,
        )
    }

    #[tokio::test]
    async fn udp_client_capacity_evicts_least_recently_active_flow() {
        let slots = Arc::new(Semaphore::new(2));
        let admission = Arc::new(Mutex::new(()));
        let clients: DashMap<UdpClientKey, UdpClientInfo<TestHost>> = DashMap::new();
        let oldest = udp_client_key(40001);
        let newest = udp_client_key(40002);
        let now = Instant::now();
        let (oldest_info, _) = udp_client_info(
            slots.clone().try_acquire_owned().unwrap(),
            now - Duration::from_secs(2),
        );
        let (newest_info, _) = udp_client_info(
            slots.clone().try_acquire_owned().unwrap(),
            now - Duration::from_secs(1),
        );
        clients.insert(oldest, oldest_info);
        clients.insert(newest, newest_info);
        assert_eq!(slots.available_permits(), 0);

        let replacement =
            reserve_udp_client_slot(&CancellationToken::new(), &admission, &slots, &clients)
                .await
                .unwrap();

        assert!(!clients.contains_key(&oldest));
        assert!(clients.contains_key(&newest));
        assert_eq!(slots.available_permits(), 0);

        drop(replacement);
        clients.clear();
        tokio::task::yield_now().await;
        assert_eq!(slots.available_permits(), 2);
    }

    #[cfg_attr(
        not(target_os = "wasi"),
        tokio::test(flavor = "multi_thread", worker_threads = 2)
    )]
    #[cfg_attr(target_os = "wasi", tokio::test)]
    async fn udp_client_admission_covers_client_and_response_task_publication() {
        let slots = Arc::new(Semaphore::new(1));
        let admission = Arc::new(Mutex::new(()));
        let clients: Arc<DashMap<UdpClientKey, UdpClientInfo<TestHost>>> = Arc::new(DashMap::new());
        let oldest = udp_client_key(40001);
        let (oldest_info, oldest_inflight) =
            udp_client_info(slots.clone().try_acquire_owned().unwrap(), Instant::now());
        clients.insert(oldest, oldest_info);

        let reserve = || {
            let (admission, slots, clients) = (admission.clone(), slots.clone(), clients.clone());
            tokio::spawn(async move {
                reserve_udp_client_slot(&CancellationToken::new(), &admission, &slots, &clients)
                    .await
            })
        };
        let first = reserve();
        tokio::time::timeout(Duration::from_secs(1), async {
            while clients.contains_key(&oldest) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let mut second = reserve();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut second)
                .await
                .is_err()
        );

        drop(oldest_inflight);
        let UdpClientReservation {
            slot,
            admission: admission_guard,
        } = tokio::time::timeout(Duration::from_secs(1), first)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut second)
                .await
                .is_err()
        );

        let replacement = udp_client_key(40002);
        let (replacement_info, replacement_inflight) = udp_client_info(slot, Instant::now());
        clients.insert(replacement, replacement_info);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut second)
                .await
                .is_err()
        );
        drop(admission_guard);
        drop(replacement_inflight);

        let second_slot = tokio::time::timeout(Duration::from_secs(1), second)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!clients.contains_key(&replacement));

        drop(second_slot);
        tokio::task::yield_now().await;
        assert_eq!(slots.available_permits(), 1);
    }
}
