use std::{net::SocketAddr, sync::Arc, time::Duration};

use crossbeam_utils::atomic::AtomicCell;
use tokio::{sync::Mutex, task::JoinSet};
use tokio_util::task::AbortOnDropHandle;

use crate::{
    connectivity::{hole_punch::port_mapping::UdpPortMappingLease, stun::StunInfoProvider},
    foundation::time::Instant,
    socket::{ListenerConnectionCounter, udp::VirtualUdpSocket},
};

use super::{
    super::{
        MAX_PUBLIC_UDP_HOLE_PUNCH_LISTENERS, ReusableUdpPunchListener, UdpHolePunchRuntime,
        UdpHolePunchTransportSink, UdpPunchListener, can_reuse_port_mapping_listener,
        can_reuse_public_listener, select_reusable_port_mapping_listener_idx,
        select_reusable_public_listener_idx, should_create_public_listener,
        should_retry_public_listener_selection,
    },
    PREPARED_CONE_PUNCH_TIMEOUT, SelectedUdpPunchListener,
};

const PORT_MAPPING_RETRY_COOLDOWN: Duration = Duration::from_secs(60);

type UdpPunchListenerRecords<S> = Arc<Mutex<Vec<Arc<UdpPunchListenerRecord<S>>>>>;

pub struct UdpHolePunchServerCommon<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    pub(super) runtime: Arc<R>,
    pub(super) stun: Arc<dyn StunInfoProvider>,
    transport_sink: Arc<T>,
    pub(super) listeners: UdpPunchListenerRecords<R::Socket>,
    pub(super) pending: UdpPunchListenerRecords<R::Socket>,
    pub(super) retiring: UdpPunchListenerRecords<R::Socket>,
    pub(super) cleanup_task: Mutex<Option<AbortOnDropHandle<()>>>,
    create_lock: Mutex<()>,
    port_mapping_unavailable_until: AtomicCell<Option<Instant>>,
}

impl<R, T> UdpHolePunchServerCommon<R, T>
where
    R: UdpHolePunchRuntime,
    T: UdpHolePunchTransportSink + 'static,
{
    pub fn new(runtime: Arc<R>, stun: Arc<dyn StunInfoProvider>, transport_sink: Arc<T>) -> Self {
        let listeners = Arc::new(Mutex::new(Vec::new()));

        Self {
            runtime,
            stun,
            transport_sink,
            listeners,
            pending: Arc::new(Mutex::new(Vec::new())),
            retiring: Arc::new(Mutex::new(Vec::new())),
            cleanup_task: Mutex::new(None),
            create_lock: Mutex::new(()),
            port_mapping_unavailable_until: AtomicCell::new(None),
        }
    }

    pub(super) fn clear_port_mapping_cooldown(&self) {
        self.port_mapping_unavailable_until.store(None);
    }

    fn effective_prefer_port_mapping(&self, prefer_port_mapping: bool) -> bool {
        if !prefer_port_mapping {
            return false;
        }
        let Some(until) = self.port_mapping_unavailable_until.load() else {
            return true;
        };
        if Instant::now() >= until {
            self.port_mapping_unavailable_until.store(None);
            true
        } else {
            false
        }
    }

    pub async fn start(&self) {
        let mut task_slot = self.cleanup_task.lock().await;
        if task_slot.as_ref().is_some_and(|task| !task.is_finished()) {
            return;
        }
        let listeners = self.listeners.clone();
        let retiring = self.retiring.clone();
        task_slot.replace(AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                crate::foundation::time::sleep(Duration::from_secs(5)).await;
                {
                    let mut retiring = retiring.lock().await;
                    let mut listeners = listeners.lock().await;
                    let mut index = 0;
                    while index < listeners.len() {
                        let listener = &listeners[index];
                        listener.hole_punch_observers.expire_prepared();
                        let active = listener.last_active_time.load().elapsed().as_secs() < 40
                            || listener.last_select_time.load().elapsed().as_secs() < 30;
                        if active {
                            index += 1;
                        } else {
                            retiring.push(listeners.remove(index));
                        }
                    }
                }
                drain_retiring_listeners(retiring.as_ref()).await;
            }
        })));
    }

    pub async fn stop(&self) {
        let mut cleanup_task = self.cleanup_task.lock().await;
        if let Some(cleanup_task) = cleanup_task.as_mut() {
            cleanup_task.abort();
            let _ = cleanup_task.await;
        }
        cleanup_task.take();
        drop(cleanup_task);

        {
            let mut pending = self.pending.lock().await;
            let mut retiring = self.retiring.lock().await;
            let mut listeners = self.listeners.lock().await;
            retiring.extend(std::mem::take(&mut *pending));
            retiring.extend(std::mem::take(&mut *listeners));
        }
        drain_retiring_listeners(self.retiring.as_ref()).await;
    }

    pub async fn add_listener(&self, listener: UdpPunchListener<R::Socket>) {
        let mut listeners = self.listeners.lock().await;
        listeners.push(Arc::new(UdpPunchListenerRecord::new(
            listener,
            self.transport_sink.clone(),
        )));
    }

    pub(super) async fn track_pending_listener(
        &self,
        listener: UdpPunchListener<R::Socket>,
    ) -> Arc<UdpPunchListenerRecord<R::Socket>> {
        let mut pending = self.pending.lock().await;
        let listener = Arc::new(UdpPunchListenerRecord::new(
            listener,
            self.transport_sink.clone(),
        ));
        pending.push(listener.clone());
        listener
    }

    pub(super) async fn promote_pending_listener(
        &self,
        listener: Arc<UdpPunchListenerRecord<R::Socket>>,
    ) {
        let mut pending = self.pending.lock().await;
        let mut listeners = self.listeners.lock().await;
        if let Some(index) = pending
            .iter()
            .position(|candidate| Arc::ptr_eq(candidate, &listener))
        {
            pending.remove(index);
            listeners.push(listener);
        }
    }

    pub(super) async fn retire_pending_listener(
        &self,
        listener: Arc<UdpPunchListenerRecord<R::Socket>>,
    ) {
        let mut pending = self.pending.lock().await;
        let mut retiring = self.retiring.lock().await;
        if let Some(index) = pending
            .iter()
            .position(|candidate| Arc::ptr_eq(candidate, &listener))
        {
            retiring.push(pending.remove(index));
        }
    }

    pub async fn find_listener(&self, addr: &SocketAddr) -> Option<Arc<R::Socket>> {
        let listeners = self.listeners.lock().await;

        let listener = listeners
            .iter()
            .find(|listener| listener.mapped_addr == *addr && listener.running.load())?;

        Some(listener.get_socket())
    }

    pub(super) async fn prepare_hole_punch(
        &self,
        addr: &SocketAddr,
        transaction_id: u32,
    ) -> anyhow::Result<()> {
        let listeners = self.listeners.lock().await;
        let listener = listeners
            .iter()
            .find(|listener| listener.mapped_addr == *addr && listener.running.load())
            .ok_or_else(|| anyhow::anyhow!("failed to find hole-punch listener"))?;
        listener
            .hole_punch_observers
            .prepare(transaction_id, PREPARED_CONE_PUNCH_TIMEOUT)?;
        Ok(())
    }

    pub(super) async fn observe_hole_punch(
        &self,
        addr: &SocketAddr,
        transaction_id: u32,
    ) -> anyhow::Result<(Arc<R::Socket>, crate::socket::udp::UdpHolePunchObserver)> {
        let listeners = self.listeners.lock().await;
        let listener = listeners
            .iter()
            .find(|listener| listener.mapped_addr == *addr && listener.running.load())
            .ok_or_else(|| anyhow::anyhow!("send_punch_packet_for_cone failed to find listener"))?;
        let observer = listener.hole_punch_observers.observe(transaction_id)?;
        Ok((listener.get_socket(), observer))
    }

    pub async fn select_listener(
        &self,
        force_new_listener: bool,
        prefer_port_mapping: bool,
    ) -> Option<SelectedUdpPunchListener<R::Socket>> {
        let mut force_new_listener = force_new_listener;
        let mut attempted_create = false;

        loop {
            let effective_prefer_port_mapping =
                self.effective_prefer_port_mapping(prefer_port_mapping);
            let (listener_count, has_reusable_listener, has_port_mapping_listener) = {
                let listeners = self.listeners.lock().await;
                let states = listener_reuse_states(listeners.as_slice());
                (
                    states.len(),
                    states.iter().any(can_reuse_public_listener),
                    states.iter().any(can_reuse_port_mapping_listener),
                )
            };
            let should_create = should_create_public_listener(
                listener_count,
                has_reusable_listener,
                has_port_mapping_listener,
                force_new_listener,
                effective_prefer_port_mapping,
            );

            let mut created_listener = false;
            if should_create && !attempted_create {
                // 单飞化监听器创建，避免并发打洞请求同时创建多个冗余监听器。
                let _create_guard = self.create_lock.lock().await;
                let effective_prefer_port_mapping =
                    self.effective_prefer_port_mapping(prefer_port_mapping);
                let recheck_create = {
                    let listeners = self.listeners.lock().await;
                    let states = listener_reuse_states(listeners.as_slice());
                    should_create_public_listener(
                        states.len(),
                        states.iter().any(can_reuse_public_listener),
                        states.iter().any(can_reuse_port_mapping_listener),
                        force_new_listener,
                        effective_prefer_port_mapping,
                    )
                };
                if recheck_create {
                    attempted_create = true;
                    tracing::warn!(
                        max_listeners = MAX_PUBLIC_UDP_HOLE_PUNCH_LISTENERS,
                        "creating udp hole punching listener"
                    );
                    match self.runtime.create_listener().await {
                        Ok(listener) => {
                            if listener.port_mapping_lease.is_some() {
                                self.port_mapping_unavailable_until.store(None);
                            } else if effective_prefer_port_mapping {
                                self.port_mapping_unavailable_until
                                    .store(Some(Instant::now() + PORT_MAPPING_RETRY_COOLDOWN));
                            }
                            self.add_listener(listener).await;
                            created_listener = true;
                        }
                        Err(err) => {
                            tracing::warn!(?err, "failed to create udp hole punching listener");
                        }
                    }
                }
            }

            let mut listeners = self.listeners.lock().await;
            let listener_count = listeners.len();
            let states = listener_reuse_states(listeners.as_slice());
            let effective_prefer_port_mapping =
                self.effective_prefer_port_mapping(prefer_port_mapping);
            let listener_idx = if effective_prefer_port_mapping {
                select_reusable_port_mapping_listener_idx(&states)
                    .or_else(|| {
                        if created_listener && states.last().is_some_and(can_reuse_public_listener)
                        {
                            Some(states.len() - 1)
                        } else {
                            None
                        }
                    })
                    .or_else(|| select_reusable_public_listener_idx(&states))
            } else if created_listener {
                listeners.len().checked_sub(1)
            } else {
                select_reusable_public_listener_idx(&states)
            };

            let Some(listener_idx) = listener_idx else {
                tracing::warn!(
                    ?force_new_listener,
                    ?prefer_port_mapping,
                    listener_count,
                    max_listeners = MAX_PUBLIC_UDP_HOLE_PUNCH_LISTENERS,
                    "no available udp hole punching listener with mapped address"
                );
                if !attempted_create
                    && should_retry_public_listener_selection(
                        force_new_listener,
                        listener_count,
                        effective_prefer_port_mapping,
                        has_port_mapping_listener,
                    )
                {
                    force_new_listener = true;
                    continue;
                }
                return None;
            };

            let listener = &mut listeners[listener_idx];
            if !can_reuse_public_listener(&listener.reuse_state()) {
                tracing::warn!(
                    ?force_new_listener,
                    ?prefer_port_mapping,
                    listener_count,
                    max_listeners = MAX_PUBLIC_UDP_HOLE_PUNCH_LISTENERS,
                    "selected udp hole punching listener is not reusable"
                );
                return None;
            }

            return Some(SelectedUdpPunchListener {
                socket: listener.get_socket(),
                mapped_addr: listener.mapped_addr,
            });
        }
    }
}

pub(super) struct UdpPunchListenerRecord<S> {
    pub(super) socket: Arc<S>,
    hole_punch_observers: crate::socket::udp::UdpHolePunchObserverRegistry,
    tasks: Mutex<JoinSet<()>>,
    connection_tasks: Arc<Mutex<JoinSet<()>>>,
    running: Arc<AtomicCell<bool>>,
    pub(super) mapped_addr: SocketAddr,
    pub(super) has_port_mapping_lease: bool,
    _port_mapping_lease: Option<Box<dyn UdpPortMappingLease>>,
    conn_counter: Arc<dyn ListenerConnectionCounter>,

    _listen_time: Instant,
    last_select_time: AtomicCell<Instant>,
    last_active_time: Arc<AtomicCell<Instant>>,
}

impl<S> UdpPunchListenerRecord<S>
where
    S: VirtualUdpSocket + 'static,
{
    fn new<T>(listener: UdpPunchListener<S>, transport_sink: Arc<T>) -> Self
    where
        T: UdpHolePunchTransportSink + 'static,
    {
        let UdpPunchListener {
            socket,
            hole_punch_observers,
            mapped_addr,
            conn_counter,
            mut acceptor,
            port_mapping_lease,
        } = listener;

        let running = Arc::new(AtomicCell::new(true));
        let running_clone = running.clone();
        let mut tasks = JoinSet::new();
        let connection_tasks = Arc::new(Mutex::new(JoinSet::new()));
        let accept_connection_tasks = connection_tasks.clone();

        tasks.spawn(async move {
            while let Ok(socket) = acceptor.accept().await {
                tracing::warn!(?socket, "udp hole punching listener got peer connection");
                let (connected, requested_url) = socket.into_connected();
                let transport_sink = transport_sink.clone();
                let mut connection_tasks = accept_connection_tasks.lock().await;
                while connection_tasks.try_join_next().is_some() {}
                connection_tasks.spawn(async move {
                    if let Err(err) = transport_sink
                        .add_server_transport(connected, requested_url)
                        .await
                    {
                        tracing::error!(
                            ?err,
                            "failed to upgrade or add server UDP hole-punch transport"
                        );
                    }
                });
            }

            running_clone.store(false);
        });

        let last_active_time = Arc::new(AtomicCell::new(Instant::now()));
        let conn_counter_clone = conn_counter.clone();
        let last_active_time_clone = last_active_time.clone();
        tasks.spawn(async move {
            loop {
                crate::foundation::time::sleep(Duration::from_secs(5)).await;
                if conn_counter_clone.get().unwrap_or(0) != 0 {
                    last_active_time_clone.store(Instant::now());
                }
            }
        });

        tracing::warn!(?mapped_addr, "udp hole punching listener started");

        Self {
            socket,
            hole_punch_observers,
            tasks: Mutex::new(tasks),
            connection_tasks,
            running,
            mapped_addr,
            has_port_mapping_lease: port_mapping_lease.is_some(),
            _port_mapping_lease: port_mapping_lease,
            conn_counter,

            _listen_time: Instant::now(),
            last_select_time: AtomicCell::new(Instant::now()),
            last_active_time,
        }
    }

    fn get_socket(&self) -> Arc<S> {
        self.last_select_time.store(Instant::now());
        self.socket.clone()
    }

    pub(super) fn conn_count(&self) -> usize {
        self.conn_counter.get().unwrap_or(0) as usize
    }

    fn reuse_state(&self) -> ReusableUdpPunchListener {
        ReusableUdpPunchListener {
            running: self.running.load(),
            mapped_addr: self.mapped_addr,
            has_port_mapping_lease: self.has_port_mapping_lease,
            last_active_time: self.last_active_time.load(),
        }
    }

    async fn stop(&self) {
        let mut tasks = self.tasks.lock().await;
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        drop(tasks);

        let mut connection_tasks = self.connection_tasks.lock().await;
        connection_tasks.abort_all();
        while connection_tasks.join_next().await.is_some() {}
        self.running.store(false);
    }
}

pub(super) async fn drain_retiring_listeners<S>(
    retiring: &Mutex<Vec<Arc<UdpPunchListenerRecord<S>>>>,
) where
    S: VirtualUdpSocket + 'static,
{
    loop {
        let listener = retiring.lock().await.first().cloned();
        let Some(listener) = listener else {
            return;
        };
        listener.stop().await;
        let mut retiring = retiring.lock().await;
        if let Some(index) = retiring
            .iter()
            .position(|candidate| Arc::ptr_eq(candidate, &listener))
        {
            retiring.remove(index);
        }
    }
}

fn listener_reuse_states<S>(
    listeners: &[Arc<UdpPunchListenerRecord<S>>],
) -> Vec<ReusableUdpPunchListener>
where
    S: VirtualUdpSocket + 'static,
{
    listeners
        .iter()
        .map(|listener| listener.reuse_state())
        .collect()
}
