mod aqm;
#[cfg(test)]
mod tests;

use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU32, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use futures::SinkExt;
use tokio::{
    sync::mpsc::{Receiver, Sender, channel, error::TrySendError},
    task::JoinHandle,
};

use self::aqm::CodelAqm;
use crate::{
    foundation::time::{Instant, Sleep, sleep, timeout},
    packet::{
        PacketType, ZCPacket,
        traffic::{TrafficKind, is_control_zc_packet, traffic_kind},
    },
    proto::common::TunnelInfo,
    tunnel::{Tunnel, TunnelError, ZCPacketSink, ZCPacketStream},
};

const ORDINARY_QUEUE_CAPACITY: usize = 32;
const CONTROL_QUEUE_CAPACITY: usize = 64;
const HEARTBEAT_QUEUE_CAPACITY: usize = 8;
pub(crate) const NETWORK_QUEUE_SLOTS: usize = 480;
/// 单条连接从共享池借用的上限，防止单条卡顿 TCP 独吞整网队列槽位。
const MAX_CONN_BORROW_SLOTS: usize = 160;
const FLUSH_MAX_PACKETS: usize = 16;
const FLUSH_MAX_BYTES: usize = 24 * 1024;

/// 轻量无锁队列槽位池，替代 Tokio `OwnedSemaphorePermit` 以消除热路径信号量等待队列开销。
pub(crate) struct AtomicSlotPool {
    available: AtomicUsize,
}

impl AtomicSlotPool {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            available: AtomicUsize::new(capacity),
        }
    }

    #[inline]
    pub(crate) fn try_acquire(self: &Arc<Self>) -> Option<AtomicSlotPermit> {
        let mut current = self.available.load(Ordering::Relaxed);
        loop {
            if current == 0 {
                return None;
            }
            match self.available.compare_exchange_weak(
                current,
                current - 1,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(AtomicSlotPermit { pool: self.clone() }),
                Err(actual) => current = actual,
            }
        }
    }

    #[inline]
    pub(crate) fn available_permits(&self) -> usize {
        self.available.load(Ordering::Relaxed)
    }
}

pub(crate) struct AtomicSlotPermit {
    pool: Arc<AtomicSlotPool>,
}

impl Drop for AtomicSlotPermit {
    #[inline]
    fn drop(&mut self) {
        self.pool.available.fetch_add(1, Ordering::Release);
    }
}

enum SlotGrant {
    Single {
        _base: AtomicSlotPermit,
    },
    Borrowed {
        _conn_cap: AtomicSlotPermit,
        _network: AtomicSlotPermit,
    },
}

/// 非阻塞发送的结果，队列满或已关闭时原样归还数据包以便调用方零丢包回退。
pub enum TrySendOutcome {
    /// 已成功写入队列。
    Sent,
    /// 队列已满，原样归还数据包。
    BufferFull(ZCPacket),
    /// 队列已关闭，原样归还数据包。
    Shutdown(ZCPacket),
}

enum PreparedSend<'a> {
    Ready(&'a Sender<QueuedPacket>, QueuedPacket),
    BufferFull(ZCPacket),
    Shutdown(ZCPacket),
}

struct QueuedPacket {
    packet: ZCPacket,
    _slot: Option<SlotGrant>,
    enqueued_at: Option<Instant>,
}

pub(crate) fn is_heartbeat(packet: &ZCPacket) -> bool {
    packet.peer_manager_header().is_some_and(|header| {
        header.packet_type == PacketType::Ping as u8 || header.packet_type == PacketType::Pong as u8
    })
}

fn is_control_plane(packet: &ZCPacket) -> bool {
    !is_heartbeat(packet) && is_control_zc_packet(packet)
}

fn can_expire(packet: &ZCPacket) -> bool {
    let Some(header) = packet.peer_manager_header() else {
        return false;
    };
    if header.packet_type == PacketType::ForeignNetworkPacket as u8 {
        return !header.is_encrypted()
            && packet
                .foreign_network_inner_packet_type()
                .is_some_and(|kind| traffic_kind(kind) == TrafficKind::Data);
    }
    traffic_kind(header.packet_type) == TrafficKind::Data
}

/// 基于三级优先级队列（Heartbeat > Control > Data）的隧道发送端。
#[derive(Clone)]
pub struct MpscTunnelSender {
    sender: Sender<QueuedPacket>,
    control: Option<Sender<QueuedPacket>>,
    heartbeat: Option<Sender<QueuedPacket>>,
    base_slots: Option<Arc<AtomicSlotPool>>,
    borrow_slots: Option<Arc<AtomicSlotPool>>,
    network_slots: Option<Arc<OnceLock<Arc<AtomicSlotPool>>>>,
    max_queue_delay_us: Option<Arc<AtomicU32>>,
}

impl MpscTunnelSender {
    pub(crate) fn set_network_slots(&mut self, slots: Arc<AtomicSlotPool>) {
        if let Some(cell) = &self.network_slots {
            let _ = cell.set(slots);
        } else {
            let cell = OnceLock::new();
            let _ = cell.set(slots);
            self.network_slots = Some(Arc::new(cell));
        }
    }

    pub(crate) fn set_max_queue_delay_us(&self, delay: u32) {
        if let Some(max_queue_delay_us) = &self.max_queue_delay_us {
            max_queue_delay_us.store(delay, Ordering::Relaxed);
        }
    }

    /// 返回当前数据队列的压力千分比（0..=1000），供选路与自适应 FEC 无锁读取。
    pub fn queue_pressure_permille(&self) -> u16 {
        let Some(base_slots) = &self.base_slots else {
            return 0;
        };
        let used_base = ORDINARY_QUEUE_CAPACITY.saturating_sub(base_slots.available_permits());
        let (used_borrow, borrow_avail) = self
            .borrow_slots
            .as_ref()
            .map(|pool| {
                let avail = pool.available_permits();
                (MAX_CONN_BORROW_SLOTS.saturating_sub(avail), avail)
            })
            .unwrap_or((0, 0));
        let extra_headroom = self
            .network_slots
            .as_ref()
            .and_then(|cell| cell.get())
            .map(|pool| borrow_avail.min(pool.available_permits()))
            .unwrap_or(0);
        let cap = ORDINARY_QUEUE_CAPACITY + used_borrow + extra_headroom;
        if cap == 0 {
            return 0;
        }
        (((used_base + used_borrow) * 1000) / cap).min(1000) as u16
    }

    fn prepare(&self, packet: ZCPacket) -> PreparedSend<'_> {
        if let Some(heartbeat) = &self.heartbeat
            && is_heartbeat(&packet)
        {
            return PreparedSend::Ready(
                heartbeat,
                QueuedPacket {
                    packet,
                    _slot: None,
                    enqueued_at: None,
                },
            );
        }
        if let Some(control) = &self.control
            && is_control_plane(&packet)
        {
            if control.is_closed() {
                return PreparedSend::Shutdown(packet);
            }
            return PreparedSend::Ready(
                control,
                QueuedPacket {
                    packet,
                    _slot: None,
                    enqueued_at: None,
                },
            );
        }
        if self.sender.is_closed() {
            return PreparedSend::Shutdown(packet);
        }
        let slot = if let Some(base_slots) = &self.base_slots {
            let grant = base_slots
                .try_acquire()
                .map(|_base| SlotGrant::Single { _base })
                .or_else(|| {
                    let conn_cap = self.borrow_slots.as_ref()?.try_acquire()?;
                    let network = self.network_slots.as_ref()?.get()?.try_acquire()?;
                    Some(SlotGrant::Borrowed {
                        _conn_cap: conn_cap,
                        _network: network,
                    })
                });
            match grant {
                Some(grant) => Some(grant),
                None => return PreparedSend::BufferFull(packet),
            }
        } else {
            None
        };
        let enqueued_at = (slot.is_some()
            && self
                .max_queue_delay_us
                .as_ref()
                .is_some_and(|delay| delay.load(Ordering::Relaxed) != 0)
            && can_expire(&packet))
        .then(Instant::now);
        PreparedSend::Ready(
            &self.sender,
            QueuedPacket {
                packet,
                _slot: slot,
                enqueued_at,
            },
        )
    }

    /// 等待容量并发送一个包。
    pub async fn send(&self, item: ZCPacket) -> Result<(), TunnelError> {
        let (sender, item) = match self.prepare(item) {
            PreparedSend::Ready(sender, item) => (sender, item),
            PreparedSend::BufferFull(_) => return Err(TunnelError::BufferFull),
            PreparedSend::Shutdown(_) => return Err(TunnelError::Shutdown),
        };
        match sender.try_send(item) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(item)) => {
                sender.send(item).await.map_err(|_| TunnelError::Shutdown)
            }
            Err(TrySendError::Closed(_)) => Err(TunnelError::Shutdown),
        }
    }

    /// 尝试立即发送一个包。
    pub fn try_send(&self, item: ZCPacket) -> Result<(), TunnelError> {
        match self.try_send_or_return(item) {
            TrySendOutcome::Sent => Ok(()),
            TrySendOutcome::BufferFull(_) => Err(TunnelError::BufferFull),
            TrySendOutcome::Shutdown(_) => Err(TunnelError::Shutdown),
        }
    }

    /// 尝试立即发送一个包，失败时归还原始包以便调用方零丢包回退到兄弟连接或中继。
    pub fn try_send_or_return(&self, item: ZCPacket) -> TrySendOutcome {
        let (sender, item) = match self.prepare(item) {
            PreparedSend::Ready(sender, item) => (sender, item),
            PreparedSend::BufferFull(packet) => return TrySendOutcome::BufferFull(packet),
            PreparedSend::Shutdown(packet) => return TrySendOutcome::Shutdown(packet),
        };
        match sender.try_send(item) {
            Ok(()) => TrySendOutcome::Sent,
            Err(TrySendError::Full(queued)) => TrySendOutcome::BufferFull(queued.packet),
            Err(TrySendError::Closed(queued)) => TrySendOutcome::Shutdown(queued.packet),
        }
    }

    pub(crate) fn should_yield_after_send(&self) -> bool {
        let depth = self.sender.max_capacity() - self.sender.capacity();
        depth >= ORDINARY_QUEUE_CAPACITY && depth.is_multiple_of(ORDINARY_QUEUE_CAPACITY)
    }
}

/// 写入连接时按优先级出队并展开分片批次，保证心跳 > 控制面 > 数据面。
pub(crate) struct MpscTunnelReceiver {
    receiver: Receiver<QueuedPacket>,
    control: Option<Receiver<QueuedPacket>>,
    heartbeat: Option<Receiver<QueuedPacket>>,
    max_queue_delay_us: Option<Arc<AtomicU32>>,
    aqm: CodelAqm,
    control_pending: std::vec::IntoIter<ZCPacket>,
    data_pending: std::vec::IntoIter<ZCPacket>,
}

impl MpscTunnelReceiver {
    pub(crate) fn channel(connection: bool) -> (MpscTunnelSender, Self) {
        let (sender, receiver) = channel(if connection {
            ORDINARY_QUEUE_CAPACITY + MAX_CONN_BORROW_SLOTS
        } else {
            ORDINARY_QUEUE_CAPACITY
        });
        let (control_tx, control_rx) = if connection {
            let (tx, rx) = channel(CONTROL_QUEUE_CAPACITY);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let (heartbeat_tx, heartbeat_rx) = if connection {
            let (tx, rx) = channel(HEARTBEAT_QUEUE_CAPACITY);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let max_queue_delay_us = connection.then(|| Arc::new(AtomicU32::new(0)));
        (
            MpscTunnelSender {
                sender,
                control: control_tx,
                heartbeat: heartbeat_tx,
                base_slots: connection
                    .then(|| Arc::new(AtomicSlotPool::new(ORDINARY_QUEUE_CAPACITY))),
                borrow_slots: connection
                    .then(|| Arc::new(AtomicSlotPool::new(MAX_CONN_BORROW_SLOTS))),
                network_slots: connection.then(|| Arc::new(OnceLock::new())),
                max_queue_delay_us: max_queue_delay_us.clone(),
            },
            Self {
                receiver,
                control: control_rx,
                heartbeat: heartbeat_rx,
                max_queue_delay_us,
                aqm: CodelAqm::default(),
                control_pending: Vec::new().into_iter(),
                data_pending: Vec::new().into_iter(),
            },
        )
    }

    fn dequeue_control(&mut self, queued: QueuedPacket) -> ZCPacket {
        let QueuedPacket { mut packet, .. } = queued;
        if self.heartbeat.is_some() {
            self.control_pending = packet.take_batch();
        }
        packet
    }

    fn dequeue_data(&mut self, queued: QueuedPacket) -> Option<ZCPacket> {
        if let Some(enqueued_at) = queued.enqueued_at
            && let Some(max_queue_delay_us) = &self.max_queue_delay_us
        {
            let limit_us = max_queue_delay_us.load(Ordering::Relaxed);
            if limit_us != 0 {
                let now = Instant::now();
                let sojourn = now.saturating_duration_since(enqueued_at);
                if self.aqm.should_drop(now, sojourn, limit_us) {
                    tracing::trace!(?sojourn, limit_us, "dropping congested peer data packet");
                    return None;
                }
            } else {
                self.aqm.reset();
            }
        }

        let QueuedPacket { mut packet, .. } = queued;
        if self.heartbeat.is_some() {
            self.data_pending = packet.take_batch();
        }
        Some(packet)
    }

    fn has_pending_batch(&self) -> bool {
        !self.control_pending.as_slice().is_empty() || !self.data_pending.as_slice().is_empty()
    }

    pub(crate) fn try_recv(&mut self) -> Option<ZCPacket> {
        loop {
            if let Some(heartbeat) = &mut self.heartbeat
                && let Ok(packet) = heartbeat.try_recv()
            {
                return Some(packet.packet);
            }
            if let Some(packet) = self.control_pending.next() {
                if self.control_pending.as_slice().is_empty() {
                    self.control_pending = Vec::new().into_iter();
                }
                return Some(packet);
            }
            if let Some(control) = &mut self.control
                && let Ok(queued) = control.try_recv()
            {
                return Some(self.dequeue_control(queued));
            }
            if let Some(packet) = self.data_pending.next() {
                if self.data_pending.as_slice().is_empty() {
                    self.data_pending = Vec::new().into_iter();
                }
                return Some(packet);
            }
            let queued = self.receiver.try_recv().ok()?;
            if let Some(packet) = self.dequeue_data(queued) {
                return Some(packet);
            }
        }
    }

    pub(crate) async fn recv(&mut self) -> Option<ZCPacket> {
        loop {
            if let Some(packet) = self.try_recv() {
                return Some(packet);
            }
            match (&mut self.heartbeat, &mut self.control) {
                (Some(heartbeat), Some(control)) => {
                    enum Tier {
                        Heartbeat(Option<QueuedPacket>),
                        Control(Option<QueuedPacket>),
                        Data(Option<QueuedPacket>),
                    }
                    let tier = tokio::select! {
                        biased;
                        packet = heartbeat.recv() => Tier::Heartbeat(packet),
                        packet = control.recv() => Tier::Control(packet),
                        packet = self.receiver.recv() => Tier::Data(packet),
                    };
                    match tier {
                        Tier::Heartbeat(Some(queued)) => return Some(queued.packet),
                        Tier::Control(Some(queued)) => return Some(self.dequeue_control(queued)),
                        Tier::Data(Some(queued)) => {
                            if let Some(packet) = self.dequeue_data(queued) {
                                return Some(packet);
                            }
                        }
                        Tier::Heartbeat(None) | Tier::Control(None) | Tier::Data(None) => {
                            return None;
                        }
                    }
                }
                _ => {
                    let queued = self.receiver.recv().await?;
                    if let Some(packet) = self.dequeue_data(queued) {
                        return Some(packet);
                    }
                }
            }
        }
    }

    pub(crate) fn close(&mut self) {
        self.receiver.close();
        if let Some(control) = &mut self.control {
            control.close();
        }
        if let Some(heartbeat) = &mut self.heartbeat {
            heartbeat.close();
        }
    }
}

/// 以消息队列承载节点包的隧道。
pub struct MpscTunnel<T> {
    tx: Option<MpscTunnelSender>,
    tunnel: T,
    stream: Option<Pin<Box<dyn ZCPacketStream>>>,
    task: JoinHandle<()>,
}

impl<T: Tunnel> MpscTunnel<T> {
    /// 为给定隧道添加发送队列，并设置可选的发送超时。
    pub fn new(tunnel: T, send_timeout: Option<Duration>) -> Self {
        Self::new_inner(tunnel, send_timeout, MpscTunnelReceiver::channel(false))
    }

    pub(crate) fn new_peer_conn(tunnel: T, send_timeout: Duration) -> Self {
        Self::new_inner(
            tunnel,
            Some(send_timeout),
            MpscTunnelReceiver::channel(true),
        )
    }

    fn new_inner(
        tunnel: T,
        send_timeout: Option<Duration>,
        (tx, mut rx): (MpscTunnelSender, MpscTunnelReceiver),
    ) -> Self {
        let (stream, mut sink) = tunnel.split();

        let task = tokio::spawn(async move {
            let mut timeout_sleep = send_timeout.map(|_| Box::pin(sleep(Duration::ZERO)));
            loop {
                if let Err(e) = Self::forward_one_round(
                    &mut rx,
                    &mut sink,
                    send_timeout,
                    timeout_sleep.as_mut(),
                )
                .await
                {
                    tracing::error!(?e, "forward error");
                    break;
                }
            }
            rx.close();
            drop(rx);
            let close_ret = timeout(Duration::from_secs(5), sink.close()).await;
            tracing::warn!(?close_ret, "mpsc close sink");
        });

        Self {
            tx: Some(tx),
            tunnel,
            stream: Some(stream),
            task,
        }
    }

    async fn forward_one_round(
        rx: &mut MpscTunnelReceiver,
        sink: &mut Pin<Box<dyn ZCPacketSink>>,
        send_timeout_ms: Option<Duration>,
        timeout_sleep: Option<&mut Pin<Box<Sleep>>>,
    ) -> Result<(), TunnelError> {
        let item = rx.recv().await.ok_or(TunnelError::Shutdown)?;
        if let (Some(timeout_ms), Some(sleep_timer)) = (send_timeout_ms, timeout_sleep) {
            Self::forward_one_round_with_timeout(rx, sink, item, timeout_ms, sleep_timer).await
        } else {
            Self::forward_one_round_no_timeout(rx, sink, item).await
        }
    }

    async fn forward_one_round_no_timeout(
        rx: &mut MpscTunnelReceiver,
        sink: &mut Pin<Box<dyn ZCPacketSink>>,
        initial_item: ZCPacket,
    ) -> Result<(), TunnelError> {
        let connection = rx.heartbeat.is_some();
        let heartbeat = connection && is_heartbeat(&initial_item);
        let mut batch_bytes = initial_item.buf_len();
        sink.feed(initial_item).await?;
        if heartbeat {
            return sink.flush().await;
        }

        // 同时以包数和字节预算限制合批规模，避免慢链路与心跳在 FramedWriter 内被大批量数据阻塞。
        let limit = if !connection {
            usize::MAX
        } else if rx.has_pending_batch() {
            8
        } else {
            FLUSH_MAX_PACKETS
        };
        for _ in 1..limit {
            if connection && batch_bytes >= FLUSH_MAX_BYTES {
                break;
            }
            let Some(item) = rx.try_recv() else {
                break;
            };
            let heartbeat = connection && is_heartbeat(&item);
            batch_bytes += item.buf_len();
            if let Err(e) = sink.feed(item).await {
                tracing::error!(?e, "feed error");
                return Err(e);
            }
            if heartbeat {
                break;
            }
        }

        sink.flush().await
    }

    async fn forward_one_round_with_timeout(
        rx: &mut MpscTunnelReceiver,
        sink: &mut Pin<Box<dyn ZCPacketSink>>,
        initial_item: ZCPacket,
        timeout_ms: Duration,
        sleep_timer: &mut Pin<Box<Sleep>>,
    ) -> Result<(), TunnelError> {
        let fut = Self::forward_one_round_no_timeout(rx, sink, initial_item);
        tokio::pin!(fut);
        // 绝大多数批次在首次轮询即可直接落盘，仅在底层真正背压挂起时才惰性读取时钟并武装复用定时器。
        let mut armed = false;
        let result = std::future::poll_fn(|cx: &mut Context<'_>| {
            if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                return Poll::Ready(Ok(res));
            }
            if !armed {
                sleep_timer.as_mut().reset(Instant::now() + timeout_ms);
                armed = true;
            }
            if sleep_timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(()));
            }
            Poll::Pending
        })
        .await;
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                tracing::error!(?e, "forward error");
                Err(e)
            }
            Err(()) => {
                tracing::error!("forward timeout");
                let Err(elapsed) = timeout(Duration::ZERO, std::future::pending::<()>()).await
                else {
                    unreachable!("zero-timeout pending future always elapses");
                };
                Err(elapsed.into())
            }
        }
    }

    /// 取出或访问隧道接收流。
    pub fn get_stream(&mut self) -> Pin<Box<dyn ZCPacketStream>> {
        self.stream
            .take()
            .expect("mpsc tunnel stream already taken")
    }

    /// 取得隧道发送端。
    pub fn get_sink(&self) -> MpscTunnelSender {
        self.tx
            .as_ref()
            .expect("mpsc tunnel sender already closed")
            .clone()
    }

    /// 关闭消息队列隧道。
    pub fn close(&mut self) {
        self.tx.take();
        self.task.abort();
    }

    /// 返回隧道端点元数据。
    pub fn tunnel_info(&self) -> Option<TunnelInfo> {
        self.tunnel.info()
    }
}

impl<T> Drop for MpscTunnel<T> {
    fn drop(&mut self) {
        self.task.abort();
    }
}
