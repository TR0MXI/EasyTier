use crate::events::{CoreEvent, CoreEventSink};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use arc_swap::ArcSwapOption;
use crossbeam_utils::atomic::AtomicCell;
use dashmap::DashSet;
use parking_lot::{Mutex, MutexGuard, RwLock};

use tokio::{select, sync::mpsc};

use tracing::Instrument;

use super::{
    peer_conn::PeerConn,
    peer_flow::FlowBindings,
    selection::{conn_selection_key, should_migrate_flow, should_switch_default},
};
use crate::config::PeerConnId;
use crate::foundation::time::Instant;
use crate::peers::{PacketRecvChan, recv_queue::PeerReceiveQueue, util::shrink_dashmap};
use crate::{
    config::PeerId,
    foundation::{RapidDashMap, small_map_shard_amount},
    packet::{FlowKey, ZCPacket},
    peers::error::Error,
    proto::{core_peer::peer::PeerConnInfo, peer_rpc::PeerIdentityType},
};
use tokio_util::task::AbortOnDropHandle;

type ArcPeerConn = Arc<PeerConn>;
type ConnMap = Arc<RapidDashMap<PeerConnId, ArcPeerConn>>;

const FLOW_MIGRATION_COOLDOWN: Duration = Duration::from_secs(20);
/// 因连续超时或高丢包断连后，对该对端后续重建直连启用健康考察期的时间窗口。
pub(super) const FLAP_PROBATION_WINDOW: Duration = Duration::from_secs(60);
const FLAP_LOSS_THRESHOLD_BPS: u32 = 1_000; // 10%

pub(super) type FlapProbationMap = Arc<RapidDashMap<PeerId, Instant>>;

fn select_best_conn(conns: &ConnMap) -> Option<ArcPeerConn> {
    conns
        .iter()
        .filter(|entry| !entry.value().is_closed())
        .min_by_key(|entry| {
            let conn = entry.value();
            conn_selection_key(conn.link_quality_snapshot(), conn.is_hole_punched())
        })
        .map(|entry| entry.value().clone())
}

pub struct Peer {
    pub peer_node_id: PeerId,
    conns: ConnMap,
    events: Arc<dyn CoreEventSink>,

    packet_recv_chan: PacketRecvChan,
    data_queue: Option<PeerReceiveQueue>,

    close_event_sender: mpsc::Sender<PeerConnId>,
    #[allow(dead_code)]
    close_event_listener: AbortOnDropHandle<()>,

    shutdown_notifier: Arc<tokio::sync::Notify>,

    default_conn: Arc<ArcSwapOption<PeerConn>>,
    default_conn_update_lock: Arc<Mutex<()>>,
    conn_count: Arc<AtomicUsize>,
    flow_bindings: FlowBindings,
    data_active: Arc<AtomicBool>,
    peer_identity_type: Arc<AtomicCell<Option<PeerIdentityType>>>,
    peer_public_key: Arc<RwLock<Option<Vec<u8>>>>,
    #[allow(dead_code)]
    link_monitor_task: AbortOnDropHandle<()>,
}

impl Peer {
    pub(super) fn new(
        peer_node_id: PeerId,
        packet_recv_chan: PacketRecvChan,
        data_queue: Option<PeerReceiveQueue>,
        events: Arc<dyn CoreEventSink>,
        empty_peer_notify: Option<Arc<tokio::sync::Notify>>,
        flap_probation: Option<FlapProbationMap>,
    ) -> Self {
        let conns: ConnMap = Arc::new(RapidDashMap::with_hasher_and_shard_amount(
            Default::default(),
            small_map_shard_amount(),
        ));
        let (close_event_sender, mut close_event_receiver) = mpsc::channel(10);
        let shutdown_notifier = Arc::new(tokio::sync::Notify::new());
        let peer_identity_type = Arc::new(AtomicCell::new(None));
        let peer_identity_type_copy = peer_identity_type.clone();
        let peer_public_key = Arc::new(RwLock::new(None));
        let peer_public_key_copy = peer_public_key.clone();
        let default_conn = Arc::new(ArcSwapOption::empty());
        let default_conn_update_lock = Arc::new(Mutex::new(()));
        let conn_count = Arc::new(AtomicUsize::new(0));
        let data_active = Arc::new(AtomicBool::new(false));

        let conns_copy = conns.clone();
        let shutdown_notifier_copy = shutdown_notifier.clone();
        let connection_events = events.clone();
        let default_conn_copy = default_conn.clone();
        let default_conn_update_lock_copy = default_conn_update_lock.clone();
        let conn_count_copy = conn_count.clone();
        let empty_peer_notify_copy = empty_peer_notify.clone();
        let close_event_listener = AbortOnDropHandle::new(tokio::spawn(
            async move {
                loop {
                    select! {
                        ret = close_event_receiver.recv() => {
                            let Some(ret) = ret else {
                                break;
                            };
                            tracing::warn!(
                                ?peer_node_id,
                                ?ret,
                                "notified that peer conn is closed",
                            );

                            let removed_conn = {
                                let _update_guard = default_conn_update_lock_copy.lock();
                                let removed_conn = conns_copy.remove(&ret);
                                if let Some((_, conn)) = removed_conn.as_ref() {
                                    conn_count_copy.fetch_sub(1, Ordering::Release);
                                    let cached_conn = default_conn_copy.load();
                                    if cached_conn
                                        .as_ref()
                                        .is_some_and(|cached| Arc::ptr_eq(cached, conn))
                                    {
                                        default_conn_copy.store(None);
                                    }
                                }
                                removed_conn
                            };

                            if let Some((_, conn)) = removed_conn {
                                if let Some(probation_map) = &flap_probation {
                                    let snap = conn.link_quality_snapshot();
                                    if !snap.is_healthy()
                                        || snap.short_loss_bps >= FLAP_LOSS_THRESHOLD_BPS
                                    {
                                        probation_map.insert(
                                            peer_node_id,
                                            Instant::now() + FLAP_PROBATION_WINDOW,
                                        );
                                    }
                                }
                                connection_events.emit(CoreEvent::PeerConnRemoved(
                                    conn.get_conn_info(),
                                ));
                                shrink_dashmap(&conns_copy, Some(4));
                                if conns_copy.is_empty() {
                                    peer_identity_type_copy.store(None);
                                    *peer_public_key_copy.write() = None;
                                    if let Some(notify) = &empty_peer_notify_copy {
                                        notify.notify_one();
                                    }
                                }
                            }
                        }

                        _ = shutdown_notifier_copy.notified() => {
                            close_event_receiver.close();
                            tracing::warn!(?peer_node_id, "peer close event listener notified");
                        }
                    }
                }
                tracing::info!("peer {} close event listener exit", peer_node_id);
            }
            .instrument(tracing::info_span!(
                "peer_close_event_listener",
                ?peer_node_id,
            )),
        ));

        let conns_copy = conns.clone();
        let default_conn_copy = default_conn.clone();
        let default_conn_update_lock_copy = default_conn_update_lock.clone();
        let data_active_copy = data_active.clone();
        let link_monitor_task = AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                crate::foundation::time::sleep(Duration::from_secs(2)).await;
                let active = data_active_copy.swap(false, Ordering::Relaxed);
                let conn_len = conns_copy.len();
                let fast_ping = conn_len > 1 && active;
                for conn in conns_copy.iter() {
                    conn.set_ping_activity(fast_ping, active);
                }
                if conn_len > 1 {
                    let _guard = default_conn_update_lock_copy.lock();
                    let best = select_best_conn(&conns_copy);
                    let current = default_conn_copy.load_full();
                    match (current, best) {
                        (Some(cur), Some(cand))
                            if !cur.is_closed()
                                && !Arc::ptr_eq(&cur, &cand)
                                && should_switch_default(
                                    (cur.link_quality_snapshot(), cur.is_hole_punched()),
                                    (cand.link_quality_snapshot(), cand.is_hole_punched()),
                                ) =>
                        {
                            default_conn_copy.store(Some(cand));
                        }
                        (cur, Some(cand)) if cur.as_ref().is_none_or(|c| c.is_closed()) => {
                            default_conn_copy.store(Some(cand));
                        }
                        _ => {}
                    }
                }
            }
        }));

        Peer {
            peer_node_id,
            conns,
            packet_recv_chan,
            data_queue,
            events,

            close_event_sender,
            close_event_listener,

            shutdown_notifier,
            default_conn,
            default_conn_update_lock,
            conn_count,
            flow_bindings: FlowBindings::default(),
            data_active,
            peer_identity_type,
            peer_public_key,
            link_monitor_task,
        }
    }

    pub fn add_peer_conn(&self, mut conn: PeerConn) -> Result<(), Error> {
        let conn_identity_type = conn.get_peer_identity_type();
        let peer_identity_type = self.peer_identity_type.load();
        if let Some(peer_identity_type) = peer_identity_type
            && peer_identity_type != conn_identity_type
        {
            return Err(Error::SecretKeyError(format!(
                "peer identity type mismatch. peer: {:?}, conn: {:?}",
                peer_identity_type, conn_identity_type
            )));
        }

        let close_notifier = conn.get_close_notifier();
        let conn_info = conn.get_conn_info();
        let conn_pubkey = conn_info.noise_remote_static_pubkey.clone();
        {
            let mut peer_pubkey = self.peer_public_key.write();
            if let Some(existing_pubkey) = peer_pubkey.as_ref()
                && existing_pubkey != &conn_pubkey
            {
                return Err(Error::SecretKeyError(format!(
                    "peer public key mismatch. peer_id: {}, existing_len: {}, new_len: {}",
                    self.peer_node_id,
                    existing_pubkey.len(),
                    conn_pubkey.len()
                )));
            }
            // 在节点级身份与公钥校验均通过后、发布连接前绑定共享会话静态公钥，
            // 避免因旧明文连接或身份冲突被拒绝的 Noise 连接污染未绑定的会话条目。
            conn.bind_session_peer_static_pubkey()?;
            if peer_pubkey.is_none() {
                *peer_pubkey = Some(conn_pubkey);
            }
        }
        if peer_identity_type.is_none() {
            self.peer_identity_type.store(Some(conn_identity_type));
        }

        let data_sender = self
            .data_queue
            .as_ref()
            .filter(|_| self.peer_node_id == conn.get_peer_id())
            .map(|queue| queue.sender.clone());
        conn.start_recv_loop_with_data_queue(self.packet_recv_chan.clone(), data_sender);
        conn.start_pingpong();
        if self
            .conns
            .insert(conn.get_conn_id(), Arc::new(conn))
            .is_none()
        {
            let new_count = self.conn_count.fetch_add(1, Ordering::Release) + 1;
            if new_count > 1 && self.data_active.load(Ordering::Relaxed) {
                for entry in self.conns.iter() {
                    entry.value().enable_fast_ping();
                }
            }
        }

        let close_event_sender = self.close_event_sender.clone();
        tokio::spawn(async move {
            let conn_id = close_notifier.get_conn_id();
            if let Some(mut waiter) = close_notifier.get_waiter() {
                let _ = waiter.recv().await;
            }
            if let Err(e) = close_event_sender.send(conn_id).await {
                tracing::warn!(?conn_id, "failed to send close event: {}", e);
            }
        });

        self.events.emit(CoreEvent::PeerConnAdded(conn_info));
        Ok(())
    }

    fn select_conn(&self) -> Option<ArcPeerConn> {
        self.select_conn_locked(&self.default_conn_update_lock.lock())
    }

    fn select_conn_locked(&self, _guard: &MutexGuard<'_, ()>) -> Option<ArcPeerConn> {
        if let Some(conn) = self.default_conn.load_full()
            && !conn.is_closed()
            && conn.link_quality_snapshot().is_healthy()
        {
            return Some(conn);
        }

        // 启动或恢复时允许使用尚无测量值的路径，同时将出现连续 Ping 丢失的连接立即降级。
        let selected = select_best_conn(&self.conns);
        if let Some(conn) = selected.as_ref() {
            self.default_conn.store(Some(conn.clone()));
        }
        selected
    }

    fn select_flow_conn(&self, key: FlowKey) -> Option<ArcPeerConn> {
        let bucket = self.flow_bindings.bucket(key);
        let active_conn = || -> Option<(ArcPeerConn, Instant)> {
            let (id, bound_at) = self.flow_bindings.active_conn(bucket)?;
            let cached_default = self.default_conn.load();
            if let Some(conn) = cached_default.as_ref()
                && conn.get_conn_id() == id
                && !conn.is_closed()
            {
                return Some((conn.clone(), bound_at));
            }
            drop(cached_default);
            let conn = self.conns.get(&id)?;
            (!conn.is_closed()).then(|| (conn.value().clone(), bound_at))
        };
        if let Some((conn, bound_at)) = active_conn() {
            let bound_snap = conn.link_quality_snapshot();
            // 健康、无严重丢包且有效延迟 <= 100ms（数学上不可能触发 severe_bloat）时走无锁快路径。
            if bound_snap.is_healthy()
                && bound_snap.short_loss_bps < 1_000
                && bound_snap.effective_cost_us() <= 100_000
            {
                return Some(conn);
            }
            let cooldown_elapsed = bound_at.elapsed() >= FLOW_MIGRATION_COOLDOWN;
            if let Some(best) = self.default_conn.load_full().filter(|c| !c.is_closed())
                && !Arc::ptr_eq(&conn, &best)
                && should_migrate_flow(bound_snap, best.link_quality_snapshot(), cooldown_elapsed)
            {
                self.flow_bindings
                    .bind(bucket, best.get_conn_id(), Instant::now());
                return Some(best);
            }
            if !bound_snap.is_healthy() {
                let guard = self.default_conn_update_lock.lock();
                if let Some(best) = self.select_conn_locked(&guard)
                    && !Arc::ptr_eq(&conn, &best)
                    && best.link_quality_snapshot().is_healthy()
                {
                    self.flow_bindings
                        .bind(bucket, best.get_conn_id(), Instant::now());
                    return Some(best);
                }
            }
            return Some(conn);
        }

        // 等待选择连接期间，其他发送方可能已绑定同一桶。
        let guard = self.default_conn_update_lock.lock();
        if let Some((conn, _)) = active_conn() {
            return Some(conn);
        }
        let conn = self.select_conn_locked(&guard)?;
        self.flow_bindings
            .bind(bucket, conn.get_conn_id(), Instant::now());
        Some(conn)
    }

    pub async fn send_msg(&self, msg: ZCPacket) -> Result<(), Error> {
        match self.try_send_msg(msg).await? {
            None => Ok(()),
            Some(_) => Err(Error::PeerNoConnectionError(self.peer_node_id)),
        }
    }

    async fn send_on_conn_with_failover(
        &self,
        conn: ArcPeerConn,
        msg: ZCPacket,
    ) -> Result<Option<ZCPacket>, Error> {
        let Some(returned) = conn.try_send_msg_or_return(msg).await? else {
            return Ok(None);
        };
        // 命中的连接刚刚关闭：清空缓存并原地尝试一条健康兄弟连接，失败再归还数据包以触发中继回退。
        let fallback = {
            let guard = self.default_conn_update_lock.lock();
            if self
                .default_conn
                .load()
                .as_ref()
                .is_some_and(|cached| Arc::ptr_eq(cached, &conn))
            {
                self.default_conn.store(None);
            }
            self.select_conn_locked(&guard)
                .filter(|cand| !Arc::ptr_eq(cand, &conn))
        };
        let Some(next_conn) = fallback else {
            return Ok(Some(returned));
        };
        next_conn.try_send_msg_or_return(returned).await
    }

    /// 仅在找不到可用连接时返回尚未发送的数据包。
    pub(crate) async fn try_send_msg(&self, msg: ZCPacket) -> Result<Option<ZCPacket>, Error> {
        if crate::peers::traffic_metrics::data_packet_payload_len(&msg).is_some()
            && !self.data_active.load(Ordering::Relaxed)
        {
            self.data_active.store(true, Ordering::Relaxed);
        }
        if let Some(key) = msg.flow_key
            && self.conn_count.load(Ordering::Acquire) > 1
        {
            let Some(conn) = self.select_flow_conn(key) else {
                return Ok(Some(msg));
            };
            return self.send_on_conn_with_failover(conn, msg).await;
        }
        let default_conn = self.default_conn.load();
        if let Some(conn) = default_conn.as_ref()
            && !conn.is_closed()
            && conn.link_quality_snapshot().is_healthy()
        {
            let conn = conn.clone();
            drop(default_conn);
            return self.send_on_conn_with_failover(conn, msg).await;
        }
        drop(default_conn);

        let Some(conn) = self.select_conn() else {
            return Ok(Some(msg));
        };
        self.send_on_conn_with_failover(conn, msg).await
    }

    /// 返回当前该对端所有存活连接中最低的有效延迟（毫秒，计入丢包与连续超时惩罚）。
    pub(crate) fn best_effective_latency_ms(&self) -> Option<i32> {
        self.conns
            .iter()
            .filter(|entry| !entry.value().is_closed())
            .filter_map(|entry| entry.value().link_quality_snapshot().effective_latency_ms())
            .min()
    }

    pub(super) fn close_receive_queue(&self) {
        if let Some(queue) = &self.data_queue {
            queue.close();
        }
    }

    pub async fn close_peer_conn(&self, conn_id: &PeerConnId) -> Result<(), Error> {
        let has_key = self.conns.contains_key(conn_id);
        if !has_key {
            return Err(Error::NotFound);
        }
        let _ = self.close_event_sender.send(*conn_id).await;
        Ok(())
    }

    pub async fn list_peer_conns(&self) -> Vec<PeerConnInfo> {
        let mut conns = vec![];
        for conn in self.conns.iter() {
            // 此处再次加锁可能造成 DashMap 死锁。
            conns.push(conn.clone());
        }

        let mut ret = Vec::new();
        for conn in conns {
            let info = conn.get_conn_info();
            if !info.is_closed {
                ret.push(info);
            } else {
                let conn_id = info.conn_id.parse().unwrap();
                let _ = self.close_peer_conn(&conn_id).await;
            }
        }
        ret
    }

    /// 轻量清理已关闭连接并返回是否已无任何活跃连接，避免为活跃连接构造完整 `PeerConnInfo`。
    pub async fn prune_closed_conns_and_is_empty(&self) -> bool {
        let mut closed_ids = Vec::new();
        let mut has_live = false;
        for entry in self.conns.iter() {
            if entry.value().is_closed() {
                closed_ids.push(*entry.key());
            } else {
                has_live = true;
            }
        }
        for conn_id in closed_ids {
            let _ = self.close_peer_conn(&conn_id).await;
        }
        !has_live
    }

    pub fn has_live_conns(&self) -> bool {
        if self
            .default_conn
            .load()
            .as_ref()
            .is_some_and(|conn| !conn.is_closed())
        {
            return true;
        }
        self.conns.iter().any(|entry| !entry.value().is_closed())
    }

    /// 是否存在至少一条健康且不在重连考察期的直连（普通健康连接直接命中快路径）。
    pub(crate) fn has_healthy_ready_conns(&self) -> bool {
        if self
            .default_conn
            .load()
            .as_ref()
            .is_some_and(|conn| !conn.is_closed() && conn.link_quality_snapshot().is_ready())
        {
            return true;
        }
        self.conns.iter().any(|entry| {
            let conn = entry.value();
            !conn.is_closed() && conn.link_quality_snapshot().is_ready()
        })
    }

    /// 当存在存活直连但所有连接均处于连续超时或重连考察期时返回 `true`，供 OSPF 降权绕行健康备选路径。
    pub(crate) fn is_all_conns_degraded(&self) -> bool {
        let mut has_live = false;
        for entry in self.conns.iter() {
            let conn = entry.value();
            if conn.is_closed() {
                continue;
            }
            has_live = true;
            if conn.link_quality_snapshot().is_ready() {
                return false;
            }
        }
        has_live
    }

    pub fn has_directly_connected_conn(&self) -> bool {
        self.conns
            .iter()
            .any(|entry| !entry.value().is_closed() && !entry.value().is_hole_punched())
    }

    pub(crate) fn has_direct_attached_conn(&self) -> bool {
        self.conns.iter().any(|entry| {
            let conn = entry.value();
            !conn.is_closed() && !conn.is_hole_punched() && conn.is_attached()
        })
    }

    pub fn get_directly_connections(&self) -> DashSet<uuid::Uuid> {
        self.conns
            .iter()
            .filter(|entry| !(entry.value()).is_hole_punched())
            .map(|entry| (entry.value()).get_conn_id())
            .collect()
    }

    pub fn get_default_conn_id(&self) -> PeerConnId {
        self.default_conn
            .load()
            .as_ref()
            .map(|conn| conn.get_conn_id())
            .unwrap_or_default()
    }

    pub(crate) fn live_route_sync_identity(&self) -> Option<(PeerIdentityType, Option<Vec<u8>>)> {
        let conn = self.conns.iter().find(|conn| !conn.is_closed())?;
        Some((
            conn.get_peer_identity_type(),
            conn.remote_static_pubkey().map(<[u8]>::to_vec),
        ))
    }

    pub fn get_peer_identity_type(&self) -> Option<PeerIdentityType> {
        self.peer_identity_type.load()
    }

    pub fn get_peer_public_key(&self) -> Option<Vec<u8>> {
        self.peer_public_key.read().clone()
    }
}

// 析构时记录状态。
impl Drop for Peer {
    fn drop(&mut self) {
        self.conns.retain(|_, conn| {
            self.events
                .emit(CoreEvent::PeerConnRemoved(conn.get_conn_info()));
            false
        });
        self.shutdown_notifier.notify_one();
        tracing::info!("peer {} drop", self.peer_node_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::foundation::time::Instant;
    use crate::{
        config::PeerConnectionOrigin,
        packet::PacketType,
        peers::{
            conn::peer_session::PeerSessionStore, packet_recv_chan_with_capacity,
            recv_packet_envelope_from_chan, test_support::TestPeerConfig,
        },
        tunnel::ring::create_ring_tunnel_pair,
    };

    fn flow(port: u16) -> FlowKey {
        FlowKey {
            src: ([10, 0, 0, 1], port).into(),
            dst: ([10, 0, 0, 2], 5000).into(),
            protocol: 17,
        }
    }

    async fn add_connection(
        peer: &Peer,
        recv: PacketRecvChan,
        rtt: Option<u32>,
    ) -> (PeerConnId, PeerConn) {
        let (left, right) = create_ring_tunnel_pair();
        let sessions = Arc::new(PeerSessionStore::new());
        let context = Arc::new(TestPeerConfig::default().build());
        let mut client = PeerConn::new(1, context.clone(), left, sessions.clone());
        let mut server = PeerConn::new(2, context, right, sessions);
        let (left, right) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        left.unwrap();
        right.unwrap();
        server.start_recv_loop(recv).await;
        if let Some(rtt) = rtt {
            client.record_latency_for_test(rtt);
        }
        let id = client.get_conn_id();
        peer.add_peer_conn(client).unwrap();
        (id, server)
    }

    fn new_peer() -> Peer {
        let (sender, _receiver) = packet_recv_chan_with_capacity(128);
        Peer::new(2, sender, None, Arc::new(()), None, None)
    }

    #[cfg(not(target_os = "wasi"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_first_connections_feed_one_peer_fifo() {
        use crate::peers::{conn::peer_map::PeerMap, recv_queue::PeerDataWorkers};
        use tokio::task::JoinSet;

        let (general, mut fallback) = packet_recv_chan_with_capacity(128);
        let workers = Arc::new(PeerDataWorkers::new());
        let context = Arc::new(TestPeerConfig::default().build());
        let map =
            Arc::new(PeerMap::new(general, context.clone(), 1).with_data_workers(workers.clone()));
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let mut connections = JoinSet::new();
        for _ in 0..2 {
            let context = context.clone();
            let map = map.clone();
            let barrier = barrier.clone();
            connections.spawn(async move {
                let (left, right) = create_ring_tunnel_pair();
                let sessions = Arc::new(PeerSessionStore::new());
                let mut local = PeerConn::new(1, context.clone(), left, sessions.clone());
                let mut remote = PeerConn::new(2, context, right, sessions);
                let (a, b) = tokio::join!(
                    local.do_handshake_as_client(),
                    remote.do_handshake_as_server_ext(|_, _| Ok(()))
                );
                a.unwrap();
                b.unwrap();
                barrier.wait().await;
                map.add_new_peer_conn(local).await.unwrap();
                remote
            });
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            let first = connections.join_next().await.unwrap().unwrap();
            let second = connections.join_next().await.unwrap().unwrap();
            assert_eq!(map.list_peer_conns(2).await.unwrap().len(), 2);
            let peer = map.get_peer_by_id(2).unwrap();
            let sender = &peer.data_queue.as_ref().unwrap().sender;
            assert_eq!(workers.worker_count(), 1);
            assert_eq!(sender.capacity(), sender.max_capacity());
            let data = |seq| {
                let mut packet = ZCPacket::new_with_payload(&[seq]);
                packet.fill_peer_manager_hdr(2, 1, PacketType::Data as u8);
                packet
            };
            first.send_msg(data(1)).await.unwrap();
            while sender.capacity() != sender.max_capacity() - 1 {
                tokio::task::yield_now().await;
            }
            second.send_msg(data(2)).await.unwrap();
            while sender.capacity() != sender.max_capacity() - 2 {
                tokio::task::yield_now().await;
            }
            assert!(fallback.try_recv().is_none());
            map.close_peer(2).await.unwrap();
            sender.closed().await;
            workers.wait_for_workers().await;
            assert_eq!(workers.worker_count(), 0);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cached_live_connection_does_not_scan_connection_map() {
        let peer = Arc::new(new_peer());
        assert!(!peer.has_live_conns());
        let (sender, _receiver) = packet_recv_chan_with_capacity(128);
        let (conn_id, _server) = add_connection(&peer, sender, Some(1_000)).await;
        assert!(peer.has_live_conns());
        peer.select_conn().unwrap();

        // 读取缓存的可用性时无需等待连接映射的分片锁。
        let conn_guard = peer.conns.get_mut(&conn_id).unwrap();
        let check_peer = peer.clone();
        let check = tokio::task::spawn_blocking(move || check_peer.has_live_conns());
        let result = crate::foundation::time::timeout(Duration::from_secs(1), check).await;
        drop(conn_guard);
        assert!(result.unwrap().unwrap());
    }

    #[tokio::test]
    async fn send_failure_marks_connection_closed_without_waiting_for_ping() {
        let (left, right) = create_ring_tunnel_pair();
        let (stream, _sink) = right.split();
        drop(stream);
        let conn = PeerConn::new(
            1,
            Arc::new(TestPeerConfig::default().build()),
            left,
            Arc::new(PeerSessionStore::new()),
        );
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed sink");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                if conn.send_msg(packet).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(conn.is_closed());
    }

    async fn packet_skips_failed_connection_before_cache_cleanup(flow_key: Option<FlowKey>) {
        let peer = new_peer();
        let (sender, mut receiver) = packet_recv_chan_with_capacity(128);
        let (old, old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let (_, new_server) = add_connection(&peer, sender, Some(1_000)).await;
        let old_conn = peer.conns.get(&old).unwrap().value().clone();
        peer.default_conn.store(Some(old_conn.clone()));
        if let Some(key) = flow_key {
            assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        }
        // 保留过期缓存项，使测试结果与任务调度顺序无关。
        peer.close_event_listener.abort();
        drop(old_server);
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed sink");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                if old_conn.send_msg(packet).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(old_conn.is_closed());
        assert!(peer.has_live_conns());
        assert_eq!(peer.get_default_conn_id(), old);

        let mut packet = ZCPacket::new_with_payload(b"packet after failure");
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        packet.flow_key = flow_key;
        peer.send_msg(packet).await.unwrap();
        let envelope = crate::foundation::time::timeout(
            Duration::from_secs(1),
            recv_packet_envelope_from_chan(&mut receiver),
        )
        .await
        .unwrap()
        .unwrap();
        let (packet, ingress) = envelope.into_parts();
        assert_eq!(packet.payload(), b"packet after failure");
        assert_eq!(
            ingress.peer_connection().unwrap().1,
            new_server.get_conn_id()
        );
    }

    #[tokio::test]
    async fn unkeyed_packet_skips_failed_connection_before_cache_cleanup() {
        packet_skips_failed_connection_before_cache_cleanup(None).await;
    }

    #[tokio::test]
    async fn active_flow_skips_failed_connection_before_cache_cleanup() {
        packet_skips_failed_connection_before_cache_cleanup(Some(flow(1234))).await;
    }

    #[tokio::test]
    async fn unmeasured_regular_connection_precedes_unverified_hole_punch() {
        let (tunnel, _remote) = create_ring_tunnel_pair();
        let regular = PeerConn::new(
            1,
            Arc::new(TestPeerConfig::default().build()),
            tunnel,
            Arc::new(PeerSessionStore::new()),
        );
        for origin in [
            PeerConnectionOrigin::TcpHolePunch,
            PeerConnectionOrigin::UdpHolePunch,
        ] {
            let (tunnel, _remote) = create_ring_tunnel_pair();
            let hole_punched = PeerConn::new_with_peer_id_hint_and_origin(
                1,
                Arc::new(TestPeerConfig::default().build()),
                tunnel,
                None,
                Arc::new(PeerSessionStore::new()),
                origin,
            );
            assert!(
                conn_selection_key(regular.link_quality_snapshot(), regular.is_hole_punched())
                    < conn_selection_key(
                        hole_punched.link_quality_snapshot(),
                        hole_punched.is_hole_punched()
                    )
            );
            hole_punched.record_latency_for_test(1_000);
            assert!(
                conn_selection_key(
                    hole_punched.link_quality_snapshot(),
                    hole_punched.is_hole_punched()
                ) < conn_selection_key(regular.link_quality_snapshot(), regular.is_hole_punched())
            );
        }
    }

    fn distinct_flow(peer: &Peer, existing: FlowKey) -> FlowKey {
        let flows = &peer.flow_bindings;
        (1..=u16::MAX)
            .map(flow)
            .find(|key| flows.bucket(*key) != flows.bucket(existing))
            .unwrap()
    }

    #[tokio::test]
    async fn active_flow_survives_new_connection_and_periodic_reselection() {
        let peer = new_peer();
        let (sender, mut receiver) = packet_recv_chan_with_capacity(128);
        let (old, old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let (new, new_server) = add_connection(&peer, sender, Some(1_000)).await;
        // 已打开的慢连接仍应保留其现有流。
        for _ in 0..15 {
            peer.conns
                .get(&old)
                .unwrap()
                .record_latency_for_test(500_000);
        }
        peer.default_conn.store(None);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let new_key = distinct_flow(&peer, key);
        assert_eq!(peer.select_flow_conn(new_key).unwrap().get_conn_id(), new);

        for (key, expected) in [
            (key, old_server.get_conn_id()),
            (new_key, new_server.get_conn_id()),
        ] {
            let mut packet = ZCPacket::new_with_payload(b"business data");
            packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            packet.flow_key = Some(key);
            peer.send_msg(packet).await.unwrap();
            let envelope = crate::foundation::time::timeout(
                Duration::from_secs(1),
                recv_packet_envelope_from_chan(&mut receiver),
            )
            .await
            .unwrap()
            .unwrap();
            let (packet, ingress) = envelope.into_parts();
            assert_eq!(packet.payload(), b"business data");
            assert_eq!(ingress.peer_connection().unwrap().1, expected);
        }
    }

    #[tokio::test]
    async fn idle_flow_can_rebind_and_closed_connection_cannot_trap_active_flow() {
        let peer = new_peer();
        let (sender, _receiver) = packet_recv_chan_with_capacity(128);
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let (new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        peer.default_conn.store(None);
        let bucket = peer.flow_bindings.bucket(key);
        let almost_idle = FlowBindings::IDLE_TIMEOUT - Duration::from_secs(1);
        peer.flow_bindings
            .bind(bucket, old, Instant::now() - almost_idle);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        peer.flow_bindings
            .bind(bucket, old, Instant::now() - FlowBindings::IDLE_TIMEOUT);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), new);
        peer.close_peer_conn(&new).await.unwrap();
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            while peer.conns.contains_key(&new) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
    }

    #[tokio::test]
    async fn bucket_collisions_and_capacity_never_evict_an_active_binding() {
        let peer = new_peer();
        let (sender, _receiver) = packet_recv_chan_with_capacity(128);
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        for port in 1..=u16::MAX {
            assert_eq!(
                peer.select_flow_conn(flow(port)).unwrap().get_conn_id(),
                old
            );
        }
        assert!(peer.flow_bindings.len() <= FlowBindings::BUCKETS);
        let (_new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        peer.default_conn.store(None);
        for port in 1..=u16::MAX {
            assert_eq!(
                peer.select_flow_conn(flow(port)).unwrap().get_conn_id(),
                old
            );
        }
    }
}
