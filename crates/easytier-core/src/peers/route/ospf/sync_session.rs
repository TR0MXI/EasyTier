//! 单个邻居的同步会话与版本进度。

use super::*;

pub(super) type SessionId = u64;

type AtomicSessionId = atomic_shim::AtomicU64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SyncRequestSnapshot {
    pub(super) my_session_id: SessionId,
    state_revision: u64,
    pub(super) is_initiator: bool,
}

pub(super) struct SessionTask {
    pub(super) my_peer_id: PeerId,
    pub(super) task: Arc<parking_lot::Mutex<Option<JoinHandle<()>>>>,
}

impl SessionTask {
    pub(super) fn new(my_peer_id: PeerId) -> Self {
        SessionTask {
            my_peer_id,
            task: Arc::new(parking_lot::Mutex::new(None)),
        }
    }

    pub(super) fn set_task(&self, task: JoinHandle<()>) {
        if let Some(old) = self.task.lock().replace(task) {
            old.abort();
        }
    }

    pub(super) fn is_running(&self) -> bool {
        if let Some(task) = self.task.lock().as_ref() {
            !task.is_finished()
        } else {
            false
        }
    }

    pub(super) async fn stop(&self) {
        let task = self.task.lock().take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for SessionTask {
    fn drop(&mut self) {
        if let Some(task) = self.task.lock().take() {
            task.abort();
        }
        tracing::debug!(my_peer_id = self.my_peer_id, "drop SessionTask");
    }
}

impl Debug for SessionTask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionTask")
            .field("is_running", &self.is_running())
            .finish()
    }
}

#[derive(Debug)]
pub(super) struct VersionAndTouchTime {
    pub(super) version: AtomicVersion,
    touch_time: AtomicCell<Instant>,
}

impl Default for VersionAndTouchTime {
    fn default() -> Self {
        VersionAndTouchTime {
            version: AtomicVersion::new(),
            touch_time: AtomicCell::new(Instant::now()),
        }
    }
}

impl VersionAndTouchTime {
    fn touch(&self) {
        self.touch_time.store(Instant::now());
    }

    pub(super) fn get(&self) -> Version {
        self.version.get()
    }

    pub(super) fn set_if_larger(&self, version: Version) {
        self.version.set_if_larger(version);
    }

    fn is_expired(&self) -> bool {
        self.touch_time.load().elapsed() > Duration::from_secs(60)
    }
}

// 回应方没有新路由时不发保活包，只能根据发起方定期入站同步来判断会话是否存活。
// 发起方约每 10 秒至少同步一次。超时可能表示对端已重启并丢失会话。
pub(super) const INITIATOR_SESSION_LIVENESS_TIMEOUT: Duration = Duration::from_secs(45);

// 与单个对端同步路由时使用的会话状态。
#[derive(Debug)]
pub(super) struct SyncRouteSession {
    pub(super) dst_peer_id: PeerId,
    pub(super) dst_saved_peer_info_versions: DashMap<PeerId, VersionAndTouchTime>,
    pub(super) dst_saved_conn_info_version: DashMap<PeerId, VersionAndTouchTime>,
    dst_saved_foreign_network_versions: DashMap<ForeignNetworkRouteInfoKey, VersionAndTouchTime>,

    // 暂存不可达节点的信息和连接，待恢复可达后再同步。
    pub(super) unreachable_peers_for_peer_info: parking_lot::Mutex<BTreeMap<PeerId, Version>>,
    pub(super) unreachable_peers_for_conn_info: parking_lot::Mutex<BTreeMap<PeerId, Version>>,

    // 收到数据后再清除请求，这样 RPC 响应丢失后仍可重试。
    pub(super) missing_peer_ids: parking_lot::Mutex<BTreeSet<PeerId>>,

    pub(super) last_sync_succ_timestamp: AtomicCell<Option<SystemTime>>,

    // 最近一次通过入站请求或成功响应确认对端仍持有会话的时间。创建时初始化，供回应方检测超时。
    pub(super) last_contact_instant: AtomicCell<Instant>,

    pub(super) my_session_id: AtomicSessionId,
    pub(super) dst_session_id: AtomicSessionId,

    // 每个节点应恰有一个会话担任发起方，对端在该会话中担任回应方。
    pub(super) we_are_initiator: AtomicBool,
    pub(super) dst_is_initiator: AtomicBool,

    // 出站 RPC 等待期间会话状态可能改变，只有当前修订号与请求快照一致时才能提交响应。
    state_revision: AtomicU64,

    pub(super) need_sync_initiator_info: AtomicBool,

    pub(super) rpc_tx_count: AtomicU32,
    pub(super) rpc_rx_count: AtomicU32,
    pub(super) consecutive_rpc_failures: AtomicU32,

    pub(super) task: SessionTask,

    pub(super) lock: parking_lot::Mutex<()>,
}

impl SyncRouteSession {
    pub(super) fn new(my_peer_id: PeerId, dst_peer_id: PeerId) -> Self {
        SyncRouteSession {
            dst_peer_id,
            dst_saved_peer_info_versions: DashMap::with_shard_amount(small_map_shard_amount()),
            dst_saved_conn_info_version: DashMap::with_shard_amount(small_map_shard_amount()),
            dst_saved_foreign_network_versions: DashMap::with_shard_amount(small_map_shard_amount()),

            unreachable_peers_for_peer_info: parking_lot::Mutex::new(BTreeMap::new()),
            unreachable_peers_for_conn_info: parking_lot::Mutex::new(BTreeMap::new()),

            missing_peer_ids: parking_lot::Mutex::new(BTreeSet::new()),

            last_sync_succ_timestamp: AtomicCell::new(None),

            last_contact_instant: AtomicCell::new(Instant::now()),

            my_session_id: AtomicSessionId::new(rand::random()),
            dst_session_id: AtomicSessionId::new(0),

            we_are_initiator: AtomicBool::new(false),
            dst_is_initiator: AtomicBool::new(false),
            state_revision: AtomicU64::new(0),

            need_sync_initiator_info: AtomicBool::new(false),

            rpc_tx_count: AtomicU32::new(0),
            rpc_rx_count: AtomicU32::new(0),
            consecutive_rpc_failures: AtomicU32::new(0),

            task: SessionTask::new(my_peer_id),

            lock: parking_lot::Mutex::new(()),
        }
    }

    pub(super) fn check_saved_peer_info_update_to_date(
        &self,
        peer_id: PeerId,
        version: Version,
    ) -> bool {
        if version == 0 || peer_id == self.dst_peer_id {
            // 版本为零的节点信息不参与同步。
            return true;
        }
        self.dst_saved_peer_info_versions
            .get(&peer_id)
            .map(|v| {
                v.touch();
                v.get() >= version
            })
            .unwrap_or(false)
    }

    pub(super) fn check_saved_conn_version_update_to_date(
        &self,
        peer_id: PeerId,
        version: Version,
    ) -> bool {
        if version == 0 || peer_id == self.dst_peer_id {
            // 版本为零的连接位图不参与同步。
            return true;
        }
        self.dst_saved_conn_info_version
            .get(&peer_id)
            .map(|v| {
                v.touch();
                v.get() >= version
            })
            .unwrap_or(false)
    }

    pub(super) fn check_saved_foreign_network_version_update_to_date(
        &self,
        foreign_network_key: &ForeignNetworkRouteInfoKey,
        version: Version,
    ) -> bool {
        if version == 0 || foreign_network_key.peer_id == self.dst_peer_id {
            // 版本为零的外部网络信息不参与同步。
            return true;
        }

        self.dst_saved_foreign_network_versions
            .get(foreign_network_key)
            .map(|x| {
                x.touch();
                x.get() >= version
            })
            .unwrap_or(false)
    }

    pub(super) fn update_dst_saved_peer_info_version(
        &self,
        infos: &[RoutePeerInfo],
        dst_peer_id: PeerId,
    ) {
        for info in infos.iter() {
            if info.peer_id == dst_peer_id {
                // 不向目的节点回传其自身信息，无需为此记录版本。
                continue;
            }

            self.dst_saved_peer_info_versions
                .entry(info.peer_id)
                .or_default()
                .set_if_larger(info.version);
        }
    }

    pub(super) fn update_dst_saved_received_peer_info_version(
        &self,
        infos: &[RoutePeerInfo],
        dst_peer_id: PeerId,
        my_peer_id: PeerId,
    ) {
        for info in infos.iter() {
            // 入站同步跳过对端自身与本机记录：本机记录已在 update_peer_infos 中被忽略，
            // 不得记录对端宣称的虚高本机版本号，否则会抑制后续合法本机更新的同步。
            if info.peer_id == dst_peer_id || info.peer_id == my_peer_id {
                continue;
            }

            self.dst_saved_peer_info_versions
                .entry(info.peer_id)
                .or_default()
                .set_if_larger(info.version);
        }
    }

    fn update_dst_saved_conn_bitmap_version(
        &self,
        conn_bitmap: &RouteConnBitmap,
        dst_peer_id: PeerId,
    ) {
        for peer_id_version in conn_bitmap.peer_ids.iter() {
            if peer_id_version.peer_id == dst_peer_id {
                continue;
            }

            self.dst_saved_conn_info_version
                .entry(peer_id_version.peer_id)
                .or_default()
                .set_if_larger(peer_id_version.version);
        }
    }

    fn update_dst_saved_conn_peer_list_version(
        &self,
        conn_peer_list: &RouteConnPeerList,
        dst_peer_id: PeerId,
    ) {
        for peer_conn_info in &conn_peer_list.peer_conn_infos {
            let Some(peer_id_version) = peer_conn_info.peer_id else {
                continue;
            };
            if peer_id_version.peer_id == dst_peer_id {
                continue;
            }

            self.dst_saved_conn_info_version
                .entry(peer_id_version.peer_id)
                .or_default()
                .set_if_larger(peer_id_version.version);
        }
    }

    pub(super) fn update_dst_saved_conn_info_version(
        &self,
        conn_info: &ConnInfo,
        dst_peer_id: PeerId,
    ) {
        match conn_info {
            ConnInfo::ConnBitmap(conn_bitmap) => {
                self.update_dst_saved_conn_bitmap_version(conn_bitmap, dst_peer_id);
            }
            ConnInfo::ConnPeerList(peer_list) => {
                self.update_dst_saved_conn_peer_list_version(peer_list, dst_peer_id);
            }
        }
    }

    pub(super) fn update_dst_saved_foreign_network_version(
        &self,
        foreign_network: &RouteForeignNetworkInfos,
        dst_peer_id: PeerId,
    ) {
        for item in &foreign_network.infos {
            let (Some(key), Some(value)) = (&item.key, &item.value) else {
                continue;
            };
            if key.peer_id == dst_peer_id {
                continue;
            }
            self.dst_saved_foreign_network_versions
                .entry(key.clone())
                .or_default()
                .set_if_larger(value.version);
        }
    }

    pub(super) fn update_initiator_flag(&self, is_initiator: bool) {
        let _session_lock = self.lock.lock();
        if self.we_are_initiator.load(Ordering::Relaxed) != is_initiator {
            self.we_are_initiator.store(is_initiator, Ordering::Relaxed);
            self.state_revision.fetch_add(1, Ordering::Relaxed);
        }
        self.need_sync_initiator_info.store(true, Ordering::Relaxed);
    }

    // 调用方须持有会话锁。
    pub(super) fn update_remote_state_locked(&self, session_id: SessionId, is_initiator: bool) {
        let session_id_changed = session_id != self.dst_session_id.load(Ordering::Relaxed);
        let initiator_changed = is_initiator != self.dst_is_initiator.load(Ordering::Relaxed);

        if session_id_changed {
            tracing::warn!(?self, ?session_id, "session id mismatch, clear saved info.");
            self.dst_session_id.store(session_id, Ordering::Relaxed);
            self.dst_saved_conn_info_version.clear();
            self.dst_saved_peer_info_versions.clear();
            self.dst_saved_foreign_network_versions.clear();

            self.last_sync_succ_timestamp.store(None);
            self.unreachable_peers_for_peer_info.lock().clear();
            self.unreachable_peers_for_conn_info.lock().clear();
            self.missing_peer_ids.lock().clear();
        }

        if initiator_changed {
            self.dst_is_initiator.store(is_initiator, Ordering::Relaxed);
        }

        if session_id_changed || initiator_changed {
            self.state_revision.fetch_add(1, Ordering::Relaxed);
        }
    }

    // 调用方须持有会话锁。只有旧的远端发起方已放弃角色或超时，新一代会话才能通过发起请求接管。
    pub(super) fn admit_inbound_locked(&self, session_id: SessionId, is_initiator: bool) -> bool {
        let current_session_id = self.dst_session_id.load(Ordering::Relaxed);
        if session_id == current_session_id {
            self.update_remote_state_locked(session_id, is_initiator);
            return true;
        }

        if current_session_id == 0 && !is_initiator && self.we_are_initiator.load(Ordering::Relaxed)
        {
            // 发起 RPC 的响应可能晚于对端的首次反向同步，此时本地还未从响应中获知对端会话标识。
            self.update_remote_state_locked(session_id, false);
            return true;
        }

        if !is_initiator || self.dst_is_initiator.load(Ordering::Relaxed) {
            return false;
        }

        self.update_remote_state_locked(session_id, true);
        true
    }

    // 调用方须持有会话锁。
    pub(super) fn request_snapshot_locked(&self) -> SyncRequestSnapshot {
        SyncRequestSnapshot {
            my_session_id: self.my_session_id.load(Ordering::Relaxed),
            state_revision: self.state_revision.load(Ordering::Relaxed),
            is_initiator: self.we_are_initiator.load(Ordering::Relaxed),
        }
    }

    // 调用方须持有会话锁。
    pub(super) fn request_is_current_locked(&self, snapshot: SyncRequestSnapshot) -> bool {
        snapshot.my_session_id == self.my_session_id.load(Ordering::Relaxed)
            && snapshot.state_revision == self.state_revision.load(Ordering::Relaxed)
            && snapshot.is_initiator == self.we_are_initiator.load(Ordering::Relaxed)
    }

    // 调用方须持有会话锁。
    pub(super) fn clear_dst_initiator_if_session_unchanged_locked(
        &self,
        expected_dst_session_id: SessionId,
    ) -> bool {
        if self.dst_session_id.load(Ordering::Relaxed) != expected_dst_session_id {
            return false;
        }

        self.update_remote_state_locked(expected_dst_session_id, false);
        true
    }

    // 回应方依靠入站同步确认发起方仍持有会话。超过存活期限后清除角色标志，由选举循环重新建立连接。
    // 返回真表示本次调用清除了发起方标志。
    pub(super) fn clear_stale_dst_initiator(&self) -> bool {
        let _session_lock = self.lock.lock();
        if !self.dst_is_initiator.load(Ordering::Relaxed)
            || self.we_are_initiator.load(Ordering::Relaxed)
        {
            return false;
        }

        if self.last_contact_instant.load().elapsed() < INITIATOR_SESSION_LIVENESS_TIMEOUT {
            return false;
        }

        let session_id = self.dst_session_id.load(Ordering::Relaxed);
        self.update_remote_state_locked(session_id, false);
        true
    }

    pub(super) fn clean_dst_saved_map(&self) {
        self.dst_saved_peer_info_versions
            .retain(|_, v| !v.is_expired());
        self.dst_saved_peer_info_versions.shrink_to_fit();

        self.dst_saved_conn_info_version
            .retain(|_, v| !v.is_expired());
        self.dst_saved_conn_info_version.shrink_to_fit();

        self.dst_saved_foreign_network_versions
            .retain(|_, v| !v.is_expired());
        self.dst_saved_foreign_network_versions.shrink_to_fit();
    }

    pub(super) fn update_last_sync_succ_timestamp(
        &self,
        next_last_sync_succ_timestamp: SystemTime,
    ) {
        let _ = self.last_sync_succ_timestamp.fetch_update(|x| {
            if x.is_none_or(|old| old < next_last_sync_succ_timestamp) {
                Some(Some(next_last_sync_succ_timestamp))
            } else {
                None
            }
        });
    }

    pub(super) fn short_debug_string(&self) -> String {
        format!(
            "session_dst_peer: {:?}, my_session_id: {:?}, dst_session_id: {:?}, we_are_initiator: {:?}, dst_is_initiator: {:?}, rpc_tx_count: {:?}, rpc_rx_count: {:?}, task: {:?}",
            self.dst_peer_id,
            self.my_session_id,
            self.dst_session_id,
            self.we_are_initiator,
            self.dst_is_initiator,
            self.rpc_tx_count,
            self.rpc_rx_count,
            self.task
        )
    }
}

impl Drop for SyncRouteSession {
    fn drop(&mut self) {
        tracing::debug!(?self, "drop SyncRouteSession");
    }
}
