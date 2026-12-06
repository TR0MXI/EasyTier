//! 维护本地链路状态、路由表和信任信息。

use arc_swap::{ArcSwap, ArcSwapOption};
use rapidhash::fast::RandomState as RapidRandomState;

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MyPeerInfoInputFingerprint {
    settings_generation: u64,
    udp_nat_type: i32,
    tcp_nat_type: i32,
    credentials_generation: u64,
    public_ipv6_lease: Option<Ipv6Inet>,
}

#[derive(Debug, Default)]
pub(super) struct ForeignNetworkRouteMaps {
    pub(super) owner_map: HashMap<CoreNetworkIdentity, Vec<PeerId>, RapidRandomState>,
    pub(super) my_peer_id_map:
        HashMap<String, HashMap<PeerId, PeerId, RapidRandomState>, RapidRandomState>,
}

pub(super) struct PeerRouteServiceImpl {
    pub(super) my_peer_id: PeerId,
    pub(super) my_peer_route_id: u64,
    pub(super) settings: Arc<PeerSettings>,
    pub(super) trust: Arc<crate::peers::context::PeerTrust>,
    pub(super) sessions: DashMap<PeerId, Arc<SyncRouteSession>>,
    pub(super) stopped: AtomicBool,
    pub(super) session_operation: AsyncRwLock<()>,

    pub(super) interface: ArcSwapOption<RouteInterfaceBox>,

    pub(super) cost_calculator: parking_lot::RwLock<Option<RouteCostCalculator>>,
    pub(super) route_table: OspfRouteTable,
    pub(super) route_table_with_cost: OspfRouteTable,
    pub(super) foreign_network_maps: ArcSwap<ForeignNetworkRouteMaps>,
    pub(super) synced_route_info: SyncedRouteInfo,
    pub(super) public_ipv6_service: parking_lot::Mutex<Weak<PublicIpv6Service>>,
    pub(super) self_public_ipv6_addr_lease: parking_lot::Mutex<Option<Ipv6Inet>>,
    last_my_peer_info_inputs: parking_lot::Mutex<Option<(MyPeerInfoInputFingerprint, Instant)>>,
    pub(super) cached_local_conn_map: parking_lot::Mutex<RouteConnBitmap>,
    cached_local_conn_map_version: AtomicVersion,
    pub(super) cached_interface_peer_snapshot: parking_lot::Mutex<Arc<InterfacePeerSnapshot>>,
    interface_peers_generation: AtomicU64,
    applied_interface_peers_generation: AtomicU64,
    applied_interface_peers: parking_lot::Mutex<BTreeSet<PeerId>>,
    pub(super) self_conn_info_withdrawn: AtomicBool,

    last_update_my_foreign_network: AtomicCell<Option<Instant>>,

    peer_info_last_update: AtomicCell<Instant>,
}

impl Debug for PeerRouteServiceImpl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerRouteServiceImpl")
            .field("my_peer_id", &self.my_peer_id)
            .field("my_peer_route_id", &self.my_peer_route_id)
            .field("network", &self.settings.network_identity())
            .field("sessions", &self.sessions)
            .field("route_table", &self.route_table)
            .field("route_table_with_cost", &self.route_table_with_cost)
            .field("synced_route_info", &self.synced_route_info)
            .field("foreign_network_maps", &self.foreign_network_maps.load())
            .field("cached_local_conn_map", &self.cached_local_conn_map.lock())
            .finish()
    }
}

impl PeerRouteServiceImpl {
    pub(super) fn new(my_peer_id: PeerId, context: Arc<CorePeerContext>) -> Self {
        PeerRouteServiceImpl {
            my_peer_id,
            my_peer_route_id: rand::random(),
            settings: context.settings.clone(),
            trust: context.trust.clone(),
            sessions: DashMap::with_shard_amount(small_map_shard_amount()),
            stopped: AtomicBool::new(false),
            session_operation: AsyncRwLock::new(()),

            interface: ArcSwapOption::empty(),

            cost_calculator: parking_lot::RwLock::new(Some(Box::new(DefaultRouteCostCalculator))),

            route_table: OspfRouteTable::new(),
            route_table_with_cost: OspfRouteTable::new(),
            foreign_network_maps: ArcSwap::new(Arc::new(ForeignNetworkRouteMaps::default())),

            synced_route_info: SyncedRouteInfo {
                default_easytier_version: context.settings.easytier_version(),
                peer_infos: RwLock::new(OrderedHashMap::new()),
                raw_peer_infos: DashMap::with_shard_amount(small_map_shard_amount()),
                verified_credentials_cache: DashMap::with_shard_amount(small_map_shard_amount()),
                conn_map: RwLock::new(OrderedHashMap::new()),
                foreign_network: DashMap::with_shard_amount(small_map_shard_amount()),
                group_trust_map: DashMap::with_shard_amount(small_map_shard_amount()),
                group_trust_map_cache: DashMap::with_shard_amount(small_map_shard_amount()),
                group_trust_update_lock: parking_lot::Mutex::new(()),
                trusted_credential_pubkeys: RwLock::new(HashMap::new()),
                non_reusable_credential_owners: DashMap::with_shard_amount(small_map_shard_amount()),
                suppressed_non_reusable_credential_peers: DashMap::with_shard_amount(
                    small_map_shard_amount(),
                ),
                version: AtomicVersion::new(),
            },
            public_ipv6_service: parking_lot::Mutex::new(Weak::new()),
            self_public_ipv6_addr_lease: parking_lot::Mutex::new(None),
            last_my_peer_info_inputs: parking_lot::Mutex::new(None),
            cached_local_conn_map: parking_lot::Mutex::new(RouteConnBitmap::default()),
            cached_local_conn_map_version: AtomicVersion::new(),
            cached_interface_peer_snapshot: parking_lot::Mutex::new(Arc::new(
                InterfacePeerSnapshot::default(),
            )),
            interface_peers_generation: AtomicU64::new(1),
            applied_interface_peers_generation: AtomicU64::new(0),
            applied_interface_peers: parking_lot::Mutex::new(BTreeSet::new()),
            self_conn_info_withdrawn: AtomicBool::new(false),

            last_update_my_foreign_network: AtomicCell::new(None),

            peer_info_last_update: AtomicCell::new(Instant::now()),
        }
    }

    fn is_credential_node(&self) -> bool {
        self.settings.network_identity().network_secret.is_none()
            && self
                .settings
                .secure_mode()
                .map(|c| c.enabled)
                .unwrap_or(false)
    }

    fn peer_relay_projection_enabled(&self) -> bool {
        self.settings.flags().prefer_peer_relay && !self.is_credential_node()
    }

    pub(super) fn set_public_ipv6_service(&self, service: Weak<PublicIpv6Service>) {
        *self.public_ipv6_service.lock() = service;
    }

    pub(super) fn public_ipv6_service(&self) -> Option<Arc<PublicIpv6Service>> {
        self.public_ipv6_service.lock().upgrade()
    }

    fn notify_public_ipv6_route_change(&self) -> bool {
        self.public_ipv6_service()
            .map(|service| service.handle_route_change())
            .unwrap_or(false)
    }

    pub(super) fn get_or_create_session(&self, dst_peer_id: PeerId) -> Arc<SyncRouteSession> {
        self.sessions
            .entry(dst_peer_id)
            .or_insert_with(|| Arc::new(SyncRouteSession::new(self.my_peer_id, dst_peer_id)))
            .value()
            .clone()
    }

    pub(super) fn get_session(&self, dst_peer_id: PeerId) -> Option<Arc<SyncRouteSession>> {
        self.sessions.get(&dst_peer_id).map(|x| x.value().clone())
    }

    pub(super) fn is_current_session(
        &self,
        dst_peer_id: PeerId,
        expected: &Arc<SyncRouteSession>,
    ) -> bool {
        self.sessions
            .get(&dst_peer_id)
            .is_some_and(|current| Arc::ptr_eq(current.value(), expected))
    }

    // 调用方须持有目标会话的锁。移除会话也须取得同一把锁，因此检查结果在提交 RPC 响应前一直有效。
    pub(super) fn sync_request_is_current_locked(
        &self,
        dst_peer_id: PeerId,
        expected: &Arc<SyncRouteSession>,
        snapshot: SyncRequestSnapshot,
    ) -> bool {
        self.is_current_session(dst_peer_id, expected)
            && expected.request_is_current_locked(snapshot)
    }

    pub(super) fn remove_session(&self, dst_peer_id: PeerId) {
        let Some(session) = self.get_session(dst_peer_id) else {
            return;
        };
        let _session_lock = session.lock.lock();
        self.sessions
            .remove_if(&dst_peer_id, |_, current| Arc::ptr_eq(current, &session));
        shrink_dashmap(&self.sessions, None);
    }

    pub(super) fn list_session_peers(&self) -> Vec<PeerId> {
        self.sessions.iter().map(|x| *x.key()).collect()
    }

    pub fn mark_interface_peers_dirty(&self) {
        self.interface_peers_generation
            .fetch_add(1, Ordering::Relaxed);
    }

    async fn interface_peer_snapshot_uncached(&self) -> InterfacePeerSnapshot {
        let interface = self
            .interface
            .load_full()
            .expect("OSPF route interface must be installed before snapshots");

        let peers: BTreeSet<_> = interface.list_peers().await.into_iter().collect();
        let mut identity_types = BTreeMap::new();
        let mut public_keys = BTreeMap::new();
        for peer_id in peers.iter().copied() {
            identity_types.insert(peer_id, interface.get_peer_identity_type(peer_id).await);
            if self.peer_relay_projection_enabled() {
                public_keys.insert(peer_id, interface.get_peer_public_key(peer_id).await);
            }
        }

        InterfacePeerSnapshot {
            generation: 0,
            peers,
            identity_types,
            public_keys,
        }
    }

    pub(super) async fn interface_peer_snapshot(&self) -> Arc<InterfacePeerSnapshot> {
        loop {
            let start_generation = self.interface_peers_generation.load(Ordering::Acquire);
            {
                let cached = self.cached_interface_peer_snapshot.lock();
                if cached.generation == start_generation {
                    return cached.clone();
                }
            }

            let mut snapshot = self.interface_peer_snapshot_uncached().await;
            let end_generation = self.interface_peers_generation.load(Ordering::Acquire);
            if start_generation == end_generation {
                snapshot.generation = end_generation;
                let snapshot = Arc::new(snapshot);
                *self.cached_interface_peer_snapshot.lock() = snapshot.clone();
                return snapshot;
            }
        }
    }

    pub(super) async fn get_peer_identity_type_from_interface(
        &self,
        peer_id: PeerId,
    ) -> Option<PeerIdentityType> {
        let snapshot = self.interface_peer_snapshot().await;
        if let Some(identity_type) = snapshot.identity_types.get(&peer_id) {
            return *identity_type;
        }

        self.interface
            .load_full()
            .expect("OSPF route interface must be installed before queries")
            .get_peer_identity_type(peer_id)
            .await
    }

    pub(super) async fn get_peer_public_key_from_interface(
        &self,
        peer_id: PeerId,
    ) -> Option<Vec<u8>> {
        let snapshot = self.interface_peer_snapshot().await;
        if let Some(public_key) = snapshot.public_keys.get(&peer_id) {
            return public_key.clone();
        }

        self.interface
            .load_full()
            .expect("OSPF route interface must be installed before queries")
            .get_peer_public_key(peer_id)
            .await
    }

    pub(super) fn derive_advertised_connected_peers(
        &self,
        snapshot: &InterfacePeerSnapshot,
    ) -> BTreeSet<PeerId> {
        if self.self_conn_info_withdrawn.load(Ordering::Acquire) {
            return BTreeSet::new();
        }

        if !self.peer_relay_projection_enabled() {
            return snapshot.peers.clone();
        }

        let is_credential_peer = |peer_id: PeerId| {
            matches!(
                snapshot.identity_types.get(&peer_id),
                Some(Some(PeerIdentityType::Credential))
            )
        };

        let eligible_relays: BTreeSet<_> = {
            let peer_infos = self.synced_route_info.peer_infos.read();
            snapshot
                .peers
                .iter()
                .copied()
                .filter(|peer_id| is_credential_peer(*peer_id))
                .filter(|peer_id| {
                    !self
                        .synced_route_info
                        .suppressed_non_reusable_credential_peers
                        .contains_key(peer_id)
                })
                .filter(|peer_id| {
                    let Some(Some(public_key)) = snapshot.public_keys.get(peer_id) else {
                        return false;
                    };
                    if peer_infos
                        .get(peer_id)
                        .and_then(|info| info.feature_flag)
                        .is_some_and(|flags| flags.avoid_relay_data)
                    {
                        return false;
                    }

                    self.synced_route_info
                        .get_credential_info_by_pubkey(public_key)
                        .is_some_and(|credential| credential.allow_relay)
                })
                .collect()
        };

        if eligible_relays.is_empty() {
            return snapshot.peers.clone();
        }

        let conn_map = self.synced_route_info.conn_map.read();
        let mut covered_targets = BTreeSet::new();
        for relay_peer_id in &eligible_relays {
            let Some(relay_conn_info) = conn_map.get(relay_peer_id) else {
                continue;
            };
            for target_peer_id in &relay_conn_info.connected_peers {
                if snapshot.peers.contains(target_peer_id)
                    && is_credential_peer(*target_peer_id)
                    && !eligible_relays.contains(target_peer_id)
                    && !self
                        .synced_route_info
                        .suppressed_non_reusable_credential_peers
                        .contains_key(target_peer_id)
                {
                    covered_targets.insert(*target_peer_id);
                }
            }
        }

        snapshot
            .peers
            .difference(&covered_targets)
            .copied()
            .collect()
    }

    pub(super) fn reconcile_my_conn_info(
        &self,
        snapshot: &InterfacePeerSnapshot,
        interface_snapshot_changed: bool,
    ) -> bool {
        let advertised_peers = self.derive_advertised_connected_peers(snapshot);
        if self
            .synced_route_info
            .update_my_conn_info(self.my_peer_id, advertised_peers)
        {
            return true;
        }

        if interface_snapshot_changed && self.peer_relay_projection_enabled() {
            self.synced_route_info.version.inc();
            return true;
        }

        false
    }

    pub(super) fn update_my_peer_info(&self) -> bool {
        let lease = *self.self_public_ipv6_addr_lease.lock();
        let stun_info = self.settings.stun_info();
        let (credentials_generation, earliest_expiry_unix) = self.trust.credentials_fingerprint();
        let fingerprint = MyPeerInfoInputFingerprint {
            settings_generation: self.settings.runtime_generation(),
            udp_nat_type: stun_info.udp_nat_type,
            tcp_nat_type: stun_info.tcp_nat_type,
            credentials_generation,
            public_ipv6_lease: lease,
        };
        let now_unix = crate::foundation::time::unix_timestamp() as i64;
        if earliest_expiry_unix > now_unix {
            let cached = self.last_my_peer_info_inputs.lock();
            if let Some((prev, built_at)) = *cached
                && prev == fingerprint
                && built_at.elapsed() < UPDATE_PEER_INFO_PERIOD
                && self
                    .synced_route_info
                    .peer_infos
                    .read()
                    .contains_key(&self.my_peer_id)
            {
                return false;
            }
        }

        let updated = self.synced_route_info.update_my_peer_info(
            self.my_peer_id,
            self.my_peer_route_id,
            &self.settings,
            &self.trust,
            lease,
        );
        *self.last_my_peer_info_inputs.lock() = Some((fingerprint, Instant::now()));
        updated
    }

    pub(super) async fn update_my_conn_info(&self) -> bool {
        let current_generation = self.interface_peers_generation.load(Ordering::Acquire);
        let generation_applied = self
            .applied_interface_peers_generation
            .load(Ordering::Acquire)
            == current_generation;
        if generation_applied {
            let need_periodic_requery = self
                .interface
                .load()
                .as_ref()
                .map(|x| x.need_periodic_requery_peers())
                .unwrap_or(false);
            let snapshot = self.cached_interface_peer_snapshot.lock().clone();
            let need_peer_relay_metadata = self.peer_relay_projection_enabled()
                && snapshot.public_keys.len() != snapshot.peers.len();
            if !need_periodic_requery && !need_peer_relay_metadata {
                return self.reconcile_my_conn_info(&snapshot, false);
            }

            self.mark_interface_peers_dirty();
        }

        let snapshot = self.interface_peer_snapshot().await;
        let generation = snapshot.generation;
        let interface_snapshot_changed = {
            let mut applied_peers = self.applied_interface_peers.lock();
            if *applied_peers == snapshot.peers {
                false
            } else {
                *applied_peers = snapshot.peers.clone();
                true
            }
        };
        let updated = self.reconcile_my_conn_info(&snapshot, interface_snapshot_changed);
        self.applied_interface_peers_generation
            .store(generation, Ordering::Release);
        updated
    }

    pub(super) async fn update_my_foreign_network(&self) -> bool {
        let last_time = self.last_update_my_foreign_network.load();
        if last_time.is_some_and(|t| {
            t.elapsed().as_secs() < self.settings.ospf_update_my_foreign_network_interval_sec()
        }) {
            return false;
        }

        self.last_update_my_foreign_network
            .store(Some(Instant::now()));

        let foreign_networks = self
            .interface
            .load_full()
            .expect("OSPF route interface must be installed before updates")
            .list_foreign_networks()
            .await;

        // 所有者映射始终排除本节点，无需更新。

        self.synced_route_info
            .update_my_foreign_network(self.my_peer_id, foreign_networks)
    }

    pub(super) fn local_route_snapshot(&self) -> OspfRouteSnapshot {
        let mut snapshot = self.synced_route_info.route_snapshot();
        if !self.peer_relay_projection_enabled()
            && !self.self_conn_info_withdrawn.load(Ordering::Acquire)
        {
            return snapshot;
        }

        let local_connected_peers = self.cached_interface_peer_snapshot.lock().peers.clone();
        if let Some(self_row) = snapshot
            .conn_map
            .iter_mut()
            .find(|row| row.peer_id == self.my_peer_id)
        {
            self_row.connected_peers = local_connected_peers;
        }
        snapshot
    }

    pub(super) fn update_route_table(&self) {
        if let Some(calc) = self.cost_calculator.write().as_mut() {
            calc.begin_update();
        }

        let calc_locked = self.cost_calculator.read();
        let calc = calc_locked
            .as_ref()
            .expect("OSPF route cost calculator is always installed");
        let route_snapshot = self.local_route_snapshot();

        self.route_table.build_dual_from_snapshot(
            &self.route_table_with_cost,
            self.my_peer_id,
            &route_snapshot,
            calc,
        );

        drop(calc_locked);

        if let Some(calc) = self.cost_calculator.write().as_mut() {
            calc.end_update();
        }
    }

    pub(super) fn update_foreign_network_owner_map(&self) {
        let mut next = ForeignNetworkRouteMaps::default();
        for item in self.synced_route_info.foreign_network.iter() {
            let key = item.key();
            let entry = item.value();
            if key.peer_id == self.my_peer_id
                || !self.route_table.peer_reachable(key.peer_id)
                || entry.foreign_peer_ids.is_empty()
            {
                continue;
            }
            let network_identity = CoreNetworkIdentity {
                network_name: key.network_name.clone(),
                network_secret: None,
                network_secret_digest: Some(
                    entry
                        .network_secret_digest
                        .clone()
                        .try_into()
                        .unwrap_or_default(),
                ),
            };
            next.owner_map
                .entry(network_identity)
                .or_default()
                .push(entry.my_peer_id_for_this_network);

            next.my_peer_id_map
                .entry(key.network_name.clone())
                .or_default()
                .insert(entry.my_peer_id_for_this_network, key.peer_id);
        }
        self.foreign_network_maps.store(Arc::new(next));
    }

    pub(super) fn cost_calculator_need_update(&self) -> bool {
        self.cost_calculator
            .read()
            .as_ref()
            .map(|x| x.need_update())
            .unwrap_or(false)
    }

    pub(super) fn handle_peer_context_event(&self, _event: &PeerContextEvent) {
        self.mark_interface_peers_dirty();
    }

    pub(super) fn update_route_table_and_cached_local_conn_bitmap(&self) {
        self.update_peer_info_last_update();
        // 连接位图改为按需惰性构建，避免在纯 ConnPeerList 同步或多次更新时做无用功。
        self.update_route_table();
    }

    /// 仅在需要发送或估算 `RouteConnBitmap` 时惰性构建连接位图，并按实际边 O(E) 填充。
    pub(super) fn ensure_cached_local_conn_map(&self) {
        let synced_version = self.synced_route_info.version.get();
        if self.cached_local_conn_map_version.get() >= synced_version && synced_version != 0 {
            return;
        }

        // 对目标节点取并集，使连接位图包含所有直连节点。
        let mut all_peer_ids: BTreeMap<PeerId, Version> = BTreeMap::new();
        let mut add_to_all_peer_ids = |peer_id: PeerId, version: Version| {
            all_peer_ids
                .entry(peer_id)
                .and_modify(|x| {
                    if *x < version {
                        *x = version;
                    }
                })
                .or_insert(version);
        };
        let locked_conn_map = self.synced_route_info.conn_map.read();
        for item in locked_conn_map.iter() {
            let src_peer_id = *item.0;
            if !self.route_table.topology_peer_reachable(src_peer_id) {
                continue;
            }
            add_to_all_peer_ids(src_peer_id, item.1.version.get());
            for dst_peer_id in item.1.connected_peers.iter() {
                add_to_all_peer_ids(*dst_peer_id, 0);
            }
        }

        let peer_count = all_peer_ids.len();
        let mut peer_to_idx =
            HashMap::with_capacity_and_hasher(peer_count, RapidRandomState::default());
        let peer_ids: Vec<PeerIdVersion> = all_peer_ids
            .iter()
            .enumerate()
            .map(|(idx, (&peer_id, &version))| {
                peer_to_idx.insert(peer_id, idx);
                PeerIdVersion { peer_id, version }
            })
            .collect();

        let mut bitmap = vec![0u8; (peer_count * peer_count).div_ceil(8)];
        for (peer_idx, peer_id_version) in peer_ids.iter().enumerate() {
            let Some(connected) = locked_conn_map.get(&peer_id_version.peer_id) else {
                continue;
            };
            let row_offset = peer_idx * peer_count;
            for dst_peer_id in &connected.connected_peers {
                if let Some(&idx) = peer_to_idx.get(dst_peer_id) {
                    let bit_idx = row_offset + idx;
                    bitmap[bit_idx / 8] |= 1 << (bit_idx % 8);
                }
            }
        }
        drop(locked_conn_map);

        let conn_bitmap = RouteConnBitmap { bitmap, peer_ids };
        let mut locked = self.cached_local_conn_map.lock();
        if synced_version == 0
            || self
                .cached_local_conn_map_version
                .set_if_larger(synced_version)
        {
            *locked = conn_bitmap;
        }
    }

    pub(super) async fn update_my_infos(&self) -> bool {
        let my_peer_info_updated = self.update_my_peer_info();
        let my_conn_info_updated = self.update_my_conn_info().await;
        let my_foreign_network_updated = self.update_my_foreign_network().await;
        let mut public_ipv6_state_updated = false;
        if my_peer_info_updated || my_conn_info_updated {
            // refresh_credential_trusts_and_disconnect 内部已按当前拓扑重建过路由表，避免重复重建。
            let _ = self.refresh_credential_trusts_and_disconnect().await;
            self.update_foreign_network_owner_map();
            public_ipv6_state_updated = self.notify_public_ipv6_route_change();
        }
        if my_peer_info_updated {
            self.update_peer_info_last_update();
        }
        my_peer_info_updated
            || my_conn_info_updated
            || my_foreign_network_updated
            || public_ipv6_state_updated
    }

    pub(super) async fn refresh_acl_groups(&self) -> bool {
        let my_peer_info_updated = self.update_my_peer_info();
        let trust_admin_groups_without_proof =
            self.settings.network_identity().network_secret.is_none();

        self.synced_route_info
            .verify_and_update_all_current_group_trusts(
                &self.settings.acl_group_declarations(),
                trust_admin_groups_without_proof,
            );

        let untrusted = self.refresh_credential_trusts_with_current_topology();
        self.disconnect_untrusted_peers(&untrusted).await;

        let mut public_ipv6_state_updated = false;
        if my_peer_info_updated || !untrusted.is_empty() {
            self.update_foreign_network_owner_map();
            public_ipv6_state_updated = self.notify_public_ipv6_route_change();
        }
        if my_peer_info_updated {
            self.update_peer_info_last_update();
        }

        my_peer_info_updated || !untrusted.is_empty() || public_ipv6_state_updated
    }

    pub(super) fn refresh_credential_trusts_with_current_topology(&self) -> Vec<PeerId> {
        let network_identity = self.settings.network_identity();

        // 不可复用凭证持有者的选举依赖节点可达性，检查活跃节点前应先用最新的节点和连接信息重建路由表。
        self.update_route_table_and_cached_local_conn_bitmap();

        let (untrusted, global_trusted_keys, suppressed_changed) = self
            .synced_route_info
            .verify_and_update_credential_trusts_with_active_peers_protecting(
                network_identity.network_secret.as_deref(),
                |peer_id| {
                    peer_id == self.my_peer_id || self.route_table.topology_peer_reachable(peer_id)
                },
                Some(self.my_peer_id),
            );
        self.trust
            .update_trusted_keys(global_trusted_keys, &network_identity.network_name);

        if !untrusted.is_empty() || suppressed_changed {
            self.update_route_table_and_cached_local_conn_bitmap();
        }
        untrusted
    }

    pub(super) async fn refresh_credential_trusts_and_disconnect(&self) -> bool {
        let untrusted = self.refresh_credential_trusts_with_current_topology();
        self.disconnect_untrusted_peers(&untrusted).await;
        !untrusted.is_empty()
    }

    pub(super) async fn disconnect_untrusted_peers(&self, untrusted_peers: &[PeerId]) {
        if untrusted_peers.is_empty() {
            return;
        }

        let Some(interface) = self.interface.load_full() else {
            return;
        };

        for peer_id in untrusted_peers {
            tracing::warn!(?peer_id, "disconnecting untrusted peer");
            interface.close_peer(*peer_id).await;
        }
    }

    fn update_peer_info_last_update(&self) {
        tracing::debug!(
            "update_peer_info_last_update, my_peer_id: {:?}, prev: {:?}, new: {:?}",
            self.my_peer_id,
            self.peer_info_last_update.load(),
            Instant::now()
        );
        self.peer_info_last_update.store(Instant::now());
    }

    pub(super) fn get_peer_info_last_update(&self) -> Instant {
        self.peer_info_last_update.load()
    }

    pub(super) fn get_peer_groups(&self, peer_id: PeerId) -> Arc<Vec<String>> {
        self.synced_route_info
            .group_trust_map_cache
            .get(&peer_id)
            .map(|groups| groups.value().clone())
            .unwrap_or_default()
    }

    pub(super) fn clean_dst_saved_map(&self, dst_peer_id: PeerId) {
        let Some(session) = self.get_session(dst_peer_id) else {
            return;
        };

        session.clean_dst_saved_map();
    }
}

impl Drop for PeerRouteServiceImpl {
    fn drop(&mut self) {
        tracing::debug!(?self, "drop PeerRouteServiceImpl");
    }
}
