//! 保存和更新从邻居同步的链路状态。

use super::*;

use std::hash::{Hash, Hasher};

#[derive(Debug, Clone)]
pub(super) struct VerifiedCredentialsCacheEntry {
    pub(super) version: Version,
    pub(super) secret_hash: u64,
    pub(super) valid_indices: Vec<bool>,
}

fn hash_network_secret(secret: &str) -> u64 {
    let mut hasher = rapidhash::fast::RapidHasher::default();
    secret.hash(&mut hasher);
    hasher.finish()
}

// 保存从各节点同步的路由状态。
pub(super) struct SyncedRouteInfo {
    pub(super) default_easytier_version: String,
    pub(super) peer_infos: RwLock<OrderedHashMap<PeerId, RoutePeerInfo>>,
    // 保留原始 protobuf 字节，使多跳转发也能传递未知字段。
    pub(super) raw_peer_infos: DashMap<PeerId, RawRoutePeerInfo>,
    // 按 (peer_id, version, secret_hash) 缓存凭证证明的 HMAC 验签结果，避免每次同步重算。
    pub(super) verified_credentials_cache: DashMap<PeerId, VerifiedCredentialsCacheEntry>,
    pub(super) conn_map: RwLock<OrderedHashMap<PeerId, RouteConnInfo>>,
    pub(super) foreign_network: DashMap<ForeignNetworkRouteInfoKey, ForeignNetworkRouteInfoEntry>,
    pub(super) group_trust_map: DashMap<PeerId, HashMap<String, Vec<u8>>>,
    pub(super) group_trust_map_cache: DashMap<PeerId, Arc<Vec<String>>>, // 此缓存与 group_trust_map 同步更新。
    // 证明校验和凭证授权都会修改派生的组映射，读改写过程必须持有同一把锁。
    pub(super) group_trust_update_lock: parking_lot::Mutex<()>,

    // 按公钥字节索引所有管理节点发布的受信凭证。
    pub(super) trusted_credential_pubkeys: RwLock<HashMap<Vec<u8>, TrustedCredentialPubkey>>,
    // 将不可复用凭证的公钥映射到当前获准使用它的节点。
    pub(super) non_reusable_credential_owners: DashMap<Vec<u8>, PeerId>,
    // 持有同一不可复用凭证的节点仍参与同步和可达性计算，只有选为凭证持有者的节点才参与转发。
    pub(super) suppressed_non_reusable_credential_peers: DashMap<PeerId, ()>,

    pub(super) version: AtomicVersion,
}

impl Debug for SyncedRouteInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncedRouteInfo")
            .field("default_easytier_version", &self.default_easytier_version)
            .field("peer_infos", &self.peer_infos)
            .field("conn_map", &self.conn_map)
            .field("foreign_network", &self.foreign_network)
            .field("group_trust_map", &self.group_trust_map)
            .field("version", &self.version.get())
            .finish()
    }
}

impl SyncedRouteInfo {
    // 调用方须持有 group_trust_update_lock。
    pub(super) fn set_peer_groups_locked(&self, peer_id: PeerId, groups: HashMap<String, Vec<u8>>) {
        if groups.is_empty() {
            self.group_trust_map.remove(&peer_id);
            self.group_trust_map_cache.remove(&peer_id);
            return;
        }

        let group_names = groups.keys().cloned().collect();
        self.group_trust_map.insert(peer_id, groups);
        self.group_trust_map_cache
            .insert(peer_id, Arc::new(group_names));
    }

    // 调用方须持有 group_trust_update_lock。
    fn get_proof_groups_locked(&self, peer_id: PeerId) -> HashMap<String, Vec<u8>> {
        self.group_trust_map
            .get(&peer_id)
            .map(|groups| {
                groups
                    .iter()
                    .filter(|(_, proof)| !proof.is_empty())
                    .map(|(group, proof)| (group.clone(), proof.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(super) fn mark_credential_peer(info: &mut RoutePeerInfo, is_credential_peer: bool) {
        let mut feature_flag = info.feature_flag.unwrap_or_default();
        feature_flag.is_credential_peer = is_credential_peer;
        info.feature_flag = Some(feature_flag);
    }

    pub(super) fn is_credential_peer_info(info: &RoutePeerInfo) -> bool {
        info.feature_flag
            .as_ref()
            .map(|x| x.is_credential_peer)
            .unwrap_or(false)
    }

    fn credential_is_reusable(info: &TrustedCredentialPubkey) -> bool {
        info.reusable.unwrap_or(true)
    }

    fn verify_peer_credential_proofs(
        &self,
        peer_id: PeerId,
        info: &RoutePeerInfo,
        network_secret: Option<&str>,
    ) -> Vec<bool> {
        let proof_count = info.trusted_credential_pubkeys.len();
        if proof_count == 0 {
            return Vec::new();
        }
        let Some(secret) = network_secret else {
            return vec![true; proof_count];
        };

        let secret_hash = hash_network_secret(secret);
        if let Some(cached) = self.verified_credentials_cache.get(&peer_id)
            && cached.version == info.version
            && cached.secret_hash == secret_hash
            && cached.valid_indices.len() == proof_count
        {
            return cached.valid_indices.clone();
        }

        let raw_route_info = self.raw_peer_infos.get(&peer_id);
        let raw_credentials = raw_route_info
            .as_deref()
            .map(extract_all_raw_credential_bytes);

        let valid_indices: Vec<bool> = match raw_credentials {
            None => info
                .trusted_credential_pubkeys
                .iter()
                .map(|proof| proof.verify_credential_hmac(secret))
                .collect(),
            Some(Err(_)) => vec![false; proof_count],
            Some(Ok(raw_list)) => info
                .trusted_credential_pubkeys
                .iter()
                .enumerate()
                .map(|(idx, proof)| {
                    raw_list
                        .get(idx)
                        .and_then(|opt| opt.as_ref())
                        .is_some_and(|raw_bytes| {
                            proof.verify_credential_hmac_with_bytes(raw_bytes, secret)
                        })
                })
                .collect(),
        };

        self.verified_credentials_cache.insert(
            peer_id,
            VerifiedCredentialsCacheEntry {
                version: info.version,
                secret_hash,
                valid_indices: valid_indices.clone(),
            },
        );
        valid_indices
    }

    fn collect_trusted_credentials(
        &self,
        peer_infos: &OrderedHashMap<PeerId, RoutePeerInfo>,
        network_secret: Option<&str>,
        now: i64,
    ) -> (
        HashMap<Vec<u8>, TrustedCredentialPubkey>,
        HashMap<Vec<u8>, TrustedKeyMetadata>,
    ) {
        let mut all_trusted = HashMap::new();
        let mut global_trusted_keys = HashMap::new();

        for (peer_id, info) in peer_infos.iter() {
            if !self.is_admin_peer(info) {
                continue;
            }

            if !info.noise_static_pubkey.is_empty() {
                global_trusted_keys.insert(
                    info.noise_static_pubkey.clone(),
                    TrustedKeyMetadata {
                        source: TrustedKeySource::OspfNode,
                        expiry_unix: None,
                    },
                );
            }

            let valid_indices = self.verify_peer_credential_proofs(*peer_id, info, network_secret);
            for (proof, is_valid) in info.trusted_credential_pubkeys.iter().zip(valid_indices) {
                if !is_valid {
                    continue;
                }

                let Some(credential) = proof.credential.as_ref() else {
                    continue;
                };
                if credential.expiry_unix <= now {
                    continue;
                }

                all_trusted
                    .entry(credential.pubkey.clone())
                    .or_insert_with(|| credential.clone());
                global_trusted_keys.insert(
                    credential.pubkey.clone(),
                    TrustedKeyMetadata {
                        source: TrustedKeySource::OspfCredential,
                        expiry_unix: Some(credential.expiry_unix),
                    },
                );
            }
        }

        (all_trusted, global_trusted_keys)
    }

    pub(super) fn replace_trusted_credential_pubkeys(
        &self,
        all_trusted: &HashMap<Vec<u8>, TrustedCredentialPubkey>,
    ) -> HashSet<Vec<u8>> {
        let mut trusted = self.trusted_credential_pubkeys.write();
        let prev_trusted = trusted.keys().cloned().collect();
        *trusted = all_trusted.clone();

        prev_trusted
    }

    fn collect_non_reusable_credential_owners<F>(
        &self,
        peer_infos: &OrderedHashMap<PeerId, RoutePeerInfo>,
        all_trusted: &HashMap<Vec<u8>, TrustedCredentialPubkey>,
        mut is_peer_active: F,
    ) -> (HashMap<Vec<u8>, PeerId>, BTreeSet<PeerId>)
    where
        F: FnMut(PeerId) -> bool,
    {
        let mut candidates: BTreeMap<Vec<u8>, BTreeSet<PeerId>> = BTreeMap::new();

        for (peer_id, info) in peer_infos.iter() {
            if info.noise_static_pubkey.is_empty() {
                continue;
            }

            let Some(credential) = all_trusted.get(&info.noise_static_pubkey) else {
                continue;
            };
            if Self::credential_is_reusable(credential) {
                continue;
            }
            if !is_peer_active(*peer_id) {
                continue;
            }

            candidates
                .entry(info.noise_static_pubkey.clone())
                .or_default()
                .insert(*peer_id);
        }

        let mut active_owners = HashMap::new();
        let mut duplicate_untrusted_peers = BTreeSet::new();

        for (pubkey, candidate_peer_ids) in candidates {
            let Some(owner_peer_id) = candidate_peer_ids.iter().next().copied() else {
                continue;
            };
            active_owners.insert(pubkey, owner_peer_id);

            duplicate_untrusted_peers.extend(
                candidate_peer_ids
                    .into_iter()
                    .filter(|peer_id| *peer_id != owner_peer_id),
            );
        }

        (active_owners, duplicate_untrusted_peers)
    }

    fn replace_non_reusable_credential_owners(&self, active_owners: HashMap<Vec<u8>, PeerId>) {
        self.non_reusable_credential_owners
            .retain(|pubkey, _| active_owners.contains_key(pubkey));

        for (pubkey, peer_id) in active_owners {
            self.non_reusable_credential_owners.insert(pubkey, peer_id);
        }
    }

    fn replace_suppressed_non_reusable_credential_peers(
        &self,
        suppressed_peers: BTreeSet<PeerId>,
    ) -> bool {
        let current: BTreeSet<_> = self
            .suppressed_non_reusable_credential_peers
            .iter()
            .map(|entry| *entry.key())
            .collect();
        if current == suppressed_peers {
            return false;
        }

        self.suppressed_non_reusable_credential_peers
            .retain(|peer_id, _| suppressed_peers.contains(peer_id));

        for peer_id in suppressed_peers {
            self.suppressed_non_reusable_credential_peers
                .insert(peer_id, ());
        }

        self.version.inc();
        true
    }

    pub(super) fn update_credential_groups(
        &self,
        peer_infos: &OrderedHashMap<PeerId, RoutePeerInfo>,
        all_trusted: &HashMap<Vec<u8>, TrustedCredentialPubkey>,
    ) {
        let _group_trust_lock = self.group_trust_update_lock.lock();
        for (_, info) in peer_infos.iter() {
            if info.noise_static_pubkey.is_empty() {
                continue;
            }

            let Some(credential) = all_trusted.get(&info.noise_static_pubkey) else {
                continue;
            };
            let mut group_map = self.get_proof_groups_locked(info.peer_id);
            for group in &credential.groups {
                group_map.entry(group.clone()).or_default();
            }
            self.set_peer_groups_locked(info.peer_id, group_map);
        }
    }

    fn collect_revoked_credential_peers(
        peer_infos: &OrderedHashMap<PeerId, RoutePeerInfo>,
        prev_trusted: &HashSet<Vec<u8>>,
        all_trusted: &HashMap<Vec<u8>, TrustedCredentialPubkey>,
    ) -> BTreeSet<PeerId> {
        let mut untrusted_peers = BTreeSet::new();

        for (peer_id, info) in peer_infos.iter() {
            if info.noise_static_pubkey.is_empty() || info.version == 0 {
                continue;
            }

            if prev_trusted.contains(&info.noise_static_pubkey)
                && !all_trusted.contains_key(&info.noise_static_pubkey)
            {
                untrusted_peers.insert(*peer_id);
            }
        }

        untrusted_peers
    }

    #[cfg(test)]
    pub(super) fn get_connected_peers<T: FromIterator<PeerId>>(
        &self,
        peer_id: PeerId,
    ) -> Option<T> {
        self.conn_map
            .read()
            .get(&peer_id)
            .map(|x| x.connected_peers.iter().copied().collect())
    }

    pub(super) fn route_snapshot(&self) -> OspfRouteSnapshot {
        let version = self.version.get();
        OspfRouteSnapshot {
            peer_infos: self
                .peer_infos
                .read()
                .iter()
                .map(|(peer_id, info)| OspfPeerInfo {
                    peer_id: *peer_id,
                    info: info.clone(),
                })
                .collect(),
            conn_map: self
                .conn_map
                .read()
                .iter()
                .map(|(peer_id, info)| OspfPeerConnInfo {
                    peer_id: *peer_id,
                    connected_peers: info.connected_peers.clone(),
                })
                .collect(),
            suppressed_peer_ids: self
                .suppressed_non_reusable_credential_peers
                .iter()
                .map(|entry| *entry.key())
                .collect(),
            version,
        }
    }

    #[cfg(test)]
    pub(super) fn remove_peer(&self, peer_id: PeerId) {
        self.remove_peers([peer_id]);
    }

    pub(super) fn remove_peers<I>(&self, peer_ids: I)
    where
        I: IntoIterator<Item = PeerId>,
    {
        let peer_ids: HashSet<_> = peer_ids.into_iter().collect();
        if peer_ids.is_empty() {
            return;
        }

        for peer_id in &peer_ids {
            tracing::warn!(?peer_id, "remove_peer from synced_route_info");
        }

        {
            let mut peer_infos = self.peer_infos.write();
            let mut conn_map = self.conn_map.write();
            for peer_id in &peer_ids {
                peer_infos.remove(peer_id);
                conn_map.remove(peer_id);
            }
        }

        {
            let _group_trust_lock = self.group_trust_update_lock.lock();
            for peer_id in &peer_ids {
                self.group_trust_map.remove(peer_id);
                self.group_trust_map_cache.remove(peer_id);
            }
            shrink_dashmap(&self.group_trust_map, None);
            shrink_dashmap(&self.group_trust_map_cache, None);
        }
        for peer_id in &peer_ids {
            self.raw_peer_infos.remove(peer_id);
            self.verified_credentials_cache.remove(peer_id);
        }
        self.foreign_network
            .retain(|k, _| !peer_ids.contains(&k.peer_id));

        shrink_dashmap(&self.raw_peer_infos, None);
        shrink_dashmap(&self.verified_credentials_cache, None);
        shrink_dashmap(&self.foreign_network, None);
        self.version.inc();
    }

    fn fill_empty_peer_info(&self, peer_ids: &BTreeSet<PeerId>, skip_peer_id: Option<PeerId>) {
        let mut need_inc_version = false;
        for peer_id in peer_ids {
            if Some(*peer_id) == skip_peer_id {
                continue;
            }
            let guard = self.peer_infos.upgradable_read();
            if !guard.contains_key(peer_id) {
                let mut peer_info =
                    new_route_peer_info_with_version(self.default_easytier_version.clone());
                let mut guard = RwLockUpgradableReadGuard::upgrade(guard);
                peer_info.last_update = Some(Timestamp::now());
                guard.insert(*peer_id, peer_info);
                need_inc_version = true;
            } else {
                drop(guard);
            }

            let guard = self.conn_map.upgradable_read();
            if !guard.contains_key(peer_id) {
                let mut guard = RwLockUpgradableReadGuard::upgrade(guard);
                guard.insert(*peer_id, RouteConnInfo::default());
                need_inc_version = true;
            } else {
                drop(guard);
            }
        }
        if need_inc_version {
            self.version.inc();
        }
    }

    #[cfg(test)]
    pub(super) fn get_peer_info_version_with_default(&self, peer_id: PeerId) -> Version {
        self.peer_infos
            .read()
            .get(&peer_id)
            .map(|x| x.version)
            .unwrap_or(0)
    }

    pub(super) fn update_peer_infos(
        &self,
        my_peer_id: PeerId,
        my_peer_route_id: u64,
        dst_peer_id: PeerId,
        peer_infos: &[RoutePeerInfo],
        raw_peer_infos: &[RawRoutePeerInfo],
    ) -> Result<(), Error> {
        // Reject the entire sync before publishing any decoded or raw records.
        let mut current = self.peer_infos.write();
        let local_version = current.get(&my_peer_id).map_or(0, |info| info.version);
        let mut sender = current.get(&dst_peer_id);
        for info in peer_infos {
            if info.peer_id == my_peer_id {
                if info.peer_route_id != my_peer_route_id && info.version > local_version {
                    // v2.7.3 non-public peers panic on a DuplicatePeerId reply, even
                    // when they merely forwarded another node's conflicting record.
                    tracing::warn!(
                        ?my_peer_id,
                        ?dst_peer_id,
                        "rejecting conflicting local peer record"
                    );
                    return Err(Error::Stopped);
                }
            } else if info.peer_id == dst_peer_id {
                if sender.is_some_and(|old| {
                    old.peer_route_id != info.peer_route_id && old.version > info.version
                }) {
                    return Err(Error::DuplicatePeerId);
                }
                if sender.is_none_or(|old| info.version > old.version) {
                    sender = Some(info);
                }
            }
        }

        let mut need_inc_version = false;
        for (route_info, raw_route_info) in peer_infos.iter().zip(raw_peer_infos) {
            if route_info.peer_id == my_peer_id {
                continue;
            }
            let mut route_info = route_info.clone();
            // 各节点时钟可能不同，接受更高版本时使用本地时间记录更新时间。
            route_info.last_update = Some(Timestamp::now());
            if current
                .get(&route_info.peer_id)
                .is_none_or(|old| route_info.version > old.version)
            {
                self.raw_peer_infos
                    .insert(route_info.peer_id, raw_route_info.clone());
                self.verified_credentials_cache.remove(&route_info.peer_id);
                current.insert(route_info.peer_id, route_info);
                need_inc_version = true;
            }
        }
        if need_inc_version {
            self.version.inc();
        }
        Ok(())
    }

    fn update_conn_info_one_peer(
        &self,
        my_peer_id: PeerId,
        peer_id_version: &PeerIdVersion,
        connected_peers: BTreeSet<PeerId>,
    ) -> bool {
        if peer_id_version.peer_id == my_peer_id {
            return false;
        }
        let mut guard = self.conn_map.write();
        if guard
            .get_mut(&peer_id_version.peer_id)
            .is_none_or(|old| peer_id_version.version > old.version.get())
        {
            guard.insert(
                peer_id_version.peer_id,
                RouteConnInfo {
                    connected_peers,
                    version: peer_id_version.version.into(),
                    last_update: crate::foundation::time::wall_now(),
                },
            );
            return true;
        }

        false
    }

    pub(super) fn update_conn_info_with_bitmap(
        &self,
        my_peer_id: PeerId,
        conn_bitmap: &RouteConnBitmap,
    ) -> bool {
        let peer_count = conn_bitmap.peer_ids.len();
        let Some(total_bits) = peer_count.checked_mul(peer_count) else {
            tracing::warn!(
                peer_count,
                "ignore malformed OSPF route conn bitmap with overflowing peer count"
            );
            return false;
        };
        let required_bytes = total_bits.div_ceil(8);
        if conn_bitmap.bitmap.len() < required_bytes {
            tracing::warn!(
                peer_count,
                bitmap_len = conn_bitmap.bitmap.len(),
                required_bytes,
                "ignore malformed OSPF route conn bitmap with truncated bitmap"
            );
            return false;
        }

        let bitmap_peer_ids: BTreeSet<PeerId> =
            conn_bitmap.peer_ids.iter().map(|x| x.peer_id).collect();
        self.fill_empty_peer_info(&bitmap_peer_ids, Some(my_peer_id));

        let mut need_inc_version = false;

        for (peer_idx, peer_id_version) in conn_bitmap.peer_ids.iter().enumerate() {
            if peer_id_version.peer_id == my_peer_id {
                continue;
            }
            let connected_peers = conn_bitmap.get_connected_peers(peer_idx);
            need_inc_version |=
                self.update_conn_info_one_peer(my_peer_id, peer_id_version, connected_peers);
        }
        if need_inc_version {
            self.version.inc();
        }
        true
    }

    pub(super) fn update_conn_info_with_list(
        &self,
        my_peer_id: PeerId,
        conn_peer_list: &RouteConnPeerList,
    ) {
        let mut need_inc_version = false;

        for peer_conn_info in &conn_peer_list.peer_conn_infos {
            let Some(peer_id_version) = peer_conn_info.peer_id else {
                continue;
            };
            if peer_id_version.peer_id == my_peer_id {
                continue;
            }
            let connected_peers: BTreeSet<PeerId> =
                peer_conn_info.connected_peer_ids.iter().copied().collect();

            self.fill_empty_peer_info(&connected_peers, Some(my_peer_id));
            need_inc_version |=
                self.update_conn_info_one_peer(my_peer_id, &peer_id_version, connected_peers);
        }
        if need_inc_version {
            self.version.inc();
        }
    }

    pub(super) fn update_conn_info(&self, my_peer_id: PeerId, conn_info: &ConnInfo) -> bool {
        match conn_info {
            ConnInfo::ConnBitmap(conn_bitmap) => {
                self.update_conn_info_with_bitmap(my_peer_id, conn_bitmap)
            }
            ConnInfo::ConnPeerList(conn_peer_list) => {
                self.update_conn_info_with_list(my_peer_id, conn_peer_list);
                true
            }
        }
    }

    pub(super) fn update_foreign_network(
        &self,
        my_peer_id: PeerId,
        foreign_network: &RouteForeignNetworkInfos,
    ) -> bool {
        let mut changed = false;
        for item in &foreign_network.infos {
            let (Some(key), Some(value)) = (&item.key, &item.value) else {
                continue;
            };
            if key.peer_id == my_peer_id {
                continue;
            }
            if self
                .foreign_network
                .get(key)
                .is_some_and(|old_entry| value.version <= old_entry.version)
            {
                continue;
            }

            let mut entry = value.clone();
            entry.last_update = Some(Timestamp::now());
            match self.foreign_network.entry(key.clone()) {
                dashmap::mapref::entry::Entry::Occupied(mut occupied) => {
                    if entry.version > occupied.get().version {
                        occupied.insert(entry);
                        changed = true;
                    }
                }
                dashmap::mapref::entry::Entry::Vacant(vacant) => {
                    vacant.insert(entry);
                    changed = true;
                }
            }
        }
        changed
    }

    pub(super) fn update_my_peer_info(
        &self,
        my_peer_id: PeerId,
        my_peer_route_id: u64,
        context: &PeerSettings,
        trust: &crate::peers::context::PeerTrust,
        public_ipv6_addr_lease: Option<Ipv6Inet>,
    ) -> bool {
        let mut new = new_updated_self_route_peer_info(
            my_peer_id,
            my_peer_route_id,
            context,
            trust,
            public_ipv6_addr_lease,
        );
        let mut guard = self.peer_infos.upgradable_read();
        let old = guard.get(&my_peer_id);
        let need_insert_new = old.is_none_or(|old| self_peer_info_needs_update(old, &mut new));

        if need_insert_new {
            let new_version = old.map_or(0, |x| x.version).saturating_add(1);
            let groups_changed = old.is_none_or(|x| x.groups != new.groups);

            guard.with_upgraded(|peer_infos| {
                new.last_update = Some(Timestamp::now());
                new.version = new_version;
                peer_infos.insert(my_peer_id, new)
            });

            // 保持 peer_infos 读锁直至写完派生组缓存（遵循 peer_infos -> group_trust_update_lock 锁序），
            // 防止并发刷新写入较新组信息后被旧值回写覆盖。
            if groups_changed && let Some(info) = guard.get(&my_peer_id) {
                self.update_my_group_trusts(my_peer_id, &info.groups);
            }
            drop(guard);

            self.version.inc();
            true
        } else {
            false
        }
    }

    pub(super) fn update_my_conn_info(
        &self,
        my_peer_id: PeerId,
        connected_peers: BTreeSet<PeerId>,
    ) -> bool {
        self.fill_empty_peer_info(&connected_peers, Some(my_peer_id));

        let guard = self.conn_map.upgradable_read();
        let my_conn_info = guard.get(&my_peer_id);

        if my_conn_info.is_none_or(|old| old.connected_peers != connected_peers) {
            let new_version = my_conn_info
                .map_or(0, |x| x.version.get())
                .saturating_add(1);
            let mut guard = RwLockUpgradableReadGuard::upgrade(guard);
            guard.insert(
                my_peer_id,
                RouteConnInfo {
                    connected_peers,
                    version: new_version.into(),
                    last_update: crate::foundation::time::wall_now(),
                },
            );
            self.version.inc();
            true
        } else {
            false
        }
    }

    pub(super) fn update_my_foreign_network(
        &self,
        my_peer_id: PeerId,
        foreign_networks: ForeignNetworkRouteInfoMap,
    ) -> bool {
        let now = crate::foundation::time::wall_now();
        let now_version = crate::foundation::time::unix_timestamp() as Version;
        let mut updated = false;
        for mut item in self
            .foreign_network
            .iter_mut()
            .filter(|x| x.key().peer_id == my_peer_id)
        {
            let (key, entry) = item.pair_mut();
            if let Some(mut new_entry) = foreign_networks.get_mut(key) {
                assert!(!new_entry.foreign_peer_ids.is_empty());
                if let Some(is_newer) = is_foreign_network_info_newer(&new_entry, entry) {
                    let need_renew = is_newer
                        || entry
                            .last_update
                            .and_then(|ts| SystemTime::try_from(ts).ok())
                            .is_none_or(|last_update| {
                                now.duration_since(last_update)
                                    .unwrap_or(Duration::from_secs(0))
                                    > UPDATE_PEER_INFO_PERIOD
                            });
                    if need_renew {
                        new_entry.version =
                            std::cmp::max(new_entry.version.saturating_add(1), now_version);
                        *entry = new_entry.clone();
                        updated = true;
                    }
                }
                drop(new_entry);
                let _ = foreign_networks.remove(key);
            } else if !item.foreign_peer_ids.is_empty() {
                item.foreign_peer_ids.clear();
                item.last_update = Some(Timestamp::now());
                item.version = std::cmp::max(item.version.saturating_add(1), now_version);
                updated = true;
            }
        }

        for item in foreign_networks.iter() {
            assert!(!item.value().foreign_peer_ids.is_empty());
            self.foreign_network
                .entry(item.key().clone())
                .and_modify(|old_entry| {
                    if item.value().version > old_entry.version {
                        *old_entry = item.value().clone();
                    }
                })
                .or_insert_with(|| {
                    let mut v = item.value().clone();
                    v.version = now_version;
                    v
                });
            updated = true;
        }

        if updated {
            self.version.inc();
        }

        updated
    }

    pub(super) fn get_next_last_sync_succ_timestamp(&self) -> SystemTime {
        let _peer_info_lock = self.peer_infos.read();
        let _conn_info_lock = self.conn_map.read();
        // TODO：将连接和外部网络信息也纳入锁保护。

        crate::foundation::time::wall_now()
    }

    fn peer_groups_map(groups: &[PeerGroupInfo]) -> HashMap<String, Vec<u8>> {
        groups
            .iter()
            .map(|g| (g.group_name.clone(), g.group_proof.clone()))
            .collect()
    }

    fn verify_and_update_group_trusts<'a>(
        &self,
        my_peer_id: Option<PeerId>,
        peer_infos: impl IntoIterator<Item = (PeerId, &'a RoutePeerInfo)>,
        local_group_declarations: &[PeerGroupIdentity],
        trust_admin_groups_without_proof: bool,
    ) {
        let _group_trust_lock = self.group_trust_update_lock.lock();
        let local_group_declarations = local_group_declarations
            .iter()
            .map(|g| (g.group_name.as_str(), g.group_secret.as_str()))
            .collect::<std::collections::HashMap<&str, &str>>();

        let verify_groups = |info: &RoutePeerInfo| -> HashMap<String, Vec<u8>> {
            let mut trusted_groups_for_peer: HashMap<String, Vec<u8>> = HashMap::new();

            for group_proof in &info.groups {
                if let Some(&local_secret) =
                    local_group_declarations.get(group_proof.group_name.as_str())
                {
                    if group_proof.verify(local_secret, info.peer_id) {
                        trusted_groups_for_peer.insert(
                            group_proof.group_name.clone(),
                            group_proof.group_proof.clone(),
                        );
                    } else {
                        tracing::warn!(
                            peer_id = info.peer_id,
                            group = %group_proof.group_name,
                            "Group proof verification failed"
                        );
                    }
                }
            }

            if trust_admin_groups_without_proof && self.is_admin_peer(info) {
                for group_proof in &info.groups {
                    trusted_groups_for_peer
                        .entry(group_proof.group_name.clone())
                        .or_default();
                }
            }

            trusted_groups_for_peer
        };

        for (peer_id, info) in peer_infos {
            let trusted_groups = if Some(peer_id) == my_peer_id {
                Self::peer_groups_map(&info.groups)
            } else {
                verify_groups(info)
            };
            self.set_peer_groups_locked(peer_id, trusted_groups);
        }
    }

    pub(super) fn verify_and_update_current_group_trusts(
        &self,
        my_peer_id: PeerId,
        received_peer_infos: &[RoutePeerInfo],
        local_group_declarations: &[PeerGroupIdentity],
        trust_admin_groups_without_proof: bool,
    ) {
        let peer_ids: HashSet<_> = received_peer_infos
            .iter()
            .map(|info| info.peer_id)
            .filter(|&peer_id| peer_id != my_peer_id)
            .collect();
        if peer_ids.is_empty() {
            return;
        }
        let peer_infos_guard = self.peer_infos.read();
        // 在更新派生的 ACL 缓存前持续锁住节点信息，防止另一次同步写入的新版本被旧缓存覆盖。
        self.verify_and_update_group_trusts(
            None,
            peer_ids
                .iter()
                .filter_map(|&peer_id| peer_infos_guard.get(&peer_id).map(|info| (peer_id, info))),
            local_group_declarations,
            trust_admin_groups_without_proof,
        );
        drop(peer_infos_guard);
    }

    pub(super) fn verify_and_update_all_current_group_trusts(
        &self,
        my_peer_id: PeerId,
        local_group_declarations: &[PeerGroupIdentity],
        trust_admin_groups_without_proof: bool,
    ) {
        let peer_infos_guard = self.peer_infos.read();
        self.verify_and_update_group_trusts(
            Some(my_peer_id),
            peer_infos_guard
                .iter()
                .map(|(&peer_id, info)| (peer_id, info)),
            local_group_declarations,
            trust_admin_groups_without_proof,
        );
        drop(peer_infos_guard);
    }

    fn update_my_group_trusts(&self, my_peer_id: PeerId, groups: &[PeerGroupInfo]) {
        let _group_trust_lock = self.group_trust_update_lock.lock();
        self.set_peer_groups_locked(my_peer_id, Self::peer_groups_map(groups));
    }

    /// 从持有网络密钥的管理节点收集受信凭证公钥并验证凭证节点，返回应移除的节点标识和更新本地信任状态所需的公钥元数据。
    pub(super) fn verify_and_update_credential_trusts_with_active_peers_protecting<F>(
        &self,
        network_secret: Option<&str>,
        is_peer_active: F,
        protected_peer_id: Option<PeerId>,
    ) -> (Vec<PeerId>, HashMap<Vec<u8>, TrustedKeyMetadata>, bool)
    where
        F: FnMut(PeerId) -> bool,
    {
        let now = crate::foundation::time::unix_timestamp() as i64;

        let peer_infos = self.peer_infos.read();
        let (all_trusted, global_trusted_keys) =
            self.collect_trusted_credentials(&peer_infos, network_secret, now);
        let prev_trusted = self.replace_trusted_credential_pubkeys(&all_trusted);
        let (active_non_reusable_owners, mut duplicate_untrusted_peers) =
            self.collect_non_reusable_credential_owners(&peer_infos, &all_trusted, is_peer_active);
        if let Some(protected_peer_id) = protected_peer_id {
            duplicate_untrusted_peers.remove(&protected_peer_id);
        }
        self.replace_non_reusable_credential_owners(active_non_reusable_owners);
        let suppressed_changed =
            self.replace_suppressed_non_reusable_credential_peers(duplicate_untrusted_peers);
        self.update_credential_groups(&peer_infos, &all_trusted);

        let mut untrusted_peers =
            Self::collect_revoked_credential_peers(&peer_infos, &prev_trusted, &all_trusted);
        if let Some(protected_peer_id) = protected_peer_id {
            untrusted_peers.remove(&protected_peer_id);
        }

        // 从节点记录中移除不再受信的节点，使其退出路由图。
        if !untrusted_peers.is_empty() {
            drop(peer_infos); // 先释放读锁，再取得写锁。
            for peer_id in &untrusted_peers {
                tracing::warn!(?peer_id, "removing untrusted peer from route info");
            }
            self.remove_peers(untrusted_peers.iter().copied());
        }

        (
            untrusted_peers.into_iter().collect(),
            global_trusted_keys,
            suppressed_changed,
        )
    }

    fn is_admin_peer(&self, info: &RoutePeerInfo) -> bool {
        if info.version == 0 {
            return false;
        }
        !Self::is_credential_peer_info(info)
    }

    pub(super) fn get_credential_info_by_pubkey(
        &self,
        peer_pubkey: &[u8],
    ) -> Option<TrustedCredentialPubkey> {
        if peer_pubkey.is_empty() {
            return None;
        }
        self.trusted_credential_pubkeys
            .read()
            .get(peer_pubkey)
            .cloned()
    }
}
