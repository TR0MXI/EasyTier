//! 为同步会话生成增量请求并发送路由通告。

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SyncStepResult {
    Idle,
    Progressed,
    Failed,
}

impl PeerRouteServiceImpl {
    pub(super) fn collect_missing_peer_ids(
        &self,
        session: &SyncRouteSession,
        conn_info: Option<&ConnInfo>,
        from_is_credential: bool,
        untrusted_peers: &[PeerId],
    ) -> (Vec<PeerId>, Vec<PeerId>) {
        let mut missing = session.missing_peer_ids.lock();
        match conn_info {
            Some(ConnInfo::ConnBitmap(bitmap)) => {
                missing.extend(bitmap.peer_ids.iter().map(|p| p.peer_id));
            }
            Some(ConnInfo::ConnPeerList(list)) => {
                for row in &list.peer_conn_infos {
                    if let Some(peer) = row.peer_id {
                        missing.insert(peer.peer_id);
                        missing.extend(row.connected_peer_ids.iter().copied());
                    }
                }
            }
            None => {}
        }
        if missing.is_empty() {
            return (Vec::new(), Vec::new());
        }

        let mut missing_peer_ids = Vec::new();
        let mut missing_conn_peer_ids = Vec::new();
        let peer_infos = self.synced_route_info.peer_infos.read();
        let conn_map = self.synced_route_info.conn_map.read();
        missing.retain(|peer_id| {
            if *peer_id == self.my_peer_id
                || (from_is_credential && *peer_id != session.dst_peer_id)
                || untrusted_peers.contains(peer_id)
            {
                return false;
            }
            let info = peer_infos.get(peer_id);
            let conn = conn_map.get(peer_id);
            // 垃圾回收和信任拒绝都会移除两条记录。仅在后续接受的拓扑更新再次引用该节点时恢复。
            if info.is_none() && conn.is_none() {
                return false;
            }
            let missing_info = info.is_none_or(|p| p.version == 0);
            // 不参与中继的凭证节点不会发布连接记录。
            let needs_conn = info.is_none_or(|p| {
                !SyncedRouteInfo::is_credential_peer_info(p)
                    || self
                        .synced_route_info
                        .get_credential_info_by_pubkey(&p.noise_static_pubkey)
                        .is_some_and(|credential| credential.allow_relay)
            });
            let missing_conn = needs_conn && conn.is_none_or(|c| c.version.get() == 0);
            if missing_info {
                missing_peer_ids.push(*peer_id);
            }
            if missing_conn {
                missing_conn_peer_ids.push(*peer_id);
            }
            missing_info || missing_conn
        });
        (missing_peer_ids, missing_conn_peer_ids)
    }

    // 发出的数据得到确认后，在会话锁内调用。
    pub(super) fn request_missing_peer_infos(
        &self,
        session: &SyncRouteSession,
        response: &SyncRouteInfoResponse,
    ) {
        if response.missing_peer_ids.is_empty() && response.missing_conn_peer_ids.is_empty() {
            return;
        }
        let peer_infos = self.synced_route_info.peer_infos.read();
        let mut pending = session.unreachable_peers_for_peer_info.lock();
        let conn_map = self.synced_route_info.conn_map.read();
        let mut pending_conn = session.unreachable_peers_for_conn_info.lock();
        for peer_id in &response.missing_peer_ids {
            if *peer_id == session.dst_peer_id {
                continue;
            }
            let Some(info) = peer_infos.get(peer_id).filter(|p| p.version != 0) else {
                continue;
            };
            // 仅撤销对此节点的确认。待处理项可绕过时间游标，直到同步成功。
            session.dst_saved_peer_info_versions.remove(peer_id);
            pending.insert(*peer_id, info.version);
        }
        for peer_id in &response.missing_conn_peer_ids {
            if *peer_id == session.dst_peer_id {
                continue;
            }
            if let Some(conn) = conn_map.get(peer_id).filter(|c| c.version.get() != 0) {
                session.dst_saved_conn_info_version.remove(peer_id);
                pending_conn.insert(*peer_id, conn.version.get());
            }
        }
    }

    pub(super) fn build_route_info(
        &self,
        session: &SyncRouteSession,
    ) -> Option<Vec<RoutePeerInfo>> {
        let mut route_infos = Vec::new();
        let mut included_peer_ids = HashSet::new();
        let peer_infos = self.synced_route_info.peer_infos.read();
        let mut unreachable_peers_for_peer_info = session.unreachable_peers_for_peer_info.lock();
        let last_sync_succ_timestamp = session.last_sync_succ_timestamp.load();
        for (peer_id, peer_info) in peer_infos.iter().rev() {
            // 节点信息早于上次成功同步的时间时，结束遍历。
            if let Some(last_update) = peer_info
                .last_update
                .and_then(|ts| SystemTime::try_from(ts).ok())
                && last_sync_succ_timestamp.is_some_and(|t| last_update < t)
            {
                break;
            }

            if session.check_saved_peer_info_update_to_date(peer_info.peer_id, peer_info.version) {
                continue;
            }

            // 跳过不可达节点的信息。
            if !self.route_table.topology_peer_reachable(*peer_id) {
                unreachable_peers_for_peer_info.insert(*peer_id, peer_info.version);
                continue;
            }

            included_peer_ids.insert(*peer_id);
            route_infos.push(peer_info.clone());
        }

        unreachable_peers_for_peer_info.retain(|peer_id, version| {
            if session.check_saved_peer_info_update_to_date(*peer_id, *version) {
                // 对端保存的节点信息已是最新，移除待处理标识。
                return false;
            }
            let Some(peer_info) = peer_infos.get(peer_id) else {
                // 节点信息已被删除，移除待处理标识。
                return false;
            };

            if self.route_table.topology_peer_reachable(*peer_id)
                && included_peer_ids.insert(*peer_id)
            {
                route_infos.push(peer_info.clone());
            }

            // 本次 RPC 仍可能失败，待对端确认版本后再移除标识。
            true
        });

        if route_infos.is_empty() {
            None
        } else {
            Some(route_infos)
        }
    }

    pub(super) fn build_conn_peer_list(
        &self,
        session: &SyncRouteSession,
        estimated_size: &mut usize,
    ) -> Option<RouteConnPeerList> {
        let last_sync_succ_timestamp = session.last_sync_succ_timestamp.load();
        let mut peer_conn_infos = Vec::new();
        let mut included_peer_ids = HashSet::new();
        *estimated_size = 0;

        let conn_map = self.synced_route_info.conn_map.read();
        let mut unreachable_peers_for_conn_info = session.unreachable_peers_for_conn_info.lock();

        let mut add_to_conn_peer_list = |peer_id: PeerId, conn_info: &RouteConnInfo| {
            if !included_peer_ids.insert(peer_id) {
                return;
            }
            peer_conn_infos.push(PeerConnInfo {
                peer_id: Some(PeerIdVersion {
                    peer_id,
                    version: conn_info.version.get(),
                }),
                connected_peer_ids: conn_info.connected_peers.iter().copied().collect(),
            });
            *estimated_size += std::mem::size_of::<PeerIdVersion>()
                + conn_info.connected_peers.len() * std::mem::size_of::<PeerId>();
        };

        for (peer_id, conn_info) in conn_map.iter().rev() {
            // 连接信息早于上次成功同步的时间时，结束遍历。
            if let Ok(last_update) = TryInto::<SystemTime>::try_into(conn_info.last_update)
                && last_sync_succ_timestamp.is_some_and(|t| last_update < t)
            {
                break;
            }

            if session.check_saved_conn_version_update_to_date(*peer_id, conn_info.version.get()) {
                continue;
            }

            if !self.route_table.topology_peer_reachable(*peer_id) {
                unreachable_peers_for_conn_info.insert(*peer_id, conn_info.version.get());
                continue;
            }

            add_to_conn_peer_list(*peer_id, conn_info);
        }

        unreachable_peers_for_conn_info.retain(|peer_id, version| {
            if session.check_saved_conn_version_update_to_date(*peer_id, *version) {
                // 对端保存的连接信息已是最新，移除待处理标识。
                return false;
            }
            let Some(conn_info) = conn_map.get(peer_id) else {
                // 节点信息已被删除，移除待处理标识。
                return false;
            };

            if self.route_table.topology_peer_reachable(*peer_id) {
                add_to_conn_peer_list(*peer_id, conn_info);
            }

            // 本次 RPC 仍可能失败，待对端确认版本后再移除标识。
            true
        });

        if peer_conn_infos.is_empty() {
            return None;
        }

        Some(RouteConnPeerList { peer_conn_infos })
    }

    pub(super) fn build_conn_bitmap(&self) -> RouteConnBitmap {
        self.ensure_cached_local_conn_map();
        self.cached_local_conn_map.lock().clone()
    }

    fn estimate_conn_bitmap_size(&self) -> usize {
        self.ensure_cached_local_conn_map();
        let cached_conn_map = self.cached_local_conn_map.lock();
        cached_conn_map.bitmap.len()
            + (cached_conn_map.peer_ids.len() * std::mem::size_of::<PeerIdVersion>())
    }

    fn build_foreign_network_info(
        &self,
        session: &SyncRouteSession,
    ) -> Option<RouteForeignNetworkInfos> {
        let mut foreign_networks = RouteForeignNetworkInfos::default();
        for item in self.synced_route_info.foreign_network.iter() {
            if session.check_saved_foreign_network_version_update_to_date(
                item.key(),
                item.value().version,
            ) {
                continue;
            }

            foreign_networks
                .infos
                .push(route_foreign_network_infos::Info {
                    key: Some(item.key().clone()),
                    value: Some(item.value().clone()),
                });
        }

        if foreign_networks.infos.is_empty() {
            None
        } else {
            Some(foreign_networks)
        }
    }

    pub(super) fn build_sync_request(
        &self,
        session: &SyncRouteSession,
        dst_peer_id: PeerId,
    ) -> (
        Option<Vec<RoutePeerInfo>>,
        Option<crate::proto::peer_rpc::sync_route_info_request::ConnInfo>,
        Option<RouteForeignNetworkInfos>,
    ) {
        let route_infos = self.build_route_info(session);
        let conn_info = self.build_conn_info(session, dst_peer_id);
        let foreign_network = self.build_foreign_network_info(session);

        (route_infos, conn_info, foreign_network)
    }

    pub(super) fn build_conn_info(
        &self,
        session: &SyncRouteSession,
        dst_peer_id: PeerId,
    ) -> Option<crate::proto::peer_rpc::sync_route_info_request::ConnInfo> {
        // 检查对端是否支持选择性节点列表同步。
        let dst_supports_peer_list = self
            .synced_route_info
            .peer_infos
            .read()
            .get(&dst_peer_id)
            .and_then(|p| p.feature_flag)
            .map(|x| x.support_conn_list_sync)
            .unwrap_or(false)
            || FORCE_USE_CONN_LIST.load(Ordering::Relaxed);

        // 对端支持两种编码时，选择较紧凑的表示。
        let mut conn_list_estimated_size = 0;
        let peer_list = self.build_conn_peer_list(session, &mut conn_list_estimated_size)?;
        let bitmap_size = self.estimate_conn_bitmap_size();

        if conn_list_estimated_size < bitmap_size && dst_supports_peer_list {
            Some(peer_list.into())
        } else {
            Some(self.build_conn_bitmap().into())
        }
    }

    pub(super) async fn clear_expired_peer(&self) {
        let now = crate::foundation::time::wall_now();
        let mut to_remove = Vec::new();
        for (peer_id, peer_info) in self.synced_route_info.peer_infos.read().iter() {
            if let Some(last_update) = peer_info
                .last_update
                .and_then(|ts| SystemTime::try_from(ts).ok())
                && let Ok(d) = now.duration_since(last_update)
                && (d > REMOVE_DEAD_PEER_INFO_AFTER
                    || (d > REMOVE_UNREACHABLE_PEER_INFO_AFTER
                        && !self.route_table.topology_peer_reachable(*peer_id)))
            {
                to_remove.push(*peer_id);
            }
        }

        self.synced_route_info
            .remove_peers(to_remove.iter().copied());

        // 清理过期的外部网络记录。
        let mut to_remove = Vec::new();
        for item in self.synced_route_info.foreign_network.iter() {
            let Some(since_last_update) = item
                .value()
                .last_update
                .and_then(|x| SystemTime::try_from(x).ok())
                .and_then(|x| now.duration_since(x).ok())
            else {
                to_remove.push(item.key().clone());
                continue;
            };

            if since_last_update > REMOVE_DEAD_PEER_INFO_AFTER {
                to_remove.push(item.key().clone());
            }
        }

        for p in to_remove.iter() {
            self.synced_route_info.foreign_network.remove(p);
        }

        self.refresh_credential_trusts_and_disconnect().await;
    }

    fn build_sync_route_raw_req(
        req: &SyncRouteInfoRequest,
        raw_peer_infos: &DashMap<PeerId, RawRoutePeerInfo>,
    ) -> Result<Vec<u8>, route_peer_wire::WireError> {
        let infos = req
            .peer_infos
            .as_ref()
            .map(|peer_infos| {
                peer_infos
                    .items
                    .iter()
                    .map(|peer_info| {
                        raw_peer_infos
                            .get(&peer_info.peer_id)
                            .map(|raw| raw.clone())
                            .unwrap_or_else(|| raw_route_peer_info(peer_info))
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        route_peer_wire::encode_sync_route_request(req, &infos)
    }

    pub(super) async fn sync_route_with_peer(
        &self,
        dst_peer_id: PeerId,
        peer_rpc: Arc<PeerRpcManager>,
        sync_as_initiator: bool,
    ) -> SyncStepResult {
        let Some(session) = self.get_session(dst_peer_id) else {
            // 会话已移除时退出同步循环。
            return SyncStepResult::Idle;
        };

        let _session_lock = session.lock.lock();

        let my_peer_id = self.my_peer_id;

        let next_last_sync_succ_timestamp =
            self.synced_route_info.get_next_last_sync_succ_timestamp();
        let request_snapshot = session.request_snapshot_locked();
        let expected_dst_session_id = session.dst_session_id.load(Ordering::Relaxed);
        let (peer_infos, conn_info, foreign_network) =
            self.build_sync_request(&session, dst_peer_id);
        if peer_infos.is_none()
            && conn_info.is_none()
            && foreign_network.is_none()
            && !session.need_sync_initiator_info.load(Ordering::Relaxed)
            && !(sync_as_initiator && session.we_are_initiator.load(Ordering::Relaxed))
        {
            return SyncStepResult::Idle;
        }

        tracing::debug!(
            ?foreign_network,
            "sync_route request need send to peer. my_id {:?}, dst_peer_id: {:?}, peer_infos: {:?}, conn_info: {:?}, synced_route_info: {:?} session: {:?}",
            my_peer_id,
            dst_peer_id,
            peer_infos,
            conn_info,
            self.synced_route_info,
            session
        );

        session
            .need_sync_initiator_info
            .store(false, Ordering::Relaxed);

        let rpc_stub = peer_rpc
            .rpc_client()
            .scoped_client::<OspfRouteRpcClientFactory<BaseController>>(
                self.my_peer_id,
                dst_peer_id,
                self.settings.network_name(),
            );

        let sync_route_info_req = SyncRouteInfoRequest {
            my_peer_id,
            my_session_id: request_snapshot.my_session_id,
            is_initiator: request_snapshot.is_initiator,
            peer_infos: peer_infos.clone().map(|x| RoutePeerInfos { items: x }),
            conn_info: conn_info.clone(),
            foreign_network_infos: foreign_network.clone(),
        };

        let mut ctrl = BaseController::default();
        ctrl.set_timeout_ms(3000);
        let raw_request = match Self::build_sync_route_raw_req(
            &sync_route_info_req,
            &self.synced_route_info.raw_peer_infos,
        ) {
            Ok(raw_request) => raw_request,
            Err(error) => {
                tracing::error!(?error, "failed to encode raw OSPF route request");
                session
                    .consecutive_rpc_failures
                    .fetch_add(1, Ordering::Relaxed);
                return SyncStepResult::Failed;
            }
        };
        ctrl.set_raw_input(raw_request.into());

        drop(_session_lock);
        let ret = rpc_stub
            .sync_route_info(ctrl, SyncRouteInfoRequest::default())
            .await;
        let _session_lock = session.lock.lock();

        tracing::debug!(
            "sync_route_info resp: {:?}, req: {:?}, session: {:?}, my_info: {:?}, next_last_sync_succ_timestamp: {:?}",
            ret,
            sync_route_info_req,
            session,
            self.settings.network_identity(),
            next_last_sync_succ_timestamp
        );

        if !self.sync_request_is_current_locked(dst_peer_id, &session, request_snapshot) {
            tracing::debug!(
                ?my_peer_id,
                ?dst_peer_id,
                ?request_snapshot,
                "discard stale route sync response"
            );
            return SyncStepResult::Failed;
        }

        match ret.as_ref() {
            Err(e) => {
                tracing::error!(
                    ?ret,
                    ?my_peer_id,
                    ?dst_peer_id,
                    ?e,
                    "sync_route_info failed"
                );
                session
                    .consecutive_rpc_failures
                    .fetch_add(1, Ordering::Relaxed);
                session
                    .need_sync_initiator_info
                    .store(true, Ordering::Relaxed);
                SyncStepResult::Failed
            }
            Ok(resp) => {
                if let Some(err) = resp.error {
                    if err == Error::Stopped as i32 && !sync_route_info_req.is_initiator {
                        let cleared = session.clear_dst_initiator_if_session_unchanged_locked(
                            expected_dst_session_id,
                        );
                        tracing::debug!(
                            ?my_peer_id,
                            ?dst_peer_id,
                            ?cleared,
                            "stale non-initiator route sync rejected"
                        );
                        SyncStepResult::Idle
                    } else if err == Error::DuplicatePeerId as i32 {
                        tracing::error!(
                            ?ret,
                            ?my_peer_id,
                            ?dst_peer_id,
                            "remote peer reported duplicate peer id during route sync"
                        );
                        session
                            .consecutive_rpc_failures
                            .fetch_add(1, Ordering::Relaxed);
                        session
                            .need_sync_initiator_info
                            .store(true, Ordering::Relaxed);
                        SyncStepResult::Failed
                    } else {
                        tracing::error!(?ret, ?my_peer_id, ?dst_peer_id, "sync_route_info failed");
                        session
                            .consecutive_rpc_failures
                            .fetch_add(1, Ordering::Relaxed);
                        session
                            .need_sync_initiator_info
                            .store(true, Ordering::Relaxed);
                        SyncStepResult::Failed
                    }
                } else {
                    session.rpc_tx_count.fetch_add(1, Ordering::Relaxed);
                    session.consecutive_rpc_failures.store(0, Ordering::Relaxed);
                    session.last_contact_instant.store(Instant::now());

                    session.update_remote_state_locked(resp.session_id, resp.is_initiator);

                    if let Some(peer_infos) = &peer_infos {
                        session.update_dst_saved_peer_info_version(peer_infos, dst_peer_id);
                    }

                    if let Some(conn_info) = &conn_info {
                        session.update_dst_saved_conn_info_version(conn_info, dst_peer_id);
                    }

                    if let Some(foreign_network) = &foreign_network {
                        session
                            .update_dst_saved_foreign_network_version(foreign_network, dst_peer_id);
                    }
                    session.update_last_sync_succ_timestamp(next_last_sync_succ_timestamp);
                    self.request_missing_peer_infos(&session, resp);
                    SyncStepResult::Progressed
                }
            }
        }
    }
}
