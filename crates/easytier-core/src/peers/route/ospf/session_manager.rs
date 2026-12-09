//! 管理邻居同步任务并处理入站路由 RPC。

use super::*;

pub(super) struct ReceivedPeerInfos {
    pub(super) decoded: Vec<RoutePeerInfo>,
    pub(super) raw: Vec<RawRoutePeerInfo>,
}

#[derive(Clone)]
pub(super) struct RouteSessionManager {
    pub(super) service_impl: Weak<PeerRouteServiceImpl>,
    pub(super) peer_rpc: Weak<PeerRpcManager>,

    sync_now_broadcast: tokio::sync::broadcast::Sender<()>,
}

impl Debug for RouteSessionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteSessionManager")
            .field("dump_sessions", &self.dump_sessions())
            .finish()
    }
}

fn validate_route_peer_info(info: &RoutePeerInfo) -> Result<(), String> {
    if info.ipv4_addr.is_some() && info.network_length > 32 {
        return Err(format!(
            "invalid IPv4 network_length {} for peer {}",
            info.network_length, info.peer_id
        ));
    }
    for (field, inet) in [
        ("ipv6_addr", info.ipv6_addr),
        ("ipv6_public_addr_prefix", info.ipv6_public_addr_prefix),
        ("ipv6_public_addr_lease", info.ipv6_public_addr_lease),
    ] {
        if let Some(inet) = inet {
            try_parse_proto_ipv6_inet(inet)
                .map_err(|e| format!("invalid {field} for peer {}: {e}", info.peer_id))?;
        }
    }
    Ok(())
}

#[async_trait::async_trait]
impl OspfRouteRpc for RouteSessionManager {
    type Controller = BaseController;
    async fn sync_route_info(
        &self,
        ctrl: BaseController,
        request: SyncRouteInfoRequest,
    ) -> Result<SyncRouteInfoResponse, rpc_types::error::Error> {
        let from_peer_id = request.my_peer_id;
        crate::rpc::dispatch::verify_rpc_sender_peer_id(
            from_peer_id,
            "OSPF route request my_peer_id",
        )?;
        let from_session_id = request.my_session_id;
        let is_initiator = request.is_initiator;
        let peer_infos = request.peer_infos.map(|x| x.items);
        let conn_info = request.conn_info;
        let foreign_network = request.foreign_network_infos;
        let peer_infos = if let Some(decoded) = peer_infos {
            for info in &decoded {
                validate_route_peer_info(info)
                    .map_err(rpc_types::error::Error::MalformatRpcPacket)?;
            }
            let raw_input = ctrl.get_raw_input().ok_or_else(|| {
                rpc_types::error::Error::MalformatRpcPacket(
                    "OSPF route request is missing raw protobuf input".to_owned(),
                )
            })?;
            let r = extract_route_peer_infos(&raw_input).map_err(anyhow::Error::new)?;
            let raw_matches_decoded = r.len() == decoded.len()
                && r.iter().zip(&decoded).all(|(raw, decoded)| {
                    extract_route_peer_id(raw)
                        .map(|peer_id| peer_id == decoded.peer_id)
                        .unwrap_or(false)
                });
            if !raw_matches_decoded {
                return Err(rpc_types::error::Error::MalformatRpcPacket(
                    "raw and decoded OSPF RoutePeerInfo values do not match".to_owned(),
                ));
            }
            Some(ReceivedPeerInfos { decoded, raw: r })
        } else {
            None
        };

        let ret = self
            .do_sync_route_info(
                from_peer_id,
                from_session_id,
                is_initiator,
                peer_infos,
                conn_info,
                foreign_network,
            )
            .await;

        Ok(match ret {
            Ok(v) => v,
            Err(e) => SyncRouteInfoResponse {
                error: Some(e as i32),
                ..Default::default()
            },
        })
    }
}

impl RouteSessionManager {
    pub(super) fn new(
        service_impl: Arc<PeerRouteServiceImpl>,
        peer_rpc: Arc<PeerRpcManager>,
    ) -> Self {
        RouteSessionManager {
            service_impl: Arc::downgrade(&service_impl),
            peer_rpc: Arc::downgrade(&peer_rpc),

            sync_now_broadcast: tokio::sync::broadcast::channel(100).0,
        }
    }

    async fn session_task(
        peer_rpc: Weak<PeerRpcManager>,
        service_impl: Weak<PeerRouteServiceImpl>,
        dst_peer_id: PeerId,
        mut sync_now: tokio::sync::broadcast::Receiver<()>,
    ) {
        const RETRY_BASE_MS: u64 = 50;
        const RETRY_MAX_MS: u64 = 5000;

        let mut last_sync = Instant::now();
        let mut last_clean_dst_saved_map = Instant::now();
        // 跨外层迭代保留重试间隔，防止连接反复断开时退避时间持续归零。
        let mut retry_delay_ms = RETRY_BASE_MS;
        loop {
            loop {
                let Some(service_impl) = service_impl.clone().upgrade() else {
                    return;
                };

                let Some(peer_rpc) = peer_rpc.clone().upgrade() else {
                    return;
                };

                // 本地担任发起方时，需要确保对端仍持有会话。
                let sync_as_initiator = if last_sync.elapsed().as_secs() > 10 {
                    last_sync = Instant::now();
                    true
                } else {
                    false
                };

                match service_impl
                    .sync_route_with_peer(dst_peer_id, peer_rpc.clone(), sync_as_initiator)
                    .await
                {
                    exchange::SyncStepResult::Idle => {
                        if last_clean_dst_saved_map.elapsed().as_secs() > 60 {
                            last_clean_dst_saved_map = Instant::now();
                            service_impl.clean_dst_saved_map(dst_peer_id);
                        }
                        retry_delay_ms = (retry_delay_ms / 2).max(RETRY_BASE_MS);
                        break;
                    }
                    exchange::SyncStepResult::Progressed => {
                        // RPC 同步推进成功，立即复位退避并无休眠继续处理剩余增量或 missing_peer_ids。
                        retry_delay_ms = RETRY_BASE_MS;
                        continue;
                    }
                    exchange::SyncStepResult::Failed => {}
                }

                drop(service_impl);
                drop(peer_rpc);

                sync_now = sync_now.resubscribe();
                select! {
                    _ = crate::foundation::time::sleep(Duration::from_millis(retry_delay_ms)) => {
                        retry_delay_ms = (retry_delay_ms * 2).min(RETRY_MAX_MS);
                    }
                    ret = sync_now.recv() => match ret {
                        Ok(()) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                    }
                }
            }

            sync_now = sync_now.resubscribe();

            select! {
                _ = crate::foundation::time::sleep(Duration::from_secs(1)) => {}
                ret = sync_now.recv() => if let Err(e) = ret {
                    tracing::debug!(?e, "session_task sync_now recv failed, ospf route may exit");
                    break;
                }
            }
        }
    }

    fn stop_session(&self, peer_id: PeerId) -> Result<(), Error> {
        tracing::warn!(?peer_id, "stop ospf sync session");
        let Some(service_impl) = self.service_impl.upgrade() else {
            return Err(Error::Stopped);
        };
        service_impl.remove_session(peer_id);
        Ok(())
    }

    fn start_session_task(&self, session: &SyncRouteSession) {
        if !session.task.is_running() {
            session.task.set_task(tokio::spawn(Self::session_task(
                self.peer_rpc.clone(),
                self.service_impl.clone(),
                session.dst_peer_id,
                self.sync_now_broadcast.subscribe(),
            )));
        }
    }

    fn start_session_under_operation(
        &self,
        service_impl: &PeerRouteServiceImpl,
        peer_id: PeerId,
    ) -> Arc<SyncRouteSession> {
        tracing::info!(?service_impl.my_peer_id, ?peer_id, "start ospf sync session");

        let session = service_impl.get_or_create_session(peer_id);
        self.start_session_task(&session);
        session
    }

    pub(super) fn get_or_start_session(
        &self,
        peer_id: PeerId,
    ) -> Result<Arc<SyncRouteSession>, Error> {
        let Some(service_impl) = self.service_impl.upgrade() else {
            return Err(Error::Stopped);
        };
        if service_impl.stopped.load(Ordering::Acquire) {
            return Err(Error::Stopped);
        }

        Ok(self.start_session_under_operation(&service_impl, peer_id))
    }

    pub(super) async fn maintain_sessions(&self, service_impl: Arc<PeerRouteServiceImpl>) -> bool {
        let mut cur_dst_peer_id_to_initiate = None;
        let mut next_sleep_ms = 0;
        loop {
            let mut recv = self.sync_now_broadcast.subscribe();
            select! {
                _ = crate::foundation::time::sleep(Duration::from_millis(next_sleep_ms)) => {}
                _ = recv.recv() => {}
            }

            let interface_snapshot = service_impl.interface_peer_snapshot().await;
            let peers = &interface_snapshot.peers;
            let session_peers: BTreeSet<_> =
                service_impl.sessions.iter().map(|x| *x.key()).collect();
            for peer_id in session_peers.iter() {
                if !peers.contains(peer_id) {
                    if Some(*peer_id) == cur_dst_peer_id_to_initiate {
                        cur_dst_peer_id_to_initiate = None;
                    }
                    let _ = self.stop_session(*peer_id);
                }
            }

            // 回应方可能长期没有新数据。若对端重启并另选发起对象，本地须清除过期角色，使其重新参与选举。
            for peer_id in session_peers.iter() {
                if let Some(session) = service_impl.get_session(*peer_id)
                    && session.clear_stale_dst_initiator()
                {
                    tracing::warn!(
                        ?peer_id,
                        my_peer_id = ?service_impl.my_peer_id,
                        "initiator route sync liveness timeout, clearing stale initiator role"
                    );
                }
            }

            // 查找未担任发起方的节点。
            let mut initiator_candidates = Vec::new();
            for peer_id in peers.iter().copied() {
                // 按直连认证级别筛选会话候选。凭证节点只向管理节点发起会话，管理节点也只向其他管理节点发起会话。
                let identity_type = interface_snapshot
                    .identity_types
                    .get(&peer_id)
                    .copied()
                    .flatten()
                    .unwrap_or(PeerIdentityType::Admin);
                if matches!(identity_type, PeerIdentityType::Credential) {
                    continue;
                }

                let Some(session) = service_impl.get_session(peer_id) else {
                    initiator_candidates.push(peer_id);
                    continue;
                };

                if !session.dst_is_initiator.load(Ordering::Relaxed) {
                    initiator_candidates.push(peer_id);
                }
            }

            if initiator_candidates.is_empty() {
                next_sleep_ms = 1000;
                continue;
            }

            let is_open_nat = |peer_id: PeerId| {
                matches!(
                    service_impl.route_table.get_udp_nat_type(peer_id),
                    Some(NatType::NoPat | NatType::OpenInternet)
                )
            };
            let failures_of = |peer_id: PeerId| {
                service_impl
                    .get_session(peer_id)
                    .map(|session| session.consecutive_rpc_failures.load(Ordering::Relaxed))
                    .unwrap_or(0)
            };
            let has_open_candidate = initiator_candidates
                .iter()
                .any(|&peer_id| is_open_nat(peer_id) && failures_of(peer_id) < 2);

            // 当前发起方仍在候选集且健康时保持粘性，仅在出现更优公网 NAT 升级或连续 RPC 失败时切换。
            let keep_current = cur_dst_peer_id_to_initiate.is_some_and(|cur| {
                initiator_candidates.contains(&cur)
                    && failures_of(cur) < 2
                    && (is_open_nat(cur) || !has_open_candidate)
            });

            let new_initiator_dst = if keep_current {
                cur_dst_peer_id_to_initiate
            } else {
                initiator_candidates.iter().copied().min_by_key(|&peer_id| {
                    let nat_tier = u8::from(!is_open_nat(peer_id));
                    let failures = failures_of(peer_id);
                    (failures >= 2, nat_tier, failures, peer_id)
                })
            };

            if new_initiator_dst != cur_dst_peer_id_to_initiate {
                tracing::warn!(
                    "new_initiator: {:?}, prev: {:?}, my_id: {:?}",
                    new_initiator_dst,
                    cur_dst_peer_id_to_initiate,
                    service_impl.my_peer_id
                );
                // 更新原会话的发起方标志。
                if let Some(cur_peer_id_to_initiate) = cur_dst_peer_id_to_initiate
                    && let Some(session) = service_impl.get_session(cur_peer_id_to_initiate)
                {
                    session.update_initiator_flag(false);
                }

                // 更新新会话的发起方标志；创建失败时保持休眠间隔避免首轮 0ms 忙等空转。
                if let Some(next_peer_id) = new_initiator_dst {
                    match self.get_or_start_session(next_peer_id) {
                        Ok(session) => {
                            cur_dst_peer_id_to_initiate = Some(next_peer_id);
                            session.update_initiator_flag(true);
                            self.sync_now("update_initiator_flag");
                        }
                        Err(err) => {
                            tracing::warn!(?err, next_peer_id, "get_or_start_session failed");
                            next_sleep_ms = 1000;
                            continue;
                        }
                    }
                } else {
                    cur_dst_peer_id_to_initiate = None;
                }
            }

            // 清理两端都不再担任发起方的会话。
            for peer_id in session_peers.iter() {
                if let Some(session) = service_impl.get_session(*peer_id) {
                    if (session.dst_is_initiator.load(Ordering::Relaxed)
                        || session.we_are_initiator.load(Ordering::Relaxed)
                        || session.need_sync_initiator_info.load(Ordering::Relaxed))
                        && session.task.is_running()
                    {
                        continue;
                    }
                    let _ = self.stop_session(*peer_id);
                }
            }

            next_sleep_ms = 1000;
        }
    }

    fn dump_sessions(&self) -> Result<String, Error> {
        let Some(service_impl) = self.service_impl.upgrade() else {
            return Err(Error::Stopped);
        };

        let mut ret = format!("my_peer_id: {:?}\n", service_impl.my_peer_id);
        for item in service_impl.sessions.iter() {
            ret += format!(
                "    session: {}, {}\n",
                item.key(),
                item.value().short_debug_string()
            )
            .as_str();
        }

        Ok(ret.to_string())
    }

    pub(super) fn sync_now(&self, reason: &str) {
        let ret = self.sync_now_broadcast.send(());
        tracing::debug!(?ret, ?reason, "sync_now_broadcast.send");
    }

    fn extract_credential_peer_info(
        &self,
        from_peer_id: PeerId,
        peer_infos: &[RoutePeerInfo],
        raw_peer_infos: &[RawRoutePeerInfo],
        credential: &TrustedCredentialPubkey,
    ) -> Option<(RoutePeerInfo, RawRoutePeerInfo)> {
        let info_idx = peer_infos.iter().position(|p| p.peer_id == from_peer_id)?;
        let mut info = peer_infos[info_idx].clone();
        let raw_info = raw_peer_infos[info_idx].clone();
        let allowed_cidrs = &credential.allowed_proxy_cidrs;
        // 仅保留凭证允许发布的代理网段。
        if !allowed_cidrs.is_empty() {
            info.proxy_cidrs.retain(|cidr| {
                allowed_cidrs
                    .iter()
                    .any(|allowed| cidr_is_subset_str(cidr, allowed))
            });
        } else {
            // 凭证未授予任何网段时清空代理网段。
            info.proxy_cidrs.clear();
        }
        SyncedRouteInfo::mark_credential_peer(&mut info, true);
        let raw_info = patch_credential_route_peer_info(&raw_info, &info.proxy_cidrs).ok()?;
        Some((info, raw_info))
    }

    pub(super) async fn do_sync_route_info(
        &self,
        from_peer_id: PeerId,
        from_session_id: SessionId,
        is_initiator: bool,
        peer_infos: Option<ReceivedPeerInfos>,
        conn_info: Option<crate::proto::peer_rpc::sync_route_info_request::ConnInfo>,
        foreign_network: Option<RouteForeignNetworkInfos>,
    ) -> Result<SyncRouteInfoResponse, Error> {
        let Some(service_impl) = self.service_impl.upgrade() else {
            return Err(Error::Stopped);
        };
        let _session_operation = service_impl.session_operation.read().await;
        if service_impl.stopped.load(Ordering::Acquire) {
            return Err(Error::Stopped);
        }

        let my_peer_id = service_impl.my_peer_id;
        let existing_session = service_impl.get_session(from_peer_id);
        if existing_session.is_none() && !is_initiator {
            tracing::debug!(
                ?from_peer_id,
                "ignore stale route sync from non-initiator without a session"
            );
            return Err(Error::Stopped);
        }

        let interface = service_impl.interface.load_full().ok_or(Error::Stopped)?;
        let (from_identity_type, key) = interface
            .route_sync_identity(from_peer_id)
            .await
            .ok_or(Error::Stopped)?;
        let from_is_credential = from_identity_type == PeerIdentityType::Credential;
        let credential_info = if from_is_credential {
            key.and_then(|pubkey| {
                service_impl
                    .synced_route_info
                    .get_credential_info_by_pubkey(&pubkey)
            })
        } else {
            None
        };
        if from_is_credential && credential_info.is_none() {
            // 未找到对应凭证。
            return Err(Error::Stopped);
        }

        let session = match existing_session {
            Some(session) => session,
            None => self.start_session_under_operation(&service_impl, from_peer_id),
        };

        let _session_lock = session.lock.lock();

        if !service_impl.is_current_session(from_peer_id, &session)
            || !session.admit_inbound_locked(from_session_id, is_initiator)
        {
            tracing::debug!(
                ?from_peer_id,
                ?from_session_id,
                ?is_initiator,
                "ignore route sync from a stale session generation"
            );
            return Err(Error::Stopped);
        }

        session.rpc_rx_count.fetch_add(1, Ordering::Relaxed);
        session.last_contact_instant.store(Instant::now());

        let mut need_update_route_table = false;
        let mut untrusted_peers = Vec::new();
        let mut accepted_conn_info = None;

        if let Some(ReceivedPeerInfos {
            decoded: peer_infos,
            raw: raw_peer_infos,
        }) = &peer_infos
        {
            // 凭证节点只能发布自己的路由信息。
            let cred_pair;
            let (pi, rpi) = if from_is_credential {
                if let Some(ret) = self.extract_credential_peer_info(
                    from_peer_id,
                    peer_infos,
                    raw_peer_infos,
                    credential_info.as_ref().unwrap(),
                ) {
                    cred_pair = ret;
                    (
                        std::slice::from_ref(&cred_pair.0),
                        std::slice::from_ref(&cred_pair.1),
                    )
                } else {
                    (&[][..], &[][..])
                }
            } else {
                (peer_infos.as_slice(), raw_peer_infos.as_slice())
            };
            if !pi.is_empty() {
                let trust_admin_groups_without_proof = service_impl
                    .settings
                    .network_identity()
                    .network_secret
                    .is_none();
                service_impl.synced_route_info.update_peer_infos(
                    my_peer_id,
                    service_impl.my_peer_route_id,
                    from_peer_id,
                    pi,
                    rpi,
                )?;
                service_impl
                    .synced_route_info
                    .verify_and_update_current_group_trusts(
                        my_peer_id,
                        pi,
                        &service_impl.settings.acl_group_declarations(),
                        trust_admin_groups_without_proof,
                    );
                session.record_peer_info_versions(pi, true);
                need_update_route_table = true;
            }
        }

        // 依据凭证的 allow_relay 标志决定是否接受其连接信息。
        if let Some(conn_info) = &conn_info {
            let accept_conn_info =
                !from_is_credential || credential_info.map(|tc| tc.allow_relay).unwrap_or(false);
            if accept_conn_info
                && service_impl
                    .synced_route_info
                    .update_conn_info(my_peer_id, conn_info)
            {
                session.record_conn_info_versions(conn_info, true);
                accepted_conn_info = Some(conn_info);
                need_update_route_table = true;
            }
        }

        if need_update_route_table {
            untrusted_peers = service_impl.refresh_credential_trusts_with_current_topology();
        }

        let mut foreign_network_changed = false;
        if let Some(foreign_network) = &foreign_network {
            // 忽略凭证节点发布的外部网络信息。
            if !from_is_credential {
                foreign_network_changed = service_impl
                    .synced_route_info
                    .update_foreign_network(my_peer_id, foreign_network);
                session.record_foreign_network_versions(foreign_network, true);
            }
        }

        if need_update_route_table || foreign_network_changed {
            // need_update_route_table 分支中 refresh_credential_trusts_with_current_topology 已重建路由表，此处不再重复重建。
            service_impl.update_foreign_network_owner_map();
            if need_update_route_table {
                service_impl.notify_public_ipv6_route_change();
            }
        }

        tracing::debug!(
            "handling sync_route_info rpc: from_peer_id: {:?}, is_initiator: {:?}, peer_infos: {:?}, conn_info: {:?}, synced_route_info: {:?} session: {:?}, new_route_table: {:?}",
            from_peer_id,
            is_initiator,
            peer_infos.as_ref().map(|infos| &infos.decoded),
            conn_info,
            service_impl.synced_route_info,
            session,
            service_impl.route_table
        );

        let is_initiator = session.we_are_initiator.load(Ordering::Relaxed);
        let session_id = session.my_session_id.load(Ordering::Relaxed);
        let (missing_peer_ids, missing_conn_peer_ids) = service_impl.collect_missing_peer_ids(
            &session,
            accepted_conn_info,
            from_is_credential,
            &untrusted_peers,
        );

        drop(_session_lock);
        service_impl
            .disconnect_untrusted_peers(&untrusted_peers)
            .await;

        // 仅在收到需要继续传播的新数据时触发反向同步，否则两个节点会在无更新时反复互相触发。
        if need_update_route_table || foreign_network_changed {
            self.sync_now("sync_route_info");
        }

        Ok(SyncRouteInfoResponse {
            is_initiator,
            session_id,
            error: None,
            missing_peer_ids,
            missing_conn_peer_ids,
        })
    }
}
