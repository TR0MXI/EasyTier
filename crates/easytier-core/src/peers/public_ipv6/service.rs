//! 公网 IPv6 租约分配、实例的获取和续约流程，以及处理客户端租约请求的 RPC 服务。

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    net::Ipv6Addr,
    sync::{Arc, Weak, atomic::Ordering},
    time::{Duration, SystemTime},
};

use atomic_shim::AtomicU64;
use cidr::{Ipv6Cidr, Ipv6Inet};
use tokio::sync::{Mutex as AsyncMutex, Notify};

use crate::{
    config::PeerId,
    peers::peer_rpc::PeerRpcManager,
    proto::{
        common::Void,
        peer_rpc::{
            AcquireIpv6PublicAddrLeaseRequest, GetIpv6PublicAddrLeaseRequest,
            Ipv6PublicAddrLeaseReply, PublicIpv6AddrRpc, PublicIpv6AddrRpcClientFactory,
            ReleaseIpv6PublicAddrLeaseRequest, RenewIpv6PublicAddrLeaseRequest,
        },
        rpc_types::{
            self,
            controller::{BaseController, Controller},
        },
    },
};

use super::{
    PublicIpv6PeerRouteInfo, PublicIpv6RouteControl, PublicIpv6Runtime, PublicIpv6SyncTrigger,
    try_parse_proto_ipv6_inet,
};

// 延长租期并提前续租，减少稳定运行时的 RPC，同时保留应对提供方暂时故障的时间。
const PUBLIC_IPV6_LEASE_TTL: Duration = Duration::from_secs(120);
const PUBLIC_IPV6_RENEW_INTERVAL: Duration = Duration::from_secs(40);
const MIN_TRUSTED_WIRE_LEASE_TTL: Duration = Duration::from_secs(10);
// 线上传回的租期上限不得超过本地固定租期（120s），避免正向时钟偏移导致客户端晚于服务端过期才续租。
const MAX_TRUSTED_WIRE_LEASE_TTL: Duration = PUBLIC_IPV6_LEASE_TTL;

fn client_lease_ttl_from_wire(
    reply_valid_until: Option<SystemTime>,
    now_wall: SystemTime,
) -> Duration {
    match reply_valid_until.and_then(|ts| ts.duration_since(now_wall).ok()) {
        Some(remaining)
            if (MIN_TRUSTED_WIRE_LEASE_TTL..=MAX_TRUSTED_WIRE_LEASE_TTL).contains(&remaining) =>
        {
            remaining
        }
        _ => PUBLIC_IPV6_LEASE_TTL,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PublicIpv6Provider {
    pub peer_id: PeerId,
    pub inst_id: uuid::Uuid,
    pub prefix: Ipv6Cidr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PublicIpv6ProviderLease {
    pub peer_id: PeerId,
    pub inst_id: uuid::Uuid,
    pub addr: Ipv6Inet,
    pub valid_until: SystemTime,
    /// 本地单调时钟截止时间，用于续约与过期判定，免疫跨节点墙钟偏差与 NTP 跳变。
    pub local_valid_until: crate::foundation::time::Instant,
    pub reused: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PublicIpv6ProviderState {
    provider: PublicIpv6Provider,
    leases: BTreeMap<uuid::Uuid, PublicIpv6ProviderLease>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PublicIpv6ClientState {
    provider: PublicIpv6Provider,
    lease: PublicIpv6ProviderLease,
}

#[derive(Debug, Default)]
struct ClientStateSlot {
    selected_provider: Option<PublicIpv6Provider>,
    state: Option<PublicIpv6ClientState>,
    epoch: u64,
}

#[derive(Default)]
pub(super) struct PublicIpv6RuntimeCache {
    pub(super) my_addr: Option<Ipv6Inet>,
    routes: BTreeSet<Ipv6Inet>,
}

const NO_GATEWAY_PEER_ID: u64 = u64::MAX;

pub(crate) struct PublicIpv6Service {
    runtime: Arc<dyn PublicIpv6Runtime>,
    peer_rpc: Weak<PeerRpcManager>,
    route_control: Arc<dyn PublicIpv6RouteControl>,
    sync_trigger: Arc<dyn PublicIpv6SyncTrigger>,

    lease_op_lock: AsyncMutex<()>,
    provider_state: parking_lot::Mutex<Option<PublicIpv6ProviderState>>,
    client_state: parking_lot::Mutex<ClientStateSlot>,
    cached_gateway_peer_id: AtomicU64,
    client_wakeup: Notify,
    pub(super) runtime_cache: parking_lot::Mutex<PublicIpv6RuntimeCache>,
}

impl PublicIpv6Service {
    pub fn new(
        runtime: Arc<dyn PublicIpv6Runtime>,
        peer_rpc: Weak<PeerRpcManager>,
        route_control: Arc<dyn PublicIpv6RouteControl>,
        sync_trigger: Arc<dyn PublicIpv6SyncTrigger>,
    ) -> Self {
        Self {
            runtime,
            peer_rpc,
            route_control,
            sync_trigger,
            lease_op_lock: AsyncMutex::new(()),
            provider_state: parking_lot::Mutex::new(None),
            client_state: parking_lot::Mutex::new(ClientStateSlot::default()),
            cached_gateway_peer_id: AtomicU64::new(NO_GATEWAY_PEER_ID),
            client_wakeup: Notify::new(),
            runtime_cache: parking_lot::Mutex::new(PublicIpv6RuntimeCache::default()),
        }
    }

    pub fn rpc_server(self: &Arc<Self>) -> PublicIpv6AddrRpcServerImpl {
        PublicIpv6AddrRpcServerImpl {
            service: Arc::downgrade(self),
        }
    }

    fn my_peer_id(&self) -> PeerId {
        self.route_control.my_peer_id()
    }

    fn selected_provider(&self) -> Option<PublicIpv6Provider> {
        Self::selected_provider_from_snapshot(&self.route_control.peer_route_snapshot())
    }

    fn local_provider_from_snapshot(
        &self,
        peers: &[PublicIpv6PeerRouteInfo],
    ) -> Result<PublicIpv6Provider, &'static str> {
        let provider = Self::selected_provider_from_snapshot(peers)
            .ok_or("no active ipv6 public address provider")?;
        if provider.peer_id != self.my_peer_id() {
            return Err("this peer is not the selected ipv6 public address provider");
        }
        Ok(provider)
    }

    fn local_provider(&self) -> Result<PublicIpv6Provider, &'static str> {
        let peers = self.route_control.peer_route_snapshot();
        self.local_provider_from_snapshot(&peers)
    }

    fn set_client_state_locked(
        slot: &mut ClientStateSlot,
        next: Option<PublicIpv6ClientState>,
        gateway_cache: &AtomicU64,
    ) -> bool {
        if slot.state == next {
            return false;
        }
        let gateway = next
            .as_ref()
            .map(|state| u64::from(state.provider.peer_id))
            .unwrap_or(NO_GATEWAY_PEER_ID);
        gateway_cache.store(gateway, Ordering::Release);
        slot.state = next;
        true
    }

    fn sync_client_provider_locked(
        slot: &mut ClientStateSlot,
        provider: Option<&PublicIpv6Provider>,
        gateway_cache: &AtomicU64,
    ) -> bool {
        if slot.selected_provider.as_ref() != provider {
            slot.selected_provider = provider.cloned();
            slot.epoch = slot.epoch.wrapping_add(1);
        }
        if slot
            .state
            .as_ref()
            .is_some_and(|state| provider != Some(&state.provider))
        {
            Self::set_client_state_locked(slot, None, gateway_cache)
        } else {
            false
        }
    }

    pub(super) fn selected_provider_from_snapshot(
        peers: &[PublicIpv6PeerRouteInfo],
    ) -> Option<PublicIpv6Provider> {
        peers
            .iter()
            .filter(|info| info.is_provider)
            .filter(|info| info.reachable)
            .filter_map(|info| {
                Some(PublicIpv6Provider {
                    peer_id: info.peer_id,
                    inst_id: info.inst_id?,
                    prefix: info.prefix?,
                })
            })
            .min_by_key(|provider| provider.inst_id)
    }

    fn clear_stale_provider_state(&self) {
        let mut current = self.provider_state.lock();
        let provider = self.selected_provider();
        current.take_if(|state| provider.as_ref() != Some(&state.provider));
    }

    fn snapshot_and_sync_client_provider_locked(
        &self,
        slot: &mut ClientStateSlot,
    ) -> (Option<PublicIpv6Provider>, bool) {
        let provider = self.selected_provider();
        let client_changed = Self::sync_client_provider_locked(
            slot,
            provider.as_ref(),
            &self.cached_gateway_peer_id,
        );
        (provider, client_changed)
    }

    fn publish_client_lease_locked(&self, slot: &ClientStateSlot) -> bool {
        let addr = slot.state.as_ref().map(|state| state.lease.addr);
        self.route_control.publish_self_public_ipv6_lease(addr)
    }

    fn collect_runtime_from_snapshot(
        &self,
        mut my_addr: Option<Ipv6Inet>,
        peers: &[PublicIpv6PeerRouteInfo],
    ) -> (Option<Ipv6Inet>, BTreeSet<Ipv6Inet>) {
        let mut routes = BTreeSet::new();

        for info in peers {
            let Some(lease) = info.lease else {
                continue;
            };

            if info.peer_id == self.my_peer_id() {
                my_addr = Some(lease);
                continue;
            }

            if info.reachable {
                routes.insert(lease);
            }
        }

        (my_addr, routes)
    }

    pub(super) fn reconcile_runtime(&self) {
        let mut cache = self.runtime_cache.lock();
        let (client_lease, peers) = {
            let slot = self.client_state.lock();
            (
                slot.state.as_ref().map(|state| state.lease.addr),
                self.route_control.peer_route_snapshot(),
            )
        };
        let (mut my_addr, routes) = self.collect_runtime_from_snapshot(client_lease, &peers);
        if !self.runtime.ipv6_public_addr_auto() {
            my_addr = None;
        }

        if cache.my_addr != my_addr {
            let old = cache.my_addr;
            cache.my_addr = my_addr;
            self.runtime.public_ipv6_lease_changed(old, my_addr);
        }

        if cache.routes != routes {
            let added = routes
                .difference(&cache.routes)
                .copied()
                .collect::<Vec<_>>();
            let removed = cache
                .routes
                .difference(&routes)
                .copied()
                .collect::<Vec<_>>();
            cache.routes = routes;
            self.runtime.public_ipv6_routes_changed(added, removed);
        }
    }

    pub fn handle_route_change(&self) -> bool {
        let peer_info_changed = {
            let mut slot = self.client_state.lock();
            let (_provider, client_changed) =
                self.snapshot_and_sync_client_provider_locked(&mut slot);
            if client_changed {
                self.publish_client_lease_locked(&slot)
            } else {
                false
            }
        };
        self.clear_stale_provider_state();
        self.reconcile_runtime();
        self.client_wakeup.notify_one();
        peer_info_changed
    }

    fn clear_client_slot_and_reconcile(&self) -> bool {
        let (state_changed, peer_info_changed) = {
            let mut slot = self.client_state.lock();
            let mut state_changed =
                Self::sync_client_provider_locked(&mut slot, None, &self.cached_gateway_peer_id);
            state_changed |=
                Self::set_client_state_locked(&mut slot, None, &self.cached_gateway_peer_id);
            let peer_info_changed = if state_changed {
                self.publish_client_lease_locked(&slot)
            } else {
                false
            };
            (state_changed, peer_info_changed)
        };
        if state_changed {
            self.reconcile_runtime();
        }
        peer_info_changed
    }

    fn build_lease_reply(
        provider: &PublicIpv6Provider,
        lease: Option<&PublicIpv6ProviderLease>,
        error_msg: Option<String>,
    ) -> Ipv6PublicAddrLeaseReply {
        Ipv6PublicAddrLeaseReply {
            provider_peer_id: provider.peer_id,
            provider_inst_id: Some(provider.inst_id.into()),
            provider_prefix: Some(provider.prefix.first().into()),
            leased_addr: lease.map(|lease| lease.addr.into()),
            valid_until: lease.map(|lease| lease.valid_until.into()),
            reused: lease.map(|lease| lease.reused).unwrap_or(false),
            error_msg,
        }
    }

    fn active_provider_lease_mut<'a>(
        current: &'a mut Option<PublicIpv6ProviderState>,
        provider: &PublicIpv6Provider,
        inst_id: &uuid::Uuid,
        now: crate::foundation::time::Instant,
    ) -> Option<&'a mut PublicIpv6ProviderLease> {
        current
            .as_mut()
            .filter(|state| state.provider == *provider)
            .and_then(|state| state.leases.get_mut(inst_id))
            .filter(|lease| lease.local_valid_until > now)
    }

    async fn acquire_lease(
        &self,
        requester_peer_id: PeerId,
        requester_inst_id: uuid::Uuid,
        renew_only: bool,
        requested_addr: Option<Ipv6Inet>,
    ) -> Result<(PublicIpv6Provider, PublicIpv6ProviderLease), String> {
        let _lease_guard = self.lease_op_lock.lock().await;
        let provider = {
            let mut current = self.provider_state.lock();
            let peers = self.route_control.peer_route_snapshot();
            let provider = self
                .local_provider_from_snapshot(&peers)
                .map_err(str::to_owned)?;
            let now = crate::foundation::time::Instant::now();
            if let Some(existing) =
                Self::active_provider_lease_mut(&mut current, &provider, &requester_inst_id, now)
            {
                if existing.peer_id != requester_peer_id {
                    // 仅允许同一实例在旧 peer_id 离线不可达后以新 peer_id 接管原租约，
                    // 同时要求新 peer_id 的路由记录声明相同 inst_id，防止其他节点抢占或伪造。
                    let can_reclaim = !renew_only
                        && !peers
                            .iter()
                            .any(|info| info.peer_id == existing.peer_id && info.reachable)
                        && peers.iter().any(|info| {
                            info.peer_id == requester_peer_id
                                && info.reachable
                                && info.inst_id == Some(requester_inst_id)
                        });
                    if !can_reclaim {
                        return Err("lease owner mismatch".to_string());
                    }
                    existing.peer_id = requester_peer_id;
                }
                if requested_addr.is_some() && requested_addr != Some(existing.addr) {
                    return Err("requested lease does not match the active allocation".to_string());
                }
                existing.valid_until = crate::foundation::time::wall_now() + PUBLIC_IPV6_LEASE_TTL;
                existing.local_valid_until = now + PUBLIC_IPV6_LEASE_TTL;
                existing.reused = true;
                return Ok((provider, existing.clone()));
            }
            provider
        };

        if renew_only {
            return Err("lease not found".to_string());
        }

        let mut reserved = self
            .runtime
            .collect_reserved_public_ipv6_addrs(provider.prefix)
            .await;
        // 宿主查询可能挂起；在 provider_state 锁内重新校验提供方并使用当前租约，防止过期分配或并发切换冲突。
        let mut current = self.provider_state.lock();
        if self.selected_provider().as_ref() != Some(&provider) {
            return Err("ipv6 provider changed during address allocation".to_string());
        }
        current.take_if(|state| state.provider != provider);
        let state = current.get_or_insert_with(|| PublicIpv6ProviderState {
            provider: provider.clone(),
            leases: BTreeMap::new(),
        });
        let now = crate::foundation::time::Instant::now();
        state
            .leases
            .retain(|_, lease| lease.local_valid_until > now);
        reserved.extend(state.leases.values().map(|lease| lease.addr.address()));
        let Some(addr) = allocate_public_ipv6_addr(provider.prefix, requester_inst_id, &reserved)
        else {
            return Err(format!(
                "no free ipv6 address left in provider prefix {}",
                provider.prefix
            ));
        };
        let lease = PublicIpv6ProviderLease {
            peer_id: requester_peer_id,
            inst_id: requester_inst_id,
            addr,
            valid_until: crate::foundation::time::wall_now() + PUBLIC_IPV6_LEASE_TTL,
            local_valid_until: now + PUBLIC_IPV6_LEASE_TTL,
            reused: false,
        };

        state.leases.insert(requester_inst_id, lease.clone());
        Ok((provider, lease))
    }

    fn release_lease(&self, requester_peer_id: PeerId, requester_inst_id: uuid::Uuid) -> bool {
        let mut current = self.provider_state.lock();
        let Ok(provider) = self.local_provider() else {
            return false;
        };
        let Some(state) = current.as_mut().filter(|state| state.provider == provider) else {
            return false;
        };
        if let std::collections::btree_map::Entry::Occupied(entry) =
            state.leases.entry(requester_inst_id)
            && entry.get().peer_id == requester_peer_id
        {
            entry.remove();
            return true;
        }
        false
    }

    fn get_lease(
        &self,
        requester_peer_id: PeerId,
        requester_inst_id: uuid::Uuid,
    ) -> Result<(PublicIpv6Provider, PublicIpv6ProviderLease), String> {
        let mut current = self.provider_state.lock();
        let provider = self.local_provider().map_err(str::to_owned)?;
        let now = crate::foundation::time::Instant::now();
        let Some(lease) =
            Self::active_provider_lease_mut(&mut current, &provider, &requester_inst_id, now)
        else {
            return Err("lease not found".to_string());
        };
        if lease.peer_id != requester_peer_id {
            return Err("lease owner mismatch".to_string());
        }
        Ok((provider, lease.clone()))
    }

    pub fn gc_provider_leases(&self) {
        let mut current = self.provider_state.lock();
        let provider = self.selected_provider();
        current.take_if(|state| provider.as_ref() != Some(&state.provider));

        let Some(provider) = provider.filter(|p| p.peer_id == self.my_peer_id()) else {
            return;
        };

        if let Some(state) = current.as_mut().filter(|state| state.provider == provider) {
            let now = crate::foundation::time::Instant::now();
            state
                .leases
                .retain(|_, lease| lease.local_valid_until > now);
        }
    }

    pub async fn sync_client_state(&self) -> bool {
        if !self.runtime.ipv6_public_addr_auto() {
            return self.clear_client_slot_and_reconcile();
        }

        let (
            provider,
            started_epoch,
            current_for_provider,
            early_state_changed,
            early_peer_info_changed,
        ) = {
            let mut slot = self.client_state.lock();
            let (provider, mut state_changed) =
                self.snapshot_and_sync_client_provider_locked(&mut slot);
            match provider {
                Some(provider) if provider.peer_id != self.my_peer_id() => {
                    let current = slot
                        .state
                        .as_ref()
                        .filter(|state| state.provider == provider)
                        .cloned();
                    let now_mono = crate::foundation::time::Instant::now();
                    let need_rpc = current.as_ref().is_none_or(|state| {
                        state.lease.local_valid_until <= now_mono + PUBLIC_IPV6_RENEW_INTERVAL
                    });
                    let peer_info_changed = if state_changed {
                        self.publish_client_lease_locked(&slot)
                    } else {
                        false
                    };
                    if !need_rpc {
                        drop(slot);
                        self.clear_stale_provider_state();
                        if state_changed {
                            self.reconcile_runtime();
                        }
                        return peer_info_changed;
                    }
                    (
                        provider,
                        slot.epoch,
                        current,
                        state_changed,
                        peer_info_changed,
                    )
                }
                _ => {
                    state_changed |= Self::set_client_state_locked(
                        &mut slot,
                        None,
                        &self.cached_gateway_peer_id,
                    );
                    let peer_info_changed = if state_changed {
                        self.publish_client_lease_locked(&slot)
                    } else {
                        false
                    };
                    drop(slot);
                    self.clear_stale_provider_state();
                    if state_changed {
                        self.reconcile_runtime();
                    }
                    return peer_info_changed;
                }
            }
        };
        self.clear_stale_provider_state();

        let Some(peer_rpc) = self.peer_rpc.upgrade() else {
            if early_state_changed {
                self.reconcile_runtime();
            }
            return early_peer_info_changed;
        };

        let mut ctrl = BaseController::default();
        ctrl.set_timeout_ms(3000);
        let rpc_stub = peer_rpc
            .rpc_client()
            .scoped_client::<PublicIpv6AddrRpcClientFactory<BaseController>>(
                self.my_peer_id(),
                provider.peer_id,
                self.runtime.network_name(),
            );

        let inst_id = self.runtime.instance_id();
        let reply = if let Some(state) = current_for_provider.as_ref() {
            match rpc_stub
                .renew_lease(
                    ctrl.clone(),
                    RenewIpv6PublicAddrLeaseRequest {
                        peer_id: self.my_peer_id(),
                        inst_id: Some(inst_id.into()),
                        leased_addr: Some(state.lease.addr.into()),
                    },
                )
                .await
            {
                Ok(reply) if reply.error_msg.is_none() => Ok(reply),
                Ok(_) | Err(_) => {
                    rpc_stub
                        .acquire_lease(
                            ctrl,
                            AcquireIpv6PublicAddrLeaseRequest {
                                peer_id: self.my_peer_id(),
                                inst_id: Some(inst_id.into()),
                            },
                        )
                        .await
                }
            }
        } else {
            rpc_stub
                .acquire_lease(
                    ctrl,
                    AcquireIpv6PublicAddrLeaseRequest {
                        peer_id: self.my_peer_id(),
                        inst_id: Some(inst_id.into()),
                    },
                )
                .await
        };

        let valid_reply = Self::parse_valid_lease_reply(reply);
        let (post_state_changed, post_peer_info_changed) = {
            let mut slot = self.client_state.lock();
            // 若在 RPC 期间提供方发生变化或停用自动租约，丢弃过期响应，避免覆盖新状态。
            let mut post_changed = false;
            if slot.epoch == started_epoch && self.runtime.ipv6_public_addr_auto() {
                if let Some((reply, leased_addr)) = valid_reply {
                    let now_wall = crate::foundation::time::wall_now();
                    let parsed_valid_until = reply
                        .valid_until
                        .and_then(|ts| SystemTime::try_from(ts).ok());
                    let lease_ttl = client_lease_ttl_from_wire(parsed_valid_until, now_wall);
                    let valid_until = parsed_valid_until.unwrap_or(now_wall + lease_ttl);
                    let local_valid_until = crate::foundation::time::Instant::now() + lease_ttl;
                    let next_state = PublicIpv6ClientState {
                        provider: provider.clone(),
                        lease: PublicIpv6ProviderLease {
                            peer_id: self.my_peer_id(),
                            inst_id,
                            addr: leased_addr,
                            valid_until,
                            local_valid_until,
                            reused: reply.reused,
                        },
                    };
                    post_changed = Self::set_client_state_locked(
                        &mut slot,
                        Some(next_state),
                        &self.cached_gateway_peer_id,
                    );
                } else {
                    let now_mono = crate::foundation::time::Instant::now();
                    let should_clear = slot
                        .state
                        .as_ref()
                        .is_none_or(|state| state.lease.local_valid_until <= now_mono);
                    if should_clear {
                        post_changed = Self::set_client_state_locked(
                            &mut slot,
                            None,
                            &self.cached_gateway_peer_id,
                        );
                    }
                }
            }
            let peer_info_changed = if post_changed {
                self.publish_client_lease_locked(&slot)
            } else {
                false
            };
            (post_changed, peer_info_changed)
        };

        if early_state_changed || post_state_changed {
            self.reconcile_runtime();
        }
        early_peer_info_changed || post_peer_info_changed
    }

    fn parse_valid_lease_reply(
        reply: rpc_types::error::Result<Ipv6PublicAddrLeaseReply>,
    ) -> Option<(Ipv6PublicAddrLeaseReply, Ipv6Inet)> {
        let reply = reply.ok().filter(|r| r.error_msg.is_none())?;
        let addr = reply.leased_addr?;
        match try_parse_proto_ipv6_inet(addr) {
            Ok(leased_addr) => Some((reply, leased_addr)),
            Err(err) => {
                tracing::warn!(
                    %err,
                    "ignoring public ipv6 lease reply with malformed leased_addr"
                );
                None
            }
        }
    }

    pub async fn provider_gc_routine(self: Arc<Self>) {
        if !self.runtime.ipv6_public_addr_provider() {
            return;
        }
        loop {
            crate::foundation::time::sleep(Duration::from_secs(15)).await;
            self.gc_provider_leases();
        }
    }

    pub async fn client_routine(self: Arc<Self>) {
        if !self.runtime.ipv6_public_addr_auto() {
            // 未开启自动公网 IPv6 租约时无需启动 5s 轮询任务。
            let _ = self.sync_client_state().await;
            return;
        }
        loop {
            if self.sync_client_state().await {
                self.sync_trigger.sync_now("sync_public_ipv6_client_state");
            }
            tokio::select! {
                _ = crate::foundation::time::sleep(Duration::from_secs(5)) => {}
                _ = self.client_wakeup.notified() => {}
            }
        }
    }

    pub fn list_routes(&self) -> BTreeSet<Ipv6Inet> {
        self.runtime_cache.lock().routes.clone()
    }

    pub fn my_addr(&self) -> Option<Ipv6Inet> {
        self.runtime_cache.lock().my_addr
    }

    #[inline]
    pub fn provider_peer_id_for_client(&self) -> Option<PeerId> {
        let raw = self.cached_gateway_peer_id.load(Ordering::Acquire);
        (raw != NO_GATEWAY_PEER_ID).then_some(raw as PeerId)
    }

    pub fn local_provider_state(
        &self,
    ) -> Option<(PublicIpv6Provider, Vec<PublicIpv6ProviderLease>)> {
        let current = self.provider_state.lock();
        let provider = self.local_provider().ok()?;
        let now = crate::foundation::time::Instant::now();
        let mut leases = current
            .as_ref()
            .filter(|state| state.provider == provider)
            .into_iter()
            .flat_map(|state| state.leases.values())
            .filter(|lease| lease.local_valid_until > now)
            .cloned()
            .collect::<Vec<_>>();
        leases.sort_by_key(|lease| (lease.peer_id, lease.inst_id, lease.addr));
        Some((provider, leases))
    }
}

#[derive(Clone)]
pub(crate) struct PublicIpv6AddrRpcServerImpl {
    service: Weak<PublicIpv6Service>,
}

impl PublicIpv6AddrRpcServerImpl {
    fn prepare_request(
        &self,
        request_peer_id: PeerId,
        inst_id: Option<crate::proto::common::Uuid>,
    ) -> rpc_types::error::Result<(Arc<PublicIpv6Service>, uuid::Uuid)> {
        crate::rpc::dispatch::verify_rpc_sender_peer_id(
            request_peer_id,
            "public ipv6 lease peer_id",
        )?;
        let service = self
            .service
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("public ipv6 service stopped"))?;
        let inst_id = inst_id
            .ok_or_else(|| anyhow::anyhow!("inst_id is required"))?
            .into();
        Ok((service, inst_id))
    }

    fn lease_reply(
        service: &PublicIpv6Service,
        result: Result<(PublicIpv6Provider, PublicIpv6ProviderLease), String>,
    ) -> rpc_types::error::Result<Ipv6PublicAddrLeaseReply> {
        match result {
            Ok((provider, lease)) => Ok(PublicIpv6Service::build_lease_reply(
                &provider,
                Some(&lease),
                None,
            )),
            Err(error_msg) => {
                let provider = service
                    .selected_provider()
                    .ok_or_else(|| anyhow::anyhow!("provider not available"))?;
                Ok(PublicIpv6Service::build_lease_reply(
                    &provider,
                    None,
                    Some(error_msg),
                ))
            }
        }
    }
}

#[async_trait::async_trait]
impl PublicIpv6AddrRpc for PublicIpv6AddrRpcServerImpl {
    type Controller = BaseController;

    async fn acquire_lease(
        &self,
        _: BaseController,
        request: AcquireIpv6PublicAddrLeaseRequest,
    ) -> rpc_types::error::Result<Ipv6PublicAddrLeaseReply> {
        let (service, inst_id) = self.prepare_request(request.peer_id, request.inst_id)?;
        let result = service
            .acquire_lease(request.peer_id, inst_id, false, None)
            .await;
        Self::lease_reply(&service, result)
    }

    async fn renew_lease(
        &self,
        _: BaseController,
        request: RenewIpv6PublicAddrLeaseRequest,
    ) -> rpc_types::error::Result<Ipv6PublicAddrLeaseReply> {
        let (service, inst_id) = self.prepare_request(request.peer_id, request.inst_id)?;
        let requested_addr = request
            .leased_addr
            .map(try_parse_proto_ipv6_inet)
            .transpose()
            .map_err(rpc_types::error::Error::MalformatRpcPacket)?;
        let result = service
            .acquire_lease(request.peer_id, inst_id, true, requested_addr)
            .await;
        Self::lease_reply(&service, result)
    }

    async fn release_lease(
        &self,
        _: BaseController,
        request: ReleaseIpv6PublicAddrLeaseRequest,
    ) -> rpc_types::error::Result<Void> {
        let (service, inst_id) = self.prepare_request(request.peer_id, request.inst_id)?;
        service.release_lease(request.peer_id, inst_id);
        Ok(Default::default())
    }

    async fn get_lease(
        &self,
        _: BaseController,
        request: GetIpv6PublicAddrLeaseRequest,
    ) -> rpc_types::error::Result<Ipv6PublicAddrLeaseReply> {
        let (service, inst_id) = self.prepare_request(request.peer_id, request.inst_id)?;
        Self::lease_reply(&service, service.get_lease(request.peer_id, inst_id))
    }
}

pub(super) fn allocate_public_ipv6_addr(
    prefix: Ipv6Cidr,
    inst_id: uuid::Uuid,
    reserved: &HashSet<Ipv6Addr>,
) -> Option<Ipv6Inet> {
    let host_bits = 128_u32.saturating_sub(prefix.network_length() as u32);
    if host_bits == 128 {
        return None;
    }
    let max_offsets = 1_u128 << host_bits;
    let network = u128::from(prefix.first_address());
    let used_offsets = reserved
        .iter()
        .filter(|addr| prefix.contains(addr))
        .map(|addr| u128::from(*addr).saturating_sub(network))
        .collect::<HashSet<_>>();

    let usable_slots = max_offsets.saturating_sub(1);
    let offset = if usable_slots == 0 {
        (!used_offsets.contains(&0)).then_some(0)
    } else {
        let start_offset = (inst_id.as_u128() % usable_slots) + 1;
        (0..usable_slots)
            .map(|step| ((start_offset - 1 + step) % usable_slots) + 1)
            .find(|offset| !used_offsets.contains(offset))
    }?;
    Some(
        Ipv6Inet::new(Ipv6Addr::from(network + offset), 128)
            .expect("128 is a valid IPv6 prefix length"),
    )
}

#[cfg(test)]
mod clock_skew_tests {
    use super::*;

    #[test]
    fn client_lease_ttl_ignores_cross_node_clock_skew() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        // 提供方时钟慢 1 小时（回复时间戳早于本机当前时间）-> 回退默认租期，不误判立即过期。
        assert_eq!(
            client_lease_ttl_from_wire(Some(now - Duration::from_secs(3600)), now),
            PUBLIC_IPV6_LEASE_TTL
        );
        // 提供方时钟快 1 小时 -> 回退默认租期，避免客户端无限期跳过续约。
        assert_eq!(
            client_lease_ttl_from_wire(Some(now + Duration::from_secs(3600)), now),
            PUBLIC_IPV6_LEASE_TTL
        );
        // 正常范围内的剩余 TTL 保持原值。
        assert_eq!(
            client_lease_ttl_from_wire(Some(now + Duration::from_secs(90)), now),
            Duration::from_secs(90)
        );
    }
}
