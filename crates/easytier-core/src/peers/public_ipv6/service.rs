//! 公网 IPv6 租约分配、实例的获取和续约流程，以及处理客户端租约请求的 RPC 服务。

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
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
    last_error: Option<String>,
}

const NO_GATEWAY_PEER_ID: u64 = u64::MAX;

pub(crate) struct PublicIpv6Service {
    runtime: Arc<dyn PublicIpv6Runtime>,
    peer_rpc: Weak<PeerRpcManager>,
    route_control: Arc<dyn PublicIpv6RouteControl>,
    sync_trigger: Arc<dyn PublicIpv6SyncTrigger>,

    lease_op_lock: AsyncMutex<()>,
    provider_state: parking_lot::Mutex<Option<PublicIpv6ProviderState>>,
    client_state: parking_lot::Mutex<Option<PublicIpv6ClientState>>,
    cached_gateway_peer_id: AtomicU64,
    client_wakeup: Notify,
    route_cache: parking_lot::Mutex<BTreeSet<Ipv6Inet>>,
    pub(super) my_addr_cache: parking_lot::Mutex<Option<Ipv6Inet>>,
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
            client_state: parking_lot::Mutex::new(None),
            cached_gateway_peer_id: AtomicU64::new(NO_GATEWAY_PEER_ID),
            client_wakeup: Notify::new(),
            route_cache: parking_lot::Mutex::new(BTreeSet::new()),
            my_addr_cache: parking_lot::Mutex::new(None),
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

    fn current_client_state(&self) -> Option<PublicIpv6ClientState> {
        self.client_state.lock().clone()
    }

    fn set_client_state(&self, next: Option<PublicIpv6ClientState>) -> bool {
        let mut guard = self.client_state.lock();
        if *guard == next {
            return false;
        }
        let gateway = next
            .as_ref()
            .map(|state| u64::from(state.provider.peer_id))
            .unwrap_or(NO_GATEWAY_PEER_ID);
        self.cached_gateway_peer_id
            .store(gateway, Ordering::Release);
        *guard = next;
        true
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

    fn clear_provider_state_if_provider_changed(
        &self,
        provider: Option<&PublicIpv6Provider>,
    ) -> bool {
        self.provider_state
            .lock()
            .take_if(|state| provider != Some(&state.provider))
            .is_some()
    }

    fn clear_client_state_if_provider_changed(
        &self,
        provider: Option<&PublicIpv6Provider>,
    ) -> bool {
        let current = self.current_client_state();
        let should_clear = current
            .as_ref()
            .is_some_and(|state| provider != Some(&state.provider));
        should_clear && self.set_client_state(None)
    }

    fn collect_runtime_from_snapshot(
        &self,
        peers: &[PublicIpv6PeerRouteInfo],
    ) -> (Option<Ipv6Inet>, BTreeSet<Ipv6Inet>) {
        let mut my_addr = self.current_client_state().map(|state| state.lease.addr);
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

    pub(super) fn reconcile_runtime_from_snapshot(&self, peers: &[PublicIpv6PeerRouteInfo]) {
        let (mut my_addr, routes) = self.collect_runtime_from_snapshot(peers);
        if !self.runtime.ipv6_public_addr_auto() {
            my_addr = None;
        }

        let mut cached_my_addr = self.my_addr_cache.lock();
        if *cached_my_addr != my_addr {
            let old = *cached_my_addr;
            *cached_my_addr = my_addr;
            self.runtime.public_ipv6_lease_changed(old, my_addr);
        }
        drop(cached_my_addr);

        let mut cached_routes = self.route_cache.lock();
        if *cached_routes != routes {
            let added = routes
                .difference(&cached_routes)
                .copied()
                .collect::<Vec<_>>();
            let removed = cached_routes
                .difference(&routes)
                .copied()
                .collect::<Vec<_>>();
            *cached_routes = routes;
            self.runtime.public_ipv6_routes_changed(added, removed);
        }
    }

    pub(super) fn reconcile_runtime(&self) {
        let peers = self.route_control.peer_route_snapshot();
        self.reconcile_runtime_from_snapshot(&peers);
    }

    pub fn handle_route_change(&self) -> bool {
        let peers = self.route_control.peer_route_snapshot();
        let provider = Self::selected_provider_from_snapshot(&peers);
        let _provider_changed = self.clear_provider_state_if_provider_changed(provider.as_ref());
        let client_changed = self.clear_client_state_if_provider_changed(provider.as_ref());

        let peer_info_changed = if client_changed {
            self.publish_current_client_lease()
        } else {
            false
        };

        // 发布当前客户端租约会同步更新本地节点信息，因此需要重新获取快照再协调状态。
        if client_changed {
            self.reconcile_runtime();
        } else {
            self.reconcile_runtime_from_snapshot(&peers);
        }
        self.client_wakeup.notify_one();
        peer_info_changed
    }

    fn publish_current_client_lease(&self) -> bool {
        self.route_control.publish_self_public_ipv6_lease(
            self.current_client_state()
                .as_ref()
                .map(|state| state.lease.addr),
        )
    }

    fn clear_client_lease_state(&self, mut state_changed: bool) -> bool {
        state_changed |= self.set_client_state(None);
        let peer_info_changed = if state_changed {
            self.route_control.publish_self_public_ipv6_lease(None)
        } else {
            false
        };
        if state_changed {
            // 上一步发布租约已修改本地节点信息，传入快照里的本节点记录已过期。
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
            provider_prefix: Some(
                Ipv6Inet::new(
                    provider.prefix.first_address(),
                    provider.prefix.network_length(),
                )
                .unwrap()
                .into(),
            ),
            leased_addr: lease.map(|lease| lease.addr.into()),
            valid_until: lease.map(|lease| lease.valid_until.into()),
            reused: lease.map(|lease| lease.reused).unwrap_or(false),
            error_msg,
        }
    }

    async fn collect_reserved_addrs(&self, prefix: Ipv6Cidr) -> HashSet<Ipv6Addr> {
        self.runtime
            .collect_reserved_public_ipv6_addrs(prefix)
            .await
    }

    async fn acquire_lease(
        &self,
        requester_peer_id: PeerId,
        requester_inst_id: uuid::Uuid,
        renew_only: bool,
        requested_addr: Option<Ipv6Inet>,
    ) -> Result<PublicIpv6ProviderLease, String> {
        let _lease_guard = self.lease_op_lock.lock().await;
        let provider = self
            .selected_provider()
            .ok_or_else(|| "no active ipv6 public address provider".to_string())?;
        if provider.peer_id != self.my_peer_id() {
            return Err("this peer is not the selected ipv6 public address provider".to_string());
        }

        {
            let mut current = self.provider_state.lock();
            if let Some(existing) = current
                .as_mut()
                .filter(|state| state.provider == provider)
                .and_then(|state| state.leases.get_mut(&requester_inst_id))
                .filter(|lease| lease.local_valid_until > crate::foundation::time::Instant::now())
            {
                if requested_addr.is_some() && requested_addr != Some(existing.addr) {
                    return Err("requested lease does not match the active allocation".to_string());
                }
                existing.peer_id = requester_peer_id;
                existing.valid_until = crate::foundation::time::wall_now() + PUBLIC_IPV6_LEASE_TTL;
                existing.local_valid_until =
                    crate::foundation::time::Instant::now() + PUBLIC_IPV6_LEASE_TTL;
                existing.reused = true;
                return Ok(existing.clone());
            }
        }

        if renew_only {
            return Err("lease not found".to_string());
        }

        let mut reserved = self.collect_reserved_addrs(provider.prefix).await;
        if self.selected_provider().as_ref() != Some(&provider) {
            return Err("ipv6 provider changed during address allocation".to_string());
        }
        // 宿主查询可能挂起；提交分配时使用当前租约，以保留并发释放和清理的结果。
        let mut current = self.provider_state.lock();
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
        let mut allocated = allocate_public_ipv6_leases(
            provider.prefix,
            &[requester_inst_id],
            &reserved,
            &HashMap::new(),
        );
        let Some(mut lease) = allocated.pop() else {
            return Err(format!(
                "no free ipv6 address left in provider prefix {}",
                provider.prefix
            ));
        };
        lease.peer_id = requester_peer_id;
        lease.valid_until = crate::foundation::time::wall_now() + PUBLIC_IPV6_LEASE_TTL;
        lease.local_valid_until = crate::foundation::time::Instant::now() + PUBLIC_IPV6_LEASE_TTL;

        state.leases.insert(requester_inst_id, lease.clone());
        Ok(lease)
    }

    fn release_lease(&self, requester_peer_id: PeerId, requester_inst_id: uuid::Uuid) -> bool {
        let Some(provider) = self.selected_provider() else {
            return false;
        };
        if provider.peer_id != self.my_peer_id() {
            return false;
        }

        let mut current = self.provider_state.lock();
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
        requested_addr: Option<Ipv6Inet>,
    ) -> Result<(PublicIpv6Provider, PublicIpv6ProviderLease), String> {
        let provider = self
            .selected_provider()
            .ok_or_else(|| "no active ipv6 public address provider".to_string())?;
        if provider.peer_id != self.my_peer_id() {
            return Err("this peer is not the selected ipv6 public address provider".to_string());
        }

        let current = self.provider_state.lock();
        let Some(lease) = current
            .as_ref()
            .filter(|state| state.provider == provider)
            .and_then(|state| state.leases.get(&requester_inst_id))
            .filter(|lease| lease.local_valid_until > crate::foundation::time::Instant::now())
        else {
            return Err("lease not found".to_string());
        };
        if lease.peer_id != requester_peer_id {
            return Err("lease owner mismatch".to_string());
        }
        if requested_addr.is_some() && requested_addr != Some(lease.addr) {
            return Err("requested lease does not match the active allocation".to_string());
        }
        Ok((provider, lease.clone()))
    }

    pub async fn gc_provider_leases(&self) {
        let peers = self.route_control.peer_route_snapshot();
        let provider = Self::selected_provider_from_snapshot(&peers);
        self.clear_provider_state_if_provider_changed(provider.as_ref());

        let Some(provider) = provider else {
            return;
        };
        if provider.peer_id != self.my_peer_id() {
            return;
        }

        if let Some(state) = self
            .provider_state
            .lock()
            .as_mut()
            .filter(|state| state.provider == provider)
        {
            let now = crate::foundation::time::Instant::now();
            state
                .leases
                .retain(|_, lease| lease.local_valid_until > now);
        }
    }

    pub async fn sync_client_state(&self) -> bool {
        if !self.runtime.ipv6_public_addr_auto() {
            return self
                .clear_client_lease_state(self.clear_client_state_if_provider_changed(None));
        }

        let peers = self.route_control.peer_route_snapshot();
        let provider = Self::selected_provider_from_snapshot(&peers);
        self.clear_provider_state_if_provider_changed(provider.as_ref());
        let state_changed = self.clear_client_state_if_provider_changed(provider.as_ref());

        let Some(provider) = provider else {
            return self.clear_client_lease_state(state_changed);
        };

        if provider.peer_id == self.my_peer_id() {
            return self.clear_client_lease_state(state_changed);
        }

        let current = self.current_client_state();
        let now_mono = crate::foundation::time::Instant::now();
        let need_rpc = current.as_ref().is_none_or(|state| {
            state.provider != provider
                || state.lease.local_valid_until <= now_mono + PUBLIC_IPV6_RENEW_INTERVAL
        });

        if !need_rpc {
            if state_changed {
                self.reconcile_runtime();
            }
            return false;
        }

        let Some(peer_rpc) = self.peer_rpc.upgrade() else {
            if state_changed {
                self.reconcile_runtime();
            }
            return false;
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
        let reply = if let Some(state) = current.as_ref().filter(|state| state.provider == provider)
        {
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
                            ctrl.clone(),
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

        let mut state_changed = state_changed;

        let valid_reply = match reply {
            Ok(reply) if reply.error_msg.is_none() => match reply.leased_addr {
                Some(addr) => match try_parse_proto_ipv6_inet(addr) {
                    Ok(leased_addr) => Some((reply, leased_addr)),
                    Err(err) => {
                        tracing::warn!(
                            %err,
                            "ignoring public ipv6 lease reply with malformed leased_addr"
                        );
                        None
                    }
                },
                None => return false,
            },
            Ok(_) | Err(_) => None,
        };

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
                last_error: None,
            };
            state_changed |= self.set_client_state(Some(next_state));
        } else {
            let now_mono = crate::foundation::time::Instant::now();
            let should_clear = current
                .as_ref()
                .map(|state| state.lease.local_valid_until <= now_mono)
                .unwrap_or(true);
            if should_clear {
                state_changed |= self.set_client_state(None);
            }
        }

        let peer_info_changed = if state_changed {
            self.publish_current_client_lease()
        } else {
            false
        };

        if state_changed {
            self.reconcile_runtime();
        }

        peer_info_changed
    }

    pub async fn provider_gc_routine(self: Arc<Self>) {
        if !self.runtime.ipv6_public_addr_provider() {
            return;
        }
        loop {
            crate::foundation::time::sleep(Duration::from_secs(15)).await;
            self.gc_provider_leases().await;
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
        self.route_cache.lock().clone()
    }

    pub fn my_addr(&self) -> Option<Ipv6Inet> {
        *self.my_addr_cache.lock()
    }

    #[inline]
    pub fn provider_peer_id_for_client(&self) -> Option<PeerId> {
        let raw = self.cached_gateway_peer_id.load(Ordering::Acquire);
        (raw != NO_GATEWAY_PEER_ID).then_some(raw as PeerId)
    }

    pub fn local_provider_state(
        &self,
    ) -> Option<(PublicIpv6Provider, Vec<PublicIpv6ProviderLease>)> {
        let provider = self.selected_provider()?;
        if provider.peer_id != self.my_peer_id() {
            return None;
        }

        let now = crate::foundation::time::Instant::now();
        let mut leases = self
            .provider_state
            .lock()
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

fn try_parse_proto_ipv6_inet(addr: crate::proto::common::Ipv6Inet) -> Result<Ipv6Inet, String> {
    let ip: Ipv6Addr = addr
        .address
        .ok_or_else(|| "missing ipv6 address".to_owned())?
        .into();
    let prefix_len = u8::try_from(addr.network_length)
        .map_err(|_| format!("invalid ipv6 prefix length {}", addr.network_length))?;
    Ipv6Inet::new(ip, prefix_len)
        .map_err(|err| format!("invalid ipv6 inet prefix length {prefix_len}: {err}"))
}

#[derive(Clone)]
pub(crate) struct PublicIpv6AddrRpcServerImpl {
    service: Weak<PublicIpv6Service>,
}

impl PublicIpv6AddrRpcServerImpl {
    fn selected_provider(
        service: &PublicIpv6Service,
    ) -> rpc_types::error::Result<PublicIpv6Provider> {
        service
            .selected_provider()
            .ok_or_else(|| anyhow::anyhow!("provider not available").into())
    }

    fn build_error_reply(
        service: &PublicIpv6Service,
        error_msg: String,
    ) -> rpc_types::error::Result<Ipv6PublicAddrLeaseReply> {
        Ok(PublicIpv6Service::build_lease_reply(
            &Self::selected_provider(service)?,
            None,
            Some(error_msg),
        ))
    }
    fn verify_sender_peer_id(request_peer_id: PeerId) -> rpc_types::error::Result<()> {
        if let Some(authenticated_peer) = crate::rpc::dispatch::current_rpc_from_peer_id()
            && authenticated_peer != request_peer_id
        {
            return Err(rpc_types::error::Error::MalformatRpcPacket(format!(
                "public ipv6 lease peer_id {} does not match authenticated sender {}",
                request_peer_id, authenticated_peer
            )));
        }
        Ok(())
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
        Self::verify_sender_peer_id(request.peer_id)?;
        let Some(service) = self.service.upgrade() else {
            return Err(anyhow::anyhow!("public ipv6 service stopped").into());
        };
        let inst_id: uuid::Uuid = request
            .inst_id
            .ok_or_else(|| anyhow::anyhow!("inst_id is required"))?
            .into();

        match service
            .acquire_lease(request.peer_id, inst_id, false, None)
            .await
        {
            Ok(lease) => Ok(PublicIpv6Service::build_lease_reply(
                &Self::selected_provider(&service)?,
                Some(&lease),
                None,
            )),
            Err(error_msg) => Self::build_error_reply(&service, error_msg),
        }
    }

    async fn renew_lease(
        &self,
        _: BaseController,
        request: RenewIpv6PublicAddrLeaseRequest,
    ) -> rpc_types::error::Result<Ipv6PublicAddrLeaseReply> {
        Self::verify_sender_peer_id(request.peer_id)?;
        let Some(service) = self.service.upgrade() else {
            return Err(anyhow::anyhow!("public ipv6 service stopped").into());
        };
        let inst_id: uuid::Uuid = request
            .inst_id
            .ok_or_else(|| anyhow::anyhow!("inst_id is required"))?
            .into();
        let requested_addr = request
            .leased_addr
            .map(try_parse_proto_ipv6_inet)
            .transpose()
            .map_err(rpc_types::error::Error::MalformatRpcPacket)?;

        match service
            .acquire_lease(request.peer_id, inst_id, true, requested_addr)
            .await
        {
            Ok(lease) => Ok(PublicIpv6Service::build_lease_reply(
                &Self::selected_provider(&service)?,
                Some(&lease),
                None,
            )),
            Err(error_msg) => Self::build_error_reply(&service, error_msg),
        }
    }

    async fn release_lease(
        &self,
        _: BaseController,
        request: ReleaseIpv6PublicAddrLeaseRequest,
    ) -> rpc_types::error::Result<Void> {
        Self::verify_sender_peer_id(request.peer_id)?;
        let Some(service) = self.service.upgrade() else {
            return Err(anyhow::anyhow!("public ipv6 service stopped").into());
        };
        let inst_id: uuid::Uuid = request
            .inst_id
            .ok_or_else(|| anyhow::anyhow!("inst_id is required"))?
            .into();
        service.release_lease(request.peer_id, inst_id);
        Ok(Default::default())
    }

    async fn get_lease(
        &self,
        _: BaseController,
        request: GetIpv6PublicAddrLeaseRequest,
    ) -> rpc_types::error::Result<Ipv6PublicAddrLeaseReply> {
        Self::verify_sender_peer_id(request.peer_id)?;
        let Some(service) = self.service.upgrade() else {
            return Err(anyhow::anyhow!("public ipv6 service stopped").into());
        };
        let inst_id: uuid::Uuid = request
            .inst_id
            .ok_or_else(|| anyhow::anyhow!("inst_id is required"))?
            .into();
        match service.get_lease(request.peer_id, inst_id, None) {
            Ok((provider, lease)) => Ok(PublicIpv6Service::build_lease_reply(
                &provider,
                Some(&lease),
                None,
            )),
            Err(error_msg) => Self::build_error_reply(&service, error_msg),
        }
    }
}

pub(super) fn allocate_public_ipv6_leases(
    prefix: Ipv6Cidr,
    auto_peer_ids: &[uuid::Uuid],
    reserved: &HashSet<Ipv6Addr>,
    old_map: &HashMap<uuid::Uuid, Ipv6Inet>,
) -> Vec<PublicIpv6ProviderLease> {
    let prefix_len = prefix.network_length();
    let host_bits = 128_u32.saturating_sub(prefix_len as u32);
    let max_offsets = if host_bits == 128 {
        None
    } else {
        Some(1_u128 << host_bits)
    };
    let network = u128::from(prefix.first_address());

    let mut used_offsets = reserved
        .iter()
        .filter(|addr| prefix.contains(addr))
        .map(|addr| u128::from(*addr).saturating_sub(network))
        .collect::<HashSet<_>>();

    let mut leases = Vec::with_capacity(auto_peer_ids.len());
    for inst_id in auto_peer_ids.iter().copied() {
        let addr = if let Some(existing) = old_map.get(&inst_id).copied()
            && prefix.contains(&existing.address())
            && used_offsets.insert(u128::from(existing.address()).saturating_sub(network))
        {
            existing
        } else {
            let Some(max_offsets) = max_offsets else {
                continue;
            };
            let usable_slots = max_offsets.saturating_sub(1);
            let offset = if usable_slots == 0 {
                used_offsets.insert(0).then_some(0)
            } else {
                let start_offset = (inst_id.as_u128() % usable_slots) + 1;
                (0..usable_slots)
                    .map(|step| ((start_offset - 1 + step) % usable_slots) + 1)
                    .find(|offset| used_offsets.insert(*offset))
            };
            let Some(offset) = offset else {
                break;
            };

            Ipv6Inet::new(Ipv6Addr::from(network + offset), 128).unwrap()
        };

        leases.push(PublicIpv6ProviderLease {
            peer_id: 0,
            inst_id,
            addr,
            valid_until: SystemTime::UNIX_EPOCH,
            local_valid_until: crate::foundation::time::Instant::now(),
            reused: old_map
                .get(&inst_id)
                .map(|old| *old == addr)
                .unwrap_or(false),
        });
    }

    leases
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
