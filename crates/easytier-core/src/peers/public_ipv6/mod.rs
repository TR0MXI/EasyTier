/// 公网 IPv6 前缀提供服务及宿主平台适配。
pub mod provider;
pub(crate) mod service;

pub(crate) use service::PublicIpv6Service;

use std::{collections::HashSet, net::Ipv6Addr, sync::Arc};

use cidr::{Ipv6Cidr, Ipv6Inet};

use crate::{
    config::PeerId,
    config::peers::PublicIpv6ProviderConfig,
    config::runtime::CoreRuntimeConfigStore,
    events::{CoreEvent, CoreEventSink},
    peers::context::PeerPublicIpv6State,
};

impl PublicIpv6ProviderConfig {
    /// 检查当前宿主能否应用提供方配置。
    pub fn validate(self) -> Result<(), PublicIpv6ProviderConfigError> {
        if !self.provider_enabled {
            return Ok(());
        }
        if !self.provider_supported {
            return Err(PublicIpv6ProviderConfigError::UnsupportedProvider);
        }
        if let Some(prefix) = self.configured_prefix
            && !is_global_routable_public_ipv6_prefix(prefix)
        {
            return Err(PublicIpv6ProviderConfigError::InvalidPrefix(prefix));
        }
        Ok(())
    }
}

/// 公网 IPv6 提供方配置错误。
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PublicIpv6ProviderConfigError {
    #[error(
        "the provider feature requires Linux; run without --ipv6-public-addr-provider on this node, or move the provider role to a Linux node. client mode (--ipv6-public-addr-auto) works on all platforms"
    )]
    /// 宿主不支持前缀提供服务。
    UnsupportedProvider,
    #[error(
        "the prefix {0} is not a valid global unicast IPv6 prefix; it must be a routable address range, not a private, link-local, or multicast address"
    )]
    /// 所配置的公网前缀无效。
    InvalidPrefix(Ipv6Cidr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PublicIpv6ProviderResolution {
    Disabled,
    Pending(String),
    Active(Ipv6Cidr),
}

pub(crate) fn resolve_public_ipv6_provider(
    config: PublicIpv6ProviderConfig,
    detected_prefix: Result<Option<Ipv6Cidr>, String>,
) -> PublicIpv6ProviderResolution {
    if !config.provider_enabled {
        return PublicIpv6ProviderResolution::Disabled;
    }
    if !config.provider_supported {
        return PublicIpv6ProviderResolution::Pending(
            PublicIpv6ProviderConfigError::UnsupportedProvider.to_string(),
        );
    }

    if let Some(prefix) = config.configured_prefix {
        return if is_global_routable_public_ipv6_prefix(prefix) {
            PublicIpv6ProviderResolution::Active(prefix)
        } else {
            PublicIpv6ProviderResolution::Pending(format!(
                "the configured prefix {prefix} is not a valid global unicast IPv6 prefix"
            ))
        };
    }

    match detected_prefix {
        Ok(Some(prefix)) if is_global_routable_public_ipv6_prefix(prefix) => {
            PublicIpv6ProviderResolution::Active(prefix)
        }
        Ok(Some(prefix)) => PublicIpv6ProviderResolution::Pending(format!(
            "the detected prefix {prefix} is not a valid global unicast IPv6 prefix"
        )),
        Ok(None) => PublicIpv6ProviderResolution::Pending(
            "no public IPv6 prefix found on this system; set --ipv6-public-addr-prefix manually, or check that your ISP has delegated an IPv6 prefix and a default-from route exists in the kernel routing table".to_owned(),
        ),
        Err(error) => PublicIpv6ProviderResolution::Pending(error),
    }
}

/// 判断前缀是否属于可全局路由的 IPv6 地址范围。
pub fn is_global_routable_public_ipv6_prefix(prefix: Ipv6Cidr) -> bool {
    let addr = prefix.first_address();
    !addr.is_loopback()
        && !addr.is_multicast()
        && !addr.is_unicast_link_local()
        && !addr.is_unique_local()
        && !addr.is_unspecified()
}

pub(crate) fn try_parse_proto_ipv6_inet(
    addr: crate::proto::common::Ipv6Inet,
) -> Result<Ipv6Inet, String> {
    let ip: Ipv6Addr = addr
        .address
        .ok_or_else(|| "missing ipv6 address".to_owned())?
        .into();
    let prefix_len = u8::try_from(addr.network_length)
        .map_err(|_| format!("invalid ipv6 prefix length {}", addr.network_length))?;
    Ipv6Inet::new(ip, prefix_len)
        .map_err(|err| format!("invalid ipv6 inet prefix length {prefix_len}: {err}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PublicIpv6PeerRouteInfo {
    pub peer_id: PeerId,
    pub inst_id: Option<uuid::Uuid>,
    pub is_provider: bool,
    pub prefix: Option<Ipv6Cidr>,
    pub lease: Option<Ipv6Inet>,
    pub reachable: bool,
}

pub(crate) trait PublicIpv6RouteControl: Send + Sync {
    fn my_peer_id(&self) -> PeerId;
    fn peer_route_snapshot(&self) -> Vec<PublicIpv6PeerRouteInfo>;
    fn publish_self_public_ipv6_lease(&self, lease: Option<Ipv6Inet>) -> bool;
}

pub(crate) trait PublicIpv6SyncTrigger: Send + Sync {
    fn sync_now(&self, reason: &str);
}

/// 为公网 IPv6 租约提供地址操作的宿主。
#[async_trait::async_trait]
pub trait PublicIpv6Host: Send + Sync {
    /// 收集分配时必须排除的公网地址。
    async fn collect_reserved_public_ipv6_addrs(&self, prefix: Ipv6Cidr) -> HashSet<Ipv6Addr>;
}

#[async_trait::async_trait]
impl PublicIpv6Host for () {
    async fn collect_reserved_public_ipv6_addrs(&self, _prefix: Ipv6Cidr) -> HashSet<Ipv6Addr> {
        HashSet::new()
    }
}

#[async_trait::async_trait]
#[auto_impl::auto_impl(Arc)]
pub(crate) trait PublicIpv6Runtime: Send + Sync {
    fn ipv6_public_addr_auto(&self) -> bool;
    fn ipv6_public_addr_provider(&self) -> bool;
    fn instance_id(&self) -> uuid::Uuid;
    fn network_name(&self) -> String;
    async fn collect_reserved_public_ipv6_addrs(&self, prefix: Ipv6Cidr) -> HashSet<Ipv6Addr>;
    fn public_ipv6_lease_changed(&self, old: Option<Ipv6Inet>, new: Option<Ipv6Inet>);
    fn public_ipv6_routes_changed(&self, added: Vec<Ipv6Inet>, removed: Vec<Ipv6Inet>);
}

/// 维护公网 IPv6 租约和路由的运行时。
pub struct CorePublicIpv6Runtime {
    config: CoreRuntimeConfigStore,
    host: Arc<dyn PublicIpv6Host>,
    events: Arc<dyn CoreEventSink>,
    provider_prefix: parking_lot::Mutex<Option<Ipv6Cidr>>,
    lease: parking_lot::Mutex<Option<Ipv6Inet>>,
}

impl CorePublicIpv6Runtime {
    /// 创建公网地址运行时。
    pub fn new(
        config: CoreRuntimeConfigStore,
        host: Arc<dyn PublicIpv6Host>,
        events: Arc<dyn CoreEventSink>,
    ) -> Arc<Self> {
        Arc::new(Self {
            config,
            host,
            events,
            provider_prefix: parking_lot::Mutex::new(None),
            lease: parking_lot::Mutex::new(None),
        })
    }

    /// 设置当前提供方可分配的前缀。
    pub fn set_provider_prefix(&self, prefix: Option<Ipv6Cidr>) -> bool {
        let mut current = self.provider_prefix.lock();
        if *current == prefix {
            return false;
        }
        *current = prefix;
        true
    }
}

impl PeerPublicIpv6State for CorePublicIpv6Runtime {
    fn public_ipv6_lease_contains(&self, ip: &Ipv6Addr) -> bool {
        self.lease
            .lock()
            .is_some_and(|lease| lease.address() == *ip)
    }

    fn public_ipv6_provider_enabled(&self) -> bool {
        self.provider_prefix.lock().is_some()
    }

    fn advertised_ipv6_public_addr_prefix(&self) -> Option<Ipv6Cidr> {
        *self.provider_prefix.lock()
    }
}

#[async_trait::async_trait]
impl PublicIpv6Runtime for CorePublicIpv6Runtime {
    fn ipv6_public_addr_auto(&self) -> bool {
        self.config.snapshot().services.public_ipv6_auto
    }

    fn ipv6_public_addr_provider(&self) -> bool {
        self.config
            .snapshot()
            .services
            .public_ipv6_provider
            .provider_enabled
    }

    fn instance_id(&self) -> uuid::Uuid {
        self.config
            .snapshot()
            .peer
            .runtime
            .core
            .node
            .instance_id
            .map(uuid::Uuid::from_bytes)
            .expect("core peer identity must be finalized before public IPv6 starts")
    }

    fn network_name(&self) -> String {
        self.config
            .snapshot()
            .peer
            .runtime
            .network_identity
            .network_name
            .clone()
    }

    async fn collect_reserved_public_ipv6_addrs(&self, prefix: Ipv6Cidr) -> HashSet<Ipv6Addr> {
        self.host.collect_reserved_public_ipv6_addrs(prefix).await
    }

    fn public_ipv6_lease_changed(&self, old: Option<Ipv6Inet>, new: Option<Ipv6Inet>) {
        *self.lease.lock() = new;
        self.events
            .emit(CoreEvent::PublicIpv6LeaseChanged { old, new });
    }

    fn public_ipv6_routes_changed(&self, added: Vec<Ipv6Inet>, removed: Vec<Ipv6Inet>) {
        self.events
            .emit(CoreEvent::PublicIpv6RoutesChanged { added, removed });
    }
}

pub(super) struct DisabledPublicIpv6Runtime {
    instance_id: uuid::Uuid,
    network_name: String,
}

impl DisabledPublicIpv6Runtime {
    pub(super) fn new(instance_id: uuid::Uuid, network_name: String) -> Self {
        Self {
            instance_id,
            network_name,
        }
    }
}

#[async_trait::async_trait]
impl PublicIpv6Runtime for DisabledPublicIpv6Runtime {
    fn ipv6_public_addr_auto(&self) -> bool {
        false
    }

    fn ipv6_public_addr_provider(&self) -> bool {
        false
    }

    fn instance_id(&self) -> uuid::Uuid {
        self.instance_id
    }

    fn network_name(&self) -> String {
        self.network_name.clone()
    }

    async fn collect_reserved_public_ipv6_addrs(&self, _prefix: Ipv6Cidr) -> HashSet<Ipv6Addr> {
        HashSet::new()
    }

    fn public_ipv6_lease_changed(&self, _old: Option<Ipv6Inet>, _new: Option<Ipv6Inet>) {}

    fn public_ipv6_routes_changed(&self, _added: Vec<Ipv6Inet>, _removed: Vec<Ipv6Inet>) {}
}

#[cfg(test)]
mod tests {
    use parking_lot::Mutex;
    use std::{
        collections::HashSet,
        net::Ipv6Addr,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use cidr::{Ipv6Cidr, Ipv6Inet};

    use crate::{
        config::{
            PeerId,
            runtime::{CoreRuntimeConfig, CoreRuntimeConfigStore},
        },
        events::{CoreEvent, CoreEventSink},
        peers::{
            context::PeerPublicIpv6State,
            peer_rpc::{PeerRpcManager, PeerRpcManagerTransport},
        },
        proto::{
            common::Ipv6Inet as ProtoIpv6Inet,
            peer_rpc::{
                AcquireIpv6PublicAddrLeaseRequest, GetIpv6PublicAddrLeaseRequest,
                Ipv6PublicAddrLeaseReply, PublicIpv6AddrRpc, PublicIpv6AddrRpcServer,
                ReleaseIpv6PublicAddrLeaseRequest, RenewIpv6PublicAddrLeaseRequest,
            },
            rpc_types::controller::BaseController,
        },
    };

    use super::{
        CorePublicIpv6Runtime, PublicIpv6Host, PublicIpv6PeerRouteInfo, PublicIpv6ProviderConfig,
        PublicIpv6ProviderConfigError, PublicIpv6ProviderResolution, PublicIpv6RouteControl,
        PublicIpv6Runtime, PublicIpv6Service, PublicIpv6SyncTrigger, resolve_public_ipv6_provider,
        service::allocate_public_ipv6_addr,
    };

    struct TestRouteControl {
        my_peer_id: PeerId,
        peers: Mutex<Vec<PublicIpv6PeerRouteInfo>>,
        published: Mutex<Vec<Option<Ipv6Inet>>>,
    }

    impl TestRouteControl {
        fn new(my_peer_id: PeerId, peers: Vec<PublicIpv6PeerRouteInfo>) -> Arc<Self> {
            Arc::new(Self {
                my_peer_id,
                peers: Mutex::new(peers),
                published: Mutex::new(Vec::new()),
            })
        }
    }

    impl PublicIpv6RouteControl for TestRouteControl {
        fn my_peer_id(&self) -> PeerId {
            self.my_peer_id
        }

        fn peer_route_snapshot(&self) -> Vec<PublicIpv6PeerRouteInfo> {
            self.peers.lock().clone()
        }

        fn publish_self_public_ipv6_lease(&self, lease: Option<Ipv6Inet>) -> bool {
            self.published.lock().push(lease);
            let mut peers = self.peers.lock();
            if let Some(me) = peers.iter_mut().find(|p| p.peer_id == self.my_peer_id) {
                let changed = me.lease != lease;
                me.lease = lease;
                changed
            } else {
                true
            }
        }
    }

    struct TestSyncTrigger;

    impl PublicIpv6SyncTrigger for TestSyncTrigger {
        fn sync_now(&self, _reason: &str) {}
    }

    struct TestRuntime {
        auto: bool,
        provider: bool,
        inst_id: uuid::Uuid,
        network_name: String,
        reserved: Mutex<HashSet<Ipv6Addr>>,
        reservation_gate: Option<Arc<tokio::sync::Notify>>,
        lease: Mutex<Option<Ipv6Inet>>,
    }

    impl TestRuntime {
        fn new(auto: bool) -> Self {
            Self {
                auto,
                provider: false,
                inst_id: uuid::Uuid::from_u128(1),
                network_name: "default".to_string(),
                reserved: Mutex::new(HashSet::new()),
                reservation_gate: None,
                lease: Mutex::new(None),
            }
        }
    }

    #[async_trait::async_trait]
    impl PublicIpv6Runtime for TestRuntime {
        fn ipv6_public_addr_auto(&self) -> bool {
            self.auto
        }

        fn ipv6_public_addr_provider(&self) -> bool {
            self.provider
        }

        fn instance_id(&self) -> uuid::Uuid {
            self.inst_id
        }

        fn network_name(&self) -> String {
            self.network_name.clone()
        }

        async fn collect_reserved_public_ipv6_addrs(&self, prefix: Ipv6Cidr) -> HashSet<Ipv6Addr> {
            if let Some(gate) = &self.reservation_gate {
                gate.notified().await;
            }
            self.reserved
                .lock()
                .iter()
                .copied()
                .filter(|addr| prefix.contains(addr))
                .collect()
        }

        fn public_ipv6_lease_changed(&self, _old: Option<Ipv6Inet>, new: Option<Ipv6Inet>) {
            *self.lease.lock() = new;
        }

        fn public_ipv6_routes_changed(&self, _added: Vec<Ipv6Inet>, _removed: Vec<Ipv6Inet>) {}
    }

    fn provider_peer(peer_id: PeerId, prefix: &str, reachable: bool) -> PublicIpv6PeerRouteInfo {
        PublicIpv6PeerRouteInfo {
            peer_id,
            inst_id: Some(uuid::Uuid::from_u128(u128::from(peer_id))),
            is_provider: true,
            prefix: Some(prefix.parse().unwrap()),
            lease: None,
            reachable,
        }
    }

    fn test_service(
        runtime: Arc<TestRuntime>,
        peer_rpc: std::sync::Weak<PeerRpcManager>,
        route_control: Arc<TestRouteControl>,
    ) -> Arc<PublicIpv6Service> {
        Arc::new(PublicIpv6Service::new(
            runtime,
            peer_rpc,
            route_control,
            Arc::new(TestSyncTrigger),
        ))
    }

    struct ChannelTransport {
        my_peer_id: PeerId,
        tx: tokio::sync::mpsc::UnboundedSender<crate::packet::ZCPacket>,
        rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<crate::packet::ZCPacket>>,
    }

    #[async_trait::async_trait]
    impl PeerRpcManagerTransport for ChannelTransport {
        fn my_peer_id(&self) -> PeerId {
            self.my_peer_id
        }

        async fn send(
            &self,
            msg: crate::packet::ZCPacket,
            _dst_peer_id: PeerId,
        ) -> anyhow::Result<()> {
            self.tx.send(msg).map_err(|e| anyhow::anyhow!("{e}"))
        }

        async fn recv(&self) -> anyhow::Result<crate::packet::ZCPacket> {
            self.rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| anyhow::anyhow!("closed"))
        }
    }

    fn rpc_manager_pair(
        client_id: PeerId,
        server_id: PeerId,
    ) -> (Arc<PeerRpcManager>, Arc<PeerRpcManager>) {
        let (c2s_tx, c2s_rx) = tokio::sync::mpsc::unbounded_channel();
        let (s2c_tx, s2c_rx) = tokio::sync::mpsc::unbounded_channel();
        let client = Arc::new(PeerRpcManager::new(ChannelTransport {
            my_peer_id: client_id,
            tx: c2s_tx,
            rx: tokio::sync::Mutex::new(s2c_rx),
        }));
        let server = Arc::new(PeerRpcManager::new(ChannelTransport {
            my_peer_id: server_id,
            tx: s2c_tx,
            rx: tokio::sync::Mutex::new(c2s_rx),
        }));
        (client, server)
    }

    #[derive(Default)]
    struct RecordingPublicIpv6Host {
        reserved: Mutex<HashSet<Ipv6Addr>>,
    }

    #[derive(Default)]
    struct RecordingPublicIpv6Events {
        leases: Mutex<Vec<(Option<Ipv6Inet>, Option<Ipv6Inet>)>>,
        route_deltas: Mutex<Vec<(Vec<Ipv6Inet>, Vec<Ipv6Inet>)>>,
    }

    #[async_trait::async_trait]
    impl PublicIpv6Host for RecordingPublicIpv6Host {
        async fn collect_reserved_public_ipv6_addrs(&self, prefix: Ipv6Cidr) -> HashSet<Ipv6Addr> {
            self.reserved
                .lock()
                .iter()
                .copied()
                .filter(|addr| prefix.contains(addr))
                .collect()
        }
    }

    impl CoreEventSink for RecordingPublicIpv6Events {
        fn emit(&self, event: CoreEvent) {
            match event {
                CoreEvent::PublicIpv6LeaseChanged { old, new } => {
                    self.leases.lock().push((old, new));
                }
                CoreEvent::PublicIpv6RoutesChanged { added, removed } => {
                    self.route_deltas.lock().push((added, removed));
                }
                _ => {}
            }
        }
    }

    #[tokio::test]
    async fn core_runtime_owns_public_ipv6_state_and_projects_only_host_effects() {
        let instance_id = uuid::Uuid::from_u128(42);
        let mut peer = crate::config::peers::PeerRuntimeSnapshot::default();
        peer.runtime.core.node.instance_id = Some(*instance_id.as_bytes());
        peer.runtime.network_identity.network_name = "owned-by-core".to_owned();
        let config = CoreRuntimeConfigStore::new(
            CoreRuntimeConfig {
                public_ipv6_auto: true,
                public_ipv6_provider: PublicIpv6ProviderConfig {
                    provider_enabled: true,
                    configured_prefix: None,
                    provider_supported: true,
                },
                ..Default::default()
            },
            Arc::new(peer),
        );
        let host = Arc::new(RecordingPublicIpv6Host::default());
        let events = Arc::new(RecordingPublicIpv6Events::default());
        let reserved = "2001:db8::10".parse().unwrap();
        host.reserved.lock().insert(reserved);
        let runtime = CorePublicIpv6Runtime::new(config.clone(), host.clone(), events.clone());
        let prefix = "2001:db8::/64".parse().unwrap();
        let lease = "2001:db8::20/64".parse().unwrap();
        let route = "2001:db8::30/128".parse().unwrap();

        assert!(runtime.ipv6_public_addr_auto());
        assert!(runtime.ipv6_public_addr_provider());
        assert_eq!(runtime.instance_id(), instance_id);
        assert_eq!(runtime.network_name(), "owned-by-core");
        assert_eq!(
            runtime.collect_reserved_public_ipv6_addrs(prefix).await,
            HashSet::from([reserved])
        );
        assert!(runtime.set_provider_prefix(Some(prefix)));
        assert!(!runtime.set_provider_prefix(Some(prefix)));
        assert_eq!(runtime.advertised_ipv6_public_addr_prefix(), Some(prefix));

        runtime.public_ipv6_lease_changed(None, Some(lease));
        assert!(runtime.public_ipv6_lease_contains(&lease.address()));
        runtime.public_ipv6_routes_changed(vec![route], Vec::new());
        assert_eq!(events.leases.lock().as_slice(), &[(None, Some(lease))]);
        assert_eq!(
            events.route_deltas.lock().as_slice(),
            &[(vec![route], Vec::new())]
        );

        config.update_services(|services| {
            services.public_ipv6_auto = false;
            services.public_ipv6_provider.provider_enabled = false;
        });
        assert!(!runtime.ipv6_public_addr_auto());
        assert!(!runtime.ipv6_public_addr_provider());
    }

    #[tokio::test]
    async fn public_ipv6_lease_allocator_keeps_stable_addresses_and_reuses_active_leases() {
        let prefix = "2001:db8::/124".parse::<Ipv6Cidr>().unwrap();
        let first = uuid::Uuid::from_u128(1);
        let second = uuid::Uuid::from_u128(2);

        let a = allocate_public_ipv6_addr(prefix, first, &HashSet::new()).unwrap();
        let b = allocate_public_ipv6_addr(prefix, second, &HashSet::from([a.address()])).unwrap();
        assert_ne!(a, b);
        assert_eq!(
            allocate_public_ipv6_addr(prefix, first, &HashSet::new()),
            Some(a)
        );

        let service = test_service(
            Arc::new(TestRuntime::new(false)),
            std::sync::Weak::new(),
            TestRouteControl::new(1, vec![provider_peer(1, "2001:db8::/124", true)]),
        );
        let server = service.rpc_server();
        let req = AcquireIpv6PublicAddrLeaseRequest {
            peer_id: 2,
            inst_id: Some(first.into()),
        };
        let first_reply = server
            .acquire_lease(BaseController::default(), req)
            .await
            .unwrap();
        assert!(!first_reply.reused);
        let second_reply = server
            .acquire_lease(BaseController::default(), req)
            .await
            .unwrap();
        assert!(second_reply.reused);
        assert_eq!(second_reply.leased_addr, first_reply.leased_addr);

        // 其他 peer_id 伪造同一 inst_id 不得接管或续期活跃租约。
        let hijack_acquire = server
            .acquire_lease(
                BaseController::default(),
                AcquireIpv6PublicAddrLeaseRequest {
                    peer_id: 3,
                    inst_id: req.inst_id,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            hijack_acquire.error_msg.as_deref(),
            Some("lease owner mismatch")
        );
        assert!(hijack_acquire.leased_addr.is_none());
        let hijack_renew = server
            .renew_lease(
                BaseController::default(),
                RenewIpv6PublicAddrLeaseRequest {
                    peer_id: 3,
                    inst_id: req.inst_id,
                    leased_addr: first_reply.leased_addr,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            hijack_renew.error_msg.as_deref(),
            Some("lease owner mismatch")
        );
        let (_, leases) = service.local_provider_state().unwrap();
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].peer_id, 2);
    }

    #[tokio::test]
    async fn public_ipv6_lease_reclaim_requires_previous_owner_unreachable_and_matching_inst_id() {
        let client_inst_id = uuid::Uuid::from_u128(0x3333);
        let other_inst_id = uuid::Uuid::from_u128(0x4444);
        let client_route =
            |peer_id: PeerId, inst_id: uuid::Uuid, reachable: bool| PublicIpv6PeerRouteInfo {
                peer_id,
                inst_id: Some(inst_id),
                is_provider: false,
                prefix: None,
                lease: None,
                reachable,
            };
        let route_control = TestRouteControl::new(
            1,
            vec![
                provider_peer(1, "2001:db8::/64", true),
                client_route(2, client_inst_id, true),
                client_route(3, client_inst_id, true),
                client_route(4, other_inst_id, true),
            ],
        );
        let service = test_service(
            Arc::new(TestRuntime::new(false)),
            std::sync::Weak::new(),
            route_control.clone(),
        );
        let server = service.rpc_server();

        let initial = server
            .acquire_lease(
                BaseController::default(),
                AcquireIpv6PublicAddrLeaseRequest {
                    peer_id: 2,
                    inst_id: Some(client_inst_id.into()),
                },
            )
            .await
            .unwrap();
        assert!(initial.error_msg.is_none());
        assert!(initial.leased_addr.is_some());

        // 原持有者仍在线可达时，即使新 peer 声明相同 inst_id 也不得抢占。
        let while_online = server
            .acquire_lease(
                BaseController::default(),
                AcquireIpv6PublicAddrLeaseRequest {
                    peer_id: 3,
                    inst_id: Some(client_inst_id.into()),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            while_online.error_msg.as_deref(),
            Some("lease owner mismatch")
        );

        // 原持有者离线不可达后，路由 inst_id 不匹配的节点仍不得接管。
        *route_control.peers.lock() = vec![
            provider_peer(1, "2001:db8::/64", true),
            client_route(2, client_inst_id, false),
            client_route(3, client_inst_id, true),
            client_route(4, other_inst_id, true),
        ];
        let mismatched_inst = server
            .acquire_lease(
                BaseController::default(),
                AcquireIpv6PublicAddrLeaseRequest {
                    peer_id: 4,
                    inst_id: Some(client_inst_id.into()),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            mismatched_inst.error_msg.as_deref(),
            Some("lease owner mismatch")
        );

        // renew_lease 始终要求与当前持有者 peer_id 一致。
        let renew_before_reclaim = server
            .renew_lease(
                BaseController::default(),
                RenewIpv6PublicAddrLeaseRequest {
                    peer_id: 3,
                    inst_id: Some(client_inst_id.into()),
                    leased_addr: initial.leased_addr,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            renew_before_reclaim.error_msg.as_deref(),
            Some("lease owner mismatch")
        );

        // 同 inst_id 实例重连（原 peer 不可达，新 peer 在路由中匹配同 inst_id）可复用原地址。
        let reclaimed = server
            .acquire_lease(
                BaseController::default(),
                AcquireIpv6PublicAddrLeaseRequest {
                    peer_id: 3,
                    inst_id: Some(client_inst_id.into()),
                },
            )
            .await
            .unwrap();
        assert!(reclaimed.error_msg.is_none());
        assert!(reclaimed.reused);
        assert_eq!(reclaimed.leased_addr, initial.leased_addr);
        let (_, leases) = service.local_provider_state().unwrap();
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].peer_id, 3);
    }

    #[tokio::test]
    async fn lease_released_during_host_lookup_stays_released() {
        let gate = Arc::new(tokio::sync::Notify::new());
        let mut runtime = TestRuntime::new(false);
        runtime.reservation_gate = Some(gate.clone());
        let service = test_service(
            Arc::new(runtime),
            std::sync::Weak::new(),
            TestRouteControl::new(1, vec![provider_peer(1, "2001:db8::/64", true)]),
        );
        let server = service.rpc_server();
        let request = |peer_id: PeerId| AcquireIpv6PublicAddrLeaseRequest {
            peer_id,
            inst_id: Some(uuid::Uuid::from_u128(u128::from(peer_id)).into()),
        };
        gate.notify_one();
        let first = request(2);
        assert!(
            server
                .acquire_lease(Default::default(), first)
                .await
                .unwrap()
                .leased_addr
                .is_some()
        );
        let pending = server.acquire_lease(Default::default(), request(3));
        tokio::pin!(pending);
        assert!(futures::poll!(&mut pending).is_pending());
        server
            .release_lease(
                Default::default(),
                ReleaseIpv6PublicAddrLeaseRequest {
                    peer_id: first.peer_id,
                    inst_id: first.inst_id,
                },
            )
            .await
            .unwrap();
        gate.notify_one();
        assert!(pending.await.unwrap().leased_addr.is_some());
        let (_, leases) = service.local_provider_state().unwrap();
        assert_eq!(
            leases.iter().map(|lease| lease.peer_id).collect::<Vec<_>>(),
            [3]
        );
    }

    #[test]
    fn public_ipv6_provider_selection_prefers_reachable_smallest_instance_id() {
        let selected = PublicIpv6Service::selected_provider_from_snapshot(&[
            provider_peer(2, "2001:db8:1::/120", true),
            provider_peer(1, "2001:db8:2::/120", true),
        ])
        .unwrap();
        assert_eq!(selected.peer_id, 1);

        let selected = PublicIpv6Service::selected_provider_from_snapshot(&[
            provider_peer(1, "2001:db8:1::/120", false),
            provider_peer(2, "2001:db8:2::/120", true),
        ])
        .unwrap();
        assert_eq!(selected.peer_id, 2);
    }

    #[test]
    fn public_ipv6_lease_allocator_stops_when_only_network_offset_is_left() {
        let prefix = "2001:db8::/126".parse::<Ipv6Cidr>().unwrap();
        let network = u128::from(prefix.first_address());
        let reserved = (1..=3).map(|o| Ipv6Addr::from(network + o)).collect();
        assert_eq!(
            allocate_public_ipv6_addr(prefix, uuid::Uuid::from_u128(42), &reserved),
            None
        );
    }

    #[tokio::test]
    async fn reconcile_runtime_tracks_auto_flag_and_self_lease() {
        let addr = "2001:db8::123/64".parse().unwrap();
        let disabled_runtime = Arc::new(TestRuntime::new(false));
        *disabled_runtime.lease.lock() = Some(addr);
        let disabled_service = test_service(
            disabled_runtime.clone(),
            std::sync::Weak::new(),
            TestRouteControl::new(1, Vec::new()),
        );
        disabled_service.runtime_cache.lock().my_addr = Some(addr);
        disabled_service.reconcile_runtime();
        assert_eq!(disabled_service.my_addr(), None);
        assert_eq!(*disabled_runtime.lease.lock(), None);

        let enabled_runtime = Arc::new(TestRuntime::new(true));
        let enabled_service = test_service(
            enabled_runtime.clone(),
            std::sync::Weak::new(),
            TestRouteControl::new(
                1,
                vec![PublicIpv6PeerRouteInfo {
                    peer_id: 1,
                    inst_id: Some(uuid::Uuid::from_u128(1)),
                    is_provider: false,
                    prefix: None,
                    lease: Some(addr),
                    reachable: true,
                }],
            ),
        );
        enabled_service.reconcile_runtime();
        assert_eq!(*enabled_runtime.lease.lock(), Some(addr));
    }

    #[test]
    fn provider_config_validation_and_resolution_rules() {
        let unsupported = PublicIpv6ProviderConfig {
            provider_enabled: true,
            configured_prefix: None,
            provider_supported: false,
        };
        assert_eq!(
            unsupported.validate(),
            Err(PublicIpv6ProviderConfigError::UnsupportedProvider)
        );
        let disabled = PublicIpv6ProviderConfig {
            provider_enabled: false,
            ..unsupported
        };
        assert!(disabled.validate().is_ok());
        assert!(!disabled.should_run_reconcile());

        for bad in ["::1/128", "fe80::/64", "fd00::/48", "ff00::/8", "::/0"] {
            let cfg = PublicIpv6ProviderConfig {
                provider_enabled: true,
                configured_prefix: Some(bad.parse().unwrap()),
                provider_supported: true,
            };
            assert!(matches!(
                cfg.validate(),
                Err(PublicIpv6ProviderConfigError::InvalidPrefix(_))
            ));
        }

        let prefix = "2001:db8::/48".parse().unwrap();
        let configured = PublicIpv6ProviderConfig {
            provider_enabled: true,
            configured_prefix: Some(prefix),
            provider_supported: true,
        };
        assert!(configured.validate().is_ok());
        assert!(configured.should_run_reconcile());
        assert_eq!(
            resolve_public_ipv6_provider(configured, Err("detection must be ignored".to_owned())),
            PublicIpv6ProviderResolution::Active(prefix)
        );

        let auto = PublicIpv6ProviderConfig {
            configured_prefix: None,
            ..configured
        };
        let detected = "2001:db8:1::/56".parse().unwrap();
        assert_eq!(
            resolve_public_ipv6_provider(auto, Ok(Some(detected))),
            PublicIpv6ProviderResolution::Active(detected)
        );
        assert!(matches!(
            resolve_public_ipv6_provider(auto, Ok(None)),
            PublicIpv6ProviderResolution::Pending(m) if m.contains("ipv6-public-addr-prefix")
        ));
        assert_eq!(
            resolve_public_ipv6_provider(auto, Err("host detection failed".to_owned())),
            PublicIpv6ProviderResolution::Pending("host detection failed".to_owned())
        );
        assert!(matches!(
            resolve_public_ipv6_provider(
                PublicIpv6ProviderConfig {
                    configured_prefix: Some("fd00::/48".parse().unwrap()),
                    ..configured
                },
                Ok(None),
            ),
            PublicIpv6ProviderResolution::Pending(m) if m.contains("configured prefix")
        ));
        assert!(matches!(
            resolve_public_ipv6_provider(auto, Ok(Some("fe80::/64".parse().unwrap()))),
            PublicIpv6ProviderResolution::Pending(m) if m.contains("detected prefix")
        ));
    }

    type ReplyGate = Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>;

    #[derive(Clone)]
    struct ScriptedReplyServer {
        reply: Arc<Mutex<Ipv6PublicAddrLeaseReply>>,
        served: Arc<AtomicUsize>,
        gate: Arc<Mutex<ReplyGate>>,
    }

    #[async_trait::async_trait]
    impl PublicIpv6AddrRpc for ScriptedReplyServer {
        type Controller = BaseController;

        async fn acquire_lease(
            &self,
            _: BaseController,
            _: AcquireIpv6PublicAddrLeaseRequest,
        ) -> crate::proto::rpc_types::error::Result<Ipv6PublicAddrLeaseReply> {
            self.served.fetch_add(1, Ordering::AcqRel);
            let pending_gate = self.gate.lock().take();
            if let Some((entered, gate)) = pending_gate {
                entered.notify_one();
                gate.notified().await;
            }
            Ok(self.reply.lock().clone())
        }

        async fn renew_lease(
            &self,
            _: BaseController,
            _: RenewIpv6PublicAddrLeaseRequest,
        ) -> crate::proto::rpc_types::error::Result<Ipv6PublicAddrLeaseReply> {
            unreachable!()
        }

        async fn release_lease(
            &self,
            _: BaseController,
            _: ReleaseIpv6PublicAddrLeaseRequest,
        ) -> crate::proto::rpc_types::error::Result<crate::proto::common::Void> {
            Ok(Default::default())
        }

        async fn get_lease(
            &self,
            _: BaseController,
            _: GetIpv6PublicAddrLeaseRequest,
        ) -> crate::proto::rpc_types::error::Result<Ipv6PublicAddrLeaseReply> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn public_ipv6_client_handles_malformed_withdrawn_and_stale_in_flight_replies() {
        let provider_svc = test_service(
            Arc::new(TestRuntime::new(false)),
            std::sync::Weak::new(),
            TestRouteControl::new(1, vec![provider_peer(1, "2001:db8::/64", true)]),
        );
        let invalid_inet = ProtoIpv6Inet {
            address: Some("2001:db8::1".parse::<Ipv6Addr>().unwrap().into()),
            network_length: 129,
        };
        let err = provider_svc
            .rpc_server()
            .renew_lease(
                BaseController::default(),
                RenewIpv6PublicAddrLeaseRequest {
                    peer_id: 2,
                    inst_id: Some(uuid::Uuid::from_u128(2).into()),
                    leased_addr: Some(invalid_inet),
                },
            )
            .await
            .expect_err("malformed ipv6 prefix length in renew_lease must return error");
        assert!(matches!(
            err,
            crate::proto::rpc_types::error::Error::MalformatRpcPacket(_)
        ));

        let (client_rpc, server_rpc) = rpc_manager_pair(2, 1);
        let served = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Mutex::new(None));
        let reply = Arc::new(Mutex::new(Ipv6PublicAddrLeaseReply {
            provider_peer_id: 1,
            provider_inst_id: Some(uuid::Uuid::from_u128(1).into()),
            leased_addr: Some(ProtoIpv6Inet {
                address: Some("2001:db8::2".parse::<Ipv6Addr>().unwrap().into()),
                network_length: 129,
            }),
            ..Default::default()
        }));
        server_rpc.rpc_server().registry().register(
            PublicIpv6AddrRpcServer::new(ScriptedReplyServer {
                reply: reply.clone(),
                served: served.clone(),
                gate: gate.clone(),
            }),
            "default",
        );
        client_rpc.run();
        server_rpc.run();

        let route_control = TestRouteControl::new(2, vec![provider_peer(1, "2001:db8::/64", true)]);
        let client_service = test_service(
            Arc::new(TestRuntime::new(true)),
            Arc::downgrade(&client_rpc),
            route_control.clone(),
        );
        assert!(!client_service.sync_client_state().await);
        assert_eq!(served.load(Ordering::Acquire), 1);
        assert_eq!(client_service.my_addr(), None);

        // 先获取旧提供方租约，随后切换提供方并收到缺失 leased_addr 响应时应发布租约撤回并更新缓存。
        let old_addr: Ipv6Inet = "2001:db8::2/128".parse().unwrap();
        reply.lock().leased_addr = Some(old_addr.into());
        assert!(client_service.sync_client_state().await);
        assert_eq!(client_service.my_addr(), Some(old_addr));

        *route_control.peers.lock() = vec![provider_peer(1, "2001:db8:2::/64", true)];
        reply.lock().leased_addr = None;
        assert!(client_service.sync_client_state().await);
        assert_eq!(client_service.my_addr(), None);
        assert_eq!(route_control.published.lock().last(), Some(&None));

        // RPC 进行中时提供方下线：handle_route_change 推进 epoch，旧响应到达后必须被丢弃。
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *gate.lock() = Some((entered.clone(), release.clone()));
        reply.lock().leased_addr = Some("2001:db8::9/128".parse::<Ipv6Inet>().unwrap().into());
        let sync_task = tokio::spawn({
            let svc = client_service.clone();
            async move { svc.sync_client_state().await }
        });
        entered.notified().await;
        route_control.peers.lock().clear();
        client_service.handle_route_change();
        release.notify_one();

        assert!(!sync_task.await.unwrap());
        assert_eq!(client_service.my_addr(), None);
        assert_eq!(client_service.provider_peer_id_for_client(), None);

        client_rpc.stop().await;
        server_rpc.stop().await;
    }

    #[tokio::test]
    async fn public_ipv6_rpc_rejects_mismatched_authenticated_sender_over_rpc_server() {
        use prost::Message as _;

        let service = test_service(
            Arc::new(TestRuntime::new(false)),
            std::sync::Weak::new(),
            TestRouteControl::new(1, vec![provider_peer(1, "2001:db8::/64", true)]),
        );
        let rpc_server = crate::rpc::server::Server::new();
        let svc = PublicIpv6AddrRpcServer::new(service.rpc_server());
        let desc = crate::proto::rpc_types::handler::Handler::service_descriptor(&svc);
        let rpc_desc = crate::proto::common::RpcDescriptor {
            domain_name: "default".to_owned(),
            proto_name: crate::proto::rpc_types::descriptor::ServiceDescriptor::proto_name(&desc)
                .to_owned(),
            service_name: crate::proto::rpc_types::descriptor::ServiceDescriptor::name(&desc)
                .to_owned(),
            method_index: 1,
        };
        rpc_server.registry().register(svc, "default");
        rpc_server.run();

        let content = crate::proto::common::RpcRequest {
            request: AcquireIpv6PublicAddrLeaseRequest {
                peer_id: 2,
                inst_id: Some(uuid::Uuid::from_u128(2).into()),
            }
            .encode_to_vec(),
            timeout_ms: 1000,
            ..Default::default()
        }
        .encode_to_vec();
        let pkt =
            crate::rpc::packet::try_build_rpc_packet(crate::rpc::packet::BuildRpcPacketArgs {
                from_peer: 77,
                to_peer: 1,
                rpc_desc,
                transaction_id: 1,
                is_req: true,
                content: &content,
                trace_id: 0,
                compression_info: crate::proto::common::RpcCompressionInfo {
                    algo: crate::proto::common::CompressionAlgoPb::None as i32,
                    accepted_algo: crate::proto::common::CompressionAlgoPb::None as i32,
                },
            })
            .unwrap()
            .pop()
            .unwrap();
        let mut stream = rpc_server.get_transport_stream();
        let (_, rpc_resp) =
            crate::rpc::server::dispatch_rpc_packet_for_test(&rpc_server, &mut stream, pkt).await;
        assert!(matches!(
            rpc_resp.error.and_then(|e| e.error_kind),
            Some(crate::proto::error::error::ErrorKind::MalformatRpcPacket(_))
        ));
        assert!(service.local_provider_state().unwrap().1.is_empty());
        rpc_server.stop().await;
    }
}
