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
    use std::net::Ipv6Addr;
    use std::{
        collections::{HashMap, HashSet},
        sync::Arc,
    };

    use cidr::{Ipv6Cidr, Ipv6Inet};

    use crate::{
        config::PeerId,
        config::runtime::{CoreRuntimeConfig, CoreRuntimeConfigStore},
        events::{CoreEvent, CoreEventSink},
        peers::{context::PeerPublicIpv6State, peer_rpc::PeerRpcManager},
    };

    use super::{
        CorePublicIpv6Runtime, PublicIpv6Host, PublicIpv6PeerRouteInfo, PublicIpv6ProviderConfig,
        PublicIpv6ProviderConfigError, PublicIpv6ProviderResolution, PublicIpv6RouteControl,
        PublicIpv6Runtime, PublicIpv6Service, PublicIpv6SyncTrigger, resolve_public_ipv6_provider,
        service::allocate_public_ipv6_leases,
    };

    struct TestRouteControl {
        my_peer_id: PeerId,
        peers: Mutex<Vec<PublicIpv6PeerRouteInfo>>,
    }

    impl PublicIpv6RouteControl for TestRouteControl {
        fn my_peer_id(&self) -> PeerId {
            self.my_peer_id
        }

        fn peer_route_snapshot(&self) -> Vec<PublicIpv6PeerRouteInfo> {
            self.peers.lock().clone()
        }

        fn publish_self_public_ipv6_lease(&self, _lease: Option<Ipv6Inet>) -> bool {
            false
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

    #[test]
    fn public_ipv6_lease_allocator_keeps_stable_addresses() {
        let prefix = "2001:db8::/124".parse::<Ipv6Cidr>().unwrap();
        let first = uuid::Uuid::from_u128(1);
        let second = uuid::Uuid::from_u128(2);

        let leases =
            allocate_public_ipv6_leases(prefix, &[first, second], &HashSet::new(), &HashMap::new());
        assert_eq!(leases.len(), 2);
        assert_ne!(leases[0].addr, leases[1].addr);

        let initial_map = HashMap::from([(first, leases[0].addr)]);
        let next = allocate_public_ipv6_leases(prefix, &[first], &HashSet::new(), &initial_map);
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].addr, leases[0].addr);
        assert!(next[0].reused);
    }

    #[tokio::test]
    async fn lease_released_during_host_lookup_stays_released() {
        use crate::proto::peer_rpc::{
            AcquireIpv6PublicAddrLeaseRequest, PublicIpv6AddrRpc, ReleaseIpv6PublicAddrLeaseRequest,
        };
        let gate = Arc::new(tokio::sync::Notify::new());
        let mut runtime = TestRuntime::new(false);
        runtime.reservation_gate = Some(gate.clone());
        let service = Arc::new(PublicIpv6Service::new(
            Arc::new(runtime),
            std::sync::Weak::new(),
            Arc::new(TestRouteControl {
                my_peer_id: 1,
                peers: Mutex::new(vec![PublicIpv6PeerRouteInfo {
                    peer_id: 1,
                    inst_id: Some(uuid::Uuid::from_u128(1)),
                    is_provider: true,
                    prefix: Some("2001:db8::/64".parse().unwrap()),
                    lease: None,
                    reachable: true,
                }]),
            }),
            Arc::new(TestSyncTrigger),
        ));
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
    fn public_ipv6_provider_prefers_smallest_instance_id() {
        let info_a = PublicIpv6PeerRouteInfo {
            peer_id: 2,
            inst_id: Some(uuid::Uuid::from_u128(2)),
            is_provider: true,
            prefix: Some("2001:db8:1::/120".parse().unwrap()),
            lease: None,
            reachable: true,
        };
        let info_b = PublicIpv6PeerRouteInfo {
            peer_id: 1,
            inst_id: Some(uuid::Uuid::from_u128(1)),
            is_provider: true,
            prefix: Some("2001:db8:2::/120".parse().unwrap()),
            lease: None,
            reachable: true,
        };

        let selected =
            PublicIpv6Service::selected_provider_from_snapshot(&[info_a, info_b]).unwrap();
        assert_eq!(selected.peer_id, 1);
    }

    #[test]
    fn public_ipv6_provider_prefers_reachable_provider() {
        let unreachable_lower_id = PublicIpv6PeerRouteInfo {
            peer_id: 1,
            inst_id: Some(uuid::Uuid::from_u128(1)),
            is_provider: true,
            prefix: Some("2001:db8:1::/120".parse().unwrap()),
            lease: None,
            reachable: false,
        };
        let reachable_higher_id = PublicIpv6PeerRouteInfo {
            peer_id: 2,
            inst_id: Some(uuid::Uuid::from_u128(2)),
            is_provider: true,
            prefix: Some("2001:db8:2::/120".parse().unwrap()),
            lease: None,
            reachable: true,
        };

        let selected = PublicIpv6Service::selected_provider_from_snapshot(&[
            unreachable_lower_id,
            reachable_higher_id,
        ])
        .unwrap();
        assert_eq!(selected.peer_id, 2);
    }

    #[test]
    fn public_ipv6_lease_allocator_stops_when_only_network_offset_is_left() {
        let prefix = "2001:db8::/126".parse::<Ipv6Cidr>().unwrap();
        let network = prefix.first_address();
        let reserved = HashSet::from([
            Ipv6Addr::from(u128::from(network) + 1),
            Ipv6Addr::from(u128::from(network) + 2),
            Ipv6Addr::from(u128::from(network) + 3),
        ]);

        let leases = allocate_public_ipv6_leases(
            prefix,
            &[uuid::Uuid::from_u128(42)],
            &reserved,
            &HashMap::new(),
        );

        assert!(leases.is_empty());
    }

    #[tokio::test]
    async fn reconcile_runtime_clears_public_ipv6_lease_when_auto_is_disabled() {
        let stale_addr = "2001:db8::123/64".parse().unwrap();
        let runtime = Arc::new(TestRuntime::new(false));
        *runtime.lease.lock() = Some(stale_addr);

        let service = Arc::new(PublicIpv6Service::new(
            runtime.clone(),
            std::sync::Weak::<PeerRpcManager>::new(),
            Arc::new(TestRouteControl {
                my_peer_id: 1,
                peers: Mutex::new(Vec::new()),
            }),
            Arc::new(TestSyncTrigger),
        ));
        *service.my_addr_cache.lock() = Some(stale_addr);

        service.reconcile_runtime_from_snapshot(&[]);

        assert_eq!(*service.my_addr_cache.lock(), None);
        assert_eq!(*runtime.lease.lock(), None);
    }

    #[tokio::test]
    async fn reconcile_runtime_updates_public_lease_when_auto_enabled() {
        let public_addr = "2001:db8::123/64".parse().unwrap();
        let runtime = Arc::new(TestRuntime::new(true));

        let service = Arc::new(PublicIpv6Service::new(
            runtime.clone(),
            std::sync::Weak::<PeerRpcManager>::new(),
            Arc::new(TestRouteControl {
                my_peer_id: 1,
                peers: Mutex::new(vec![PublicIpv6PeerRouteInfo {
                    peer_id: 1,
                    inst_id: Some(uuid::Uuid::from_u128(1)),
                    is_provider: false,
                    prefix: None,
                    lease: Some(public_addr),
                    reachable: true,
                }]),
            }),
            Arc::new(TestSyncTrigger),
        ));

        service.reconcile_runtime();

        assert_eq!(*runtime.lease.lock(), Some(public_addr));
    }

    #[test]
    fn provider_config_uses_explicit_host_capability() {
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
    }

    #[test]
    fn provider_config_rejects_non_global_prefixes() {
        for prefix in ["::1/128", "fe80::/64", "fd00::/48", "ff00::/8", "::/0"] {
            let config = PublicIpv6ProviderConfig {
                provider_enabled: true,
                configured_prefix: Some(prefix.parse().unwrap()),
                provider_supported: true,
            };
            assert!(matches!(
                config.validate(),
                Err(PublicIpv6ProviderConfigError::InvalidPrefix(_))
            ));
        }
    }

    #[test]
    fn provider_config_accepts_global_prefix() {
        let config = PublicIpv6ProviderConfig {
            provider_enabled: true,
            configured_prefix: Some("2001:db8::/48".parse().unwrap()),
            provider_supported: true,
        };
        assert!(config.validate().is_ok());
        assert!(config.should_run_reconcile());
    }

    #[test]
    fn provider_resolution_prefers_configured_prefix_without_detection() {
        let prefix = "2001:db8::/48".parse().unwrap();
        let config = PublicIpv6ProviderConfig {
            provider_enabled: true,
            configured_prefix: Some(prefix),
            provider_supported: true,
        };
        assert_eq!(
            resolve_public_ipv6_provider(config, Err("detection must be ignored".to_owned())),
            PublicIpv6ProviderResolution::Active(prefix)
        );
    }

    #[test]
    fn provider_resolution_normalizes_auto_detection_results() {
        let config = PublicIpv6ProviderConfig {
            provider_enabled: true,
            configured_prefix: None,
            provider_supported: true,
        };
        let prefix = "2001:db8:1::/56".parse().unwrap();
        assert_eq!(
            resolve_public_ipv6_provider(config, Ok(Some(prefix))),
            PublicIpv6ProviderResolution::Active(prefix)
        );
        assert!(matches!(
            resolve_public_ipv6_provider(config, Ok(None)),
            PublicIpv6ProviderResolution::Pending(message)
                if message.contains("ipv6-public-addr-prefix")
        ));
        assert_eq!(
            resolve_public_ipv6_provider(config, Err("host detection failed".to_owned())),
            PublicIpv6ProviderResolution::Pending("host detection failed".to_owned())
        );
    }

    #[test]
    fn provider_resolution_rejects_invalid_configured_and_detected_prefixes() {
        let configured = PublicIpv6ProviderConfig {
            provider_enabled: true,
            configured_prefix: Some("fd00::/48".parse().unwrap()),
            provider_supported: true,
        };
        assert!(matches!(
            resolve_public_ipv6_provider(configured, Ok(None)),
            PublicIpv6ProviderResolution::Pending(message)
                if message.contains("configured prefix")
        ));

        let detected = PublicIpv6ProviderConfig {
            configured_prefix: None,
            ..configured
        };
        assert!(matches!(
            resolve_public_ipv6_provider(
                detected,
                Ok(Some("fe80::/64".parse().unwrap()))
            ),
            PublicIpv6ProviderResolution::Pending(message)
                if message.contains("detected prefix")
        ));
    }

    #[tokio::test]
    async fn public_ipv6_rpc_rejects_malformed_ipv6_prefix_in_request_and_reply() {
        use crate::{
            peers::peer_rpc::{PeerRpcManager, PeerRpcManagerTransport},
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

        // 1. 服务端 renew_lease 收到越界前缀长度时返回 MalformatRpcPacket 而不 panic。
        let service = Arc::new(PublicIpv6Service::new(
            Arc::new(TestRuntime::new(false)),
            std::sync::Weak::new(),
            Arc::new(TestRouteControl {
                my_peer_id: 1,
                peers: Mutex::new(vec![PublicIpv6PeerRouteInfo {
                    peer_id: 1,
                    inst_id: Some(uuid::Uuid::from_u128(1)),
                    is_provider: true,
                    prefix: Some("2001:db8::/64".parse().unwrap()),
                    lease: None,
                    reachable: true,
                }]),
            }),
            Arc::new(TestSyncTrigger),
        ));
        let server = service.rpc_server();
        let invalid_inet = ProtoIpv6Inet {
            address: Some("2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().into()),
            network_length: 129,
        };
        let err = server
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
        assert!(
            matches!(
                err,
                crate::proto::rpc_types::error::Error::MalformatRpcPacket(_)
            ),
            "unexpected error: {err:?}"
        );

        // 2. 客户端 sync_client_state 收到携带越界前缀长度的租约响应时安全丢弃而不 panic。
        #[derive(Clone)]
        struct MalformedReplyServer;

        #[async_trait::async_trait]
        impl PublicIpv6AddrRpc for MalformedReplyServer {
            type Controller = BaseController;

            async fn acquire_lease(
                &self,
                _: BaseController,
                _: AcquireIpv6PublicAddrLeaseRequest,
            ) -> crate::proto::rpc_types::error::Result<Ipv6PublicAddrLeaseReply> {
                Ok(Ipv6PublicAddrLeaseReply {
                    provider_peer_id: 1,
                    provider_inst_id: Some(uuid::Uuid::from_u128(1).into()),
                    provider_prefix: None,
                    leased_addr: Some(ProtoIpv6Inet {
                        address: Some("2001:db8::2".parse::<std::net::Ipv6Addr>().unwrap().into()),
                        network_length: 129,
                    }),
                    valid_until: None,
                    reused: false,
                    error_msg: None,
                })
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

        let (c_to_s_tx, c_to_s_rx) = tokio::sync::mpsc::unbounded_channel();
        let (s_to_c_tx, s_to_c_rx) = tokio::sync::mpsc::unbounded_channel();
        let client_rpc = Arc::new(PeerRpcManager::new(ChannelTransport {
            my_peer_id: 2,
            tx: c_to_s_tx,
            rx: tokio::sync::Mutex::new(s_to_c_rx),
        }));
        let server_rpc = Arc::new(PeerRpcManager::new(ChannelTransport {
            my_peer_id: 1,
            tx: s_to_c_tx,
            rx: tokio::sync::Mutex::new(c_to_s_rx),
        }));
        server_rpc
            .rpc_server()
            .registry()
            .register(PublicIpv6AddrRpcServer::new(MalformedReplyServer), "test");
        client_rpc.run();
        server_rpc.run();

        let client_service = Arc::new(PublicIpv6Service::new(
            Arc::new(TestRuntime::new(true)),
            Arc::downgrade(&client_rpc),
            Arc::new(TestRouteControl {
                my_peer_id: 2,
                peers: Mutex::new(vec![PublicIpv6PeerRouteInfo {
                    peer_id: 1,
                    inst_id: Some(uuid::Uuid::from_u128(1)),
                    is_provider: true,
                    prefix: Some("2001:db8::/64".parse().unwrap()),
                    lease: None,
                    reachable: true,
                }]),
            }),
            Arc::new(TestSyncTrigger),
        ));
        assert!(!client_service.sync_client_state().await);
        assert_eq!(client_service.my_addr(), None);

        client_rpc.stop().await;
        server_rpc.stop().await;
    }
}
