//! 单个实例持有的原子运行配置。

use std::{collections::BTreeSet, sync::Arc};

use arc_swap::ArcSwap;
use cidr::{Ipv4Cidr, Ipv6Cidr};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use super::{
    gateway::{GatewayRuntimeConfig, ProxyRuntimeConfig},
    peers::{AclRuleConfig, PeerRuntimeSnapshot, PublicIpv6ProviderConfig},
};

/// 实例服务共享的运行配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreRuntimeConfig {
    /// 访问控制规则及白名单。
    pub acl: AclRuleConfig,
    /// 启用 IPv4 自动地址分配。
    pub dhcp_ipv4: bool,
    /// IPv4 自动分配的候选子网。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp_ipv4_cidr: Option<Ipv4Cidr>,
    /// 启用 IPv6 自动地址分配。
    #[serde(default)]
    pub dhcp_ipv6: bool,
    /// IPv6 自动分配的候选子网。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp_ipv6_cidr: Option<Ipv6Cidr>,
    /// 网关监听与转发规则。
    pub gateway: GatewayRuntimeConfig,
    /// 显式配置的 IPv4 路由集合。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_routes: Option<BTreeSet<Ipv4Cidr>>,
    /// 代理的转发和协议栈策略。
    pub proxy: ProxyRuntimeConfig,
    /// 自动获取公网 IPv6 地址。
    #[serde(default)]
    pub public_ipv6_auto: bool,
    /// 公网 IPv6 前缀提供方设置。
    pub public_ipv6_provider: PublicIpv6ProviderConfig,
}

impl Default for CoreRuntimeConfig {
    fn default() -> Self {
        Self {
            acl: AclRuleConfig::default(),
            dhcp_ipv4: false,
            dhcp_ipv4_cidr: None,
            dhcp_ipv6: false,
            dhcp_ipv6_cidr: None,
            gateway: GatewayRuntimeConfig::default(),
            manual_routes: None,
            proxy: ProxyRuntimeConfig::default(),
            public_ipv6_auto: false,
            public_ipv6_provider: PublicIpv6ProviderConfig {
                provider_enabled: false,
                configured_prefix: None,
                provider_supported: false,
            },
        }
    }
}

/// 同一版本的服务配置和节点配置快照。
#[derive(Debug, Clone)]
pub struct CoreInstanceRuntimeConfig {
    /// 实例服务的运行参数。
    pub services: CoreRuntimeConfig,
    /// 节点使用的共享配置快照。
    pub peer: Arc<PeerRuntimeSnapshot>,
}

struct CoreRuntimeConfigStoreInner {
    snapshot: ArcSwap<CoreInstanceRuntimeConfig>,
    update: Mutex<()>,
    peer_changes: tokio::sync::watch::Sender<u64>,
    service_changes: tokio::sync::watch::Sender<u64>,
}

/// 实例与节点上下文共享的配置存储。读取者总能取得同一次提交的完整版本。
#[derive(Clone)]
pub struct CoreRuntimeConfigStore {
    inner: Arc<CoreRuntimeConfigStoreInner>,
}

impl CoreRuntimeConfigStore {
    /// 组合服务配置和节点快照。
    pub fn new(services: CoreRuntimeConfig, peer: Arc<PeerRuntimeSnapshot>) -> Self {
        let (peer_changes, _) = tokio::sync::watch::channel(0);
        let (service_changes, _) = tokio::sync::watch::channel(0);
        Self {
            inner: Arc::new(CoreRuntimeConfigStoreInner {
                snapshot: ArcSwap::from_pointee(CoreInstanceRuntimeConfig { services, peer }),
                update: Mutex::new(()),
                peer_changes,
                service_changes,
            }),
        }
    }

    /// 读取当前一致的实例配置快照。
    pub fn snapshot(&self) -> Arc<CoreInstanceRuntimeConfig> {
        self.inner.snapshot.load_full()
    }

    pub(crate) fn with_snapshot<T>(&self, read: impl FnOnce(&CoreInstanceRuntimeConfig) -> T) -> T {
        let snapshot = self.inner.snapshot.load();
        read(&snapshot)
    }

    /// 原子替换实例的运行配置。
    pub fn replace(&self, config: CoreInstanceRuntimeConfig) {
        let _update = self.inner.update.lock();
        self.inner.snapshot.store(Arc::new(config));
        self.inner.peer_changes.send_modify(|version| *version += 1);
        self.inner
            .service_changes
            .send_modify(|version| *version += 1);
    }

    pub(crate) fn replace_with_current(
        &self,
        mut config: CoreInstanceRuntimeConfig,
        merge: impl FnOnce(&CoreInstanceRuntimeConfig, &mut CoreInstanceRuntimeConfig),
    ) -> Arc<CoreInstanceRuntimeConfig> {
        let _update = self.inner.update.lock();
        let current = self.inner.snapshot.load_full();
        merge(&current, &mut config);
        let config = Arc::new(config);
        self.inner.snapshot.store(config.clone());
        self.inner.peer_changes.send_modify(|version| *version += 1);
        self.inner
            .service_changes
            .send_modify(|version| *version += 1);
        config
    }

    /// 在保留节点配置的同时修改服务配置。
    pub fn update_services(&self, update: impl FnOnce(&mut CoreRuntimeConfig)) {
        let _update = self.inner.update.lock();
        let mut config = self.inner.snapshot.load_full().as_ref().clone();
        update(&mut config.services);
        self.inner.snapshot.store(Arc::new(config));
        self.inner
            .service_changes
            .send_modify(|version| *version += 1);
    }

    /// 发布新的节点快照。
    pub fn update_peer(&self, peer: Arc<PeerRuntimeSnapshot>) {
        let _update = self.inner.update.lock();
        let mut config = self.inner.snapshot.load_full().as_ref().clone();
        config.peer = peer;
        self.inner.snapshot.store(Arc::new(config));
        self.inner.peer_changes.send_modify(|version| *version += 1);
    }

    #[cfg(any(feature = "dhcp-ipv4", feature = "dhcp-ipv6", test))]
    pub(crate) fn update_peer_with(&self, update: impl FnOnce(&mut PeerRuntimeSnapshot)) {
        let _update = self.inner.update.lock();
        let mut config = self.inner.snapshot.load_full().as_ref().clone();
        update(Arc::make_mut(&mut config.peer));
        self.inner.snapshot.store(Arc::new(config));
        self.inner.peer_changes.send_modify(|version| *version += 1);
    }

    /// 订阅节点配置版本的变化。
    pub fn subscribe_peer_runtime_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.inner.peer_changes.subscribe()
    }

    pub(crate) fn peer_runtime_generation(&self) -> u64 {
        *self.inner.peer_changes.borrow()
    }

    /// 订阅服务配置版本的变化。
    pub fn subscribe_service_runtime_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.inner.service_changes.subscribe()
    }
    #[cfg(test)]
    pub(crate) fn peer_change_subscriber_count(&self) -> usize {
        self.inner.peer_changes.receiver_count()
    }

    #[cfg(test)]
    pub(crate) fn service_change_subscriber_count(&self) -> usize {
        self.inner.service_changes.receiver_count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_service_and_peer_as_one_version() {
        let mut before_peer = PeerRuntimeSnapshot::default();
        before_peer.runtime.core.node.hostname = Some("before".to_owned());
        let store =
            CoreRuntimeConfigStore::new(CoreRuntimeConfig::default(), Arc::new(before_peer));
        let before = store.snapshot();

        let after_services = CoreRuntimeConfig {
            dhcp_ipv4: true,
            ..Default::default()
        };
        let mut after_peer = PeerRuntimeSnapshot::default();
        after_peer.runtime.core.node.hostname = Some("after".to_owned());
        store.replace(CoreInstanceRuntimeConfig {
            services: after_services,
            peer: Arc::new(after_peer),
        });

        assert!(!before.services.dhcp_ipv4);
        assert_eq!(
            before.peer.runtime.core.node.hostname.as_deref(),
            Some("before")
        );
        let after = store.snapshot();
        assert!(after.services.dhcp_ipv4);
        assert_eq!(
            after.peer.runtime.core.node.hostname.as_deref(),
            Some("after")
        );
    }

    #[tokio::test]
    async fn notifies_peer_snapshot_changes() {
        let store = CoreRuntimeConfigStore::new(
            CoreRuntimeConfig::default(),
            Arc::new(PeerRuntimeSnapshot::default()),
        );
        let mut changes = store.subscribe_peer_runtime_changes();
        let mut peer = PeerRuntimeSnapshot::default();
        peer.runtime.core.node.hostname = Some("updated".to_owned());

        store.update_peer(Arc::new(peer));

        assert!(changes.changed().await.is_ok());
    }

    #[tokio::test]
    async fn notifies_service_snapshot_changes() {
        let store = CoreRuntimeConfigStore::new(
            CoreRuntimeConfig::default(),
            Arc::new(PeerRuntimeSnapshot::default()),
        );
        let mut changes = store.subscribe_service_runtime_changes();

        store.update_services(|services| services.dhcp_ipv4 = true);

        assert!(changes.changed().await.is_ok());
        assert!(store.snapshot().services.dhcp_ipv4);
    }

    #[tokio::test]
    async fn peer_update_does_not_notify_service_watchers() {
        let store = CoreRuntimeConfigStore::new(
            CoreRuntimeConfig::default(),
            Arc::new(PeerRuntimeSnapshot::default()),
        );
        let changes = store.subscribe_service_runtime_changes();
        let mut peer = PeerRuntimeSnapshot::default();
        peer.runtime.core.node.hostname = Some("updated".to_owned());

        store.update_peer(Arc::new(peer));

        assert!(!changes.has_changed().unwrap());
    }

    #[test]
    fn peer_in_place_update_preserves_the_rest_of_the_atomic_snapshot() {
        let services = CoreRuntimeConfig {
            dhcp_ipv4: true,
            ..Default::default()
        };
        let mut peer = PeerRuntimeSnapshot::default();
        peer.runtime.core.node.hostname = Some("preserved".to_owned());
        let store = CoreRuntimeConfigStore::new(services, Arc::new(peer));

        store.update_peer_with(|peer| {
            peer.runtime.core.routes.ipv4 = Some("10.20.30.7/24".parse().unwrap());
        });

        let snapshot = store.snapshot();
        assert!(snapshot.services.dhcp_ipv4);
        assert_eq!(
            snapshot.peer.runtime.core.node.hostname.as_deref(),
            Some("preserved")
        );
        assert_eq!(
            snapshot.peer.runtime.core.routes.ipv4,
            Some("10.20.30.7/24".parse().unwrap())
        );
    }

    #[test]
    fn missing_manual_routes_preserves_portable_config_compatibility() {
        let encoded = serde_json::to_value(CoreRuntimeConfig::default()).unwrap();
        assert!(encoded.get("manual_routes").is_none());

        let decoded: CoreRuntimeConfig = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.manual_routes, None);
    }
}
