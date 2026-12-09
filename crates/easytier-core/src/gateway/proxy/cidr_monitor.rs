#[cfg(feature = "proxy-cidr-monitor")]
use crate::events::CoreEvent;
use crate::{events::CoreEventSink, peers::route::ArcRoute};
use std::collections::BTreeSet;
use std::sync::Arc;
#[cfg(feature = "proxy-cidr-monitor")]
use std::time::Duration;

use cidr::Ipv4Cidr;
#[cfg(feature = "proxy-cidr-monitor")]
use tokio::sync::Mutex;
#[cfg(feature = "proxy-cidr-monitor")]
use tokio_util::task::AbortOnDropHandle;

use crate::{
    config::runtime::{CoreInstanceRuntimeConfig, CoreRuntimeConfigStore},
    peers::route::Route,
};

#[cfg(feature = "proxy-cidr-monitor")]
pub(crate) struct ProxyCidrMonitorRuntime {
    enabled: bool,
    events: Arc<dyn CoreEventSink>,
    task: Mutex<Option<AbortOnDropHandle<()>>>,
}

#[cfg(feature = "proxy-cidr-monitor")]
impl ProxyCidrMonitorRuntime {
    pub(crate) fn new(enabled: bool, events: &Arc<dyn CoreEventSink>) -> Self {
        Self {
            enabled,
            events: events.clone(),
            task: Mutex::new(None),
        }
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub(crate) async fn start(
        &self,
        route: impl FnOnce() -> ArcRoute,
        runtime_config: &CoreRuntimeConfigStore,
    ) {
        if !self.enabled {
            return;
        }
        let mut task = self.task.lock().await;
        if task.is_none() {
            task.replace(
                ProxyCidrMonitor::new(&route(), runtime_config.clone(), self.events.clone())
                    .start(),
            );
        }
    }

    pub(crate) async fn stop(&self) {
        self.task.lock().await.take();
    }
}

/// 宿主对代理网段监视的设置。
#[cfg(feature = "proxy-cidr-monitor")]
pub type MonitorSetting = bool;
/// 关闭网段监视时无需保存设置。
#[cfg(not(feature = "proxy-cidr-monitor"))]
pub type MonitorSetting = ();

#[cfg(not(feature = "proxy-cidr-monitor"))]
pub(crate) struct ProxyCidrMonitorRuntime;

#[cfg(not(feature = "proxy-cidr-monitor"))]
impl ProxyCidrMonitorRuntime {
    pub(crate) fn new(_: MonitorSetting, _: &Arc<dyn CoreEventSink>) -> Self {
        Self
    }
    pub(crate) fn is_enabled(&self) -> bool {
        false
    }
    pub(crate) async fn start(&self, _: impl FnOnce() -> ArcRoute, _: &CoreRuntimeConfigStore) {}
    pub(crate) async fn stop(&self) {}
}

/// 一次代理网段更新的差异。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProxyCidrDiff {
    /// 更新后生效的网段。
    pub current: BTreeSet<Ipv4Cidr>,
    /// 新加入的网段。
    pub added: Vec<Ipv4Cidr>,
    /// 已撤销的网段。
    pub removed: Vec<Ipv4Cidr>,
}

pub(crate) fn diff_proxy_cidrs(
    previous: &BTreeSet<Ipv4Cidr>,
    current: BTreeSet<Ipv4Cidr>,
) -> ProxyCidrDiff {
    let added = current.difference(previous).copied().collect();
    let removed = previous.difference(&current).copied().collect();
    ProxyCidrDiff {
        current,
        added,
        removed,
    }
}

pub(crate) async fn collect_proxy_cidr_diff(
    route: &(dyn Route + Send + Sync),
    runtime_config: &CoreRuntimeConfigStore,
    previous: &BTreeSet<Ipv4Cidr>,
) -> ProxyCidrDiff {
    let config = runtime_config.snapshot();
    collect_proxy_cidr_diff_from_snapshot(route, config.as_ref(), previous).await
}

async fn collect_proxy_cidr_diff_from_snapshot(
    route: &(dyn Route + Send + Sync),
    config: &CoreInstanceRuntimeConfig,
    previous: &BTreeSet<Ipv4Cidr>,
) -> ProxyCidrDiff {
    collect_proxy_cidr_diff_with(config, previous, || route.list_proxy_cidrs()).await
}

async fn collect_proxy_cidr_diff_with<F, Fut>(
    config: &CoreInstanceRuntimeConfig,
    previous: &BTreeSet<Ipv4Cidr>,
    peer_routes: F,
) -> ProxyCidrDiff
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = BTreeSet<Ipv4Cidr>>,
{
    let current = match &config.services.manual_routes {
        Some(manual_routes) => manual_routes.clone(),
        None => peer_routes().await,
    };
    diff_proxy_cidrs(previous, current)
}

#[cfg(feature = "proxy-cidr-monitor")]
pub(crate) struct ProxyCidrMonitor {
    route: std::sync::Weak<dyn Route + Send + Sync>,
    runtime_config: CoreRuntimeConfigStore,
    events: Arc<dyn CoreEventSink>,
}

#[cfg(feature = "proxy-cidr-monitor")]
impl ProxyCidrMonitor {
    pub(crate) fn new(
        route: &ArcRoute,
        runtime_config: CoreRuntimeConfigStore,
        events: Arc<dyn CoreEventSink>,
    ) -> Self {
        Self {
            route: Arc::downgrade(route),
            runtime_config,
            events,
        }
    }

    pub(crate) fn start(self) -> AbortOnDropHandle<()> {
        AbortOnDropHandle::new(tokio::spawn(async move {
            let mut current = BTreeSet::new();
            let mut last_update = None;
            let mut last_runtime_config: Option<Arc<CoreInstanceRuntimeConfig>> = None;

            loop {
                crate::foundation::time::sleep(Duration::from_secs(1)).await;
                let Some(route) = self.route.upgrade() else {
                    break;
                };
                let update = route.get_peer_info_last_update_time().await;
                let runtime_config = self.runtime_config.snapshot();
                let runtime_config_changed = last_runtime_config
                    .as_ref()
                    .map(|previous| !Arc::ptr_eq(previous, &runtime_config))
                    .unwrap_or(true);
                if last_update == Some(update) && !runtime_config_changed {
                    continue;
                }
                last_update = Some(update);
                last_runtime_config = Some(runtime_config.clone());

                let diff = collect_proxy_cidr_diff_from_snapshot(
                    route.as_ref(),
                    runtime_config.as_ref(),
                    &current,
                )
                .await;
                current = diff.current;
                if !diff.added.is_empty() || !diff.removed.is_empty() {
                    self.events.emit(CoreEvent::ProxyCidrsUpdated {
                        added: diff.added,
                        removed: diff.removed,
                    });
                }
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::{
        config::peers::PeerRuntimeSnapshot,
        config::runtime::{CoreInstanceRuntimeConfig, CoreRuntimeConfig},
    };

    fn cidrs(values: &[&str]) -> BTreeSet<Ipv4Cidr> {
        values.iter().map(|value| value.parse().unwrap()).collect()
    }

    #[tokio::test]
    async fn manual_routes_override_and_dynamic_routes_report_ordered_diff() {
        let calls = AtomicUsize::new(0);
        let peer_routes = || {
            calls.fetch_add(1, Ordering::Relaxed);
            std::future::ready(cidrs(&["10.0.0.0/8"]))
        };
        let store = CoreRuntimeConfigStore::new(
            CoreRuntimeConfig {
                manual_routes: Some(cidrs(&["192.0.2.0/24"])),
                ..Default::default()
            },
            Arc::new(PeerRuntimeSnapshot::default()),
        );
        let initial = store.snapshot();
        let diff =
            collect_proxy_cidr_diff_with(initial.as_ref(), &BTreeSet::new(), peer_routes).await;
        assert_eq!(diff.current, cidrs(&["192.0.2.0/24"]));
        assert_eq!(calls.load(Ordering::Relaxed), 0);

        store.replace(CoreInstanceRuntimeConfig {
            services: CoreRuntimeConfig::default(),
            peer: Arc::new(PeerRuntimeSnapshot::default()),
        });
        let updated = store.snapshot();
        assert!(!Arc::ptr_eq(&initial, &updated));
        let diff = collect_proxy_cidr_diff_with(
            updated.as_ref(),
            &cidrs(&["10.0.0.0/8", "172.16.0.0/12"]),
            peer_routes,
        )
        .await;
        assert_eq!(diff.current, cidrs(&["10.0.0.0/8"]));
        assert!(diff.added.is_empty());
        assert_eq!(diff.removed, vec!["172.16.0.0/12".parse().unwrap()]);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }
}
