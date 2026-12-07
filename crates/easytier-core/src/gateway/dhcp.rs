use std::{collections::HashSet, sync::Arc};

use async_trait::async_trait;
use cidr::{Ipv4Inet, Ipv6Inet};
#[cfg(any(feature = "dhcp-ipv4", feature = "dhcp-ipv6"))]
use tokio_util::task::AbortOnDropHandle;

use crate::config::runtime::CoreRuntimeConfigStore;

#[cfg(any(feature = "dhcp-ipv4", feature = "dhcp-ipv6"))]
use tokio::sync::Mutex;

#[cfg(any(test, feature = "dhcp-ipv4", feature = "dhcp-ipv6"))]
mod service;
#[cfg(any(test, feature = "dhcp-ipv4", feature = "dhcp-ipv6"))]
pub use service::{DhcpAllocator, DhcpDecision, DhcpService};

/// 一次接口配置涉及的两个地址族。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DhcpAddresses {
    /// 分配的 IPv4 地址及前缀。
    pub ipv4: Option<Ipv4Inet>,
    /// 分配的 IPv6 地址及前缀。
    pub ipv6: Option<Ipv6Inet>,
}

/// 用于排除地址冲突的路由快照。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DhcpRouteSnapshot {
    /// 是否已观察到节点路由。
    pub has_routes: bool,
    /// 已被占用的 IPv4 地址。
    pub used_ipv4: HashSet<Ipv4Inet>,
    /// 已被占用的 IPv6 地址。
    pub used_ipv6: HashSet<Ipv6Inet>,
}

/// 为地址分配提供当前路由信息。
#[async_trait]
pub trait DhcpRouteSource: Send + Sync + 'static {
    /// 读取本轮分配使用的路由快照。
    async fn dhcp_route_snapshot(&self) -> DhcpRouteSnapshot;
}

/// 负责应用和发布地址的宿主接口。
#[async_trait]
pub trait DhcpHost: Send + Sync + 'static {
    /// 取出并清除接口已关闭的标志。
    fn take_interface_closed(&self) -> bool;

    /// 仅传入启用 DHCP 的地址族。宿主配置网卡时合并静态地址，发布的 DHCP 快照仅含动态地址。
    async fn apply_dhcp(&self, next: DhcpAddresses) -> DhcpApplyOutcome;

    /// 发布已生效的地址状态。
    fn publish_dhcp(&self, _previous: DhcpAddresses, _actual: DhcpAddresses) {}
}

#[cfg(any(feature = "dhcp-ipv4", feature = "dhcp-ipv6"))]
pub(crate) struct DhcpRuntime {
    task: Mutex<Option<AbortOnDropHandle<()>>>,
}

#[cfg(any(feature = "dhcp-ipv4", feature = "dhcp-ipv6"))]
impl DhcpRuntime {
    pub(crate) fn new() -> Self {
        Self {
            task: Mutex::new(None),
        }
    }

    pub(crate) async fn start(
        &self,
        host: Option<Arc<dyn DhcpHost>>,
        config: &CoreRuntimeConfigStore,
        route_source: &Arc<impl DhcpRouteSource>,
    ) -> anyhow::Result<()> {
        let snapshot = config.snapshot();
        if !snapshot.services.dhcp_ipv4 && !snapshot.services.dhcp_ipv6 {
            return Ok(());
        }
        let host = host
            .ok_or_else(|| anyhow::anyhow!("DHCP is enabled but no host adapter was provided"))?;
        let mut task = self.task.lock().await;
        if task.is_none() {
            task.replace(DhcpService::new(route_source.clone(), config.clone(), host).start());
        }
        Ok(())
    }

    pub(crate) async fn stop(&self) {
        self.task.lock().await.take();
    }
}

#[cfg(not(any(feature = "dhcp-ipv4", feature = "dhcp-ipv6")))]
pub(crate) struct DhcpRuntime;

#[cfg(not(any(feature = "dhcp-ipv4", feature = "dhcp-ipv6")))]
impl DhcpRuntime {
    pub(crate) fn new() -> Self {
        Self
    }
    pub(crate) async fn start(
        &self,
        _host: Option<Arc<dyn DhcpHost>>,
        _config: &CoreRuntimeConfigStore,
        _route_source: &Arc<impl DhcpRouteSource>,
    ) -> anyhow::Result<()> {
        Ok(())
    }
    pub(crate) async fn stop(&self) {}
}

/// 维持地址变更操作有效性的许可。
pub struct DhcpApplyPermit {
    _guard: Box<dyn Send>,
}

impl DhcpApplyPermit {
    /// 让许可持有宿主资源，直至许可释放。
    pub fn new(guard: impl Send + 'static) -> Self {
        Self {
            _guard: Box::new(guard),
        }
    }
}

/// 宿主应用地址后返回的结果。
pub struct DhcpApplyOutcome {
    /// 接口实际持有的地址。
    pub actual: DhcpAddresses,
    /// 应用地址的成功或错误状态。
    pub result: anyhow::Result<()>,
    permit: Option<DhcpApplyPermit>,
}

impl DhcpApplyOutcome {
    /// 记录成功应用后的地址。
    pub fn applied(actual: DhcpAddresses) -> Self {
        Self {
            actual,
            result: Ok(()),
            permit: None,
        }
    }

    /// 记录应用失败及接口实际状态。
    pub fn failed(actual: DhcpAddresses, error: impl Into<anyhow::Error>) -> Self {
        Self {
            actual,
            result: Err(error.into()),
            permit: None,
        }
    }

    /// 将地址更新许可附加到结果。
    pub fn with_permit(mut self, permit: DhcpApplyPermit) -> Self {
        self.permit = Some(permit);
        self
    }
}
