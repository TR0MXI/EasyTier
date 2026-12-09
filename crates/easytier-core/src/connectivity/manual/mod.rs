mod dialer;
/// 手动配置端点的发现和解析。
pub mod discovery;
mod retry;
#[cfg(test)]
mod tests;

use std::{
    sync::{Arc, Weak},
    time::Duration,
};

use async_trait::async_trait;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use url::Url;

use crate::{
    connectivity::{
        peer::ManualConnectorPeer, protocol::ClientProtocolUpgrader, transport::IpTransport,
    },
    events::CoreEventSink,
    host::connector::ManualConnectorHost,
    socket::{
        IpVersion, SocketContext,
        tcp::{TcpBindOptions, TcpSocketPurpose},
        udp::UdpBindOptions,
    },
    tunnel::Tunnel,
};

pub use dialer::ManualTunnelConnector;
#[cfg(feature = "endpoint-discovery")]
pub(crate) use dialer::interleave_happy_eyeballs;
pub(crate) use dialer::{collect_bind_addrs, convert_idn_to_ascii, resolve_remote_addr};
#[cfg(all(test, feature = "endpoint-discovery"))]
pub(crate) use retry::resolve_manual_endpoint;
use retry::{
    ConnectorEntry, ConnectorPhase, ManualConnectorData, ManualConnectorState, ManualConnectorTask,
    restore_interrupted_connectors,
};

const MAX_MANUAL_ENDPOINT_HOPS: usize = 16;
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(60);

fn manual_default_port(url: &Url) -> u16 {
    crate::tunnel::protocol::protocol_default_port(url.scheme()).unwrap_or(11010)
}

fn is_manual_endpoint_scheme(scheme: &str) -> bool {
    matches!(scheme, "http" | "https" | "txt" | "srv")
}

/// 在解析端点前检查是否支持 URL 指定的拨号或发现协议。
pub fn validate_manual_url(url: &Url) -> anyhow::Result<()> {
    if ManualTransport::from_url(url).is_ok() || is_manual_endpoint_scheme(url.scheme()) {
        Ok(())
    } else {
        anyhow::bail!("unsupported core manual connector URL: {url}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ManualTransport {
    Ip(IpTransport),
    ByteStream,
}

impl ManualTransport {
    pub(crate) fn from_url(url: &Url) -> anyhow::Result<Self> {
        if let Some(ip) = IpTransport::from_scheme(url.scheme(), TcpSocketPurpose::ManualConnect) {
            return Ok(Self::Ip(ip));
        }
        if matches!(url.scheme(), "ring" | "unix") {
            return Ok(Self::ByteStream);
        }
        anyhow::bail!("unsupported core manual connector URL: {url}")
    }
}

/// 宿主提供的扩展隧道拨号器。
#[async_trait]
pub trait ExternalTunnelConnector: Send + Sync + 'static {
    /// 判断是否支持 URL 中的协议。
    fn supports_scheme(&self, scheme: &str) -> bool;

    /// 建立指定端点的隧道连接。
    async fn connect(&self, url: &Url) -> anyhow::Result<Box<dyn Tunnel>>;
}

/// 解析手动拨号的 HTTP、HTTPS、TXT 和 SRV 发现端点。
///
/// 通过 [`ConnectivityAdapters::endpoint_resolver`](crate::instance::ConnectivityAdapters::endpoint_resolver)
/// 为实例安装解析器，或通过 [`CoreProcessRuntime::manual_connector_with_resolver`](crate::process_runtime::CoreProcessRuntime::manual_connector_with_resolver)
/// 为一次性拨号安装。自定义实现也可用于关闭 `endpoint-discovery` 的构建。
///
/// ```
/// use async_trait::async_trait;
/// use easytier_core::connectivity::manual::ManualEndpointResolver;
/// use url::Url;
///
/// struct Bootstrap(Url);
///
/// #[async_trait]
/// impl ManualEndpointResolver for Bootstrap {
///     async fn resolve_endpoint(&self, url: &Url) -> anyhow::Result<Url> {
///         anyhow::ensure!(url.as_str() == "txt://bootstrap.example", "unknown endpoint");
///         Ok(self.0.clone())
///     }
/// }
/// ```
#[async_trait]
pub trait ManualEndpointResolver: Send + Sync + 'static {
    /// 将已规范化的发现 URL 解析一跳。可返回传输 URL 或下一级发现 URL；核心检查循环和跳数。
    async fn resolve_endpoint(&self, url: &Url) -> anyhow::Result<Url>;
}

/// 手动连接器的当前连接状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManualConnectorStatus {
    /// 已建立隧道。
    Connected,
    /// 当前没有连接。
    Disconnected,
    /// 正在尝试连接。
    Connecting,
}

/// 手动端点及其状态的只读快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualConnectorSnapshot {
    /// 配置的远端 URL。
    pub url: Url,
    /// 采样时的连接状态。
    pub status: ManualConnectorStatus,
}

/// 手动连接器的重试及套接字选项。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManualConnectorOptions {
    /// 连接断开后的重试间隔。
    pub reconnect_interval: Duration,
    /// 单次拨号超时。
    pub connect_timeout: Duration,
    /// 解析发现端点的超时。
    pub endpoint_discovery_timeout: Duration,
    /// 绑定到指定网络设备。
    pub bind_device: bool,
    /// 允许绑定到接口地址。
    pub allow_interface_bind: bool,
    /// TCP 连接的绑定选项。
    pub tcp_bind: TcpBindOptions,
    /// UDP 连接的绑定选项。
    pub udp_bind: UdpBindOptions,
}

impl Default for ManualConnectorOptions {
    fn default() -> Self {
        Self {
            reconnect_interval: Duration::from_secs(1),
            connect_timeout: Duration::from_secs(2),
            endpoint_discovery_timeout: Duration::from_secs(20),
            bind_device: false,
            allow_interface_bind: true,
            tcp_bind: TcpBindOptions::default(),
            udp_bind: UdpBindOptions::direct_connect(),
        }
    }
}

impl ManualConnectorOptions {
    pub(super) fn connect_timeout<TcpSocket: 'static>(
        &self,
        url: &Url,
        protocol: &dyn ClientProtocolUpgrader<TcpSocket>,
    ) -> Duration {
        if is_manual_endpoint_scheme(url.scheme()) {
            self.endpoint_discovery_timeout
        } else {
            protocol
                .connect_timeout(url.scheme())
                .unwrap_or(self.connect_timeout)
        }
    }

    pub(crate) fn socket_context(
        &self,
        transport: ManualTransport,
        ip_version: IpVersion,
    ) -> SocketContext {
        let context = match transport {
            ManualTransport::Ip(IpTransport::Tcp(_)) => self.tcp_bind.context.clone(),
            ManualTransport::Ip(IpTransport::Udp(_)) => self.udp_bind.context.clone(),
            ManualTransport::ByteStream => SocketContext::default(),
        };
        context.with_ip_version(ip_version)
    }
}

pub(crate) struct ManualConnectorManager<H, P>
where
    H: ManualConnectorHost,
{
    data: Arc<ManualConnectorData<H, P>>,
    task: Mutex<Option<ManualConnectorTask>>,
}

impl<H, P> ManualConnectorManager<H, P>
where
    H: ManualConnectorHost,
    P: ManualConnectorPeer + 'static,
{
    pub(crate) fn new(
        peer: Weak<P>,
        dialer: ManualTunnelConnector<H>,
        events: Arc<dyn CoreEventSink>,
    ) -> Self {
        let data = Arc::new(ManualConnectorData {
            state: Arc::new(ManualConnectorState::default()),
            peer,
            dialer,
            events,
        });
        Self {
            data,
            task: Mutex::new(None),
        }
    }

    pub fn start(&self) {
        let mut task_slot = self.task.lock();
        if task_slot
            .as_ref()
            .is_some_and(|task| !task.handle.is_finished())
        {
            return;
        }
        let cancel = CancellationToken::new();
        task_slot.replace(ManualConnectorTask {
            handle: AbortOnDropHandle::new(tokio::spawn(Self::run(
                self.data.clone(),
                cancel.clone(),
            ))),
            cancel,
        });
    }

    pub async fn stop(&self) {
        let task = self.task.lock().take();
        if let Some(task) = task {
            task.cancel.cancel();
            let _ = task.handle.await;
        }
        restore_interrupted_connectors(&self.data.state);
    }

    pub fn add_connector(&self, url: Url) -> anyhow::Result<()> {
        validate_manual_url(&url)?;
        let mut entries = self.data.state.entries.lock();
        match entries.get_mut(&url) {
            Some(entry) => {
                if entry.phase == ConnectorPhase::RemovedWhileReconnecting {
                    entry.phase = ConnectorPhase::Reconnecting;
                }
            }
            None => {
                entries.insert(url, ConnectorEntry::default());
            }
        }
        Ok(())
    }

    pub fn remove_connector(&self, url: &Url) -> bool {
        let mut entries = self.data.state.entries.lock();
        let Some(entry) = entries.get_mut(url) else {
            return false;
        };
        match entry.phase {
            ConnectorPhase::Idle => {
                entries.remove(url);
                tracing::warn!(%url, "manual connector removed");
                true
            }
            ConnectorPhase::Reconnecting | ConnectorPhase::RemovedWhileReconnecting => {
                entry.retry = None;
                entry.phase = ConnectorPhase::RemovedWhileReconnecting;
                true
            }
        }
    }

    pub fn clear_connectors(&self) {
        self.data
            .state
            .entries
            .lock()
            .retain(|_, entry| match entry.phase {
                ConnectorPhase::Idle => false,
                ConnectorPhase::Reconnecting | ConnectorPhase::RemovedWhileReconnecting => {
                    entry.retry = None;
                    entry.phase = ConnectorPhase::RemovedWhileReconnecting;
                    true
                }
            });
    }

    /// 清除所有手动端点的退避计划，使网络恢复后立即可触发重连。
    pub(crate) fn reset_backoffs(&self) {
        for entry in self.data.state.entries.lock().values_mut() {
            entry.retry = None;
        }
    }

    pub fn list_connectors(&self) -> Vec<ManualConnectorSnapshot> {
        let entries = self.data.state.entries.lock();
        let peer = self.data.peer.upgrade();
        entries
            .iter()
            .map(|(url, entry)| {
                let status = match entry.phase {
                    ConnectorPhase::Idle => {
                        if peer
                            .as_ref()
                            .is_some_and(|peer| peer.is_client_url_alive(url))
                        {
                            ManualConnectorStatus::Connected
                        } else {
                            ManualConnectorStatus::Disconnected
                        }
                    }
                    ConnectorPhase::Reconnecting | ConnectorPhase::RemovedWhileReconnecting => {
                        ManualConnectorStatus::Connecting
                    }
                };
                ManualConnectorSnapshot {
                    url: url.clone(),
                    status,
                }
            })
            .collect()
    }
}
