//! 宿主协议适配器认证客户端并交付会话。核心维护客户端身份、附属节点的生命周期和会话代次，在宿主收发接口转发原始 IPv4 包。

use parking_lot::RwLock as StdRwLock;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    sync::Arc,
};

use std::future::Future;

use tokio::{
    sync::{Mutex, RwLock, watch},
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::runtime::{CoreInstanceRuntimeConfig, CoreRuntimeConfigStore},
    events::{CoreEvent, CoreEventSink},
    foundation::stats::{CounterHandle, LabelSet, LabelType, MetricName, StatsManager},
};

use super::{
    PortalClientConfig, PortalClientConfigPlan, PortalClientInfoSnapshot, PortalClientState,
    PortalHost, PortalInfoSnapshot, PortalListener, PortalRuntimeConfig, PortalSession,
    validate_clients,
};

/// 入口在创建客户端会话及渲染配置时使用的节点能力。
pub(crate) trait PortalNetwork: Send + Sync + 'static {
    type Session: PortalPeerSession;
    fn advertised_proxy_cidrs(&self) -> impl Future<Output = BTreeSet<String>> + Send;
    fn attach(
        self: Arc<Self>,
        client: &PortalClientConfig,
        key: [u8; 32],
    ) -> impl Future<Output = anyhow::Result<Arc<Self::Session>>> + Send;
}

pub(crate) enum PortalDelivery {
    Delivered,
    QueueFull,
}

/// 已认证会话的单个组网端点。关闭后，挂起的读取也必须结束。
pub(crate) trait PortalPeerSession: Send + Sync + 'static {
    fn peer_id(&self) -> u32;
    fn send_packet(
        &self,
        packet: &[u8],
    ) -> impl Future<Output = anyhow::Result<PortalDelivery>> + Send;
    fn recv_packet(&self) -> impl Future<Output = Option<Vec<u8>>> + Send;
    fn close(&self) -> impl Future<Output = ()> + Send;
}

#[derive(Debug, Clone)]
struct ClientStatus {
    state: PortalClientState,
    generation: u64,
    peer_id: Option<u32>,
    endpoint: Option<String>,
    tunnel_ip: Option<Ipv4Addr>,
    error: Option<String>,
}

impl Default for ClientStatus {
    fn default() -> Self {
        Self {
            state: PortalClientState::Offline,
            generation: 0,
            peer_id: None,
            endpoint: None,
            tunnel_ip: None,
            error: None,
        }
    }
}

#[derive(Clone)]
struct PortalClientTrafficMetrics {
    upload_bytes: CounterHandle,
    upload_packets: CounterHandle,
    download_bytes: CounterHandle,
    download_packets: CounterHandle,
}

impl PortalClientTrafficMetrics {
    fn new(stats: &StatsManager, network_name: &str, client_name: &str) -> Self {
        let labels = LabelSet::new()
            .with_label_type(LabelType::NetworkName(network_name.to_owned()))
            .with_label_type(LabelType::VpnPortalClient(client_name.to_owned()));
        Self {
            upload_bytes: stats.get_counter(MetricName::VpnPortalClientBytesTx, labels.clone()),
            upload_packets: stats.get_counter(MetricName::VpnPortalClientPacketsTx, labels.clone()),
            download_bytes: stats.get_counter(MetricName::VpnPortalClientBytesRx, labels.clone()),
            download_packets: stats.get_counter(MetricName::VpnPortalClientPacketsRx, labels),
        }
    }

    fn record_upload(&self, bytes: usize) {
        self.upload_bytes.add(bytes as u64);
        self.upload_packets.inc();
    }

    fn record_download(&self, bytes: usize) {
        self.download_bytes.add(bytes as u64);
        self.download_packets.inc();
    }
}

struct PortalSessions<N: PortalNetwork> {
    network: Arc<N>,
    config: Arc<StdRwLock<PortalRuntimeConfig>>,
    config_barrier: Arc<RwLock<()>>,
    statuses: Arc<RwLock<BTreeMap<String, ClientStatus>>>,
    session_locks: Arc<RwLock<BTreeMap<String, Arc<Mutex<()>>>>>,
    traffic_metrics: Arc<StdRwLock<BTreeMap<String, PortalClientTrafficMetrics>>>,
    events: Arc<dyn CoreEventSink>,
    cancel: CancellationToken,
}

struct PortalRuntime {
    cancel: CancellationToken,
    tasks: JoinSet<()>,
    listener_urls: Vec<url::Url>,
}

/// 管理 VPN 入口及客户端的生命周期。
pub(crate) struct PortalModule<N: PortalNetwork> {
    operation: Mutex<()>,
    network: Arc<N>,
    #[cfg(any(feature = "web-client", test))]
    stats: Arc<StatsManager>,
    runtime_config: CoreRuntimeConfigStore,
    config: Option<Arc<StdRwLock<PortalRuntimeConfig>>>,
    config_barrier: Arc<RwLock<()>>,
    host: Option<Arc<dyn PortalHost>>,
    events: Arc<dyn CoreEventSink>,
    statuses: Arc<RwLock<BTreeMap<String, ClientStatus>>>,
    session_locks: Arc<RwLock<BTreeMap<String, Arc<Mutex<()>>>>>,
    traffic_metrics: Arc<StdRwLock<BTreeMap<String, PortalClientTrafficMetrics>>>,
    runtime: Mutex<Option<PortalRuntime>>,
}

impl<N: PortalNetwork> PortalModule<N> {
    /// 根据实例上下文创建入口模块。
    pub fn new(
        network: Arc<N>,
        stats: Arc<StatsManager>,
        runtime_config: CoreRuntimeConfigStore,
        config: Option<PortalRuntimeConfig>,
        host: Option<Arc<dyn PortalHost>>,
        events: Arc<dyn CoreEventSink>,
    ) -> anyhow::Result<Arc<Self>> {
        if let Some(config) = config.as_ref() {
            validate_clients(config, runtime_config.snapshot().as_ref())?;
        }
        let network_name = runtime_config
            .snapshot()
            .peer
            .runtime
            .network_identity
            .network_name
            .clone();
        let traffic_metrics = config
            .as_ref()
            .into_iter()
            .flat_map(|config| &config.clients)
            .map(|client| {
                (
                    client.name.clone(),
                    PortalClientTrafficMetrics::new(&stats, &network_name, &client.name),
                )
            })
            .collect();
        Ok(Arc::new(Self {
            operation: Mutex::new(()),
            network,
            #[cfg(any(feature = "web-client", test))]
            stats,
            runtime_config,
            config: config.map(|config| Arc::new(StdRwLock::new(config))),
            config_barrier: Arc::new(RwLock::new(())),
            host,
            events,
            statuses: Arc::new(RwLock::new(BTreeMap::new())),
            session_locks: Arc::new(RwLock::new(BTreeMap::new())),
            traffic_metrics: Arc::new(StdRwLock::new(traffic_metrics)),
            runtime: Mutex::new(None),
        }))
    }
    #[cfg(feature = "vpn-portal")]
    pub(crate) fn validate_runtime_config(
        &self,
        runtime_config: &CoreInstanceRuntimeConfig,
    ) -> anyhow::Result<()> {
        let Some(config) = self.config.as_ref() else {
            return Ok(());
        };
        let config = config.read();
        super::validate_runtime_compatibility(&config, runtime_config)
    }

    /// 热替换客户端集合。未修改的客户端保留原会话，变更或删除的客户端执行标准清理流程，之后可以重新握手。调用方提供完整补丁生效后的运行快照供校验。
    #[cfg(any(feature = "web-client", test))]
    pub async fn update_clients(
        &self,
        clients: Vec<PortalClientConfig>,
        runtime: &CoreInstanceRuntimeConfig,
    ) -> anyhow::Result<Vec<PortalClientConfig>> {
        let _operation = self.operation.lock().await;
        let Some(config) = self.config.as_ref() else {
            anyhow::bail!("VPN portal is not configured");
        };
        let Some(host) = self.host.as_ref() else {
            anyhow::bail!("VPN portal has no host adapter");
        };
        let candidate = PortalRuntimeConfig { clients };
        validate_clients(&candidate, runtime)?;

        // 串行化宿主客户端更新与核心配置发布，避免热更新窗口内新入站或排队会话读取到旧的虚拟 IP 与 ACL 组。
        let _config_barrier = self.config_barrier.write().await;
        host.update_clients(&candidate.clients).await?;

        let applied: BTreeSet<String> = candidate
            .clients
            .iter()
            .map(|client| client.name.clone())
            .collect();
        let removed: Vec<String> = {
            let mut current = config.write();
            let removed: Vec<String> = current
                .clients
                .iter()
                .map(|client| client.name.clone())
                .filter(|name| !applied.contains(name))
                .collect();
            current.clients = candidate.clients.clone();
            removed
        };
        let applied_clients = candidate.clients;

        {
            let network_name = self
                .runtime_config
                .snapshot()
                .peer
                .runtime
                .network_identity
                .network_name
                .clone();
            let mut traffic_metrics = self.traffic_metrics.write();
            traffic_metrics.retain(|name, _| applied.contains(name));
            for name in &applied {
                traffic_metrics.entry(name.clone()).or_insert_with(|| {
                    PortalClientTrafficMetrics::new(&self.stats, &network_name, name)
                });
            }
        }

        {
            let mut statuses = self.statuses.write().await;
            statuses.retain(|name, _| applied.contains(name));
            for name in &applied {
                statuses.entry(name.clone()).or_default();
            }
        }
        {
            let mut locks = self.session_locks.write().await;
            for name in removed {
                // 活跃会话持有的记录由会话在正常清理时释放。
                if locks
                    .get(&name)
                    .is_none_or(|lock| Arc::strong_count(lock) == 1)
                {
                    locks.remove(&name);
                }
            }
        }
        Ok(applied_clients)
    }

    /// 启动入口监听和客户端服务。
    pub async fn start(&self) -> anyhow::Result<()> {
        let _operation = self.operation.lock().await;
        let Some(config) = &self.config else {
            return Ok(());
        };
        let stale_runtime = {
            let mut runtime = self.runtime.lock().await;
            if runtime
                .as_ref()
                .is_some_and(|runtime| !runtime.cancel.is_cancelled())
            {
                return Ok(());
            }
            runtime.take()
        };
        if let Some(stale_runtime) = stale_runtime {
            self.shutdown_runtime(stale_runtime).await;
        }

        let host = self.host.as_ref().ok_or_else(|| {
            anyhow::anyhow!("VPN portal is configured but no host adapter exists")
        })?;
        let listeners = host.start_listeners().await?;
        if listeners.is_empty() {
            anyhow::bail!("VPN portal host returned no active listeners");
        }

        let mut prepared = Vec::with_capacity(listeners.len());
        for mut listener in listeners {
            listener.listen().await?;
            let listener_url = listener.local_url();
            prepared.push((listener, listener_url));
        }

        let cancel = CancellationToken::new();
        let start_signal = CancellationToken::new();
        let mut tasks = JoinSet::new();
        let mut listener_urls = Vec::with_capacity(prepared.len());
        let sessions = Arc::new(PortalSessions {
            network: self.network.clone(),
            config: config.clone(),
            config_barrier: self.config_barrier.clone(),
            statuses: self.statuses.clone(),
            session_locks: self.session_locks.clone(),
            traffic_metrics: self.traffic_metrics.clone(),
            events: self.events.clone(),
            cancel: cancel.clone(),
        });
        for (listener, listener_url) in prepared {
            listener_urls.push(listener_url.clone());
            tasks.spawn(Self::run_listener(
                listener,
                listener_url,
                sessions.clone(),
                start_signal.clone(),
            ));
        }
        *self.runtime.lock().await = Some(PortalRuntime {
            cancel,
            tasks,
            listener_urls: listener_urls.clone(),
        });
        for local_url in &listener_urls {
            self.events
                .emit(CoreEvent::VpnPortalStarted(local_url.to_string()));
        }
        start_signal.cancel();
        Ok(())
    }

    async fn run_listener(
        mut listener: PortalListener,
        listener_url: url::Url,
        shared: Arc<PortalSessions<N>>,
        start_signal: CancellationToken,
    ) {
        tokio::select! {
            _ = shared.cancel.cancelled() => return,
            _ = start_signal.cancelled() => {}
        }
        let mut sessions = JoinSet::new();
        loop {
            tokio::select! {
                _ = shared.cancel.cancelled() => break,
                accepted = listener.accept() => match accepted {
                    Ok(session) => {
                        sessions.spawn(Self::run_session(session, listener_url.clone(), shared.clone()));
                    }
                    Err(error) => {
                        tracing::warn!(?error, "VPN portal listener stopped accepting");
                        shared.cancel.cancel();
                        break;
                    }
                },
                _ = sessions.join_next(), if !sessions.is_empty() => {}
            }
        }
        drop(listener);
        while sessions.join_next().await.is_some() {}
    }

    async fn run_session(
        mut session: PortalSession,
        listener_url: url::Url,
        shared: Arc<PortalSessions<N>>,
    ) {
        let PortalSessions {
            network,
            config,
            config_barrier,
            statuses,
            session_locks,
            traffic_metrics,
            events,
            cancel,
        } = shared.as_ref();
        let client_name = {
            let _barrier = config_barrier.read().await;
            let current = config.read();
            let Some(client) = current
                .clients
                .iter()
                .find(|client| client.name == session.client_name)
            else {
                tracing::warn!(client = %session.client_name, "unknown VPN portal client session");
                return;
            };
            client.name.clone()
        };
        let session_lock = {
            let mut locks = session_locks.write().await;
            locks.entry(client_name.clone()).or_default().clone()
        };
        let _session_guard = tokio::select! {
            _ = cancel.cancelled() => return,
            guard = session_lock.lock() => guard,
        };
        let barrier = config_barrier.read().await;
        // Host retirement closes this generation's endpoint, including while queued.
        if session.endpoint.has_changed().is_err() || cancel.is_cancelled() {
            return;
        }
        let (client, traffic) = {
            let Some(client) = config
                .read()
                .clients
                .iter()
                .find(|client| client.name == client_name)
                .cloned()
            else {
                // 等待会话锁期间，并发配置更新已移除该客户端。
                tracing::warn!(client = %client_name, "VPN portal client removed before session started");
                return;
            };
            let Some(traffic) = traffic_metrics.read().get(&client.name).cloned() else {
                tracing::warn!(client = %client.name, "VPN portal client removed before session started");
                return;
            };
            (client, traffic)
        };
        let generation = {
            let mut statuses = statuses.write().await;
            let status = statuses.entry(client.name.clone()).or_default();
            status.generation = status.generation.wrapping_add(1);
            status.state = PortalClientState::Connecting;
            status.endpoint = Some(session.endpoint.borrow_and_update().clone());
            status.tunnel_ip = Some(client.virtual_ip.address());
            status.error = None;
            status.generation
        };

        // 持读屏障跨越 attach 与 Online 状态发布，避免同名客户端热更新与凭证组注册交错。
        let attached = match network
            .clone()
            .attach(&client, session.identity_private_key)
            .await
        {
            Ok(attached) => attached,
            Err(error) => {
                drop(barrier);
                Self::finish_generation(
                    statuses,
                    &client.name,
                    generation,
                    Some(error.to_string()),
                )
                .await;
                return;
            }
        };

        {
            let mut statuses = statuses.write().await;
            let retired = session.endpoint.has_changed().is_err() || cancel.is_cancelled();
            let Some(status) = statuses.get_mut(&client.name) else {
                drop(statuses);
                drop(barrier);
                attached.close().await;
                return;
            };
            if status.generation != generation {
                drop(statuses);
                drop(barrier);
                attached.close().await;
                return;
            }
            if retired {
                status.state = PortalClientState::Offline;
                status.peer_id = None;
                status.endpoint = None;
                status.tunnel_ip = None;
                status.error = None;
                drop(statuses);
                drop(barrier);
                attached.close().await;
                return;
            }
            status.state = PortalClientState::Online;
            status.peer_id = Some(attached.peer_id());
        }
        drop(barrier);
        events.emit(CoreEvent::VpnPortalClientConnected {
            portal: listener_url.to_string(),
            client: client.name.clone(),
        });

        let mut client_stream = session.from_client;
        let endpoint = session.endpoint;
        let client_sink = session.to_client;
        let client_to_mesh = {
            let attached = attached.clone();
            let name = client.name.clone();
            let virtual_ip = client.virtual_ip.address();
            let traffic = traffic.clone();
            tokio::spawn(async move {
                while let Some(payload) = client_stream.recv().await {
                    if !has_ipv4_source(&payload, virtual_ip) {
                        tracing::warn!(client = %name, expected = ?virtual_ip, "VPN client source does not match its assigned address");
                        continue;
                    }
                    match attached.send_packet(&payload).await {
                        Ok(PortalDelivery::Delivered) => traffic.record_upload(payload.len()),
                        Ok(PortalDelivery::QueueFull) => continue,
                        Err(error) => {
                            tracing::debug!(?error, client = %name, "attached peer send failed");
                            break;
                        }
                    }
                }
            })
        };
        let mesh_to_client = {
            let attached = attached.clone();
            tokio::spawn(async move {
                while let Some(payload) = attached.recv_packet().await {
                    let bytes = payload.len();
                    if client_sink.send(payload).await.is_err() {
                        break;
                    }
                    traffic.record_download(bytes);
                }
            })
        };
        Self::supervise_session_io(
            endpoint,
            statuses.clone(),
            client.name.clone(),
            generation,
            cancel.clone(),
            client_to_mesh,
            mesh_to_client,
        )
        .await;

        attached.close().await;
        Self::finish_generation(statuses, &client.name, generation, None).await;
        events.emit(CoreEvent::VpnPortalClientDisconnected {
            portal: listener_url.to_string(),
            client: client.name,
        });
    }
    async fn supervise_session_io(
        mut endpoint: watch::Receiver<String>,
        statuses: Arc<RwLock<BTreeMap<String, ClientStatus>>>,
        client_name: String,
        generation: u64,
        cancel: CancellationToken,
        mut client_to_mesh: JoinHandle<()>,
        mut mesh_to_client: JoinHandle<()>,
    ) {
        let mut client_to_mesh_finished = false;
        let mut mesh_to_client_finished = false;
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                result = &mut client_to_mesh, if !client_to_mesh_finished => {
                    client_to_mesh_finished = true;
                    if let Err(error) = result {
                        tracing::debug!(
                            ?error,
                            client = %client_name,
                            "VPN portal client-to-mesh task failed"
                        );
                    }
                    break;
                }
                result = &mut mesh_to_client, if !mesh_to_client_finished => {
                    mesh_to_client_finished = true;
                    if let Err(error) = result {
                        tracing::debug!(
                            ?error,
                            client = %client_name,
                            "VPN portal mesh-to-client task failed"
                        );
                    }
                    break;
                }
                changed = endpoint.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let current = endpoint.borrow_and_update().clone();
                    let mut statuses = statuses.write().await;
                    if let Some(status) = statuses.get_mut(&client_name)
                        && status.generation == generation
                    {
                        status.endpoint = Some(current);
                    }
                }
            }
        }
        if !client_to_mesh_finished {
            client_to_mesh.abort();
            let _ = client_to_mesh.await;
        }
        if !mesh_to_client_finished {
            mesh_to_client.abort();
            let _ = mesh_to_client.await;
        }
    }

    async fn finish_generation(
        statuses: &RwLock<BTreeMap<String, ClientStatus>>,
        name: &str,
        generation: u64,
        error: Option<String>,
    ) {
        let mut statuses = statuses.write().await;
        let Some(status) = statuses.get_mut(name) else {
            return;
        };
        if status.generation != generation {
            return;
        }
        status.state = if error.is_some() {
            PortalClientState::Error
        } else {
            PortalClientState::Offline
        };
        status.peer_id = None;
        status.endpoint = None;
        status.tunnel_ip = None;
        status.error = error;
    }

    async fn shutdown_runtime(&self, mut runtime: PortalRuntime) {
        runtime.cancel.cancel();
        while let Some(result) = runtime.tasks.join_next().await {
            if let Err(error) = result {
                tracing::debug!(?error, "VPN portal listener task failed");
            }
        }
        for status in self.statuses.write().await.values_mut() {
            *status = ClientStatus::default();
        }
    }

    /// 停止入口及关联会话。
    pub async fn stop(&self) {
        let _operation = self.operation.lock().await;
        let Some(runtime) = self.runtime.lock().await.take() else {
            return;
        };
        self.shutdown_runtime(runtime).await;
    }

    /// 读取当前入口状态。
    pub async fn info_snapshot(&self) -> PortalInfoSnapshot {
        let Some(config) = self.config.as_ref().map(|config| config.read().clone()) else {
            return PortalInfoSnapshot {
                vpn_type: "null".to_owned(),
                clients: Vec::new(),
                listener: None,
            };
        };
        let listener_url = self
            .runtime
            .lock()
            .await
            .as_ref()
            .filter(|runtime| !runtime.cancel.is_cancelled())
            .and_then(|runtime| runtime.listener_urls.first().cloned());
        let allowed_ips = self.allowed_ips().await;
        let statuses = self.statuses.read().await;
        let clients = config
            .clients
            .iter()
            .map(|client| {
                let status = statuses.get(&client.name).cloned().unwrap_or_default();
                let client_config = match (self.host.as_ref(), listener_url.as_ref()) {
                    (Some(host), Some(listener_url)) => {
                        let mut client_allowed_ips = allowed_ips.clone();
                        client_allowed_ips.push(client.virtual_ip.network().to_string());
                        client_allowed_ips.sort();
                        client_allowed_ips.dedup();
                        host.render_client_config(&PortalClientConfigPlan {
                            name: client.name.clone(),
                            address: client.virtual_ip.address(),
                            allowed_ips: client_allowed_ips,
                            listener_url: listener_url.clone(),
                        })
                    }
                    _ => String::new(),
                };
                PortalClientInfoSnapshot {
                    name: client.name.clone(),
                    virtual_ip: client.virtual_ip.address(),
                    groups: client.groups.clone(),
                    state: status.state,
                    peer_id: status.peer_id,
                    endpoint: status.endpoint,
                    tunnel_ip: status.tunnel_ip,
                    client_config,
                    error: status.error,
                }
            })
            .collect();
        PortalInfoSnapshot {
            vpn_type: self
                .host
                .as_ref()
                .map_or_else(|| "null".to_owned(), |host| host.name()),
            clients,
            listener: listener_url.map(|url| url.to_string()),
        }
    }

    async fn allowed_ips(&self) -> Vec<String> {
        let snapshot = self.runtime_config.snapshot();
        let mut allowed = self.network.advertised_proxy_cidrs().await;
        for proxy in &snapshot.peer.runtime.core.routes.proxy_networks {
            let mapped = proxy.mapped.unwrap_or(proxy.real);
            allowed.insert(format!("{mapped:#}"));
        }
        allowed.into_iter().collect()
    }
}

fn ipv4_source(payload: &[u8]) -> Option<Ipv4Addr> {
    if payload.len() < 20 || payload[0] >> 4 != 4 {
        return None;
    }
    Some(Ipv4Addr::new(
        payload[12],
        payload[13],
        payload[14],
        payload[15],
    ))
}

fn has_ipv4_source(payload: &[u8], expected: Ipv4Addr) -> bool {
    ipv4_source(payload) == Some(expected)
}

#[cfg(test)]
mod tests;
