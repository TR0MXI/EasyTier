use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::{Arc, Weak},
    time::Duration,
};

use dashmap::DashSet;
use parking_lot::Mutex;
use tokio::task::JoinSet;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use url::Url;

use crate::{
    connectivity::{peer::ManualConnectorPeer, resolve_url_addrs, transport::ConnectedTransport},
    events::{CoreEvent, CoreEventSink},
    foundation::time::{self, Instant},
    host::{connector::ManualConnectorHost, dns::DnsResolver},
    proto::common::TunnelInfo,
    socket::{IpVersion, SocketContext},
    tunnel::{Tunnel, ring::RingTunnelRegistry},
};

use super::{
    MANUAL_PREFLIGHT_DEFAULT_PORT, MAX_MANUAL_ENDPOINT_HOPS, MAX_RECONNECT_DELAY,
    ManualConnectorManager, ManualEndpointResolver, ManualTransport, ManualTunnelConnector,
    dialer::{
        ResolvedManualEndpoint, ResolvedManualTunnel, collect_bind_addrs, connect_resolved,
        convert_idn_to_ascii, resolve_remote_addr, with_timeout_budget,
    },
    is_manual_endpoint_scheme, manual_default_port, validate_manual_url,
};

pub(super) struct RetryBackoff {
    retry_at: time::Instant,
    delay: Duration,
}

impl RetryBackoff {
    fn after_failure(previous: Option<&Self>, interval: Duration) -> Self {
        let delay = previous
            .map_or(interval, |previous| previous.delay.saturating_mul(2))
            .min(MAX_RECONNECT_DELAY);
        Self {
            retry_at: time::Instant::now() + delay,
            delay,
        }
    }
}

#[derive(Default)]
pub(super) struct ManualConnectorState {
    pub(super) connectors: DashSet<Url>,
    pub(super) reconnecting: DashSet<Url>,
    pub(super) removed: DashSet<Url>,
    // 这把锁同时保护重试计划和集合间的状态迁移。
    pub(super) state_lock: Mutex<BTreeMap<Url, RetryBackoff>>,
}

pub(super) struct ManualConnectorData<H, P>
where
    H: ManualConnectorHost,
{
    pub(super) state: Arc<ManualConnectorState>,
    pub(super) peer: Weak<P>,
    pub(super) dialer: ManualTunnelConnector<H>,
    pub(super) events: Arc<dyn CoreEventSink>,
}

pub(super) struct ManualConnectorTask {
    pub(super) cancel: CancellationToken,
    pub(super) handle: AbortOnDropHandle<()>,
}

pub(super) struct ReconnectReservation {
    pub(super) state: Arc<ManualConnectorState>,
    url: Url,
}

impl ReconnectReservation {
    pub(super) fn new(state: Arc<ManualConnectorState>, url: Url) -> Self {
        Self { state, url }
    }

    pub(super) fn record_result(&self, result: anyhow::Result<()>, interval: Duration) {
        let mut retries = self.state.state_lock.lock();
        if self.state.removed.contains(&self.url) {
            return;
        }
        match result {
            Ok(()) => {
                retries.remove(&self.url);
            }
            Err(error) => {
                let previous = retries.get(&self.url);
                if previous.is_none() {
                    tracing::warn!(target: "CORE::INSTANCE::CONNECTION", url = %self.url, error = %format_args!("{error:#}"), "manual connection failed; retrying");
                }
                let next = RetryBackoff::after_failure(previous, interval);
                retries.insert(self.url.clone(), next);
            }
        }
    }
}

impl Drop for ReconnectReservation {
    fn drop(&mut self) {
        let _state_guard = self.state.state_lock.lock();
        if finish_reconnect_attempt(&self.state, &self.url) {
            tracing::warn!(url = %self.url, "manual connector removed after reconnect");
        }
    }
}

impl<H, P> ManualConnectorManager<H, P>
where
    H: ManualConnectorHost,
    P: ManualConnectorPeer + 'static,
{
    pub(super) async fn run(data: Arc<ManualConnectorData<H, P>>, cancel: CancellationToken) {
        let mut interval =
            crate::foundation::time::interval(data.dialer.options.reconnect_interval);
        let mut reconnect_tasks = JoinSet::new();

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = interval.tick() => {
                    let Some(peer) = data.peer.upgrade() else {
                        break;
                    };
                    for url in take_dead_connectors_for_reconnect(&data.state, |url| peer.is_client_url_alive(url)) {
                        let task_data = data.clone();
                        let reservation =
                            ReconnectReservation::new(data.state.clone(), url.clone());
                        reconnect_tasks.spawn(async move {
                            let interval = task_data.dialer.options.reconnect_interval;
                            reservation.record_result(reconnect(task_data, url).await, interval);
                        });
                    }
                }
                result = reconnect_tasks.join_next(), if !reconnect_tasks.is_empty() => {
                    if let Some(Err(error)) = result {
                        tracing::error!(?error, "manual reconnect task failed");
                    }
                }
            }
        }

        reconnect_tasks.abort_all();
        while reconnect_tasks.join_next().await.is_some() {}

        let _state_guard = data.state.state_lock.lock();
        restore_interrupted_connectors(&data.state);
    }
}

fn finish_reconnect_attempt(state: &ManualConnectorState, url: &Url) -> bool {
    if state.reconnecting.remove(url).is_none() {
        return false;
    }
    if state.removed.remove(url).is_some() {
        return true;
    }
    state.connectors.insert(url.clone());
    false
}

pub(super) fn restore_interrupted_connectors(state: &ManualConnectorState) {
    let interrupted = state
        .reconnecting
        .iter()
        .map(|entry| entry.key().clone())
        .collect::<Vec<_>>();
    for url in interrupted {
        finish_reconnect_attempt(state, &url);
    }
}

pub(super) fn take_dead_connectors_for_reconnect(
    state: &ManualConnectorState,
    is_alive: impl Fn(&Url) -> bool,
) -> BTreeSet<Url> {
    let mut retries = state.state_lock.lock();
    let now = time::Instant::now();
    let dead_connectors = state
        .connectors
        .iter()
        .filter_map(|entry| {
            let url = entry.key();
            if is_alive(url) {
                retries.remove(url);
                None
            } else {
                retries
                    .get(url)
                    .is_none_or(|retry| now >= retry.retry_at)
                    .then(|| url.clone())
            }
        })
        .collect::<BTreeSet<_>>();
    for url in &dead_connectors {
        let removed = state.connectors.remove(url);
        debug_assert!(removed.is_some());
        let inserted = state.reconnecting.insert(url.clone());
        debug_assert!(inserted);
    }
    dead_connectors
}

pub(crate) async fn resolve_manual_endpoint(
    resolver: &dyn ManualEndpointResolver,
    requested_url: Url,
) -> anyhow::Result<ResolvedManualEndpoint> {
    let mut url = requested_url;
    let mut tunnel_prefixes = Vec::new();
    let mut visited = BTreeSet::new();
    loop {
        if !visited.insert(url.clone()) {
            anyhow::bail!("manual endpoint resolution cycle detected at {url}");
        }
        if ManualTransport::from_url(&url).is_ok() {
            return Ok(ResolvedManualEndpoint {
                url,
                tunnel_prefixes,
            });
        }
        if !is_manual_endpoint_scheme(url.scheme()) {
            anyhow::bail!("unsupported resolved manual connector URL: {url}");
        }
        if tunnel_prefixes.len() >= MAX_MANUAL_ENDPOINT_HOPS {
            anyhow::bail!("manual endpoint resolution exceeded {MAX_MANUAL_ENDPOINT_HOPS} hops");
        }
        tunnel_prefixes.push(url.scheme().to_owned());
        url = convert_idn_to_ascii(resolver.resolve_endpoint(&url).await?)?;
    }
}

pub(super) fn apply_resolved_endpoint_info(
    tunnel: Box<dyn Tunnel>,
    requested_url: Url,
    tunnel_prefixes: Vec<String>,
) -> Box<dyn Tunnel> {
    if tunnel_prefixes.is_empty() {
        return tunnel;
    }
    let inner_info = tunnel.info().unwrap_or_default();
    let tunnel_type = format!("{}-{}", tunnel_prefixes.join("-"), inner_info.tunnel_type);
    Box::new(ResolvedManualTunnel {
        inner: tunnel,
        info: TunnelInfo {
            local_addr: inner_info.local_addr,
            remote_addr: Some(requested_url.into()),
            resolved_remote_addr: inner_info.resolved_remote_addr.or(inner_info.remote_addr),
            tunnel_type,
        },
    })
}

pub(super) fn connect_ring_tunnel(
    registry: &RingTunnelRegistry,
    endpoint: &Url,
) -> anyhow::Result<Box<dyn Tunnel>> {
    let remote_id = endpoint
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("ring URL has no peer id: {endpoint}"))?
        .parse()?;
    Ok(registry.connect(remote_id)?.into_tunnel())
}

pub(super) async fn resolve_reconnect_ip_versions(
    url: &Url,
    connect_timeout: Duration,
    context: SocketContext,
    dns: &dyn DnsResolver,
) -> anyhow::Result<Vec<IpVersion>> {
    if matches!(
        ManualTransport::from_url(url),
        Ok(ManualTransport::ByteStream)
    ) {
        return Ok(vec![IpVersion::Both]);
    }

    let addrs = with_timeout_budget(
        "resolve",
        Instant::now(),
        connect_timeout,
        resolve_url_addrs(
            url,
            MANUAL_PREFLIGHT_DEFAULT_PORT,
            context.with_ip_version(IpVersion::Both),
            dns,
        ),
    )
    .await?;
    tracing::debug!(?addrs, %url, "manual preflight resolve done");

    let mut ip_versions = Vec::new();
    if addrs.iter().any(SocketAddr::is_ipv4) {
        ip_versions.push(IpVersion::V4);
    }
    if addrs.iter().any(SocketAddr::is_ipv6) {
        ip_versions.push(IpVersion::V6);
    }
    Ok(ip_versions)
}

async fn reconnect<H, P>(data: Arc<ManualConnectorData<H, P>>, url: Url) -> anyhow::Result<()>
where
    H: ManualConnectorHost,
    P: ManualConnectorPeer,
{
    validate_manual_url(&url)?;
    let dialer = &data.dialer;
    let connect_timeout = dialer
        .options
        .connect_timeout(&url, dialer.protocol.as_ref());
    tracing::debug!(%url, "manual reconnect start");
    let discovery_start = Instant::now();
    let endpoint = with_timeout_budget(
        "discover",
        discovery_start,
        connect_timeout,
        dialer.resolve_endpoint(&url),
    )
    .await
    .inspect_err(|error| emit_connect_error(&data, &url, IpVersion::Both, error))?;
    let remaining = connect_timeout.saturating_sub(discovery_start.elapsed());
    let ip_versions = if dialer.host.supports_external_tunnel(endpoint.url.scheme()) {
        vec![IpVersion::Both]
    } else {
        let transport = ManualTransport::from_url(&endpoint.url)?;
        resolve_reconnect_ip_versions(
            &endpoint.url,
            remaining,
            dialer.options.socket_context(transport, IpVersion::Both),
            dialer.dns.as_ref(),
        )
        .await
        .inspect_err(|error| emit_connect_error(&data, &url, IpVersion::Both, error))?
    };

    let mut last_error = anyhow::anyhow!("cannot get IP from URL");
    for ip_version in ip_versions {
        match reconnect_with_ip_version(&data, &url, &endpoint, ip_version, remaining).await {
            Ok(()) => return Ok(()),
            Err(error) => {
                emit_connect_error(&data, &url, ip_version, &error);
                last_error = error;
            }
        }
    }
    Err(last_error)
}

async fn reconnect_with_ip_version<H, P>(
    data: &ManualConnectorData<H, P>,
    requested_url: &Url,
    endpoint: &ResolvedManualEndpoint,
    ip_version: IpVersion,
    connect_timeout: Duration,
) -> anyhow::Result<()>
where
    H: ManualConnectorHost,
    P: ManualConnectorPeer,
{
    let started_at = Instant::now();
    let dialer = &data.dialer;
    let uses_external_tunnel = dialer.host.supports_external_tunnel(endpoint.url.scheme());
    if endpoint.url.scheme() != "ring"
        && !uses_external_tunnel
        && !dialer.protocol.supports_scheme(endpoint.url.scheme())
    {
        anyhow::bail!(
            "unsupported client protocol upgrader: {}",
            endpoint.url.scheme()
        );
    }
    let transport = (endpoint.url.scheme() != "ring" && !uses_external_tunnel)
        .then(|| ManualTransport::from_url(&endpoint.url))
        .transpose()?;
    let resolved = match transport {
        None | Some(ManualTransport::ByteStream) => None,
        Some(transport) => Some(
            with_timeout_budget("resolve", started_at, connect_timeout, async {
                let peer = data.peer.upgrade().ok_or_else(|| {
                    anyhow::anyhow!("peer manager is gone, cannot resolve connector")
                })?;
                let remote_addr = resolve_remote_addr(
                    peer.as_ref(),
                    dialer.host.as_ref(),
                    dialer.dns.as_ref(),
                    &endpoint.url,
                    manual_default_port(&endpoint.url),
                    dialer.options.socket_context(transport, ip_version),
                )
                .await?;
                let bind_addrs = if dialer.options.bind_device
                    && dialer.options.allow_interface_bind
                    && transport.supports_interface_bind()
                {
                    collect_bind_addrs(
                        peer.as_ref(),
                        dialer.host.as_ref(),
                        transport.is_udp(),
                        remote_addr,
                    )
                    .await?
                } else {
                    Vec::new()
                };
                Ok((remote_addr, bind_addrs))
            })
            .await?,
        ),
    };
    data.events.emit(CoreEvent::ManualConnecting {
        url: requested_url.clone(),
    });

    let mut interface_connect_pending = false;
    let tunnel = with_timeout_budget("connect", started_at, connect_timeout, async {
        if endpoint.url.scheme() == "ring" {
            return connect_ring_tunnel(&dialer.ring_registry, &endpoint.url);
        }
        if uses_external_tunnel {
            return dialer
                .host
                .connect_external_tunnel(&endpoint.url)
                .await?
                .ok_or_else(|| {
                    anyhow::anyhow!("host did not provide external tunnel for {}", endpoint.url)
                });
        }
        let transport = transport.expect("non-Ring endpoint should have a transport");
        let connected = match resolved {
            Some((remote_addr, bind_addrs)) => {
                interface_connect_pending = !bind_addrs.is_empty();
                let result = connect_resolved(
                    dialer.host.clone(),
                    transport,
                    remote_addr,
                    bind_addrs,
                    dialer.options.tcp_bind.clone(),
                    dialer.options.udp_bind.clone(),
                )
                .await;
                interface_connect_pending = false;
                result?
            }
            None => ConnectedTransport::ByteStream(
                dialer.host.connect_byte_stream(&endpoint.url).await?,
            ),
        };
        dialer
            .protocol
            .upgrade_client(connected, endpoint.url.clone())
            .await
    })
    .await
    .map_err(|error| {
        if interface_connect_pending {
            anyhow::anyhow!("{error}; if the peer is otherwise reachable, try --bind-device false")
        } else {
            error
        }
    })?;
    let tunnel = apply_resolved_endpoint_info(
        tunnel,
        requested_url.clone(),
        endpoint.tunnel_prefixes.clone(),
    );
    let peer = data
        .peer
        .upgrade()
        .ok_or_else(|| anyhow::anyhow!("peer manager is gone, cannot reconnect"))?;
    let (peer_id, conn_id) = with_timeout_budget(
        "handshake",
        started_at,
        connect_timeout,
        peer.admit_manual_tunnel(tunnel),
    )
    .await?;
    tracing::info!(peer_id, %conn_id, %requested_url, "manual reconnect succeeded");
    Ok(())
}

fn emit_connect_error<H, P>(
    data: &ManualConnectorData<H, P>,
    url: &Url,
    ip_version: IpVersion,
    error: &anyhow::Error,
) where
    H: ManualConnectorHost,
{
    data.events.emit(CoreEvent::ManualConnectError {
        url: url.clone(),
        ip_version,
        error: format!("{error:#?}"),
    });
}
