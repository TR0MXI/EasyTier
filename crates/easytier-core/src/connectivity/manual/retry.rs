use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::{Arc, Weak},
    time::Duration,
};

use dashmap::DashSet;
use parking_lot::Mutex;
use rand::RngExt as _;
use tokio::task::JoinSet;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use url::Url;

use crate::{
    connectivity::{peer::ManualConnectorPeer, transport::ConnectedTransport},
    events::{CoreEvent, CoreEventSink},
    foundation::time::{self, Instant},
    host::connector::ManualConnectorHost,
    proto::common::TunnelInfo,
    socket::IpVersion,
    tunnel::{Tunnel, ring::RingTunnelRegistry},
};

use super::{
    MAX_MANUAL_ENDPOINT_HOPS, MAX_RECONNECT_DELAY, ManualConnectorManager, ManualEndpointResolver,
    ManualTransport, ManualTunnelConnector,
    dialer::{
        ResolvedManualEndpoint, ResolvedManualTunnel, collect_bind_addrs, connect_resolved,
        convert_idn_to_ascii, interleave_happy_eyeballs, resolve_remote_addrs, with_timeout_budget,
    },
    is_manual_endpoint_scheme, manual_default_port, validate_manual_url,
};

const HAPPY_EYEBALLS_STAGGER: Duration = Duration::from_millis(250);
const MAX_HAPPY_EYEBALLS_CANDIDATES: usize = 6;

pub(super) struct RetryBackoff {
    retry_at: time::Instant,
    delay: Duration,
}

impl RetryBackoff {
    fn after_failure(previous: Option<&Self>, interval: Duration) -> Self {
        let base_delay = previous
            .map_or(interval, |previous| previous.delay.saturating_mul(2))
            .min(MAX_RECONNECT_DELAY);
        let base_ms = base_delay.as_millis().min(u64::MAX as u128) as u64;
        let jitter_range = base_ms / 4;
        let jittered_ms = if jitter_range > 0 {
            let min_ms = base_ms.saturating_sub(jitter_range).max(1);
            let max_ms = base_ms.saturating_add(jitter_range);
            rand::rng().random_range(min_ms..=max_ms)
        } else {
            base_ms
        };
        Self {
            retry_at: time::Instant::now() + Duration::from_millis(jittered_ms),
            delay: base_delay,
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

#[cfg(test)]
pub(super) async fn resolve_reconnect_ip_versions(
    url: &Url,
    connect_timeout: Duration,
    context: crate::socket::SocketContext,
    dns: &dyn crate::host::dns::DnsResolver,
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
        crate::connectivity::resolve_url_addrs(
            url,
            manual_default_port(url),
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
    P: ManualConnectorPeer + 'static,
{
    validate_manual_url(&url)?;
    let dialer = &data.dialer;
    let connect_timeout = dialer
        .options
        .connect_timeout(&url, dialer.protocol.as_ref());
    tracing::debug!(%url, "manual reconnect start");
    let discovery_start = Instant::now();
    let endpoint = Arc::new(
        with_timeout_budget(
            "discover",
            discovery_start,
            connect_timeout,
            dialer.resolve_endpoint(&url),
        )
        .await
        .inspect_err(|error| emit_connect_error(&data, &url, IpVersion::Both, error))?,
    );
    let remaining = connect_timeout.saturating_sub(discovery_start.elapsed());
    let uses_external_tunnel = dialer.host.supports_external_tunnel(endpoint.url.scheme());
    if endpoint.url.scheme() == "ring" || uses_external_tunnel {
        return reconnect_target(&data, &url, &endpoint, None, IpVersion::Both, remaining)
            .await
            .inspect_err(|error| emit_connect_error(&data, &url, IpVersion::Both, error));
    }

    let transport = ManualTransport::from_url(&endpoint.url)?;
    if transport == ManualTransport::ByteStream {
        return reconnect_target(&data, &url, &endpoint, None, IpVersion::Both, remaining)
            .await
            .inspect_err(|error| emit_connect_error(&data, &url, IpVersion::Both, error));
    }

    let peer = data
        .peer
        .upgrade()
        .ok_or_else(|| anyhow::anyhow!("peer manager is gone, cannot resolve connector"))?;
    let resolve_start = Instant::now();
    let resolved_addrs = with_timeout_budget(
        "resolve",
        resolve_start,
        remaining,
        resolve_remote_addrs(
            peer.as_ref(),
            dialer.host.as_ref(),
            dialer.dns.as_ref(),
            &endpoint.url,
            manual_default_port(&endpoint.url),
            dialer.options.socket_context(transport, IpVersion::Both),
        ),
    )
    .await
    .inspect_err(|error| emit_connect_error(&data, &url, IpVersion::Both, error))?;
    drop(peer);

    let candidates = interleave_happy_eyeballs(resolved_addrs, MAX_HAPPY_EYEBALLS_CANDIDATES);
    if candidates.is_empty() {
        let error = anyhow::anyhow!("cannot get IP from URL");
        emit_connect_error(&data, &url, IpVersion::Both, &error);
        return Err(error);
    }

    let dial_remaining = remaining.saturating_sub(resolve_start.elapsed());
    if candidates.len() == 1 {
        let addr = candidates[0];
        let ip_version = addr_ip_version(addr);
        return reconnect_target(
            &data,
            &url,
            &endpoint,
            Some(addr),
            ip_version,
            dial_remaining,
        )
        .await
        .inspect_err(|error| emit_connect_error(&data, &url, ip_version, error));
    }

    // RFC 8305 Happy Eyeballs：交错错峰发起 V6/V4 拨号，首个成功即取消其余候选。
    let mut candidates_iter = candidates.into_iter();
    let mut tasks: JoinSet<(IpVersion, anyhow::Result<()>)> = JoinSet::new();
    let mut last_error = anyhow::anyhow!("cannot get IP from URL");

    let spawn_next = |tasks: &mut JoinSet<(IpVersion, anyhow::Result<()>)>, addr: SocketAddr| {
        let task_data = data.clone();
        let task_url = url.clone();
        let task_endpoint = endpoint.clone();
        let ip_version = addr_ip_version(addr);
        tasks.spawn(async move {
            let res = reconnect_target(
                &task_data,
                &task_url,
                &task_endpoint,
                Some(addr),
                ip_version,
                dial_remaining,
            )
            .await;
            (ip_version, res)
        });
    };

    if let Some(first) = candidates_iter.next() {
        spawn_next(&mut tasks, first);
    }

    let mut next_candidate = candidates_iter.next();
    while !tasks.is_empty() || next_candidate.is_some() {
        if let Some(addr) = next_candidate {
            tokio::select! {
                result = tasks.join_next(), if !tasks.is_empty() => {
                    match result {
                        Some(Ok((_, Ok(())))) => {
                            tasks.abort_all();
                            return Ok(());
                        }
                        Some(Ok((ip_version, Err(error)))) => {
                            emit_connect_error(&data, &url, ip_version, &error);
                            last_error = error;
                            // 当前候选立即失败时，不再等待 250ms，马上启动下一个候选。
                            spawn_next(&mut tasks, addr);
                            next_candidate = candidates_iter.next();
                        }
                        Some(Err(join_err)) => {
                            last_error = anyhow::anyhow!("reconnect task panicked: {join_err}");
                            spawn_next(&mut tasks, addr);
                            next_candidate = candidates_iter.next();
                        }
                        None => {
                            spawn_next(&mut tasks, addr);
                            next_candidate = candidates_iter.next();
                        }
                    }
                }
                _ = crate::foundation::time::sleep(HAPPY_EYEBALLS_STAGGER) => {
                    spawn_next(&mut tasks, addr);
                    next_candidate = candidates_iter.next();
                }
            }
        } else if let Some(result) = tasks.join_next().await {
            match result {
                Ok((_, Ok(()))) => {
                    tasks.abort_all();
                    return Ok(());
                }
                Ok((ip_version, Err(error))) => {
                    emit_connect_error(&data, &url, ip_version, &error);
                    last_error = error;
                }
                Err(join_err) => {
                    last_error = anyhow::anyhow!("reconnect task panicked: {join_err}");
                }
            }
        }
    }

    Err(last_error)
}

fn addr_ip_version(addr: SocketAddr) -> IpVersion {
    if addr.is_ipv6() {
        IpVersion::V6
    } else {
        IpVersion::V4
    }
}

async fn reconnect_target<H, P>(
    data: &ManualConnectorData<H, P>,
    requested_url: &Url,
    endpoint: &ResolvedManualEndpoint,
    remote_addr: Option<SocketAddr>,
    _ip_version: IpVersion,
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
    let resolved = match (transport, remote_addr) {
        (Some(transport), Some(remote_addr)) if transport != ManualTransport::ByteStream => {
            let bind_addrs = if dialer.options.bind_device
                && dialer.options.allow_interface_bind
                && transport.supports_interface_bind()
            {
                let peer = data.peer.upgrade().ok_or_else(|| {
                    anyhow::anyhow!("peer manager is gone, cannot resolve connector")
                })?;
                with_timeout_budget(
                    "resolve",
                    started_at,
                    connect_timeout,
                    collect_bind_addrs(
                        peer.as_ref(),
                        dialer.host.as_ref(),
                        transport.is_udp(),
                        remote_addr,
                    ),
                )
                .await?
            } else {
                Vec::new()
            };
            Some((remote_addr, bind_addrs))
        }
        _ => None,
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
