use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    net::SocketAddr,
    sync::{Arc, Weak},
    time::Duration,
};

use parking_lot::Mutex;
use rand::RngExt as _;
use tokio::task::JoinSet;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use url::Url;

use crate::{
    connectivity::{
        peer::ManualConnectorPeer,
        transport::{self, ConnectedTransport, IpTransport},
    },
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
        ResolvedManualEndpoint, ResolvedManualTunnel, collect_bind_addrs, convert_idn_to_ascii,
        interleave_happy_eyeballs, resolve_remote_addrs, with_timeout_budget,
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum ConnectorPhase {
    #[default]
    Idle,
    Reconnecting,
    RemovedWhileReconnecting,
}

#[derive(Default)]
pub(super) struct ConnectorEntry {
    pub(super) phase: ConnectorPhase,
    pub(super) retry: Option<RetryBackoff>,
}

#[derive(Default)]
pub(super) struct ManualConnectorState {
    pub(super) entries: Mutex<BTreeMap<Url, ConnectorEntry>>,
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
        let mut entries = self.state.entries.lock();
        let Some(entry) = entries.get_mut(&self.url) else {
            return;
        };
        if entry.phase != ConnectorPhase::Reconnecting {
            return;
        }
        match result {
            Ok(()) => {
                entry.retry = None;
            }
            Err(error) => {
                if entry.retry.is_none() {
                    tracing::warn!(target: "CORE::INSTANCE::CONNECTION", url = %self.url, error = %format_args!("{error:#}"), "manual connection failed; retrying");
                }
                entry.retry = Some(RetryBackoff::after_failure(entry.retry.as_ref(), interval));
            }
        }
    }
}

impl Drop for ReconnectReservation {
    fn drop(&mut self) {
        if finish_reconnect_attempt(&mut self.state.entries.lock(), &self.url) {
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

        restore_interrupted_connectors(&data.state);
    }
}

fn finish_reconnect_attempt(entries: &mut BTreeMap<Url, ConnectorEntry>, url: &Url) -> bool {
    match entries.entry(url.clone()) {
        Entry::Occupied(mut entry) => match entry.get().phase {
            ConnectorPhase::Reconnecting => {
                entry.get_mut().phase = ConnectorPhase::Idle;
                false
            }
            ConnectorPhase::RemovedWhileReconnecting => {
                entry.remove();
                true
            }
            ConnectorPhase::Idle => false,
        },
        Entry::Vacant(_) => false,
    }
}

pub(super) fn restore_interrupted_connectors(state: &ManualConnectorState) {
    state.entries.lock().retain(|_, entry| match entry.phase {
        ConnectorPhase::Idle => true,
        ConnectorPhase::Reconnecting => {
            entry.phase = ConnectorPhase::Idle;
            true
        }
        ConnectorPhase::RemovedWhileReconnecting => false,
    });
}

pub(super) fn take_dead_connectors_for_reconnect(
    state: &ManualConnectorState,
    is_alive: impl Fn(&Url) -> bool,
) -> BTreeSet<Url> {
    let mut entries = state.entries.lock();
    let now = time::Instant::now();
    let mut dead_connectors = BTreeSet::new();
    for (url, entry) in entries.iter_mut() {
        if entry.phase != ConnectorPhase::Idle {
            continue;
        }
        if is_alive(url) {
            entry.retry = None;
        } else if entry
            .retry
            .as_ref()
            .is_none_or(|retry| now >= retry.retry_at)
        {
            entry.phase = ConnectorPhase::Reconnecting;
            dead_connectors.insert(url.clone());
        }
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

#[derive(Clone, Copy)]
enum DialTarget {
    Ring,
    ExternalTunnel,
    ByteStream,
    Ip {
        transport: IpTransport,
        remote_addr: SocketAddr,
    },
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
    let ip_transport = if endpoint.url.scheme() == "ring" {
        return reconnect_target(&data, &url, &endpoint, DialTarget::Ring, remaining)
            .await
            .inspect_err(|error| emit_connect_error(&data, &url, IpVersion::Both, error));
    } else if dialer.host.supports_external_tunnel(endpoint.url.scheme()) {
        return reconnect_target(
            &data,
            &url,
            &endpoint,
            DialTarget::ExternalTunnel,
            remaining,
        )
        .await
        .inspect_err(|error| emit_connect_error(&data, &url, IpVersion::Both, error));
    } else {
        if !dialer.protocol.supports_scheme(endpoint.url.scheme()) {
            let error = anyhow::anyhow!(
                "unsupported client protocol upgrader: {}",
                endpoint.url.scheme()
            );
            emit_connect_error(&data, &url, IpVersion::Both, &error);
            return Err(error);
        }
        match ManualTransport::from_url(&endpoint.url)? {
            ManualTransport::ByteStream => {
                return reconnect_target(&data, &url, &endpoint, DialTarget::ByteStream, remaining)
                    .await
                    .inspect_err(|error| emit_connect_error(&data, &url, IpVersion::Both, error));
            }
            ManualTransport::Ip(transport) => transport,
        }
    };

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
            dialer
                .options
                .socket_context(ManualTransport::Ip(ip_transport), IpVersion::Both),
        ),
    )
    .await
    .inspect_err(|error| emit_connect_error(&data, &url, IpVersion::Both, error))?;
    drop(peer);

    let candidates = interleave_happy_eyeballs(resolved_addrs, MAX_HAPPY_EYEBALLS_CANDIDATES);
    let dial_remaining = remaining.saturating_sub(resolve_start.elapsed());
    if candidates.len() == 1 {
        let remote_addr = candidates[0];
        let ip_version = addr_ip_version(remote_addr);
        return reconnect_target(
            &data,
            &url,
            &endpoint,
            DialTarget::Ip {
                transport: ip_transport,
                remote_addr,
            },
            dial_remaining,
        )
        .await
        .inspect_err(|error| emit_connect_error(&data, &url, ip_version, error));
    }

    // RFC 8305 Happy Eyeballs：共享总截止时间交错并发拨号，首个成功即取消其余候选。
    let dial_deadline = Instant::now() + dial_remaining;
    match crate::connectivity::resolve::race_staggered(
        candidates,
        HAPPY_EYEBALLS_STAGGER,
        None,
        |remote_addr| {
            let task_data = data.clone();
            let task_url = url.clone();
            let task_endpoint = endpoint.clone();
            let ip_version = addr_ip_version(remote_addr);
            let candidate_budget = dial_deadline.saturating_duration_since(Instant::now());
            async move {
                reconnect_target(
                    &task_data,
                    &task_url,
                    &task_endpoint,
                    DialTarget::Ip {
                        transport: ip_transport,
                        remote_addr,
                    },
                    candidate_budget,
                )
                .await
                .map_err(|error| (ip_version, error))
            }
        },
        |(ip_version, error)| emit_connect_error(&data, &url, *ip_version, error),
    )
    .await
    {
        Ok(()) => Ok(()),
        Err(Some((_, error))) => Err(error),
        Err(None) => Err(anyhow::anyhow!("cannot get IP from URL")),
    }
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
    target: DialTarget,
    connect_timeout: Duration,
) -> anyhow::Result<()>
where
    H: ManualConnectorHost,
    P: ManualConnectorPeer,
{
    let started_at = Instant::now();
    let dialer = &data.dialer;
    let bind_addrs = match target {
        DialTarget::Ip {
            transport,
            remote_addr,
        } if dialer.options.bind_device
            && dialer.options.allow_interface_bind
            && transport.supports_interface_bind() =>
        {
            let peer = data
                .peer
                .upgrade()
                .ok_or_else(|| anyhow::anyhow!("peer manager is gone, cannot resolve connector"))?;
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
        }
        _ => Vec::new(),
    };
    data.events.emit(CoreEvent::ManualConnecting {
        url: requested_url.clone(),
    });

    let mut interface_connect_pending = false;
    let tunnel = with_timeout_budget("connect", started_at, connect_timeout, async {
        let connected = match target {
            DialTarget::Ring => {
                return connect_ring_tunnel(&dialer.ring_registry, &endpoint.url);
            }
            DialTarget::ExternalTunnel => {
                return dialer
                    .host
                    .connect_external_tunnel(&endpoint.url)
                    .await?
                    .ok_or_else(|| {
                        anyhow::anyhow!("host did not provide external tunnel for {}", endpoint.url)
                    });
            }
            DialTarget::ByteStream => ConnectedTransport::ByteStream(
                dialer.host.connect_byte_stream(&endpoint.url).await?,
            ),
            DialTarget::Ip {
                transport,
                remote_addr,
            } => {
                interface_connect_pending = !bind_addrs.is_empty();
                let result = transport::connect_ip_transport(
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
