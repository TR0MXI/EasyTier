use std::{
    collections::HashMap,
    fmt,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};

use anyhow::{Context, anyhow, bail};
use async_trait::async_trait;
use easytier_core::connectivity::hole_punch::port_mapping::{
    ActiveUdpPortMapping as CoreActiveUdpPortMapping, UdpPortMappingAttemptError,
    UdpPortMappingBackend, UdpPortMappingLifecycle,
};
use natpmp::{Protocol as NatPmpProtocol, Response as NatPmpResponse, new_natpmp_async_with};
use parking_lot::Mutex;
use tokio::net::UdpSocket;

use crate::igd_next::{
    AddAnyPortError, Gateway, PortMappingProtocol, SearchOptions, search_gateway,
};

use super::netns::NetNS;

const UPNP_SEARCH_TIMEOUT: Duration = Duration::from_secs(1);
const UPNP_SEARCH_RESPONSE_TIMEOUT: Duration = Duration::from_millis(300);
const NAT_PMP_RESPONSE_TIMEOUT: Duration = Duration::from_secs(1);
const UPNP_LEASE_DURATION_SECS: u32 = 300;
const UPNP_DESCRIPTION: &str = "EasyTier udp hole punch";
const GATEWAY_POSITIVE_CACHE_TTL: Duration = Duration::from_secs(120);
const GATEWAY_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(60);
const MAX_GATEWAY_CACHE_ENTRIES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct GatewayCacheKey {
    netns: Option<String>,
    gateway_ip: Ipv4Addr,
}

#[derive(Default)]
struct GatewayCacheEntry {
    igd_gateway: Option<(Arc<Gateway>, Instant)>,
    igd_failed_until: Option<Instant>,
    nat_pmp_failed_until: Option<Instant>,
}

#[derive(Default)]
struct GatewayCache {
    entries: HashMap<GatewayCacheKey, GatewayCacheEntry>,
}

impl GatewayCache {
    fn entry_mut(&mut self, key: GatewayCacheKey) -> &mut GatewayCacheEntry {
        if self.entries.len() >= MAX_GATEWAY_CACHE_ENTRIES && !self.entries.contains_key(&key) {
            self.entries.clear();
        }
        self.entries.entry(key).or_default()
    }

    fn get_igd(
        &mut self,
        key: &GatewayCacheKey,
        now: Instant,
    ) -> Result<Option<Arc<Gateway>>, anyhow::Error> {
        let Some(entry) = self.entries.get_mut(key) else {
            return Ok(None);
        };
        if let Some(until) = entry.igd_failed_until {
            if now < until {
                bail!(
                    "igd discovery negatively cached for gateway {}",
                    key.gateway_ip
                );
            }
            entry.igd_failed_until = None;
        }
        if let Some((gateway, cached_at)) = &entry.igd_gateway {
            if now.saturating_duration_since(*cached_at) < GATEWAY_POSITIVE_CACHE_TTL {
                return Ok(Some(gateway.clone()));
            }
            entry.igd_gateway = None;
        }
        Ok(None)
    }

    fn record_igd_success(&mut self, key: GatewayCacheKey, gateway: Arc<Gateway>, now: Instant) {
        let entry = self.entry_mut(key);
        entry.igd_gateway = Some((gateway, now));
        entry.igd_failed_until = None;
    }

    fn record_igd_failure(&mut self, key: GatewayCacheKey, now: Instant) {
        let entry = self.entry_mut(key);
        entry.igd_gateway = None;
        entry.igd_failed_until = Some(now + GATEWAY_NEGATIVE_CACHE_TTL);
    }

    fn check_nat_pmp_negative(
        &mut self,
        key: &GatewayCacheKey,
        now: Instant,
    ) -> anyhow::Result<()> {
        if let Some(entry) = self.entries.get_mut(key)
            && let Some(until) = entry.nat_pmp_failed_until
        {
            if now < until {
                bail!("nat-pmp negatively cached for gateway {}", key.gateway_ip);
            }
            entry.nat_pmp_failed_until = None;
        }
        Ok(())
    }

    fn record_nat_pmp_success(&mut self, key: &GatewayCacheKey) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.nat_pmp_failed_until = None;
        }
    }

    fn record_nat_pmp_failure(&mut self, key: GatewayCacheKey, now: Instant) {
        let entry = self.entry_mut(key);
        entry.nat_pmp_failed_until = Some(now + GATEWAY_NEGATIVE_CACHE_TTL);
    }
}

static GATEWAY_CACHE: LazyLock<Mutex<GatewayCache>> =
    LazyLock::new(|| Mutex::new(GatewayCache::default()));

/// 读取当前线程所在网络命名空间的默认网关作为缓存键。
/// 调用方若需切入非默认 netns，必须在专用线程上预先进入 `net_ns.guard()`。
fn gateway_cache_key_current_thread(net_ns: &NetNS) -> Option<GatewayCacheKey> {
    let gateway_ip = default_gateway().ok()?;
    Some(GatewayCacheKey {
        netns: net_ns.name(),
        gateway_ip,
    })
}

fn cache_get_igd(key: &GatewayCacheKey) -> Result<Option<Arc<Gateway>>, anyhow::Error> {
    GATEWAY_CACHE.lock().get_igd(key, Instant::now())
}

fn cache_record_igd_success(key: GatewayCacheKey, gateway: Arc<Gateway>) {
    GATEWAY_CACHE
        .lock()
        .record_igd_success(key, gateway, Instant::now());
}

fn cache_record_igd_failure(key: GatewayCacheKey) {
    GATEWAY_CACHE.lock().record_igd_failure(key, Instant::now());
}

fn cache_check_nat_pmp_negative(key: &GatewayCacheKey) -> anyhow::Result<()> {
    GATEWAY_CACHE
        .lock()
        .check_nat_pmp_negative(key, Instant::now())
}

fn cache_record_nat_pmp_success(key: &GatewayCacheKey) {
    GATEWAY_CACHE.lock().record_nat_pmp_success(key);
}

fn cache_record_nat_pmp_failure(key: GatewayCacheKey) {
    GATEWAY_CACHE
        .lock()
        .record_nat_pmp_failure(key, Instant::now());
}

/// IPv4 default gateway of the calling thread's network namespace.
fn default_gateway() -> anyhow::Result<Ipv4Addr> {
    cfg_select! {
        target_os = "linux" => {
            // natpmp/netdev read /proc/net/route, which follows the thread-group
            // leader's namespace. Port mapping may run on a thread that entered
            // the instance namespace with setns, so read this thread's view.
            let routes = std::fs::read_to_string("/proc/thread-self/net/route")
                .context("read /proc/thread-self/net/route")?;
            parse_default_gateway(&routes)
                .ok_or_else(|| anyhow!("no IPv4 default gateway in the current network namespace"))
        },
        _ => natpmp::get_default_gateway().map_err(anyhow::Error::from),
    }
}

/// Picks the lowest-metric usable default route from `/proc/net/route` content.
#[cfg(any(target_os = "linux", test))]
fn parse_default_gateway(routes: &str) -> Option<Ipv4Addr> {
    const RTF_UP_GATEWAY: u32 = 0x1 | 0x2;
    routes
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() < 8 {
                return None;
            }
            let hex = |field: &str| u32::from_str_radix(field, 16).ok();
            let destination = hex(fields[1])?;
            let gateway = hex(fields[2])?;
            let flags = hex(fields[3])?;
            let metric = fields[6].parse::<u32>().ok()?;
            let mask = hex(fields[7])?;
            // Addresses are printed as the raw in-memory (network-order) u32.
            (destination == 0
                && mask == 0
                && gateway != 0
                && flags & RTF_UP_GATEWAY == RTF_UP_GATEWAY)
                .then(|| (metric, Ipv4Addr::from(gateway.to_ne_bytes())))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, gateway)| gateway)
}

async fn new_protected_natpmp(
    gateway: Option<Ipv4Addr>,
) -> anyhow::Result<natpmp::NatpmpAsync<UdpSocket>> {
    let gateway = gateway.map(Ok).unwrap_or_else(default_gateway)?;
    let gateway_addr = SocketAddr::V4(SocketAddrV4::new(gateway, natpmp::NATPMP_PORT));
    let socket = crate::socket::udp::create_udp_socket(
        &easytier_core::socket::udp::UdpBindOptions::direct_connect()
            .with_local_addr(Some(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))),
    )
    .await
    .context("create protected nat-pmp socket")?;
    socket
        .connect(gateway_addr)
        .await
        .with_context(|| format!("connect nat-pmp socket to gateway {gateway}"))?;
    Ok(new_natpmp_async_with(socket, gateway))
}

enum PortMappingBackend {
    NatPmp { gateway: Ipv4Addr },
    Igd { gateway: Arc<Gateway> },
}

struct ActiveUdpPortMapping {
    backend: PortMappingBackend,
    local_listener: url::Url,
    local_addr: SocketAddr,
    gateway_external_port: u16,
}

impl fmt::Debug for ActiveUdpPortMapping {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveUdpPortMapping")
            .field("backend", &self.core_backend())
            .field("local_listener", &self.local_listener)
            .field("local_addr", &self.local_addr)
            .field("gateway_external_port", &self.gateway_external_port)
            .finish()
    }
}

impl ActiveUdpPortMapping {
    fn core_backend(&self) -> UdpPortMappingBackend {
        match self.backend {
            PortMappingBackend::Igd { .. } => UdpPortMappingBackend::Igd,
            PortMappingBackend::NatPmp { .. } => UdpPortMappingBackend::NatPmp,
        }
    }

    async fn discover_nat_pmp_gateway(
        net_ns: &NetNS,
        local_listener: &url::Url,
    ) -> anyhow::Result<(Ipv4Addr, SocketAddr, Option<GatewayCacheKey>)> {
        let cache_key = gateway_cache_key_current_thread(net_ns);
        if let Some(key) = &cache_key {
            cache_check_nat_pmp_negative(key)?;
        }
        let client = new_protected_natpmp(None)
            .await
            .context("create nat-pmp client")?;
        let gateway = *client.gateway();
        let gateway_addr = SocketAddr::V4(SocketAddrV4::new(gateway, natpmp::NATPMP_PORT));
        let local_addr = resolve_internal_addr(gateway_addr, local_listener).await?;
        Ok((gateway, local_addr, cache_key))
    }

    async fn establish_via_nat_pmp(
        local_listener: &url::Url,
        gateway: Ipv4Addr,
        local_addr: SocketAddr,
    ) -> anyhow::Result<Self> {
        let gateway_external_port =
            add_udp_mapping_port_nat_pmp(gateway, local_addr, local_listener)
                .await
                .with_context(|| {
                    format!("map udp socket for {local_listener} via nat-pmp gateway {gateway}")
                })?;

        Ok(Self {
            backend: PortMappingBackend::NatPmp { gateway },
            local_listener: local_listener.clone(),
            local_addr,
            gateway_external_port,
        })
    }

    async fn discover_igd_gateway(
        net_ns: &NetNS,
        local_listener: &url::Url,
    ) -> anyhow::Result<(Arc<Gateway>, SocketAddr, Option<GatewayCacheKey>)> {
        let cache_key = gateway_cache_key_current_thread(net_ns);
        if let Some(key) = &cache_key
            && let Some(cached) = cache_get_igd(key)?
        {
            let local_addr = resolve_internal_addr(cached.addr, local_listener).await?;
            return Ok((cached, local_addr, cache_key));
        }

        let gateway = match search_gateway(SearchOptions {
            timeout: Some(UPNP_SEARCH_TIMEOUT),
            single_search_timeout: Some(UPNP_SEARCH_RESPONSE_TIMEOUT),
            ..Default::default()
        })
        .await
        .with_context(|| format!("search igd gateway for {local_listener}"))
        {
            Ok(gateway) => Arc::new(gateway),
            Err(err) => {
                if let Some(key) = cache_key {
                    cache_record_igd_failure(key);
                }
                return Err(err);
            }
        };
        if let Some(key) = cache_key.clone() {
            cache_record_igd_success(key, gateway.clone());
        }
        let local_addr = resolve_internal_addr(gateway.addr, local_listener).await?;

        Ok((gateway, local_addr, cache_key))
    }

    async fn establish_via_igd(
        local_listener: &url::Url,
        gateway: Arc<Gateway>,
        local_addr: SocketAddr,
    ) -> anyhow::Result<Self> {
        let gateway_external_port =
            add_udp_mapping_port_igd(gateway.as_ref(), local_addr, local_listener)
                .await
                .with_context(|| {
                    format!(
                        "map udp socket for {local_listener} via gateway {}",
                        gateway.addr
                    )
                })?;

        Ok(Self {
            backend: PortMappingBackend::Igd { gateway },
            local_listener: local_listener.clone(),
            local_addr,
            gateway_external_port,
        })
    }

    async fn renew(&self) -> anyhow::Result<()> {
        match &self.backend {
            PortMappingBackend::NatPmp { gateway } => {
                renew_udp_mapping_nat_pmp(
                    *gateway,
                    self.local_addr,
                    self.gateway_external_port,
                    &self.local_listener,
                )
                .await
            }
            PortMappingBackend::Igd { gateway } => {
                renew_udp_mapping_igd(
                    gateway.as_ref(),
                    self.local_addr,
                    self.gateway_external_port,
                    &self.local_listener,
                )
                .await
            }
        }
    }

    async fn remove(&self) -> anyhow::Result<()> {
        match &self.backend {
            PortMappingBackend::NatPmp { gateway } => {
                remove_udp_mapping_nat_pmp(
                    *gateway,
                    self.local_addr,
                    self.gateway_external_port,
                    &self.local_listener,
                )
                .await
            }
            PortMappingBackend::Igd { gateway } => {
                remove_udp_mapping_igd(
                    gateway.as_ref(),
                    self.gateway_external_port,
                    &self.local_listener,
                )
                .await
            }
        }
    }
}

#[async_trait]
impl CoreActiveUdpPortMapping for ActiveUdpPortMapping {
    fn backend(&self) -> UdpPortMappingBackend {
        self.core_backend()
    }

    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn gateway_external_port(&self) -> u16 {
        self.gateway_external_port
    }

    async fn renew(&self) -> anyhow::Result<()> {
        ActiveUdpPortMapping::renew(self).await
    }

    async fn remove(&self) -> anyhow::Result<()> {
        ActiveUdpPortMapping::remove(self).await
    }
}

pub(crate) async fn establish_udp_port_mapping(
    net_ns: NetNS,
    backend: UdpPortMappingBackend,
    local_listener: url::Url,
) -> Result<Box<dyn CoreActiveUdpPortMapping>, UdpPortMappingAttemptError> {
    let mapping = match backend {
        UdpPortMappingBackend::Igd => {
            let (gateway, local_addr, cache_key) =
                discover_igd_gateway_in_netns(net_ns.clone(), local_listener.clone())
                    .await
                    .map_err(UdpPortMappingAttemptError::discovery)?;
            match establish_igd_mapping_in_netns(net_ns, local_listener, gateway, local_addr).await
            {
                Ok(mapping) => mapping,
                Err(err) => {
                    if let Some(key) = cache_key {
                        cache_record_igd_failure(key);
                    }
                    return Err(UdpPortMappingAttemptError::establishment(err));
                }
            }
        }
        UdpPortMappingBackend::NatPmp => {
            let (gateway, local_addr, cache_key) =
                discover_nat_pmp_gateway_in_netns(net_ns.clone(), local_listener.clone())
                    .await
                    .map_err(UdpPortMappingAttemptError::discovery)?;
            match establish_nat_pmp_mapping_in_netns(net_ns, local_listener, gateway, local_addr)
                .await
            {
                Ok(mapping) => {
                    if let Some(key) = &cache_key {
                        cache_record_nat_pmp_success(key);
                    }
                    mapping
                }
                Err(err) => {
                    if let Some(key) = cache_key {
                        cache_record_nat_pmp_failure(key);
                    }
                    return Err(UdpPortMappingAttemptError::establishment(err));
                }
            }
        }
    };
    Ok(Box::new(mapping))
}

pub(crate) fn spawn_udp_port_mapping_lifecycle(
    net_ns: NetNS,
    local_listener: url::Url,
    lifecycle: UdpPortMappingLifecycle,
) {
    if should_run_port_mapping_in_dedicated_thread(&net_ns) {
        tokio::task::spawn_blocking(move || {
            let _g = net_ns.guard();
            match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime.block_on(lifecycle),
                Err(err) => tracing::error!(
                    ?err,
                    %local_listener,
                    "failed to build runtime for udp port mapping renew task"
                ),
            }
        });
    } else {
        tokio::spawn(lifecycle);
    }
}

async fn discover_igd_gateway_in_netns(
    net_ns: NetNS,
    local_listener: url::Url,
) -> anyhow::Result<(Arc<Gateway>, SocketAddr, Option<GatewayCacheKey>)> {
    if !should_run_port_mapping_in_dedicated_thread(&net_ns) {
        return ActiveUdpPortMapping::discover_igd_gateway(&net_ns, &local_listener).await;
    }

    tokio::task::spawn_blocking(move || {
        let _g = net_ns.guard();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("build runtime for igd gateway discovery")?
            .block_on(ActiveUdpPortMapping::discover_igd_gateway(
                &net_ns,
                &local_listener,
            ))
    })
    .await
    .context("join igd gateway discovery task")?
}

async fn establish_igd_mapping_in_netns(
    net_ns: NetNS,
    local_listener: url::Url,
    gateway: Arc<Gateway>,
    local_addr: SocketAddr,
) -> anyhow::Result<ActiveUdpPortMapping> {
    if !should_run_port_mapping_in_dedicated_thread(&net_ns) {
        return ActiveUdpPortMapping::establish_via_igd(&local_listener, gateway, local_addr).await;
    }

    tokio::task::spawn_blocking(move || {
        let _g = net_ns.guard();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("build runtime for igd mapping establishment")?
            .block_on(ActiveUdpPortMapping::establish_via_igd(
                &local_listener,
                gateway,
                local_addr,
            ))
    })
    .await
    .context("join igd mapping establishment task")?
}

async fn discover_nat_pmp_gateway_in_netns(
    net_ns: NetNS,
    local_listener: url::Url,
) -> anyhow::Result<(Ipv4Addr, SocketAddr, Option<GatewayCacheKey>)> {
    if !should_run_port_mapping_in_dedicated_thread(&net_ns) {
        return ActiveUdpPortMapping::discover_nat_pmp_gateway(&net_ns, &local_listener).await;
    }

    tokio::task::spawn_blocking(move || {
        let _g = net_ns.guard();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("build runtime for nat-pmp gateway discovery")?
            .block_on(ActiveUdpPortMapping::discover_nat_pmp_gateway(
                &net_ns,
                &local_listener,
            ))
    })
    .await
    .context("join nat-pmp gateway discovery task")?
}

async fn establish_nat_pmp_mapping_in_netns(
    net_ns: NetNS,
    local_listener: url::Url,
    gateway: Ipv4Addr,
    local_addr: SocketAddr,
) -> anyhow::Result<ActiveUdpPortMapping> {
    if !should_run_port_mapping_in_dedicated_thread(&net_ns) {
        return ActiveUdpPortMapping::establish_via_nat_pmp(&local_listener, gateway, local_addr)
            .await;
    }

    tokio::task::spawn_blocking(move || {
        let _g = net_ns.guard();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("build runtime for nat-pmp mapping establishment")?
            .block_on(ActiveUdpPortMapping::establish_via_nat_pmp(
                &local_listener,
                gateway,
                local_addr,
            ))
    })
    .await
    .context("join nat-pmp mapping establishment task")?
}

fn should_run_port_mapping_in_dedicated_thread(net_ns: &NetNS) -> bool {
    net_ns.name().is_some()
}

async fn add_udp_mapping_port_igd(
    gateway: &Gateway,
    local_addr: SocketAddr,
    local_listener: &url::Url,
) -> anyhow::Result<u16> {
    match gateway
        .add_any_port(
            PortMappingProtocol::Udp,
            local_addr,
            UPNP_LEASE_DURATION_SECS,
            UPNP_DESCRIPTION,
        )
        .await
    {
        Ok(external_port) => Ok(external_port),
        Err(AddAnyPortError::RequestError(err)) => {
            tracing::debug!(
                ?err,
                %local_listener,
                gateway = %gateway.addr,
                %local_addr,
                "igd any-port udp mapping failed, retry with same-port mapping"
            );

            gateway
                .add_port(
                    PortMappingProtocol::Udp,
                    local_addr.port(),
                    local_addr,
                    UPNP_LEASE_DURATION_SECS,
                    UPNP_DESCRIPTION,
                )
                .await
                .map(|_| local_addr.port())
                .map_err(|same_port_err| {
                    anyhow!(
                        "igd udp mapping failed for {local_listener}: any-port error: {err}; same-port error: {same_port_err}"
                    )
                })
        }
        Err(err) => Err(err.into()),
    }
}

async fn add_udp_mapping_port_nat_pmp(
    gateway: Ipv4Addr,
    local_addr: SocketAddr,
    local_listener: &url::Url,
) -> anyhow::Result<u16> {
    match request_nat_pmp_mapping(gateway, local_addr.port(), 0, UPNP_LEASE_DURATION_SECS).await {
        Ok(external_port) => Ok(external_port),
        Err(any_port_err) => {
            if any_port_err
                .chain()
                .any(|cause| cause.is::<tokio::time::error::Elapsed>())
            {
                return Err(any_port_err);
            }
            tracing::debug!(
                ?any_port_err,
                %local_listener,
                gateway = %gateway,
                %local_addr,
                "nat-pmp any-port udp mapping failed, retry with same-port mapping"
            );

            request_nat_pmp_mapping(
                gateway,
                local_addr.port(),
                local_addr.port(),
                UPNP_LEASE_DURATION_SECS,
            )
            .await
            .map_err(|same_port_err| {
                anyhow!(
                    "nat-pmp udp mapping failed for {local_listener}: any-port error: {any_port_err}; same-port error: {same_port_err}"
                )
            })
        }
    }
}

async fn request_nat_pmp_mapping(
    gateway: Ipv4Addr,
    private_port: u16,
    public_port: u16,
    lifetime_secs: u32,
) -> anyhow::Result<u16> {
    let client = new_protected_natpmp(Some(gateway))
        .await
        .with_context(|| format!("create nat-pmp client for gateway {gateway}"))?;
    client
        .send_port_mapping_request(
            NatPmpProtocol::UDP,
            private_port,
            public_port,
            lifetime_secs,
        )
        .await
        .with_context(|| {
            format!(
                "send nat-pmp udp mapping request private_port={private_port} public_port={public_port} gateway={gateway}"
            )
        })?;

    let response = tokio::time::timeout(NAT_PMP_RESPONSE_TIMEOUT, client.read_response_or_retry())
        .await
        .with_context(|| {
            format!(
                "wait nat-pmp udp mapping response private_port={private_port} gateway={gateway}"
            )
        })?
        .map_err(anyhow::Error::from)
        .with_context(|| {
            format!(
                "read nat-pmp udp mapping response private_port={private_port} gateway={gateway}"
            )
        })?;

    match response {
        NatPmpResponse::UDP(mapping) | NatPmpResponse::TCP(mapping) => Ok(mapping.public_port()),
        NatPmpResponse::Gateway(_) => {
            bail!("unexpected nat-pmp gateway response for udp mapping request")
        }
    }
}

async fn renew_udp_mapping_nat_pmp(
    gateway: Ipv4Addr,
    local_addr: SocketAddr,
    external_port: u16,
    local_listener: &url::Url,
) -> anyhow::Result<()> {
    request_nat_pmp_mapping(
        gateway,
        local_addr.port(),
        external_port,
        UPNP_LEASE_DURATION_SECS,
    )
    .await
    .map(|_| ())
    .with_context(|| format!("renew udp port mapping {local_listener}"))
}

async fn remove_udp_mapping_nat_pmp(
    gateway: Ipv4Addr,
    local_addr: SocketAddr,
    external_port: u16,
    local_listener: &url::Url,
) -> anyhow::Result<()> {
    request_nat_pmp_mapping(gateway, local_addr.port(), external_port, 0)
        .await
        .map(|_| ())
        .with_context(|| format!("remove udp port mapping {local_listener}"))
}

fn listener_ipv4_host(local_listener: &url::Url) -> Option<Ipv4Addr> {
    local_listener.host_str()?.parse().ok()
}

async fn resolve_internal_addr(
    gateway_addr: SocketAddr,
    local_listener: &url::Url,
) -> anyhow::Result<SocketAddr> {
    let port = local_listener
        .port()
        .ok_or_else(|| anyhow!("listener port is missing"))?;
    let host =
        listener_ipv4_host(local_listener).ok_or_else(|| anyhow!("listener must be ipv4"))?;

    let ip = if host.is_unspecified() {
        let options = easytier_core::socket::udp::UdpBindOptions::default()
            .with_local_addr(Some(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))));
        let udp = crate::socket::udp::create_udp_socket(&options)
            .await
            .context("create protected probe socket for gateway route")?;
        udp.connect(gateway_addr)
            .await
            .with_context(|| format!("connect probe socket to gateway {gateway_addr}"))?;
        let SocketAddr::V4(local_addr) = udp.local_addr().context("get probe socket local addr")?
        else {
            bail!("gateway route selected a non-ipv4 local address");
        };
        *local_addr.ip()
    } else {
        host
    };

    Ok(SocketAddr::new(ip.into(), port))
}

async fn renew_udp_mapping_igd(
    gateway: &Gateway,
    local_addr: SocketAddr,
    external_port: u16,
    local_listener: &url::Url,
) -> anyhow::Result<()> {
    gateway
        .add_port(
            PortMappingProtocol::Udp,
            external_port,
            local_addr,
            UPNP_LEASE_DURATION_SECS,
            UPNP_DESCRIPTION,
        )
        .await
        .with_context(|| format!("renew udp port mapping {local_listener}"))
}

async fn remove_udp_mapping_igd(
    gateway: &Gateway,
    external_port: u16,
    local_listener: &url::Url,
) -> anyhow::Result<()> {
    gateway
        .remove_port(PortMappingProtocol::Udp, external_port)
        .await
        .with_context(|| format!("remove udp port mapping {local_listener}"))
}

#[cfg(test)]
mod default_gateway_tests {
    use super::*;

    fn hex(address: Ipv4Addr) -> String {
        format!("{:08X}", u32::from_ne_bytes(address.octets()))
    }

    #[test]
    fn parses_lowest_metric_usable_default_route() {
        let routes = format!(
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
             eth1\t00000000\t{}\t0003\t0\t0\t200\t00000000\t0\t0\t0\n\
             eth0\t00000000\t{}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
             eth2\t00000000\t{}\t0001\t0\t0\t10\t00000000\t0\t0\t0\n\
             eth0\t{}\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n",
            hex(Ipv4Addr::new(10, 0, 0, 1)),
            hex(Ipv4Addr::new(192, 168, 2, 1)),
            hex(Ipv4Addr::new(172, 16, 0, 1)),
            hex(Ipv4Addr::new(192, 168, 2, 0)),
        );
        assert_eq!(
            parse_default_gateway(&routes),
            Some(Ipv4Addr::new(192, 168, 2, 1))
        );
        assert_eq!(parse_default_gateway("Iface\tDestination\n"), None);
    }

    #[test]
    fn gateway_cache_enforces_negative_ttl_and_eviction() {
        let mut cache = GatewayCache::default();
        let key = GatewayCacheKey {
            netns: None,
            gateway_ip: Ipv4Addr::new(192, 168, 1, 1),
        };
        let t0 = Instant::now();

        assert!(cache.get_igd(&key, t0).unwrap().is_none());
        cache.record_igd_failure(key.clone(), t0);
        assert!(cache.get_igd(&key, t0 + Duration::from_secs(10)).is_err());
        assert!(
            cache
                .get_igd(&key, t0 + GATEWAY_NEGATIVE_CACHE_TTL)
                .unwrap()
                .is_none()
        );

        assert!(cache.check_nat_pmp_negative(&key, t0).is_ok());
        cache.record_nat_pmp_failure(key.clone(), t0);
        assert!(
            cache
                .check_nat_pmp_negative(&key, t0 + Duration::from_secs(10))
                .is_err()
        );
        cache.record_nat_pmp_success(&key);
        assert!(cache.check_nat_pmp_negative(&key, t0).is_ok());

        for i in 1..=(MAX_GATEWAY_CACHE_ENTRIES as u8 + 1) {
            cache.record_nat_pmp_failure(
                GatewayCacheKey {
                    netns: None,
                    gateway_ip: Ipv4Addr::new(10, 0, 0, i),
                },
                t0,
            );
        }
        assert!(cache.entries.len() <= MAX_GATEWAY_CACHE_ENTRIES);
    }
}
