use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use percent_encoding::percent_decode_str;
use rand::seq::IndexedRandom;
use url::Url;

use crate::{
    connectivity::{
        peer::ManagedIpv6Lookup,
        protocol::ClientProtocolUpgrader,
        resolve_url_addrs,
        transport::{self, ConnectedTransport},
    },
    foundation::time::Instant,
    host::{connector::ManualConnectorHost, dns::DnsResolver},
    proto::common::TunnelInfo,
    socket::{
        IpVersion, SocketContext,
        tcp::{TcpBindOptions, VirtualTcpSocketFactory},
        udp::UdpBindOptions,
    },
    tunnel::{SplitTunnel, Tunnel, TunnelError, ring::RingTunnelRegistry},
};

use super::{
    ManualConnectorOptions, ManualEndpointResolver, ManualTransport, manual_default_port,
    retry::{apply_resolved_endpoint_info, connect_ring_tunnel, resolve_manual_endpoint},
    validate_manual_url,
};

/// 为独立 RPC 和配置客户端连接单个端点。宿主建立底层传输，核心负责解析端点链并将套接字或会话升级为隧道。节点管理器单独管理重试和接入。
pub struct ManualTunnelConnector<H>
where
    H: ManualConnectorHost,
{
    pub(super) host: Arc<H>,
    pub(super) dns: Arc<dyn DnsResolver>,
    pub(super) endpoint_resolver: Arc<dyn ManualEndpointResolver>,
    pub(super) protocol: Arc<dyn ClientProtocolUpgrader<<H as VirtualTcpSocketFactory>::Socket>>,
    pub(super) options: ManualConnectorOptions,
    pub(super) ring_registry: Arc<RingTunnelRegistry>,
}

impl<H> ManualTunnelConnector<H>
where
    H: ManualConnectorHost,
{
    pub(crate) fn new(
        host: Arc<H>,
        dns: Arc<dyn DnsResolver>,
        endpoint_resolver: Arc<dyn ManualEndpointResolver>,
        protocol: Arc<dyn ClientProtocolUpgrader<<H as VirtualTcpSocketFactory>::Socket>>,
        options: ManualConnectorOptions,
        ring_registry: Arc<RingTunnelRegistry>,
    ) -> Self {
        Self {
            host,
            dns,
            endpoint_resolver,
            protocol,
            options,
            ring_registry,
        }
    }

    pub(super) async fn resolve_endpoint(
        &self,
        url: &Url,
    ) -> anyhow::Result<ResolvedManualEndpoint> {
        resolve_manual_endpoint(
            self.endpoint_resolver.as_ref(),
            convert_idn_to_ascii(url.clone())?,
        )
        .await
    }

    /// 建立指定端点的隧道连接。
    pub async fn connect(
        &self,
        requested_url: Url,
        ip_version: IpVersion,
    ) -> anyhow::Result<Box<dyn Tunnel>> {
        validate_manual_url(&requested_url)?;
        let endpoint = self.resolve_endpoint(&requested_url).await?;
        if endpoint.url.scheme() == "ring" {
            let tunnel = connect_ring_tunnel(&self.ring_registry, &endpoint.url)?;
            return Ok(apply_resolved_endpoint_info(
                tunnel,
                requested_url,
                endpoint.tunnel_prefixes,
            ));
        }

        if let Some(tunnel) = self.host.connect_external_tunnel(&endpoint.url).await? {
            return Ok(apply_resolved_endpoint_info(
                tunnel,
                requested_url,
                endpoint.tunnel_prefixes,
            ));
        }

        if !self.protocol.supports_scheme(endpoint.url.scheme()) {
            anyhow::bail!(
                "unsupported client protocol upgrader: {}",
                endpoint.url.scheme()
            );
        }

        let transport = ManualTransport::from_url(&endpoint.url)?;
        let connected = if transport == ManualTransport::ByteStream {
            ConnectedTransport::ByteStream(self.host.connect_byte_stream(&endpoint.url).await?)
        } else {
            let remote_addr = resolve_url_addrs(
                &endpoint.url,
                manual_default_port(&endpoint.url),
                self.options.socket_context(transport, ip_version),
                self.dns.as_ref(),
            )
            .await?
            .choose(&mut rand::rng())
            .copied()
            .ok_or(TunnelError::NoDnsRecordFound(ip_version))?;
            connect_resolved(
                self.host.clone(),
                transport,
                remote_addr,
                Vec::new(),
                self.options.tcp_bind.clone(),
                self.options.udp_bind.clone(),
            )
            .await?
        };

        let tunnel = self
            .protocol
            .upgrade_client(connected, endpoint.url)
            .await?;
        Ok(apply_resolved_endpoint_info(
            tunnel,
            requested_url,
            endpoint.tunnel_prefixes,
        ))
    }
}

pub(super) struct ResolvedManualTunnel {
    pub(super) inner: Box<dyn Tunnel>,
    pub(super) info: TunnelInfo,
}

impl Tunnel for ResolvedManualTunnel {
    fn split(&self) -> SplitTunnel {
        self.inner.split()
    }

    fn info(&self) -> Option<TunnelInfo> {
        Some(self.info.clone())
    }
}

#[derive(Debug)]
pub(crate) struct ResolvedManualEndpoint {
    pub(crate) url: Url,
    pub(crate) tunnel_prefixes: Vec<String>,
}

pub(crate) async fn connect_resolved<H>(
    host: Arc<H>,
    transport: ManualTransport,
    remote_addr: SocketAddr,
    bind_addrs: Vec<SocketAddr>,
    tcp_bind: TcpBindOptions,
    udp_bind: UdpBindOptions,
) -> anyhow::Result<ConnectedTransport<<H as VirtualTcpSocketFactory>::Socket>>
where
    H: ManualConnectorHost,
{
    match transport {
        ManualTransport::Tcp(purpose) => {
            transport::connect_tcp(host, remote_addr, bind_addrs, tcp_bind, purpose)
                .await
                .map(ConnectedTransport::Tcp)
        }
        ManualTransport::Udp(mode) => {
            transport::connect_udp(host, remote_addr, bind_addrs, udp_bind, mode)
                .await
                .map(ConnectedTransport::Udp)
        }
        ManualTransport::ByteStream => {
            anyhow::bail!("external byte streams do not use an IP transport address")
        }
    }
}

pub(crate) async fn resolve_remote_addrs<H>(
    managed_ipv6: &impl ManagedIpv6Lookup,
    host: &H,
    dns: &dyn DnsResolver,
    url: &Url,
    default_port: u16,
    context: SocketContext,
) -> anyhow::Result<Vec<SocketAddr>>
where
    H: ManualConnectorHost,
{
    let ip_version = context.ip_version;
    let addrs = resolve_url_addrs(url, default_port, context.clone(), dns).await?;
    let mut usable = Vec::new();
    let mut rejected_reason = None;
    let mut last_route_error = None;
    for addr in addrs {
        let SocketAddr::V6(v6_addr) = addr else {
            usable.push(addr);
            continue;
        };
        if managed_ipv6.is_easytier_managed_ipv6(v6_addr.ip()).await {
            rejected_reason = Some(format!(
                "{url} resolves to EasyTier-managed IPv6 {}",
                v6_addr.ip()
            ));
            continue;
        }
        match host.local_addr_for_remote(addr, context.clone()).await {
            Ok(SocketAddr::V6(local_addr))
                if managed_ipv6.is_easytier_managed_ipv6(local_addr.ip()).await =>
            {
                rejected_reason = Some(format!(
                    "{url} would use EasyTier-managed IPv6 {} as local source for {v6_addr}",
                    local_addr.ip()
                ));
            }
            Ok(_) => usable.push(addr),
            Err(error) => {
                // 纯 IPv4 宿主机访问 IPv6 目标常返回 ENETUNREACH；跳过该 IPv6 候选，继续保留可用 IPv4 地址。
                tracing::debug!(?addr, ?error, %url, "skipping unreachable IPv6 remote candidate");
                last_route_error = Some(error);
            }
        }
    }

    if usable.is_empty() {
        if let Some(reason) = rejected_reason {
            anyhow::bail!("{reason}, refusing overlay-backed underlay connection");
        }
        if let Some(error) = last_route_error {
            return Err(error);
        }
        return Err(TunnelError::NoDnsRecordFound(ip_version).into());
    }
    Ok(usable)
}

pub(crate) async fn resolve_remote_addr<H>(
    managed_ipv6: &impl ManagedIpv6Lookup,
    host: &H,
    dns: &dyn DnsResolver,
    url: &Url,
    default_port: u16,
    context: SocketContext,
) -> anyhow::Result<SocketAddr>
where
    H: ManualConnectorHost,
{
    let ip_version = context.ip_version;
    let usable = resolve_remote_addrs(managed_ipv6, host, dns, url, default_port, context).await?;
    usable
        .choose(&mut rand::rng())
        .copied()
        .ok_or_else(|| TunnelError::NoDnsRecordFound(ip_version).into())
}

/// 按 RFC 8305 Happy Eyeballs 规则交错排列 IPv6 与 IPv4 候选地址（去重并限制上限）。
pub(crate) fn interleave_happy_eyeballs(
    addrs: Vec<SocketAddr>,
    max_candidates: usize,
) -> Vec<SocketAddr> {
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for addr in addrs {
        if addr.is_ipv6() {
            if !v6.contains(&addr) {
                v6.push(addr);
            }
        } else if !v4.contains(&addr) {
            v4.push(addr);
        }
    }
    let mut ordered = Vec::with_capacity((v6.len() + v4.len()).min(max_candidates));
    let mut v6_iter = v6.into_iter();
    let mut v4_iter = v4.into_iter();
    while ordered.len() < max_candidates {
        let mut pushed = false;
        if let Some(addr) = v6_iter.next() {
            ordered.push(addr);
            pushed = true;
            if ordered.len() >= max_candidates {
                break;
            }
        }
        if let Some(addr) = v4_iter.next() {
            ordered.push(addr);
            pushed = true;
        }
        if !pushed {
            break;
        }
    }
    ordered
}

pub(crate) async fn collect_bind_addrs<H>(
    managed_ipv6: &impl ManagedIpv6Lookup,
    host: &H,
    is_udp: bool,
    remote_addr: SocketAddr,
) -> anyhow::Result<Vec<SocketAddr>>
where
    H: ManualConnectorHost,
{
    if is_udp && remote_addr.is_ipv6() {
        return Ok(Vec::new());
    }

    let addrs = host.interface_addrs().await?;
    if remote_addr.is_ipv4() {
        return Ok(addrs
            .interface_ipv4s
            .into_iter()
            .map(|addr| SocketAddr::new(IpAddr::V4(addr), 0))
            .collect());
    }

    let mut ipv6s = addrs.interface_ipv6s;
    ipv6s.extend(addrs.public_ipv6);
    let mut ret = Vec::new();
    for addr in ipv6s {
        if !managed_ipv6.is_easytier_managed_ipv6(&addr).await {
            ret.push(SocketAddr::new(IpAddr::V6(addr), 0));
        }
    }
    Ok(ret)
}

pub(crate) fn convert_idn_to_ascii(mut url: Url) -> anyhow::Result<Url> {
    if url.is_special() {
        return Ok(url);
    }
    if let Some(domain) = url.domain() {
        let domain = percent_decode_str(domain).decode_utf8()?;
        let domain = idna::domain_to_ascii(&domain)?;
        url.set_host(Some(&domain))?;
    }
    Ok(url)
}

pub(super) async fn with_timeout_budget<T, F>(
    stage: &'static str,
    started_at: Instant,
    total_timeout: Duration,
    future: F,
) -> anyhow::Result<T>
where
    F: Future<Output = anyhow::Result<T>>,
{
    let remaining = total_timeout
        .checked_sub(started_at.elapsed())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| anyhow::anyhow!("{stage} timeout after {:?}", started_at.elapsed()))?;
    crate::foundation::time::timeout(remaining, future)
        .await
        .map_err(|_| anyhow::anyhow!("{stage} timeout after {remaining:?}"))?
}
