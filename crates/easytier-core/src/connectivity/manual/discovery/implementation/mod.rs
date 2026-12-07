use anyhow::Context as _;
use easytier_discovery::{HttpRequest, SrvEndpoint};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use url::Url;

use super::super::{ManualEndpointResolver, interleave_happy_eyeballs, validate_manual_url};
use super::ManualEndpointDiscoveryConfig;
use crate::{
    connectivity::{resolve_url_addrs, transport},
    host::dns::{DnsQuery, DnsRecordResolver, DnsResolver},
    socket::tcp::{TcpSocketPurpose, VirtualTcpSocketFactory},
};

const HTTP_DISCOVERY_HAPPY_EYEBALLS_STAGGER: Duration = Duration::from_millis(250);
const HTTP_DISCOVERY_PER_ADDR_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_HTTP_DISCOVERY_CANDIDATES: usize = 6;

pub(crate) struct CoreManualEndpointResolver<H>
where
    H: VirtualTcpSocketFactory,
{
    host: Arc<H>,
    dns: Arc<dyn DnsResolver>,
    dns_records: Arc<dyn DnsRecordResolver>,
    config: ManualEndpointDiscoveryConfig,
}

impl<H> CoreManualEndpointResolver<H>
where
    H: VirtualTcpSocketFactory,
{
    pub fn new(
        host: Arc<H>,
        dns: Arc<dyn DnsResolver>,
        dns_records: Arc<dyn DnsRecordResolver>,
        config: ManualEndpointDiscoveryConfig,
    ) -> Self {
        Self {
            host,
            dns,
            dns_records,
            config,
        }
    }
}

#[async_trait::async_trait]
impl<H> ManualEndpointResolver for CoreManualEndpointResolver<H>
where
    H: VirtualTcpSocketFactory,
{
    async fn resolve_endpoint(&self, url: &Url) -> anyhow::Result<Url> {
        match url.scheme() {
            "http" | "https" => {
                let timeout = self.config.http_timeout;
                crate::foundation::time::timeout(timeout, self.resolve_http(url))
                    .await
                    .map_err(|_| anyhow::anyhow!("HTTP discovery timed out after {timeout:?}"))?
            }
            "txt" => {
                let host = endpoint_host(url)?;
                let query = DnsQuery::new(host, self.config.dns_record_context.clone());
                let txt = self
                    .dns_records
                    .resolve_txt(query)
                    .await
                    .with_context(|| format!("resolve TXT record failed for {host}"))?;
                easytier_discovery::resolve_txt(&txt)
            }
            "srv" => {
                easytier_discovery::resolve_srv(
                    endpoint_host(url)?,
                    &self.config.srv_protocols,
                    |name| async move {
                        let query = DnsQuery::new(name, self.config.dns_record_context.clone());
                        let records = self.dns_records.resolve_srv(query).await?;
                        Ok(records.into_iter().map(|record| SrvEndpoint {
                            target: record.target,
                            port: record.port,
                            priority: record.priority,
                        }))
                    },
                )
                .await
            }
            scheme => anyhow::bail!("unsupported manual endpoint resolver scheme: {scheme}"),
        }
    }
}

fn endpoint_host(url: &Url) -> anyhow::Result<&str> {
    url.host_str()
        .ok_or_else(|| anyhow::anyhow!("host should not be empty in {url}"))
}

impl<H: VirtualTcpSocketFactory> CoreManualEndpointResolver<H> {
    async fn resolve_http(&self, url: &Url) -> anyhow::Result<Url> {
        let config = &self.config;
        let port = if url.scheme() == "https" { 443 } else { 80 };
        let addrs = resolve_url_addrs(
            url,
            port,
            config
                .http_tcp_bind
                .context
                .clone()
                .with_ip_version(config.http_ip_version),
            self.dns.as_ref(),
        )
        .await?;
        let candidates = interleave_happy_eyeballs(addrs, MAX_HTTP_DISCOVERY_CANDIDATES);
        if candidates.is_empty() {
            anyhow::bail!("no HTTP discovery address candidates");
        }
        if candidates.len() == 1 {
            return self.resolve_http_addr(url, candidates[0]).await;
        }

        crate::connectivity::resolve::race_staggered(
            candidates,
            HTTP_DISCOVERY_HAPPY_EYEBALLS_STAGGER,
            None,
            |addr| {
                let host = self.host.clone();
                let http_tcp_bind = config.http_tcp_bind.clone();
                let user_agent = config.user_agent.clone();
                let network_name = config.network_name.clone();
                let url = url.clone();
                async move {
                    resolve_http_single_addr(
                        host,
                        http_tcp_bind,
                        user_agent,
                        network_name,
                        &url,
                        addr,
                    )
                    .await
                }
            },
            |_| {},
        )
        .await
        .map_err(|last| {
            last.unwrap_or_else(|| anyhow::anyhow!("no HTTP discovery address candidates"))
        })
    }

    async fn resolve_http_addr(&self, url: &Url, addr: SocketAddr) -> anyhow::Result<Url> {
        resolve_http_single_addr(
            self.host.clone(),
            self.config.http_tcp_bind.clone(),
            self.config.user_agent.clone(),
            self.config.network_name.clone(),
            url,
            addr,
        )
        .await
    }
}

async fn resolve_http_single_addr<H: VirtualTcpSocketFactory>(
    host: Arc<H>,
    http_tcp_bind: crate::socket::tcp::TcpBindOptions,
    user_agent: String,
    network_name: String,
    url: &Url,
    addr: SocketAddr,
) -> anyhow::Result<Url> {
    let stream = crate::foundation::time::timeout(
        HTTP_DISCOVERY_PER_ADDR_CONNECT_TIMEOUT,
        transport::connect_tcp(
            host,
            addr,
            Vec::new(),
            http_tcp_bind,
            TcpSocketPurpose::ManualConnect,
        ),
    )
    .await
    .map_err(|_| anyhow::anyhow!("HTTP discovery TCP connect to {addr} timed out"))??;
    easytier_discovery::resolve_http(
        stream,
        HttpRequest {
            url,
            user_agent: &user_agent,
            network_name: &network_name,
        },
        |candidate| validate_manual_url(candidate).is_ok(),
    )
    .await
}

#[cfg(test)]
mod tests;
