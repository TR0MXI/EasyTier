use anyhow::Context as _;
use easytier_discovery::{HttpRequest, SrvEndpoint};
use std::sync::Arc;
use url::Url;

use super::super::{ManualEndpointResolver, validate_manual_url};
use super::ManualEndpointDiscoveryConfig;
use crate::{
    connectivity::{resolve_url_addrs, transport},
    host::dns::{DnsQuery, DnsRecordResolver, DnsResolver},
    socket::tcp::{TcpSocketPurpose, VirtualTcpSocketFactory},
};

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
        let mut last_error = None;
        for addr in addrs {
            match transport::connect_tcp(
                self.host.clone(),
                addr,
                Vec::new(),
                config.http_tcp_bind.clone(),
                TcpSocketPurpose::ManualConnect,
            )
            .await
            {
                Ok(stream) => {
                    return easytier_discovery::resolve_http(
                        stream,
                        HttpRequest {
                            url,
                            user_agent: &config.user_agent,
                            network_name: &config.network_name,
                        },
                        |candidate| validate_manual_url(candidate).is_ok(),
                    )
                    .await;
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no HTTP discovery address candidates")))
    }
}

#[cfg(test)]
mod tests;
