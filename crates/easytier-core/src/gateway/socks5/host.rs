use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use crate::{
    host::dns::{DnsQuery, DnsResolver},
    socket::SocketContext,
};

use super::{
    codec::{AddrError, Result, SocksError, TargetAddr},
    server::Socks5ServerRuntime,
};

/// 通过宿主 DNS 能力解析 SOCKS5 目标域名。
pub(crate) struct HostSocks5ServerRuntime {
    dns: Arc<dyn DnsResolver>,
    socket_context: SocketContext,
}

impl HostSocks5ServerRuntime {
    pub fn new(dns: Arc<dyn DnsResolver>, socket_context: SocketContext) -> Self {
        Self {
            dns,
            socket_context,
        }
    }

    async fn resolve_target(&self, target: TargetAddr) -> Result<SocketAddr> {
        match target {
            TargetAddr::Ip(address) => Ok(address),
            TargetAddr::Domain(domain, port) => {
                tracing::debug!(%domain, "attempting SOCKS DNS resolution");
                let address = self
                    .dns
                    .resolve(DnsQuery::new(domain.clone(), self.socket_context.clone()))
                    .await
                    .map_err(|error| {
                        SocksError::Other(error.context(AddrError::DNSResolutionFailed))
                    })?
                    .into_iter()
                    // TCP 数据面只路由 IPv4，保留其对纯 IPv6 目标的错误响应。
                    .min_by_key(IpAddr::is_ipv6)
                    .ok_or_else(|| {
                        SocksError::Other(anyhow::Error::new(AddrError::Custom(format!(
                            "cannot resolve SOCKS domain {domain}"
                        ))))
                    })?;
                let address = SocketAddr::new(address, port);
                tracing::debug!(%address, "SOCKS domain resolved");
                Ok(address)
            }
        }
    }
}

#[async_trait::async_trait]
impl Socks5ServerRuntime for HostSocks5ServerRuntime {
    async fn resolve_dns(&self, target_addr: TargetAddr) -> Result<TargetAddr> {
        self.resolve_target(target_addr).await.map(TargetAddr::Ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::IpVersion;

    struct StaticDns;

    #[async_trait::async_trait]
    impl DnsResolver for StaticDns {
        async fn resolve(&self, query: DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
            assert_eq!(query.context.ip_version, IpVersion::Both);
            let ipv6 = "2001:db8::8".parse().unwrap();
            match query.host.as_str() {
                "peer.example" => Ok(vec![ipv6, "192.0.2.8".parse().unwrap()]),
                "ipv6-only.example" => Ok(vec![ipv6]),
                host => panic!("unexpected DNS query for {host}"),
            }
        }
    }

    #[tokio::test]
    async fn resolves_domains_preferring_ipv4_through_host_dns() {
        let context = SocketContext::default().with_socket_mark(Some(7));
        let runtime = HostSocks5ServerRuntime::new(Arc::new(StaticDns), context);

        assert_eq!(
            runtime
                .resolve_dns(TargetAddr::Domain("peer.example".into(), 443))
                .await
                .unwrap(),
            TargetAddr::Ip("192.0.2.8:443".parse().unwrap())
        );
        assert_eq!(
            runtime
                .resolve_dns(TargetAddr::Domain("ipv6-only.example".into(), 443))
                .await
                .unwrap(),
            TargetAddr::Ip("[2001:db8::8]:443".parse().unwrap())
        );
    }
}
