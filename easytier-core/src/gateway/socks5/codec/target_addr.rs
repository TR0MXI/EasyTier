#[cfg(test)]
use super::SocksError;
use super::consts;
#[cfg(test)]
use consts::SOCKS5_ADDR_TYPE_IPV4;

use anyhow::Context;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::vec::IntoIter;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};

use tracing::debug;

/// SOCKS5 协议应答码。
#[derive(Error, Debug)]
pub enum AddrError {
    #[error("DNS Resolution failed")]
    DNSResolutionFailed,
    #[error("Can't read IPv4")]
    IPv4Unreadable,
    #[error("Can't read IPv6")]
    IPv6Unreadable,
    #[error("Can't read port number")]
    PortNumberUnreadable,
    #[error("Can't read domain len")]
    DomainLenUnreadable,
    #[error("Can't read Domain content")]
    DomainContentUnreadable,
    #[error("Malformed UTF-8")]
    Utf8,
    #[error("Unknown address type")]
    IncorrectAddressType,
    #[error("{0}")]
    Custom(String),
}

/// SOCKS5 客户端指定的连接目标。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    /// 连接指定 IP 地址和端口。
    Ip(SocketAddr),
    /// 连接完整域名，由代理服务器解析目标 IP。
    Domain(String, u16),
}

#[cfg(test)]
impl TargetAddr {
    pub fn to_be_bytes(&self) -> anyhow::Result<Vec<u8>> {
        let mut buf = vec![];
        match self {
            TargetAddr::Ip(SocketAddr::V4(addr)) => {
                debug!("TargetAddr::IpV4");

                buf.extend_from_slice(&[SOCKS5_ADDR_TYPE_IPV4]);

                debug!("addr ip {:?}", (*addr.ip()).octets());
                buf.extend_from_slice(&(addr.ip()).octets()); // IP 地址。
                buf.extend_from_slice(&addr.port().to_be_bytes()); // 端口。
            }
            TargetAddr::Ip(SocketAddr::V6(addr)) => {
                debug!("TargetAddr::IpV6");
                buf.extend_from_slice(&[consts::SOCKS5_ADDR_TYPE_IPV6]);

                debug!("addr ip {:?}", (*addr.ip()).octets());
                buf.extend_from_slice(&(addr.ip()).octets()); // IP 地址。
                buf.extend_from_slice(&addr.port().to_be_bytes()); // 端口。
            }
            TargetAddr::Domain(domain, port) => {
                debug!("TargetAddr::Domain");
                if domain.len() > u8::MAX as usize {
                    return Err(SocksError::ExceededMaxDomainLen(domain.len()).into());
                }
                buf.extend_from_slice(&[consts::SOCKS5_ADDR_TYPE_DOMAIN_NAME, domain.len() as u8]);
                buf.extend_from_slice(domain.as_bytes()); // 域名内容。
                buf.extend_from_slice(&port.to_be_bytes());
                // 端口以两个大端字节编码。
            }
        }
        Ok(buf)
    }
}

impl std::net::ToSocketAddrs for TargetAddr {
    type Iter = IntoIter<SocketAddr>;

    fn to_socket_addrs(&self) -> io::Result<Self::Iter> {
        match self {
            TargetAddr::Ip(address) => Ok(vec![*address].into_iter()),
            TargetAddr::Domain(_, _) => Err(io::Error::other(
                "domain name has to be explicitly resolved",
            )),
        }
    }
}

impl fmt::Display for TargetAddr {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            TargetAddr::Ip(ref addr) => write!(f, "{}", addr),
            TargetAddr::Domain(ref addr, ref port) => write!(f, "{}:{}", addr, port),
        }
    }
}

/// 可转换为 SOCKS5 目标地址的接口。
pub trait ToTargetAddr {
    /// 将当前值转换为目标地址。
    fn to_target_addr(&self) -> io::Result<TargetAddr>;
}

impl ToTargetAddr for (&str, u16) {
    fn to_target_addr(&self) -> io::Result<TargetAddr> {
        // 优先按 IP 字面量解析。
        if let Ok(addr) = self.0.parse::<Ipv4Addr>() {
            return (addr, self.1).to_target_addr();
        }

        if let Ok(addr) = self.0.parse::<Ipv6Addr>() {
            return (addr, self.1).to_target_addr();
        }

        Ok(TargetAddr::Domain(self.0.to_owned(), self.1))
    }
}

impl ToTargetAddr for SocketAddr {
    fn to_target_addr(&self) -> io::Result<TargetAddr> {
        Ok(TargetAddr::Ip(*self))
    }
}

impl ToTargetAddr for SocketAddrV4 {
    fn to_target_addr(&self) -> io::Result<TargetAddr> {
        SocketAddr::V4(*self).to_target_addr()
    }
}

impl ToTargetAddr for SocketAddrV6 {
    fn to_target_addr(&self) -> io::Result<TargetAddr> {
        SocketAddr::V6(*self).to_target_addr()
    }
}

impl ToTargetAddr for (Ipv4Addr, u16) {
    fn to_target_addr(&self) -> io::Result<TargetAddr> {
        SocketAddrV4::new(self.0, self.1).to_target_addr()
    }
}

impl ToTargetAddr for (Ipv6Addr, u16) {
    fn to_target_addr(&self) -> io::Result<TargetAddr> {
        SocketAddrV6::new(self.0, self.1, 0, 0).to_target_addr()
    }
}

#[derive(Debug)]
pub enum Addr {
    V4([u8; 4]),
    V6([u8; 16]),
    Domain(String),
}

/// 供客户端和服务端使用的目标地址编码。
pub async fn read_address<T: AsyncRead + Unpin>(
    stream: &mut T,
    atyp: u8,
) -> anyhow::Result<TargetAddr> {
    let addr = match atyp {
        consts::SOCKS5_ADDR_TYPE_IPV4 => {
            debug!("Address type `IPv4`");
            let mut bytes = [0u8; 4];
            stream
                .read_exact(&mut bytes)
                .await
                .context(AddrError::IPv4Unreadable)?;
            Addr::V4(bytes)
        }
        consts::SOCKS5_ADDR_TYPE_IPV6 => {
            debug!("Address type `IPv6`");
            let mut bytes = [0u8; 16];
            stream
                .read_exact(&mut bytes)
                .await
                .context(AddrError::IPv6Unreadable)?;
            Addr::V6(bytes)
        }
        consts::SOCKS5_ADDR_TYPE_DOMAIN_NAME => {
            debug!("Address type `domain`");
            let mut len = [0];
            stream
                .read_exact(&mut len)
                .await
                .context(AddrError::DomainLenUnreadable)?;
            let mut domain = vec![0u8; len[0] as usize];
            stream
                .read_exact(&mut domain)
                .await
                .context(AddrError::DomainContentUnreadable)?;
            // 校验域名是有效的 UTF-8。
            let domain = String::from_utf8(domain).context(AddrError::Utf8)?;

            Addr::Domain(domain)
        }
        _ => return Err(anyhow::anyhow!(AddrError::IncorrectAddressType)),
    };

    // 读取端口。
    let mut port = [0u8; 2];
    stream
        .read_exact(&mut port)
        .await
        .context(AddrError::PortNumberUnreadable)?;
    // 将两个大端字节解码为 u16。
    let port = (port[0] as u16) << 8 | port[1] as u16;

    // 将地址与端口组合为目的地址。
    let addr: TargetAddr = match addr {
        Addr::V4([a, b, c, d]) => (Ipv4Addr::new(a, b, c, d), port).to_target_addr()?,
        Addr::V6(x) => (Ipv6Addr::from(x), port).to_target_addr()?,
        Addr::Domain(domain) => TargetAddr::Domain(domain, port),
    };

    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::ToSocketAddrs;

    #[test]
    fn target_addr_to_socket_addrs_keeps_ip_only_contract() {
        let address: SocketAddr = "192.0.2.8:443".parse().unwrap();
        let resolved = TargetAddr::Ip(address)
            .to_socket_addrs()
            .unwrap()
            .collect::<Vec<_>>();
        assert_eq!(resolved, vec![address]);

        let error = TargetAddr::Domain("peer.example".into(), 443)
            .to_socket_addrs()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
    }
}
