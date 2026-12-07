use super::consts;

use anyhow::Context;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};

use tracing::debug;

/// SOCKS5 地址解析错误。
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

impl fmt::Display for TargetAddr {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            TargetAddr::Ip(ref addr) => write!(f, "{}", addr),
            TargetAddr::Domain(ref addr, ref port) => write!(f, "{}:{}", addr, port),
        }
    }
}

/// 读取 SOCKS5 请求中的目标地址与端口。
pub async fn read_address<T: AsyncRead + Unpin>(
    stream: &mut T,
    atyp: u8,
) -> anyhow::Result<TargetAddr> {
    enum RawAddr {
        V4([u8; 4]),
        V6([u8; 16]),
        Domain(String),
    }

    let addr = match atyp {
        consts::SOCKS5_ADDR_TYPE_IPV4 => {
            debug!("Address type `IPv4`");
            let mut bytes = [0u8; 4];
            stream
                .read_exact(&mut bytes)
                .await
                .context(AddrError::IPv4Unreadable)?;
            RawAddr::V4(bytes)
        }
        consts::SOCKS5_ADDR_TYPE_IPV6 => {
            debug!("Address type `IPv6`");
            let mut bytes = [0u8; 16];
            stream
                .read_exact(&mut bytes)
                .await
                .context(AddrError::IPv6Unreadable)?;
            RawAddr::V6(bytes)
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
            let domain = String::from_utf8(domain).context(AddrError::Utf8)?;
            RawAddr::Domain(domain)
        }
        _ => return Err(anyhow::anyhow!(AddrError::IncorrectAddressType)),
    };

    let mut port = [0u8; 2];
    stream
        .read_exact(&mut port)
        .await
        .context(AddrError::PortNumberUnreadable)?;
    let port = u16::from_be_bytes(port);

    Ok(match addr {
        RawAddr::V4(octets) => TargetAddr::Ip(SocketAddr::from((Ipv4Addr::from(octets), port))),
        RawAddr::V6(octets) => TargetAddr::Ip(SocketAddr::from((Ipv6Addr::from(octets), port))),
        RawAddr::Domain(domain) => TargetAddr::Domain(domain, port),
    })
}
