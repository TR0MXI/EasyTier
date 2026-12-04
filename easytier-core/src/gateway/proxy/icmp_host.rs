use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

/// 宿主 ICMP 代理的运行错误。
#[derive(Debug, thiserror::Error)]
pub enum ProxyRuntimeError {
    /// 底层返回的错误信息。
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl From<std::io::Error> for ProxyRuntimeError {
    fn from(value: std::io::Error) -> Self {
        Self::Other(value.into())
    }
}

/// 用于收发代理 ICMP 报文的宿主套接字。
#[async_trait::async_trait]
pub trait IcmpProxySocket: Send + Sync + 'static {
    /// 发送 ICMP 报文。
    async fn send(&self, destination: Ipv4Addr, packet: &[u8]) -> Result<(), ProxyRuntimeError>;

    /// 等待接收 ICMP 报文。
    async fn recv(&self) -> Result<(IpAddr, Vec<u8>), ProxyRuntimeError>;

    /// 关闭宿主套接字。
    fn close(&self) {}
}

/// 提供 IPv4 ICMP 代理能力的宿主接口。
#[async_trait::async_trait]
pub trait IcmpProxyHost: Send + Sync + 'static {
    /// 打开 IPv4 ICMP 套接字。
    async fn open_icmp_v4(
        &self,
        context: crate::socket::SocketContext,
    ) -> Result<Arc<dyn IcmpProxySocket>, ProxyRuntimeError>;
}
