//! 各传输共用的 [`Tunnel`]、[`TunnelError`] 及 [`ZCPacket`] 收发类型。子模块实现 TCP、UDP、Ring 和消息队列隧道，以及过滤、封装和会话加密。

use std::{fmt::Debug, pin::Pin};

use futures::{Sink, Stream};

use crate::{foundation::time::error::Elapsed, packet::ZCPacket, proto::common::TunnelInfo};

pub use crate::socket::IpVersion;

/// 隧道收发使用的分段缓冲区。
pub mod buf;
pub(crate) mod encrypt;
pub use encrypt::wasi_host::{
    AEAD_AES_128_GCM, AEAD_AES_256_GCM, AEAD_CHACHA20_POLY1305, HOST_CRYPTO_AUTH_FAILED,
};
/// 隧道过滤链和流量记录。
pub mod filter;
/// 从字节流读取和写入隧道帧。
pub mod framed;
/// 基于异步消息队列的隧道。
pub mod mpsc;
/// 进程内环形队列隧道。
pub mod ring;
pub(crate) mod rx_stage;
pub(crate) mod secure_datagram;
/// 隧道吞吐与延迟统计。
pub mod stats;
/// 从 TCP 连接升级的隧道。
pub mod tcp;
/// 从 UDP 会话升级的隧道。
pub mod udp;
/// Web 环境的安全隧道协商。
pub mod web_security;
/// 组合收发两端及元数据的隧道。
pub mod wrapper;

/// 判断配置名称是否对应 XOR 混淆算法。
pub fn effective_encryption_uses_xor(algorithm: &str) -> bool {
    encrypt::effective_algorithm_uses_xor(algorithm)
}

/// 隧道收发、解析和协议协商错误。
#[derive(Debug, thiserror::Error)]
pub enum TunnelError {
    /// 底层输入输出错误。
    #[error("io error: {0}")]
    IOError(#[from] std::io::Error),
    /// 数据包格式无效。
    #[error("invalid packet. msg: {0}")]
    InvalidPacket(String),
    /// 数据包超过支持的最大长度。
    #[error("exceed max packet size. max: {0}, input: {1}")]
    ExceedMaxPacketSize(usize, usize),
    /// 隧道协议无效。
    #[error("invalid protocol: {0}")]
    InvalidProtocol(String),
    /// 端点地址无效。
    #[error("invalid addr: {0}")]
    InvalidAddr(String),
    /// 隧道内部处理失败。
    #[error("internal error {0}")]
    InternalError(String),
    /// 连接编号与当前会话不符。
    #[error("conn id not match, expect: {0}, actual: {1}")]
    ConnIdNotMatch(u32, u32),
    /// 发送队列容量已满。
    #[error("buffer full")]
    BufferFull,
    /// 隧道操作超时。
    #[error("timeout")]
    Timeout(#[from] Elapsed),
    /// 其他带上下文的错误。
    #[error("anyhow error: {0}")]
    Anyhow(#[from] anyhow::Error),
    /// 隧道已经关闭。
    #[error("shutdown")]
    Shutdown,
    /// 域名没有可用的解析记录。
    #[error("no dns record found")]
    NoDnsRecordFound(IpVersion),
    /// 协议协商或处理失败。
    #[error("{0}")]
    ProtocolError(String),
    /// 虚拟网卡操作失败。
    #[error("tunnel error: {0}")]
    TunError(String),
}

impl From<TunnelError> for crate::proto::rpc_types::error::Error {
    fn from(value: TunnelError) -> Self {
        Self::TunnelError(value.to_string())
    }
}

/// 异步接收流的类型约束。
pub type StreamT = ZCPacket;
/// 从隧道读取的数据包或错误。
pub type StreamItem = Result<StreamT, TunnelError>;
/// 写入隧道的数据包。
pub type SinkItem = ZCPacket;
/// 写入隧道时返回的错误。
pub type SinkError = TunnelError;

/// 擦除具体实现的隧道收包流。
pub trait ZCPacketStream: Stream<Item = StreamItem> + Send {}
impl<T> ZCPacketStream for T where T: Stream<Item = StreamItem> + Send {}

/// 擦除具体实现的隧道发包端。
pub trait ZCPacketSink: Sink<SinkItem, Error = SinkError> + Send {}
impl<T> ZCPacketSink for T where T: Sink<SinkItem, Error = SinkError> + Send {}

/// 拆分后的隧道接收流和发送端。
pub type SplitTunnel = (Pin<Box<dyn ZCPacketStream>>, Pin<Box<dyn ZCPacketSink>>);

/// 可拆分为收发两端的组网隧道。
#[auto_impl::auto_impl(Box, Arc)]
pub trait Tunnel: Send {
    /// 取得隧道的接收流和发送端。
    fn split(&self) -> SplitTunnel;
    /// 返回隧道的协议及端点信息。
    fn info(&self) -> Option<TunnelInfo>;
}

impl std::fmt::Debug for dyn Tunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tunnel")
            .field("info", &self.info())
            .finish()
    }
}

pub mod protocol;

/// 从原始传输创建隧道的拨号接口。
#[async_trait::async_trait]
#[auto_impl::auto_impl(Box, std::sync::Arc)]
pub trait TunnelDialer: Send + Sync + 'static {
    /// 连接远端并返回建立的隧道。
    async fn connect(&self) -> anyhow::Result<Box<dyn Tunnel>>;

    /// 获取拨号器配置的远端 URL。
    fn remote_url(&self) -> url::Url;
}
