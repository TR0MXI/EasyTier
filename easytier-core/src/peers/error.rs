use crate::{config::PeerId, tunnel::TunnelError};

/// 节点连接、选路和收发包可能返回的错误。
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// 等待对端响应失败。
    #[error("wait response error: {0}")]
    WaitRespError(String),
    /// 网络密钥认证失败。
    #[error("secret key error: {0}")]
    SecretKeyError(String),
    /// 目标节点没有可用连接。
    #[error("peer has no connection: {0}")]
    PeerNoConnectionError(PeerId),
    /// 无法按指定路由转发。
    #[error("route error: {0:?}")]
    RouteError(Option<String>),
    /// 请求的节点资源不存在。
    #[error("not found")]
    NotFound,
    /// 底层隧道返回错误。
    #[error(transparent)]
    Tunnel(#[from] TunnelError),
    /// 其他节点处理错误。
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl From<snow::Error> for Error {
    fn from(value: snow::Error) -> Self {
        Self::WaitRespError(value.to_string())
    }
}

impl From<crate::foundation::time::error::Elapsed> for Error {
    fn from(value: crate::foundation::time::error::Elapsed) -> Self {
        Self::WaitRespError(value.to_string())
    }
}
