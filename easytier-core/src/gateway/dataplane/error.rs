//! 公共数据面接口返回的稳定错误类型。

use std::{fmt, io};

/// 数据面向调用方报告的错误类别。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[repr(u16)]
pub enum DataPlaneErrorKind {
    /// 操作已取消。
    Cancelled = 1,
    /// 操作超过截止时间。
    DeadlineExceeded = 2,
    /// 所属实例已停止。
    InstanceStopped = 3,
    /// 资源句柄已关闭。
    HandleClosed = 4,
    /// 覆盖网络中没有可用路由。
    NoOverlayRoute = 5,
    /// 目标路径尚未就绪。
    PathNotReady = 6,
    /// 当前地址族不受支持。
    AddressFamilyUnsupported = 7,
    /// 本地地址已被占用。
    AddressInUse = 8,
    /// 对端拒绝连接。
    ConnectionRefused = 9,
    /// 操作期间网络配置已变更。
    NetworkChanged = 10,
    /// 会话已达到资源或操作上限。
    ResourceLimit = 11,
    /// 底层输入输出失败。
    Io = 12,
    /// 接收结果的缓冲区过小。
    BufferTooSmall = 13,
}

/// 包含稳定错误类别和具体原因的数据面错误。
#[derive(Clone, Debug)]
pub struct DataPlaneError {
    kind: DataPlaneErrorKind,
    message: String,
}

impl DataPlaneError {
    /// 用稳定类别和宿主提供的原因构造数据面错误。
    pub fn new(kind: DataPlaneErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub(crate) fn deadline_exceeded() -> Self {
        Self::new(
            DataPlaneErrorKind::DeadlineExceeded,
            "data-plane deadline exceeded",
        )
    }

    /// 返回错误类别。
    pub fn kind(&self) -> DataPlaneErrorKind {
        self.kind
    }

    /// 获取描述此次失败的消息。
    pub fn message(&self) -> &str {
        &self.message
    }

    pub(crate) fn into_io_error(self) -> io::Error {
        let kind = match self.kind {
            DataPlaneErrorKind::Cancelled => io::ErrorKind::Interrupted,
            DataPlaneErrorKind::DeadlineExceeded => io::ErrorKind::TimedOut,
            DataPlaneErrorKind::AddressFamilyUnsupported => io::ErrorKind::Unsupported,
            DataPlaneErrorKind::AddressInUse => io::ErrorKind::AddrInUse,
            DataPlaneErrorKind::ConnectionRefused => io::ErrorKind::ConnectionRefused,
            DataPlaneErrorKind::ResourceLimit => io::ErrorKind::OutOfMemory,
            DataPlaneErrorKind::BufferTooSmall => io::ErrorKind::InvalidInput,
            DataPlaneErrorKind::InstanceStopped
            | DataPlaneErrorKind::HandleClosed
            | DataPlaneErrorKind::NetworkChanged => io::ErrorKind::BrokenPipe,
            DataPlaneErrorKind::NoOverlayRoute | DataPlaneErrorKind::PathNotReady => {
                io::ErrorKind::NotConnected
            }
            DataPlaneErrorKind::Io => io::ErrorKind::Other,
        };
        io::Error::new(kind, self)
    }
}

impl fmt::Display for DataPlaneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DataPlaneError {}

impl From<io::Error> for DataPlaneError {
    fn from(error: io::Error) -> Self {
        if let Some(error) = error
            .get_ref()
            .and_then(|error| error.downcast_ref::<Self>())
        {
            return Self::new(error.kind, error.message.clone());
        }
        let kind = match error.kind() {
            io::ErrorKind::TimedOut => DataPlaneErrorKind::DeadlineExceeded,
            io::ErrorKind::AddrInUse => DataPlaneErrorKind::AddressInUse,
            io::ErrorKind::ConnectionRefused => DataPlaneErrorKind::ConnectionRefused,
            io::ErrorKind::Interrupted => DataPlaneErrorKind::Cancelled,
            io::ErrorKind::Unsupported => DataPlaneErrorKind::AddressFamilyUnsupported,
            io::ErrorKind::NotConnected => DataPlaneErrorKind::PathNotReady,
            io::ErrorKind::BrokenPipe => DataPlaneErrorKind::HandleClosed,
            io::ErrorKind::OutOfMemory => DataPlaneErrorKind::ResourceLimit,
            _ => DataPlaneErrorKind::Io,
        };
        Self::new(kind, error.to_string())
    }
}

impl From<anyhow::Error> for DataPlaneError {
    fn from(error: anyhow::Error) -> Self {
        if let Some(error) = error.downcast_ref::<Self>() {
            return Self::new(error.kind, error.message.clone());
        }
        if let Some(error) = error.downcast_ref::<io::Error>() {
            return Self::from(io::Error::new(error.kind(), error.to_string()));
        }
        Self::new(DataPlaneErrorKind::Io, format!("{error:#}"))
    }
}

pub type DataPlaneResult<T> = Result<T, DataPlaneError>;
