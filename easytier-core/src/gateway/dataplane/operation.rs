//! 一个数据面会话内的操作编号、完成通知和结果类型。

use std::net::SocketAddr;

use crate::foundation::operation_broker::OperationId;

use super::DataPlaneErrorKind;

/// 标识会话内一次异步操作的非零编号。
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(transparent)]
pub struct DataPlaneOperationId(OperationId);

impl DataPlaneOperationId {
    /// 从非零整数恢复标识，零返回 `None`。
    pub fn from_raw(value: u64) -> Option<Self> {
        OperationId::from_raw(value).map(Self)
    }

    /// 返回标识的整数表示。
    pub fn get(self) -> u64 {
        self.0.get()
    }

    pub(super) fn from_broker(operation_id: OperationId) -> Self {
        Self(operation_id)
    }

    pub(super) fn broker_id(self) -> OperationId {
        self.0
    }
}

/// 会话持有的流、监听器或套接字的非零编号。
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(transparent)]
pub struct DataPlaneResourceId(u64);

impl DataPlaneResourceId {
    /// 从非零整数恢复标识，零返回 `None`。
    pub fn from_raw(value: u64) -> Option<Self> {
        (value != 0).then_some(Self(value))
    }

    /// 返回标识的整数表示。
    pub fn get(self) -> u64 {
        self.0
    }
}

/// 数据面支持的异步操作种类。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum DataPlaneOperationKind {
    /// 连接 TCP 端点。
    TcpConnect = 1,
    /// 绑定 TCP 监听器。
    TcpBind = 2,
    /// 接受 TCP 连接。
    TcpAccept = 3,
    /// 读取 TCP 字节流。
    TcpRead = 4,
    /// 写入 TCP 字节流。
    TcpWrite = 5,
    /// 绑定 UDP 套接字。
    UdpBind = 6,
    /// 接收一个 UDP 数据报。
    UdpReceive = 7,
    /// 发送一个 UDP 数据报。
    UdpSend = 8,
    /// 关闭 TCP 流的写方向。
    TcpShutdownWrite = 9,
}

/// 异步操作结束时的状态。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataPlaneCompletionStatus {
    /// 操作成功完成。
    Success,
    /// 操作以给定错误结束。
    Error(DataPlaneErrorKind),
}

impl DataPlaneCompletionStatus {
    /// 返回供宿主读取的数值状态码。
    pub fn code(self) -> u16 {
        match self {
            Self::Success => 0,
            Self::Error(kind) => kind as u16,
        }
    }
}

/// 完成队列中一项操作的摘要。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataPlaneCompletionDescriptor {
    /// 已完成操作的标识。
    pub operation_id: DataPlaneOperationId,
    /// 操作类型。
    pub kind: DataPlaneOperationKind,
    /// 操作的最终状态。
    pub status: DataPlaneCompletionStatus,
}

/// 取回已完成操作时交付的结果。
#[derive(Debug)]
pub enum DataPlaneOperationResult {
    /// TCP 连接已建立。
    TcpConnected {
        /// 新建立的流句柄。
        stream: DataPlaneResourceId,
        /// 实际绑定的本地地址。
        local_addr: SocketAddr,
        /// 远端套接字地址。
        peer_addr: SocketAddr,
    },
    /// TCP 监听器已绑定。
    TcpBound {
        /// 新建监听器的资源标识。
        listener: DataPlaneResourceId,
        /// 实际绑定的本地地址。
        local_addr: SocketAddr,
    },
    /// 已接收入站 TCP 连接。
    TcpAccepted {
        /// 新建立的流句柄。
        stream: DataPlaneResourceId,
        /// 实际绑定的本地地址。
        local_addr: SocketAddr,
        /// 远端套接字地址。
        peer_addr: SocketAddr,
    },
    /// 读取 TCP 字节流。
    TcpRead {
        /// 本次读取的有效载荷。
        data: Vec<u8>,
        /// 字节流是否到达末尾。
        eof: bool,
    },
    /// 已写入 TCP 数据。
    TcpWritten {
        /// 本次实际传输的字节数。
        len: usize,
    },
    /// TCP 流的写方向已关闭。
    TcpWriteShutdown,
    /// UDP 套接字已绑定。
    UdpBound {
        /// 新建 UDP 套接字的标识。
        socket: DataPlaneResourceId,
        /// 实际绑定的本地地址。
        local_addr: SocketAddr,
    },
    /// 已收到 UDP 数据报。
    UdpReceived {
        /// 本次读取的有效载荷。
        data: Vec<u8>,
        /// 远端套接字地址。
        peer_addr: SocketAddr,
        /// 数据报是否被截断。
        truncated: bool,
    },
    /// UDP 数据报已发送。
    UdpSent {
        /// 本次实际传输的字节数。
        len: usize,
    },
}

impl DataPlaneOperationResult {
    pub(super) fn retained_bytes(&self) -> usize {
        match self {
            Self::TcpRead { data, .. } | Self::UdpReceived { data, .. } => data.capacity(),
            _ => 0,
        }
    }

    pub(super) fn payload_bytes(&self) -> usize {
        match self {
            Self::TcpRead { data, .. } | Self::UdpReceived { data, .. } => data.len(),
            _ => 0,
        }
    }

    pub(super) fn created_resource(&self) -> Option<DataPlaneResourceId> {
        match self {
            Self::TcpConnected { stream, .. } | Self::TcpAccepted { stream, .. } => Some(*stream),
            Self::TcpBound { listener, .. } => Some(*listener),
            Self::UdpBound { socket, .. } => Some(*socket),
            Self::TcpRead { .. }
            | Self::TcpWritten { .. }
            | Self::TcpWriteShutdown
            | Self::UdpReceived { .. }
            | Self::UdpSent { .. } => None,
        }
    }
}

/// 异步操作返回的结果或错误类别。
pub type DataPlaneOperationOutcome = Result<DataPlaneOperationResult, DataPlaneErrorKind>;
