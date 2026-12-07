//! 以宿主持有的传输收发完整的 EasyTier 隧道消息。核心负责解释包内容和管理节点生命周期。

use std::{io, task::Poll};

use super::socket::{HostOperationId, HostSocketHandle, HostSocketIo};

/// 宿主隧道适配器允许的最大消息载荷。
pub const MAX_HOST_TUNNEL_PAYLOAD_LEN: usize = 1024 * 1024;

/// 宿主执行的消息隧道操作。提交完成前复制全部输入，接收时保留消息边界。`take_receive` 以 [`io::ErrorKind::UnexpectedEof`] 表示远端正常关闭。
pub trait HostTunnelIo: HostSocketIo {
    /// 提交接收隧道数据包的请求。
    fn submit_receive(
        &self,
        handle: HostSocketHandle,
        operation: HostOperationId,
        capacity: usize,
    ) -> io::Result<()>;

    /// 轮询并取回隧道数据包。
    fn take_receive(&self, operation: HostOperationId) -> Poll<io::Result<Vec<u8>>>;

    /// 提交发送隧道数据包的请求。
    fn submit_send(
        &self,
        handle: HostSocketHandle,
        operation: HostOperationId,
        source: &[u8],
    ) -> io::Result<()>;

    /// 轮询并取得隧道发送结果。
    fn take_send(&self, operation: HostOperationId) -> Poll<io::Result<()>>;
}

mod adapter;
pub use adapter::new_host_tunnel;
