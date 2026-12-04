use std::{io, sync::Arc, task::Poll};

use super::socket::{HostOperationId, HostSocketRuntime};

/// 交由嵌入宿主执行的进程管理操作。
pub trait HostManagementIo: Send + Sync + 'static {
    /// 提交管理 RPC 调用。
    fn submit_call(&self, operation: HostOperationId, request: &[u8]) -> io::Result<()>;

    /// 轮询并取得管理 RPC 的返回数据。
    fn take_call(&self, operation: HostOperationId) -> Poll<io::Result<Vec<u8>>>;

    /// 取消管理调用并释放操作状态。
    fn cancel_operation(&self, operation: HostOperationId) -> io::Result<()>;
}

/// 通过宿主操作接口执行管理 RPC 的客户端。
#[derive(Clone)]
pub struct HostManagementClient<I>
where
    I: HostManagementIo,
{
    runtime: HostSocketRuntime,
    io: Arc<I>,
}

impl<I> HostManagementClient<I>
where
    I: HostManagementIo,
{
    /// 将宿主管理接口接入运行时。
    pub fn new(runtime: HostSocketRuntime, io: Arc<I>) -> Self {
        Self { runtime, io }
    }

    /// 执行管理调用并等待响应。
    pub async fn call(&self, request: &[u8]) -> io::Result<Vec<u8>> {
        self.runtime
            .run_operation(
                self.io.clone(),
                |io, operation| io.submit_call(operation, request),
                HostManagementIo::take_call,
                |io, operation| io.cancel_operation(operation),
            )
            .await
    }
}
