use std::{io, task::Poll};

use crate::{
    imports::{cancel_operation, start_management_call, take_management_call},
    wire::common::status,
};
use easytier_core::host::{management::HostManagementIo, socket::HostOperationId};

const MAX_MANAGEMENT_RESULT_LEN: usize = 16 * 1024 * 1024;

/// 通过 WASI 导入提交管理 RPC 的适配器。
#[derive(Clone, Default)]
pub struct WasiHostManagementIo;

impl HostManagementIo for WasiHostManagementIo {
    fn submit_call(&self, operation: HostOperationId, request: &[u8]) -> io::Result<()> {
        let length = u32::try_from(request.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "management request is too long",
            )
        })?;
        status("start_management_call", unsafe {
            start_management_call(operation.0, request.as_ptr() as u32, length)
        })
    }

    fn take_call(&self, operation: HostOperationId) -> Poll<io::Result<Vec<u8>>> {
        super::take_host_bytes(
            "take_management_call",
            operation,
            MAX_MANAGEMENT_RESULT_LEN,
            take_management_call,
        )
    }

    fn cancel_operation(&self, operation: HostOperationId) -> io::Result<()> {
        status("cancel_operation", unsafe { cancel_operation(operation.0) })
    }
}
