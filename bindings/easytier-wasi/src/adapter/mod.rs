//! 面向 WASI 的可移植宿主能力实现。

use std::{io, task::Poll};

use easytier_core::host::socket::HostOperationId;

use crate::{
    imports::{HOST_PENDING, cancel_operation},
    wire::common::host_error,
};

/// WASI 宿主 AEAD 加解密卸载适配器。
#[cfg(feature = "wasi-crypto-offload")]
pub mod crypto;
/// WASI 宿主 DNS 查询。
pub mod dns;
pub mod environment;
/// WASI 实例事件交付。
pub mod event;
/// WASI 宿主管理调用。
#[cfg(feature = "management-server")]
pub mod management;
/// WASI 宿主数据包写入。
pub mod packet;
pub mod socket;
#[cfg(feature = "wasm-host-tunnel")]
pub mod tunnel;

/// 两阶段从宿主取回变长字节结果：先探测所需长度，再分配并拷贝，协议异常时取消操作。
pub(super) fn take_host_bytes(
    name: &'static str,
    operation: HostOperationId,
    max_len: usize,
    take: unsafe extern "C" fn(u64, u32, u32) -> i32,
) -> Poll<io::Result<Vec<u8>>> {
    let required = unsafe { take(operation.0, 0, 0) };
    if required == HOST_PENDING {
        return Poll::Pending;
    }
    if required <= 0 {
        return Poll::Ready(Err(host_error(name, required)));
    }
    let required = usize::try_from(required).expect("positive i32 fits usize");
    if required > max_len {
        // 探测大小不会消耗宿主状态；尽力回收所有权时保留原始协议错误。
        let _ = unsafe { cancel_operation(operation.0) };
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("host {name} result exceeds {max_len} bytes"),
        )));
    }
    let mut encoded = vec![0_u8; required];
    let capacity = u32::try_from(required).expect("host result limit fits u32");
    let copied = unsafe { take(operation.0, encoded.as_mut_ptr() as u32, capacity) };
    if copied != i32::try_from(required).expect("positive host result length fits i32") {
        let _ = unsafe { cancel_operation(operation.0) };
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("host {name} changed result length from {required} to {copied}"),
        )));
    }
    Poll::Ready(Ok(encoded))
}
