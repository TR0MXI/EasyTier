//! WASI 来宾与宿主的 ABI 约定。宿主须提供 `easytier_host` 中的所有导入，并通过 [`GUEST_EXPORTS`] 中的函数驱动实例。双方按 WebAssembly 符号名称和签名交互。
//!
//! 所有 `u32` 指针均为来宾线性内存偏移。宿主在导入函数返回前复制输入，并仅在相应的 `take_*` 调用期间写入结果。操作标识由核心持有，直到最终取回结果或宿主收到取消请求。

/// WASI 运行时须提供的 WebAssembly 导入模块名。
pub const HOST_IMPORT_MODULE: &str = "easytier_host";

/// 可选宿主加密接口中 AES-128-GCM 的算法标识。
pub const AEAD_AES_128_GCM: u32 = 1;
/// 宿主 AEAD 接口中 AES-256-GCM 的算法编号。
pub const AEAD_AES_256_GCM: u32 = 2;
/// 宿主 AEAD 接口中 ChaCha20-Poly1305 的算法编号。
pub const AEAD_CHACHA20_POLY1305: u32 = 3;

/// 宿主未能验证 AEAD 记录。就地解密可能已改写缓冲区，因此收到此状态后须直接报告认证失败。
pub const HOST_CRYPTO_AUTH_FAILED: i32 = -10;

/// `easytier_instance_create` 接受的 JSON 文档版本。
pub const CORE_INSTANCE_CONFIG_VERSION: u32 = 14;

/// `easytier_web_client_create` 接受的 JSON 文档版本。
#[cfg(feature = "management-server")]
pub const WEB_CLIENT_CONFIG_VERSION: u32 = 1;

/// 公共数据面导出接口的版本。
pub const DATA_PLANE_ABI_VERSION: u32 = 4;

/// protobuf RPC 导出接口的版本。
#[cfg(feature = "management-rpc")]
pub const RPC_ABI_VERSION: u32 = 2;

/// RPC 操作仍在进行，稍后可以重试取回响应。
#[cfg(feature = "management-rpc")]
pub const RPC_STATUS_PENDING: i32 = -6;

/// 来宾支持按实例管理数据面操作。
pub const DATA_PLANE_CAPABILITY: u64 = 1 << 0;
/// 数据面支持 TCP 流和监听器。
pub const DATA_PLANE_TCP_CAPABILITY: u64 = 1 << 1;
/// 数据面支持 UDP 套接字。
pub const DATA_PLANE_UDP_CAPABILITY: u64 = 1 << 2;
/// 指定更新资源的读取截止时间。
pub const DATA_PLANE_DEADLINE_READ: u32 = 1 << 0;
/// 指定更新资源的写入截止时间。
pub const DATA_PLANE_DEADLINE_WRITE: u32 = 1 << 1;
/// 宿主隧道元数据和导出接口的版本。
pub const HOST_TUNNEL_ABI_VERSION: u32 = 1;

/// 管理核心实例的来宾导出符号。传递配置、原始包和错误信息前须分配缓冲区。创建成功后以实例句柄管理生命周期，并通过 `easytier_instance_drive` 和宿主完成通知推进异步任务。
pub const GUEST_EXPORTS: &[&str] = &[
    // WASI 命令初始化仅绑定运行时，核心实例随后由生命周期导出函数启动。
    "_start",
    // 模块级日志无需实例句柄。级别 0 至 5 依次为关闭、错误、警告、信息、调试、跟踪，与 api.logger.LogLevel 一致。
    // set_level 成功返回 0，输入非法时返回 -3 并保留原值。level 默认返回信息级别。_start 可重复调用且保留级别，输出使用 WASI 标准输出。
    "easytier_logger_set_level",
    "easytier_logger_level",
    // 客户机内存缓冲区。
    "easytier_buffer_alloc",
    "easytier_buffer_free",
    // 实例生命周期与外部运行时驱动。
    "easytier_instance_create",
    "easytier_instance_start",
    "easytier_instance_stop",
    "easytier_instance_drive",
    "easytier_instance_notify_completions",
    "easytier_instance_state",
    "easytier_instance_next_deadline_millis",
    // 原始 IP 包输入及错误读取。
    "easytier_instance_send_packet",
    "easytier_instance_drop",
    "easytier_instance_error_len",
    "easytier_instance_error_copy",
];

/// 启用进程级 WebClient 管理时提供的导出符号。
#[cfg(feature = "management-server")]
pub const WEB_CLIENT_GUEST_EXPORTS: &[&str] = &[
    "easytier_web_client_create",
    "easytier_web_client_drive",
    "easytier_web_client_notify_completions",
    "easytier_web_client_next_deadline_millis",
    "easytier_web_client_is_connected",
    "easytier_web_client_drop",
];

/// 启用 protobuf 管理 RPC 时提供的导出符号。提交序列化的 `common.DirectRpcRequest` 时必须给出完整的 protobuf 方法名和编码后的请求。省略超时表示分派器不设超时。
///
/// 提交成功返回大端 `u64` 操作编号。取回的 `common.RpcResponse` 包含方法错误。运行中返回 [`RPC_STATUS_PENDING`]；输出地址和容量均为零时查询大小，容量不足也返回所需长度并保留响应。释放操作会取消未完成工作并丢弃保留的结果。
#[cfg(feature = "management-rpc")]
pub const RPC_GUEST_EXPORTS: &[&str] = &[
    "easytier_rpc_abi_version",
    "easytier_rpc_request_submit",
    "easytier_rpc_response_take",
    "easytier_rpc_operation_free",
];

/// 启用宿主隧道时提供的导出符号。
#[cfg(feature = "wasm-host-tunnel")]
pub const HOST_TUNNEL_GUEST_EXPORTS: &[&str] = &[
    "easytier_host_tunnel_abi_version",
    "easytier_instance_accept_tunnel",
];

/// 启用 smoltcp 数据面时提供的导出符号。
#[cfg(feature = "proxy-smoltcp-stack")]
pub const DATA_PLANE_GUEST_EXPORTS: &[&str] = &[
    // ABI 能力查询。
    "easytier_data_plane_abi_version",
    "easytier_data_plane_capabilities",
    // 提交数据面操作。
    "easytier_data_plane_tcp_connect_submit",
    "easytier_data_plane_tcp_bind_submit",
    "easytier_data_plane_tcp_accept_submit",
    "easytier_data_plane_tcp_read_submit",
    "easytier_data_plane_tcp_write_submit",
    "easytier_data_plane_tcp_shutdown_write_submit",
    "easytier_data_plane_udp_bind_submit",
    "easytier_data_plane_udp_receive_submit",
    "easytier_data_plane_udp_send_submit",
    "easytier_data_plane_resource_deadline_set",
    // 管理完成通知、结果和资源的生命周期。
    "easytier_data_plane_completion_drain",
    "easytier_data_plane_result_size",
    "easytier_data_plane_tcp_connect_result_take",
    "easytier_data_plane_tcp_bind_result_take",
    "easytier_data_plane_tcp_accept_result_take",
    "easytier_data_plane_tcp_read_result_take",
    "easytier_data_plane_tcp_write_result_take",
    "easytier_data_plane_tcp_shutdown_write_result_take",
    "easytier_data_plane_udp_bind_result_take",
    "easytier_data_plane_udp_receive_result_take",
    "easytier_data_plane_udp_send_result_take",
    "easytier_data_plane_operation_cancel",
    "easytier_data_plane_operation_free",
    "easytier_data_plane_resource_close",
];
