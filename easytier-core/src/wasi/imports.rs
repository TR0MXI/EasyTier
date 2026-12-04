//! 仅在 WASI 来宾上编译的 `easytier_host` 原始导入。[`crate::wasi::abi`] 定义共享约定，适配器直接调用下列操作。

pub(crate) const HOST_PENDING: i32 = -1;
pub(crate) const HOST_WOULD_BLOCK: i32 = -5;
#[cfg(feature = "wasm-host-tunnel")]
pub(crate) const HOST_TUNNEL_CLOSED: i32 = -10;

#[link(wasm_import_module = "easytier_host")]
unsafe extern "C" {
    /// 宿主复制两个字符串后异步发布实例事件。调用不得阻塞来宾；返回非零值时丢弃这次事件，核心继续运行。
    pub(crate) fn emit_event(
        handle: u64,
        kind: u32,
        kind_len: u32,
        message: u32,
        message_len: u32,
    ) -> i32;

    /// 就地加密指定字节并在其后写入 AEAD 标签。来宾须预留标签空间；除 [`crate::wasi::abi::HOST_CRYPTO_AUTH_FAILED`] 外，失败时须保留原缓冲区以便回退。
    #[cfg(feature = "wasi-crypto-offload")]
    pub(crate) fn crypto_aead_seal(
        algorithm: u32,
        key: u32,
        key_len: u32,
        nonce: u32,
        nonce_len: u32,
        aad: u32,
        aad_len: u32,
        buffer: u32,
        text_len: u32,
    ) -> i32;

    /// 使用紧随密文的标签验证并就地解密。认证失败时缓冲区可能已修改，必须返回 [`crate::wasi::abi::HOST_CRYPTO_AUTH_FAILED`]；其他错误须保留原缓冲区。
    #[cfg(feature = "wasi-crypto-offload")]
    pub(crate) fn crypto_aead_open(
        algorithm: u32,
        key: u32,
        key_len: u32,
        nonce: u32,
        nonce_len: u32,
        aad: u32,
        aad_len: u32,
        buffer: u32,
        text_len: u32,
    ) -> i32;

    /// 向宿主提交 TCP 读取操作，最多保留 `capacity` 字节。到 [`take_read`] 提供目的缓冲区时才可写入来宾内存。
    pub(crate) fn start_read(handle: u64, operation: u64, capacity: u32) -> i32;

    /// 复制读取结果并返回字节数。未完成时返回 [`HOST_PENDING`]；完成时消费操作，读到流末尾返回零。
    pub(crate) fn take_read(operation: u64, destination: u32, capacity: u32) -> i32;

    /// 复制来宾缓冲区的指定字节并提交 TCP 写入。
    pub(crate) fn start_write(handle: u64, operation: u64, source: u32, length: u32) -> i32;

    /// 查询 TCP 写入结果，成功或失败均消费该操作。
    pub(crate) fn take_write(operation: u64) -> i32;

    /// 提交接收单个 UDP 数据报的操作，容量为 `capacity`。
    pub(crate) fn start_udp_recv(handle: u64, operation: u64, capacity: u32) -> i32;

    /// 将 UDP 数据报和元数据复制到来宾内存。除等待状态外均消费操作；核心已为元数据分配 `metadata_len` 字节。
    pub(crate) fn take_udp_recv(
        operation: u64,
        destination: u32,
        capacity: u32,
        metadata: u32,
        metadata_len: u32,
    ) -> i32;

    /// 完整复制 UDP 数据报及元数据并尝试入队。返回 [`HOST_WOULD_BLOCK`] 表示无副作用，成功表示宿主持有整份数据。
    pub(crate) fn try_udp_send(
        handle: u64,
        source: u32,
        length: u32,
        metadata: u32,
        metadata_len: u32,
    ) -> i32;

    /// 提交等待 UDP 套接字可再次尝试发送的操作。
    pub(crate) fn start_udp_send_ready(handle: u64, operation: u64) -> i32;

    /// 查询 UDP 写入就绪状态。实际发包由后续发送调用完成。
    pub(crate) fn take_udp_send_ready(operation: u64) -> i32;

    /// 用编码的 `TcpConnectOptions` 提交拨号请求。如要求保护套接字，须在连接前完成保护。
    pub(crate) fn start_tcp_connect(operation: u64, options: u32, options_len: u32) -> i32;

    /// 将已连接的 TCP 句柄及端点地址复制到结果缓冲区。
    pub(crate) fn take_tcp_connect(operation: u64, result: u32, result_len: u32) -> i32;

    /// 用编码的 `UdpBindOptions` 提交绑定。若要求套接字保护，须在绑定或收发报文前完成。
    pub(crate) fn start_udp_bind(operation: u64, options: u32, options_len: u32) -> i32;

    /// 将已绑定的 UDP 句柄及本地地址复制到结果缓冲区。
    pub(crate) fn take_udp_bind(operation: u64, result: u32, result_len: u32) -> i32;

    /// 用编码的 `TcpListenOptions` 申请 TCP 监听器。若要求套接字保护，须在绑定和监听前完成。
    pub(crate) fn start_tcp_bind(operation: u64, options: u32, options_len: u32) -> i32;

    /// 将监听器句柄及本地地址复制到结果缓冲区。
    pub(crate) fn take_tcp_bind(operation: u64, result: u32, result_len: u32) -> i32;

    /// 在给定监听器上提交接受连接的操作。受保护监听器的子连接须在交付前得到保护。
    pub(crate) fn start_tcp_accept(handle: u64, operation: u64) -> i32;

    /// 将已接受的 TCP 流句柄及端点地址复制到结果缓冲区。
    pub(crate) fn take_tcp_accept(operation: u64, result: u32, result_len: u32) -> i32;

    /// 为编码后的 [`crate::host::dns::DnsQuery`] 提交地址查询。启用 VPN 绕行时，底层 DNS 套接字在发送查询或连接 TCP 前须完成保护。
    pub(crate) fn start_dns_resolve(operation: u64, query: u32, query_len: u32) -> i32;

    /// 查询地址结果长度或取走编码后的结果。容量为零时只查询，容量足够时复制并消费操作。
    pub(crate) fn take_dns_resolve(operation: u64, result: u32, result_capacity: u32) -> i32;

    /// 为指定查询提交 TXT 记录解析。
    pub(crate) fn start_dns_txt(operation: u64, query: u32, query_len: u32) -> i32;

    /// 按 DNS 结果约定查询 TXT 记录的长度或复制并取回结果。
    pub(crate) fn take_dns_txt(operation: u64, result: u32, result_capacity: u32) -> i32;

    /// 为指定查询提交 SRV 记录解析。
    pub(crate) fn start_dns_srv(operation: u64, query: u32, query_len: u32) -> i32;

    /// 按 DNS 结果约定查询 SRV 记录的长度或复制并取回结果。
    pub(crate) fn take_dns_srv(operation: u64, result: u32, result_capacity: u32) -> i32;

    /// 查询访问目标地址所用的本地地址和源上下文。启用 VPN 绕行时，底层探测套接字在连接或发送前须完成保护。
    pub(crate) fn start_local_addr_for_remote(
        operation: u64,
        remote_addr: u32,
        remote_addr_len: u32,
        context: u32,
        context_len: u32,
    ) -> i32;

    /// 将得到的本地套接字地址复制到定长结果缓冲区。
    pub(crate) fn take_local_addr_for_remote(operation: u64, result: u32, result_len: u32) -> i32;

    /// 复制请求并提交进程级 WebClient 管理调用。
    #[cfg(feature = "management-server")]
    pub(crate) fn start_management_call(operation: u64, request: u32, request_len: u32) -> i32;

    /// 查询管理响应的长度或取回编码后的响应。
    #[cfg(feature = "management-server")]
    pub(crate) fn take_management_call(operation: u64, result: u32, result_capacity: u32) -> i32;

    /// 向宿主输出端交付一个完整 IP 包。成功后宿主持有完整副本；返回 [`HOST_WOULD_BLOCK`] 时核心保留此包并等待可写。
    pub(crate) fn try_packet_write(handle: u64, packet: u32, packet_len: u32) -> i32;

    /// 提交等待宿主包输出端再次可写的操作。
    pub(crate) fn start_packet_write_ready(handle: u64, operation: u64) -> i32;

    /// 报告包输出端可写状态，实际交付由后续写入操作完成。
    pub(crate) fn take_packet_write_ready(operation: u64) -> i32;

    #[cfg(feature = "wasm-host-tunnel")]
    /// 提交从宿主隧道接收一条完整消息的操作。
    pub(crate) fn start_tunnel_receive(handle: u64, operation: u64, capacity: u32) -> i32;

    #[cfg(feature = "wasm-host-tunnel")]
    /// 查询或复制消息，隧道关闭时返回关闭标记。空指针和零容量只查询长度，随后以足够容量复制并消费消息。
    pub(crate) fn take_tunnel_receive(operation: u64, destination: u32, capacity: u32) -> i32;

    #[cfg(feature = "wasm-host-tunnel")]
    /// 提交从宿主隧道发送一条完整消息的操作。
    pub(crate) fn start_tunnel_send(handle: u64, operation: u64, source: u32, length: u32) -> i32;

    #[cfg(feature = "wasm-host-tunnel")]
    /// 查询宿主隧道消息发送结果。
    pub(crate) fn take_tunnel_send(operation: u64) -> i32;

    #[cfg(feature = "wasm-host-tunnel-outbound")]
    /// 按请求的 URL 打开一条出站宿主隧道。
    pub(crate) fn start_tunnel_connect(operation: u64, url: u32, url_len: u32) -> i32;

    #[cfg(feature = "wasm-host-tunnel-outbound")]
    /// 返回已连接的隧道句柄，负值为宿主错误状态。
    pub(crate) fn take_tunnel_connect(operation: u64) -> i64;

    /// 取消等待中或已完成但未取回的操作，释放宿主状态。重复取消须幂等。
    pub(crate) fn cancel_operation(operation: u64) -> i32;

    /// 关闭宿主套接字或监听器句柄，允许重复关闭。
    pub(crate) fn close(handle: u64) -> i32;
}
