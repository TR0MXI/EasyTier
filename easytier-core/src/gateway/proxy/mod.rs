/// 监视并发布代理网段变化。
pub mod cidr_monitor;
#[cfg(any(test, feature = "proxy-packet"))]
pub(crate) mod cidr_table;
/// 宿主 ICMP 套接字接口。
pub mod icmp_host;
#[cfg(feature = "proxy-packet")]
pub(crate) mod peer;
#[cfg(feature = "proxy-packet")]
pub(crate) mod proxy_acl;
#[cfg(feature = "proxy-packet")]
pub(crate) mod service;
/// 代理服务共享的流接口。
#[cfg(feature = "proxy-packet")]
pub mod traits;
/// KCP 和 QUIC 的封装传输代理。
#[cfg_attr(not(feature = "wrapped-transport"), allow(dead_code))]
pub mod wrapped_transport;

#[cfg(feature = "proxy-packet")]
pub(crate) mod icmp_proxy_engine;
#[cfg(feature = "proxy-packet")]
pub(crate) mod icmp_proxy_service;
#[cfg(feature = "proxy-packet")]
pub(crate) mod ip_reassembler;
#[cfg(feature = "proxy-packet")]
mod map_capacity;
/// TCP 代理连接状态和 NAT 转发引擎。
#[cfg(feature = "proxy-packet")]
pub mod tcp_proxy_engine;
#[cfg(feature = "proxy-packet")]
pub(crate) mod tcp_proxy_service;
#[cfg(feature = "proxy-packet")]
pub(crate) mod tcp_socket_connector;
#[cfg(feature = "proxy-packet")]
pub(crate) mod udp_proxy_engine;
#[cfg(feature = "proxy-packet")]
pub(crate) mod udp_proxy_service;
#[cfg(feature = "proxy-packet")]
pub(crate) mod udp_socket_runtime;
#[cfg(feature = "proxy-packet")]
pub(crate) mod wrapped_tcp_proxy;
#[cfg(feature = "proxy-packet")]
pub(crate) mod wrapped_transport_destination;
