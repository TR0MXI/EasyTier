//! 实例的网关服务，包括数据面访问、网段代理、端口转发、DNS 和地址分配。

#[cfg(feature = "proxy-smoltcp-stack")]
mod dataplane;
/// 根据节点路由协调动态地址分配。
pub mod dhcp;
/// 组网域名解析和记录发布。
pub mod magic_dns;
#[cfg(feature = "proxy-smoltcp-stack")]
mod port_forward;
/// 网段代理及传输代理服务。
pub mod proxy;
#[cfg(feature = "proxy-smoltcp-stack")]
mod smoltcp;
#[cfg(feature = "proxy-smoltcp-stack")]
mod socks5;
/// 物理接口与组网间的 UDP 广播转发。
#[cfg(feature = "proxy-packet")]
pub mod udp_broadcast;
pub mod vpn_portal;

#[cfg(feature = "proxy-smoltcp-stack")]
pub(crate) use dataplane::DataPlaneRuntime;
#[cfg(feature = "proxy-smoltcp-stack")]
pub use dataplane::{
    DataPlaneCompletionDescriptor, DataPlaneCompletionStatus, DataPlaneError, DataPlaneErrorKind,
    DataPlaneOperationId, DataPlaneOperationKind, DataPlaneOperationOutcome,
    DataPlaneOperationResult, DataPlaneResourceId, DataPlaneSession, DataPlaneSessionLimits,
    DataPlaneTcpListener, DataPlaneTcpStream, DataPlaneUdpSocket,
};
#[cfg(feature = "proxy-smoltcp-stack")]
pub(crate) use port_forward::{PortForwardAdapter, PreparedPortForwards};
#[cfg(feature = "proxy-smoltcp-stack")]
pub(crate) use socks5::Socks5GatewayAdapter;
