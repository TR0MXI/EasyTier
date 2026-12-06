use crate::tunnel::{Tunnel, mpsc::MpscTunnel};

/// 节点 RPC 调用的控制上下文。
pub type RpcController = crate::proto::rpc_types::controller::BaseController;

/// 在一条隧道上双向调用 RPC。
pub mod bidirect;
/// 节点 RPC 客户端。
pub mod client;
pub(crate) mod dispatch;
#[cfg(any(feature = "encoded-rpc-session", all(feature = "management-rpc", test)))]
pub mod operation;
/// RPC 分片、压缩和封装。
pub mod packet;
/// 节点 RPC 服务端。
pub mod server;
/// RPC 服务和方法注册表。
pub mod service_registry;
/// 在独立隧道上运行 RPC 的适配器。
pub mod standalone;

/// 承载 RPC 包的双向传输接口。
pub type Transport = MpscTunnel<Box<dyn Tunnel>>;
/// 用于关联请求与响应的事务编号。
pub type RpcTransactId = i64;
