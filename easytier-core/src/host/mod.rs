//! 核心与宿主之间的能力接口，包括 DNS、网络环境查询、包输出和 [`socket`] 中的套接字操作。WASI 构建由 `wasi` 模块提供具体适配器。

/// 宿主提供的 DNS 地址与记录查询。
pub mod dns;
pub mod environment;
/// 宿主提供的管理 RPC 调用。
#[cfg(feature = "management-server")]
pub mod management;
/// 宿主与核心之间的 IP 包收发接口。
pub mod packet;
pub mod socket;
#[cfg(test)]
pub(crate) mod testkit;
pub mod tunnel;

pub mod connector;
