//! 核心与宿主之间的能力接口，包括 DNS、网络环境查询、包输出和 [`socket`] 中的套接字操作。`easytier-wasi` 为 WASI 来宾实现这些接口。

/// 宿主提供的 DNS 地址与记录查询。
pub mod dns;
pub mod environment;
/// 宿主提供的管理 RPC 调用。
#[cfg(feature = "management-server")]
pub mod management;
/// 宿主与核心之间的 IP 包收发接口。
pub mod packet;
pub mod socket;
#[doc(hidden)]
#[cfg(any(test, feature = "test-utils"))]
pub mod testkit;
pub mod tunnel;

pub mod connector;
