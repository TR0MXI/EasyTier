//! 核心实例构建、生命周期与运行时配置更新的结构化错误定义。

use super::CoreInstanceState;

/// 核心实例构建、启停与运行时配置更新的结构化错误。
#[derive(Debug, thiserror::Error)]
pub enum InstanceError {
    /// 实例当前生命周期状态不允许执行该操作。
    #[error("core instance cannot {operation} from state {state:?}")]
    InvalidState {
        /// 被拒绝的操作名称。
        operation: &'static str,
        /// 实例当前所处的状态。
        state: CoreInstanceState,
    },
    /// 启动或运行期操作已被取消。
    #[error("core instance {operation} cancelled")]
    Cancelled {
        /// 被取消的操作名称。
        operation: &'static str,
    },
    /// 当前构建未启用配置所需的特性或宿主能力。
    #[error("this build does not include {capability}")]
    CapabilityUnavailable {
        /// 缺失的能力描述。
        capability: &'static str,
    },
    /// 配置归一化或运行期校验失败。
    #[error("invalid instance configuration: {0:#}")]
    ConfigInvalid(#[source] anyhow::Error),
    /// 监听器绑定或启动失败。
    #[error("listener startup failed: {0:#}")]
    ListenerBindFailed(#[source] anyhow::Error),
    /// 节点管理器或传输运行期启动失败。
    #[error("peer runtime startup failed: {0:#}")]
    PeerStartFailed(#[source] anyhow::Error),
    /// 宿主运行时准备或数据面初始化失败。
    #[error("host runtime preparation failed: {0:#}")]
    HostPrepareFailed(#[source] anyhow::Error),
    /// 在宿主执行器上派生实例任务失败。
    #[error("instance {operation} task failed: {source}")]
    RuntimeTaskFailed {
        /// 失败的任务名称。
        operation: &'static str,
        /// 底层任务连接错误。
        #[source]
        source: tokio::task::JoinError,
    },
}
