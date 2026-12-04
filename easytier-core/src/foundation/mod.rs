//! 各层共用的基础设施。此模块独立于组网领域，可供任意上层使用。

/// 按时间淘汰条目的集合。
pub mod expiring_set {
    pub use easytier_utils::collections::ExpiringSet;
}
#[cfg(any(
    feature = "proxy-smoltcp-stack",
    test,
    all(feature = "management-rpc", target_os = "wasi")
))]
pub(crate) mod operation_broker;
pub use easytier_utils::collections::SharedArcMap;
/// 运行指标的计数、标签和快照。
pub mod stats;
pub(crate) mod task;
pub(crate) mod time;
pub(crate) mod token_bucket;

/// 用于本地生成的键或数量受配置限制的键的并发映射。
pub(crate) type RapidDashMap<K, V> = dashmap::DashMap<K, V, rapidhash::fast::RandomState>;

// 每个网络和节点都有多个小表。限制分片数可降低公共服务器上大量空表的开销，同时保留单核环境的较小默认值。
pub(crate) fn small_map_shard_amount() -> usize {
    static SHARDS: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| {
        (std::thread::available_parallelism().map_or(1, usize::from) * 4)
            .next_power_of_two()
            .min(8)
    });
    *SHARDS
}
