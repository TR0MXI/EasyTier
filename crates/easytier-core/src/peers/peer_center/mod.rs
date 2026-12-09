// 节点中心汇集对端信息，以减少节点之间的交换开销。当前选取标识最小的节点，成员加入或离开时可能重新选举。
// TODO：选举时考虑 allow_to_be_center 能力。

/// 节点中心在单个网络实例中的运行逻辑。
pub mod instance;
mod server;

/// 标识全局节点图内容的摘要。
pub type Digest = u64;
