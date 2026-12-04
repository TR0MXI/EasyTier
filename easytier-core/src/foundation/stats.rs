use atomic_shim::AtomicU64;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU32, Ordering},
};
use std::time::Duration;
use tokio_util::task::AbortOnDropHandle;

use crate::foundation::time::interval;

const METRIC_CLEANUP_INTERVAL: Duration = Duration::from_secs(60);
const METRIC_RETENTION_EPOCHS: u32 = 3;

/// 标识一次 RPC 调用的指标标签。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcMetricLabels {
    /// 调用所属的网络。
    pub network_name: String,
    /// 请求发起方的节点标识。
    pub src_peer_id: u32,
    /// 请求目标的节点标识。
    pub dst_peer_id: u32,
    /// RPC 服务名称。
    pub service_name: String,
    /// 调用的方法名称。
    pub method_name: String,
}

/// RPC 指标使用的结束状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcMetricStatus {
    /// 调用成功。
    Success,
    /// 调用出错。
    Error,
}

impl RpcMetricStatus {
    /// 返回指标中使用的状态名称。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Error => "error",
        }
    }
}

/// 记录 RPC 请求、响应和耗时的接口。
pub trait RpcMetrics: Send + Sync + 'static {
    /// 记录客户端发起请求。
    fn client_tx(&self, _labels: &RpcMetricLabels) {}

    /// 记录客户端收到响应及其耗时。
    fn client_rx(&self, _labels: &RpcMetricLabels, _duration_ms: u64) {}

    /// 记录客户端调用失败。
    fn client_error(
        &self,
        _labels: &RpcMetricLabels,
        _error_type: Option<String>,
        _duration_ms: u64,
    ) {
    }

    /// 记录服务端收到请求。
    fn server_rx(&self, _labels: &RpcMetricLabels) {}

    /// 记录服务端发送响应及其耗时。
    fn server_tx(&self, _labels: &RpcMetricLabels, _duration_ms: u64) {}

    /// 记录服务端处理失败。
    fn server_error(
        &self,
        _labels: &RpcMetricLabels,
        _error_type: Option<String>,
        _duration_ms: u64,
    ) {
    }
}

/// 可跨任务共享的 RPC 指标接收器。
pub type ArcRpcMetrics = Arc<dyn RpcMetrics>;

/// 提供可选的 RPC 指标接收器。
pub trait RpcMetricsProvider: Send + Sync + 'static {
    /// 取得接收 RPC 指标的共享对象。
    fn into_rpc_metrics(self) -> Option<ArcRpcMetrics>;
}

impl RpcMetricsProvider for () {
    fn into_rpc_metrics(self) -> Option<ArcRpcMetrics> {
        None
    }
}

impl RpcMetricsProvider for ArcRpcMetrics {
    fn into_rpc_metrics(self) -> Option<ArcRpcMetrics> {
        Some(self)
    }
}

impl<T> RpcMetricsProvider for Arc<T>
where
    T: RpcMetrics,
{
    fn into_rpc_metrics(self) -> Option<ArcRpcMetrics> {
        Some(self)
    }
}

/// 核心统计支持的指标名称。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MetricName {
    /// 客户端发给对端的 RPC 请求数。
    PeerRpcClientTx,
    /// 客户端收到的 RPC 响应数。
    PeerRpcClientRx,
    /// 服务端发出的 RPC 响应数。
    PeerRpcServerTx,
    /// 服务端收到的 RPC 请求数。
    PeerRpcServerRx,
    /// RPC 调用耗时，单位为毫秒。
    PeerRpcDuration,
    /// RPC 调用错误计数。
    PeerRpcErrors,

    /// 发送的数据面字节数。
    TrafficBytesTx,
    /// 按目标实例统计的发送数据字节数。
    TrafficBytesTxByInstance,
    /// 接收的数据面字节数。
    TrafficBytesRx,
    /// 按来源实例统计的接收数据字节数。
    TrafficBytesRxByInstance,
    /// 发送的控制面字节数。
    TrafficControlBytesTx,
    /// 按目标实例统计的发送控制字节数。
    TrafficControlBytesTxByInstance,
    /// 接收的控制面字节数。
    TrafficControlBytesRx,
    /// 按来源实例统计的接收控制字节数。
    TrafficControlBytesRxByInstance,
    /// 中继转发的字节数。
    TrafficBytesForwarded,
    /// 中继转发的控制字节数。
    TrafficControlBytesForwarded,
    /// 本节点发送的字节数。
    TrafficBytesSelfTx,
    /// 本节点接收的字节数。
    TrafficBytesSelfRx,
    /// 外部网络转发到本地的字节数。
    TrafficBytesForeignForwardRx,
    /// 本地转发到外部网络的字节数。
    TrafficBytesForeignForwardTx,
    /// 为外部网络中继的字节数。
    TrafficBytesForeignForwardForwarded,

    /// 发送的数据面包数。
    TrafficPacketsTx,
    /// 按目标实例统计的发送数据包数。
    TrafficPacketsTxByInstance,
    /// 接收的数据面包数。
    TrafficPacketsRx,
    /// 按来源实例统计的接收数据包数。
    TrafficPacketsRxByInstance,
    /// 发送的控制面包数。
    TrafficControlPacketsTx,
    /// 按目标实例统计的发送控制包数。
    TrafficControlPacketsTxByInstance,
    /// 接收的控制面包数。
    TrafficControlPacketsRx,
    /// 按来源实例统计的接收控制包数。
    TrafficControlPacketsRxByInstance,
    /// 中继转发的包数。
    TrafficPacketsForwarded,
    /// 中继转发的控制包数。
    TrafficControlPacketsForwarded,
    /// 本节点发送的包数。
    TrafficPacketsSelfTx,
    /// 本节点接收的包数。
    TrafficPacketsSelfRx,
    /// 外部网络转发到本地的包数。
    TrafficPacketsForeignForwardRx,
    /// 本地转发到外部网络的包数。
    TrafficPacketsForeignForwardTx,
    /// 为外部网络中继的包数。
    TrafficPacketsForeignForwardForwarded,

    /// UDP 隧道发送端接受的 FEC 源帧数。
    UdpFecSourcePacketsTx,
    /// UDP 隧道发送端接受的 FEC 源帧字节数。
    UdpFecSourceBytesTx,
    /// UDP 隧道发送端接受的 FEC 修复帧数。
    UdpFecRepairPacketsTx,
    /// UDP 隧道发送端接受的 FEC 修复帧字节数。
    UdpFecRepairBytesTx,
    /// 收到的有效 FEC 源帧数，含重复帧。
    UdpFecSourcePacketsRx,
    /// 收到的 FEC 源帧字节数，扣除 UDP 隧道首部。
    UdpFecSourceBytesRx,
    /// 收到的有效 FEC 修复帧数。
    UdpFecRepairPacketsRx,
    /// 收到的 FEC 修复帧字节数，扣除 UDP 隧道首部。
    UdpFecRepairBytesRx,
    /// 进入连接过滤器前恢复并去重的节点包数。
    UdpFecPacketsRecovered,

    /// 从指定 VPN 入口客户端接入组网的字节数。
    VpnPortalClientBytesTx,
    /// 从组网交付给指定 VPN 入口客户端的字节数。
    VpnPortalClientBytesRx,
    /// 从指定 VPN 入口客户端接入组网的包数。
    VpnPortalClientPacketsTx,
    /// 从组网交付给指定 VPN 入口客户端的包数。
    VpnPortalClientPacketsRx,

    /// 通过原始套接字捕获的 UDP 广播包数。
    UdpBroadcastRelayPacketsCaptured,
    /// 转发前忽略的 UDP 广播包数。
    UdpBroadcastRelayPacketsIgnored,
    /// 成功转发的 UDP 广播包数。
    UdpBroadcastRelayPacketsForwarded,
    /// 转发失败的 UDP 广播包数。
    UdpBroadcastRelayPacketsForwardFailed,

    /// 接收方向统计的压缩前字节数。
    CompressionBytesRxBefore,
    /// 接收方向统计的压缩后字节数。
    CompressionBytesRxAfter,
    /// 发送方向统计的压缩前字节数。
    CompressionBytesTxBefore,
    /// 发送方向统计的压缩后字节数。
    CompressionBytesTxAfter,

    /// TCP 代理连接事件。
    TcpProxyConnect,

    /// Sends rejected because a peer connection's ordinary send queue was full
    PeerSendQueueFull,
}

impl fmt::Display for MetricName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MetricName::PeerRpcClientTx => write!(f, "peer_rpc_client_tx"),
            MetricName::PeerRpcClientRx => write!(f, "peer_rpc_client_rx"),
            MetricName::PeerRpcServerTx => write!(f, "peer_rpc_server_tx"),
            MetricName::PeerRpcServerRx => write!(f, "peer_rpc_server_rx"),
            MetricName::PeerRpcDuration => write!(f, "peer_rpc_duration_ms"),
            MetricName::PeerRpcErrors => write!(f, "peer_rpc_errors"),

            MetricName::TrafficBytesTx => write!(f, "traffic_bytes_tx"),
            MetricName::TrafficBytesTxByInstance => write!(f, "traffic_bytes_tx_by_instance"),
            MetricName::TrafficBytesRx => write!(f, "traffic_bytes_rx"),
            MetricName::TrafficBytesRxByInstance => write!(f, "traffic_bytes_rx_by_instance"),
            MetricName::TrafficControlBytesTx => write!(f, "traffic_control_bytes_tx"),
            MetricName::TrafficControlBytesTxByInstance => {
                write!(f, "traffic_control_bytes_tx_by_instance")
            }
            MetricName::TrafficControlBytesRx => write!(f, "traffic_control_bytes_rx"),
            MetricName::TrafficControlBytesRxByInstance => {
                write!(f, "traffic_control_bytes_rx_by_instance")
            }
            MetricName::TrafficBytesForwarded => write!(f, "traffic_bytes_forwarded"),
            MetricName::TrafficControlBytesForwarded => {
                write!(f, "traffic_control_bytes_forwarded")
            }
            MetricName::TrafficBytesSelfTx => write!(f, "traffic_bytes_self_tx"),
            MetricName::TrafficBytesSelfRx => write!(f, "traffic_bytes_self_rx"),
            MetricName::TrafficBytesForeignForwardRx => {
                write!(f, "traffic_bytes_foreign_forward_rx")
            }
            MetricName::TrafficBytesForeignForwardTx => {
                write!(f, "traffic_bytes_foreign_forward_tx")
            }
            MetricName::TrafficBytesForeignForwardForwarded => {
                write!(f, "traffic_bytes_foreign_forward_forwarded")
            }

            MetricName::TrafficPacketsTx => write!(f, "traffic_packets_tx"),
            MetricName::TrafficPacketsTxByInstance => {
                write!(f, "traffic_packets_tx_by_instance")
            }
            MetricName::TrafficPacketsRx => write!(f, "traffic_packets_rx"),
            MetricName::TrafficPacketsRxByInstance => {
                write!(f, "traffic_packets_rx_by_instance")
            }
            MetricName::TrafficControlPacketsTx => write!(f, "traffic_control_packets_tx"),
            MetricName::TrafficControlPacketsTxByInstance => {
                write!(f, "traffic_control_packets_tx_by_instance")
            }
            MetricName::TrafficControlPacketsRx => write!(f, "traffic_control_packets_rx"),
            MetricName::TrafficControlPacketsRxByInstance => {
                write!(f, "traffic_control_packets_rx_by_instance")
            }
            MetricName::TrafficPacketsForwarded => write!(f, "traffic_packets_forwarded"),
            MetricName::TrafficControlPacketsForwarded => {
                write!(f, "traffic_control_packets_forwarded")
            }
            MetricName::TrafficPacketsSelfTx => write!(f, "traffic_packets_self_tx"),
            MetricName::TrafficPacketsSelfRx => write!(f, "traffic_packets_self_rx"),
            MetricName::TrafficPacketsForeignForwardRx => {
                write!(f, "traffic_packets_foreign_forward_rx")
            }
            MetricName::TrafficPacketsForeignForwardTx => {
                write!(f, "traffic_packets_foreign_forward_tx")
            }
            MetricName::TrafficPacketsForeignForwardForwarded => {
                write!(f, "traffic_packets_foreign_forward_forwarded")
            }

            MetricName::UdpFecSourcePacketsTx => write!(f, "udp_fec_source_packets_tx"),
            MetricName::UdpFecSourceBytesTx => write!(f, "udp_fec_source_bytes_tx"),
            MetricName::UdpFecRepairPacketsTx => write!(f, "udp_fec_repair_packets_tx"),
            MetricName::UdpFecRepairBytesTx => write!(f, "udp_fec_repair_bytes_tx"),
            MetricName::UdpFecSourcePacketsRx => write!(f, "udp_fec_source_packets_rx"),
            MetricName::UdpFecSourceBytesRx => write!(f, "udp_fec_source_bytes_rx"),
            MetricName::UdpFecRepairPacketsRx => write!(f, "udp_fec_repair_packets_rx"),
            MetricName::UdpFecRepairBytesRx => write!(f, "udp_fec_repair_bytes_rx"),
            MetricName::UdpFecPacketsRecovered => write!(f, "udp_fec_packets_recovered"),

            MetricName::VpnPortalClientBytesTx => write!(f, "vpn_portal_client_bytes_tx"),
            MetricName::VpnPortalClientBytesRx => write!(f, "vpn_portal_client_bytes_rx"),
            MetricName::VpnPortalClientPacketsTx => {
                write!(f, "vpn_portal_client_packets_tx")
            }
            MetricName::VpnPortalClientPacketsRx => {
                write!(f, "vpn_portal_client_packets_rx")
            }

            MetricName::UdpBroadcastRelayPacketsCaptured => {
                write!(f, "udp_broadcast_relay_packets_captured")
            }
            MetricName::UdpBroadcastRelayPacketsIgnored => {
                write!(f, "udp_broadcast_relay_packets_ignored")
            }
            MetricName::UdpBroadcastRelayPacketsForwarded => {
                write!(f, "udp_broadcast_relay_packets_forwarded")
            }
            MetricName::UdpBroadcastRelayPacketsForwardFailed => {
                write!(f, "udp_broadcast_relay_packets_forward_failed")
            }

            MetricName::CompressionBytesRxBefore => write!(f, "compression_bytes_rx_before"),
            MetricName::CompressionBytesRxAfter => write!(f, "compression_bytes_rx_after"),
            MetricName::CompressionBytesTxBefore => write!(f, "compression_bytes_tx_before"),
            MetricName::CompressionBytesTxAfter => write!(f, "compression_bytes_tx_after"),

            MetricName::TcpProxyConnect => write!(f, "tcp_proxy_connect"),

            MetricName::PeerSendQueueFull => write!(f, "peer_send_queue_full"),
        }
    }
}

/// 指标支持的标签类型。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LabelType {
    /// 实例所属的网络名称。
    NetworkName(String),
    /// 目标实例标识。
    ToInstanceId(String),
    /// 来源实例标识。
    FromInstanceId(String),
    /// 来源节点标识。
    SrcPeerId(u32),
    /// 目标节点标识。
    DstPeerId(u32),
    /// 服务名称。
    ServiceName(String),
    /// 方法名称。
    MethodName(String),
    /// 传输协议类型。
    Protocol(String),
    /// 发送或接收方向。
    Direction(String),
    /// 压缩算法。
    CompressionAlgo(String),
    /// 错误类别。
    ErrorType(String),
    /// 操作状态。
    Status(String),
    /// 原始目标 IP 地址。
    DstIp(String),
    /// 映射后的目标 IP 地址。
    MappedDstIp(String),
    /// VPN 入口客户端的稳定名称。
    VpnPortalClient(String),
}

impl fmt::Display for LabelType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LabelType::NetworkName(name) => write!(f, "network_name={}", name),
            LabelType::ToInstanceId(id) => write!(f, "to_instance_id={}", id),
            LabelType::FromInstanceId(id) => write!(f, "from_instance_id={}", id),
            LabelType::SrcPeerId(id) => write!(f, "src_peer_id={}", id),
            LabelType::DstPeerId(id) => write!(f, "dst_peer_id={}", id),
            LabelType::ServiceName(name) => write!(f, "service_name={}", name),
            LabelType::MethodName(name) => write!(f, "method_name={}", name),
            LabelType::Protocol(proto) => write!(f, "protocol={}", proto),
            LabelType::Direction(dir) => write!(f, "direction={}", dir),
            LabelType::CompressionAlgo(algo) => write!(f, "compression_algo={}", algo),
            LabelType::ErrorType(err) => write!(f, "error_type={}", err),
            LabelType::Status(status) => write!(f, "status={}", status),
            LabelType::DstIp(ip) => write!(f, "dst_ip={}", ip),
            LabelType::MappedDstIp(ip) => write!(f, "mapped_dst_ip={}", ip),
            LabelType::VpnPortalClient(client) => write!(f, "vpn_portal_client={}", client),
        }
    }
}

impl LabelType {
    /// 指标标签的键。
    pub fn key(&self) -> &'static str {
        match self {
            LabelType::NetworkName(_) => "network_name",
            LabelType::ToInstanceId(_) => "to_instance_id",
            LabelType::FromInstanceId(_) => "from_instance_id",
            LabelType::SrcPeerId(_) => "src_peer_id",
            LabelType::DstPeerId(_) => "dst_peer_id",
            LabelType::ServiceName(_) => "service_name",
            LabelType::MethodName(_) => "method_name",
            LabelType::Protocol(_) => "protocol",
            LabelType::Direction(_) => "direction",
            LabelType::CompressionAlgo(_) => "compression_algo",
            LabelType::ErrorType(_) => "error_type",
            LabelType::Status(_) => "status",
            LabelType::DstIp(_) => "dst_ip",
            LabelType::MappedDstIp(_) => "mapped_dst_ip",
            LabelType::VpnPortalClient(_) => "vpn_portal_client",
        }
    }

    /// 返回标签值的字符串表示。
    pub fn value(&self) -> String {
        match self {
            LabelType::NetworkName(name) => name.clone(),
            LabelType::ToInstanceId(id) => id.clone(),
            LabelType::FromInstanceId(id) => id.clone(),
            LabelType::SrcPeerId(id) => id.to_string(),
            LabelType::DstPeerId(id) => id.to_string(),
            LabelType::ServiceName(name) => name.clone(),
            LabelType::MethodName(name) => name.clone(),
            LabelType::Protocol(proto) => proto.clone(),
            LabelType::Direction(dir) => dir.clone(),
            LabelType::CompressionAlgo(algo) => algo.clone(),
            LabelType::ErrorType(err) => err.clone(),
            LabelType::Status(status) => status.clone(),
            LabelType::DstIp(ip) => ip.clone(),
            LabelType::MappedDstIp(ip) => ip.clone(),
            LabelType::VpnPortalClient(client) => client.clone(),
        }
    }
}

/// 标识一条指标序列的标签键值对。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Label {
    /// 指标标签的键。
    pub key: String,
    /// 指标标签的值。
    pub value: String,
}

impl Label {
    /// 用给定的键和值创建标签。
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
        }
    }

    /// 从预定义标签构造键值对。
    pub fn from_label_type(label_type: &LabelType) -> Self {
        Self {
            key: label_type.key().to_string(),
            value: label_type.value(),
        }
    }
}

/// 一条指标序列的标签集合。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LabelSet {
    labels: Vec<Label>,
}

impl LabelSet {
    /// 创建空标签集合。
    pub fn new() -> Self {
        Self { labels: Vec::new() }
    }

    /// 追加一个自定义标签。
    pub fn with_label(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.labels.push(Label::new(key, value));
        self.labels.sort_by(|a, b| a.key.cmp(&b.key)); // 按键排序，使标签的哈希值与插入顺序无关。
        self
    }

    /// 向集合添加预定义类型的标签。
    pub fn with_label_type(mut self, label_type: LabelType) -> Self {
        self.labels.push(Label::from_label_type(&label_type));
        self.labels.sort_by(|a, b| a.key.cmp(&b.key)); // 按键排序，使标签的哈希值与插入顺序无关。
        self
    }

    /// 从多个预定义标签创建标签集合。
    pub fn from_label_types(label_types: &[LabelType]) -> Self {
        let mut labels = Vec::new();
        for label_type in label_types {
            labels.push(Label::from_label_type(label_type));
        }
        labels.sort_by(|a, b| a.key.cmp(&b.key)); // 按键排序，使标签的哈希值与插入顺序无关。
        Self { labels }
    }

    /// 借用集合中的所有标签。
    pub fn labels(&self) -> &[Label] {
        &self.labels
    }

    /// 生成此标签集合的字符串键。
    pub fn to_key(&self) -> String {
        if self.labels.is_empty() {
            return String::new();
        }

        let mut parts = Vec::with_capacity(self.labels.len());
        for label in &self.labels {
            parts.push(format!("{}={}", label.key, label.value));
        }
        parts.join(",")
    }
}

impl Default for LabelSet {
    fn default() -> Self {
        Self::new()
    }
}

/// 共享计数器及其最后活跃的清理轮次。
#[derive(Debug)]
struct MetricData {
    counter: AtomicU64,
    activity_epoch: Arc<AtomicU32>,
    last_updated_epoch: AtomicU32,
}

impl MetricData {
    fn new(activity_epoch: Arc<AtomicU32>) -> Self {
        let last_updated_epoch = activity_epoch.load(Ordering::Relaxed);
        Self {
            counter: AtomicU64::new(0),
            activity_epoch,
            last_updated_epoch: AtomicU32::new(last_updated_epoch),
        }
    }

    fn touch(&self) {
        let current_epoch = self.activity_epoch.load(Ordering::Relaxed);
        self.last_updated_epoch
            .store(current_epoch, Ordering::Relaxed);
    }

    fn last_updated_epoch(&self) -> u32 {
        self.last_updated_epoch.load(Ordering::Relaxed)
    }
}

fn cleanup_metrics(counters: &DashMap<MetricKey, Arc<MetricData>>, current_epoch: u32) {
    counters.retain(|_, metric_data| {
        Arc::strong_count(metric_data) > 1
            || current_epoch.saturating_sub(metric_data.last_updated_epoch())
                <= METRIC_RETENTION_EPOCHS
    });
    counters.shrink_to_fit();
}

/// 用名称和标签唯一标识一条指标序列。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MetricKey {
    name: MetricName,
    labels: LabelSet,
}

impl MetricKey {
    fn new(name: MetricName, labels: LabelSet) -> Self {
        Self { name, labels }
    }
}

impl fmt::Display for MetricKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label_str = self.labels.to_key();
        if label_str.is_empty() {
            f.write_str(self.name.to_string().as_str())
        } else {
            f.write_str(format!("{}[{}]", self.name, label_str).as_str())
        }
    }
}

/// 共享计数器的句柄，加法溢出时回绕。
#[derive(Clone)]
pub struct CounterHandle {
    metric_data: Arc<MetricData>,
    _key: MetricKey, // 保留原键以便调试。
}

impl CounterHandle {
    fn new(metric_data: Arc<MetricData>, key: MetricKey) -> Self {
        Self {
            metric_data,
            _key: key,
        }
    }

    /// 将指定增量加到计数器上。
    pub fn add(&self, delta: u64) {
        self.metric_data.counter.fetch_add(delta, Ordering::Relaxed);
        self.metric_data.touch();
    }

    /// 将计数器递增一。
    pub fn inc(&self) {
        self.add(1);
    }

    /// 读取当前计数值。
    pub fn get(&self) -> u64 {
        self.metric_data.counter.load(Ordering::Relaxed)
    }

    /// 将计数值清零。
    pub fn reset(&self) {
        self.set(0);
    }

    /// 将计数器设置为给定值。
    pub fn set(&self, value: u64) {
        self.metric_data.counter.store(value, Ordering::Relaxed);
        self.metric_data.touch();
    }
}

/// 某一时刻采样的指标名称、标签和值。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricSnapshot {
    /// 采样所属的指标名称。
    pub name: MetricName,
    /// 用于区分指标序列的标签。
    pub labels: LabelSet,
    /// 采集快照时的指标值。
    pub value: u64,
}

impl MetricSnapshot {
    /// 返回可用于导出的指标名称。
    pub fn name_str(&self) -> String {
        self.name.to_string()
    }
}

/// 管理实例的指标及其共享计数器。
pub struct StatsManager {
    counters: Arc<DashMap<MetricKey, Arc<MetricData>>>,
    activity_epoch: Arc<AtomicU32>,
    cleanup_task: Mutex<Option<AbortOnDropHandle<()>>>,
}

impl StatsManager {
    /// 创建空的统计管理器。
    pub fn new() -> Self {
        let manager = Self {
            counters: Arc::new(DashMap::new()),
            activity_epoch: Arc::new(AtomicU32::new(0)),
            cleanup_task: Mutex::new(None),
        };
        manager.start_cleanup_task();
        manager
    }

    pub(crate) fn start_cleanup_task(&self) {
        let mut cleanup_task = self.cleanup_task.lock().unwrap();
        if cleanup_task
            .as_ref()
            .is_some_and(|task| !task.is_finished())
        {
            return;
        }
        cleanup_task.take();
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let counters = Arc::downgrade(&self.counters);
        let activity_epoch = Arc::clone(&self.activity_epoch);
        *cleanup_task = Some(AbortOnDropHandle::new(runtime.spawn(async move {
            let mut interval = interval(METRIC_CLEANUP_INTERVAL);
            loop {
                interval.tick().await;

                let current_epoch = activity_epoch.fetch_add(1, Ordering::Relaxed) + 1;

                let Some(counters) = counters.upgrade() else {
                    break;
                };

                cleanup_metrics(&counters, current_epoch);
            }
        })));
    }

    pub(crate) async fn stop_cleanup_task(&self) {
        let task = self.cleanup_task.lock().unwrap().take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
    }

    /// 按名称和标签取得计数器，首次使用时创建。
    pub fn get_counter(&self, name: MetricName, labels: LabelSet) -> CounterHandle {
        let key = MetricKey::new(name, labels);

        let metric_data = self
            .counters
            .entry(key.clone())
            .or_insert_with(|| Arc::new(MetricData::new(Arc::clone(&self.activity_epoch))))
            .clone();

        CounterHandle::new(metric_data, key)
    }

    /// 采集所有指标的当前值。
    pub fn get_all_metrics(&self) -> Vec<MetricSnapshot> {
        let mut metrics = Vec::new();

        for entry in self.counters.iter() {
            let key = entry.key();
            let metric_data = entry.value();

            let value = metric_data.counter.load(Ordering::Relaxed);

            metrics.push(MetricSnapshot {
                name: key.name,
                labels: key.labels.clone(),
                value,
            });
        }

        // 按指标名称和标签排序，保证输出稳定。
        metrics.sort_by(|a, b| {
            a.name
                .to_string()
                .cmp(&b.name.to_string())
                .then_with(|| a.labels.to_key().cmp(&b.labels.to_key()))
        });

        metrics
    }

    /// 移除所有指标。
    pub fn clear(&self) {
        self.counters.clear();
    }

    /// 按 Prometheus 文本格式导出指标。
    pub fn export_prometheus(&self) -> String {
        let metrics = self.get_all_metrics();
        let mut output = String::new();

        let mut current_metric = String::new();

        for metric in metrics {
            let metric_name_str = metric.name.to_string();
            if metric_name_str != current_metric {
                if !current_metric.is_empty() {
                    output.push('\n');
                }
                output.push_str(&format!("# TYPE {} counter\n", metric_name_str));
                current_metric = metric_name_str.clone();
            }

            if metric.labels.labels().is_empty() {
                output.push_str(&format!("{} {}\n", metric_name_str, metric.value));
            } else {
                let label_str = metric
                    .labels
                    .labels()
                    .iter()
                    .map(|l| format!("{}=\"{}\"", l.key, l.value))
                    .collect::<Vec<_>>()
                    .join(",");
                output.push_str(&format!(
                    "{}{{{}}} {}\n",
                    metric_name_str, label_str, metric.value
                ));
            }
        }

        output
    }
}

impl Default for StatsManager {
    fn default() -> Self {
        Self::new()
    }
}

/// 将 RPC 事件记录到实例统计管理器。
pub struct StatsRpcMetrics {
    stats_manager: Arc<StatsManager>,
}

impl StatsRpcMetrics {
    /// 将 RPC 计数和耗时样本记录到指定的统计管理器。
    pub fn new(stats_manager: Arc<StatsManager>) -> Self {
        Self { stats_manager }
    }
}

fn rpc_base_labels(labels: &RpcMetricLabels) -> LabelSet {
    LabelSet::new()
        .with_label_type(LabelType::NetworkName(labels.network_name.clone()))
        .with_label_type(LabelType::SrcPeerId(labels.src_peer_id))
        .with_label_type(LabelType::DstPeerId(labels.dst_peer_id))
        .with_label_type(LabelType::ServiceName(labels.service_name.clone()))
        .with_label_type(LabelType::MethodName(labels.method_name.clone()))
}

fn rpc_labels_with_status(labels: &RpcMetricLabels, status: RpcMetricStatus) -> LabelSet {
    rpc_base_labels(labels).with_label_type(LabelType::Status(status.as_str().to_string()))
}

fn record_rpc_client_tx(stats_manager: &StatsManager, labels: &RpcMetricLabels) {
    stats_manager
        .get_counter(MetricName::PeerRpcClientTx, rpc_base_labels(labels))
        .inc();
}

fn record_rpc_client_rx(stats_manager: &StatsManager, labels: &RpcMetricLabels, duration_ms: u64) {
    let labels = rpc_labels_with_status(labels, RpcMetricStatus::Success);
    stats_manager
        .get_counter(MetricName::PeerRpcClientRx, labels.clone())
        .inc();
    stats_manager
        .get_counter(MetricName::PeerRpcDuration, labels)
        .add(duration_ms);
}

fn record_rpc_client_error(
    stats_manager: &StatsManager,
    labels: &RpcMetricLabels,
    error_type: Option<String>,
    duration_ms: u64,
) {
    let mut labels = rpc_labels_with_status(labels, RpcMetricStatus::Error);
    if let Some(error_type) = error_type {
        labels = labels.with_label_type(LabelType::ErrorType(error_type));
    }
    stats_manager
        .get_counter(MetricName::PeerRpcErrors, labels.clone())
        .inc();
    stats_manager
        .get_counter(MetricName::PeerRpcDuration, labels)
        .add(duration_ms);
}

fn record_rpc_server_rx(stats_manager: &StatsManager, labels: &RpcMetricLabels) {
    stats_manager
        .get_counter(MetricName::PeerRpcServerRx, rpc_base_labels(labels))
        .inc();
}

fn record_rpc_server_tx(stats_manager: &StatsManager, labels: &RpcMetricLabels, duration_ms: u64) {
    let labels = rpc_labels_with_status(labels, RpcMetricStatus::Success);
    stats_manager
        .get_counter(MetricName::PeerRpcServerTx, labels.clone())
        .inc();
    stats_manager
        .get_counter(MetricName::PeerRpcDuration, labels)
        .add(duration_ms);
}

fn record_rpc_server_error(
    stats_manager: &StatsManager,
    labels: &RpcMetricLabels,
    duration_ms: u64,
) {
    let labels = rpc_labels_with_status(labels, RpcMetricStatus::Error);
    stats_manager
        .get_counter(MetricName::PeerRpcErrors, labels.clone())
        .inc();
    stats_manager
        .get_counter(MetricName::PeerRpcDuration, labels)
        .add(duration_ms);
}

impl RpcMetrics for StatsRpcMetrics {
    fn client_tx(&self, labels: &RpcMetricLabels) {
        record_rpc_client_tx(&self.stats_manager, labels);
    }

    fn client_rx(&self, labels: &RpcMetricLabels, duration_ms: u64) {
        record_rpc_client_rx(&self.stats_manager, labels, duration_ms);
    }

    fn client_error(&self, labels: &RpcMetricLabels, error_type: Option<String>, duration_ms: u64) {
        record_rpc_client_error(&self.stats_manager, labels, error_type, duration_ms);
    }

    fn server_rx(&self, labels: &RpcMetricLabels) {
        record_rpc_server_rx(&self.stats_manager, labels);
    }

    fn server_tx(&self, labels: &RpcMetricLabels, duration_ms: u64) {
        record_rpc_server_tx(&self.stats_manager, labels, duration_ms);
    }

    fn server_error(
        &self,
        labels: &RpcMetricLabels,
        _error_type: Option<String>,
        duration_ms: u64,
    ) {
        record_rpc_server_error(&self.stats_manager, labels, duration_ms);
    }
}

impl RpcMetrics for StatsManager {
    fn client_tx(&self, labels: &RpcMetricLabels) {
        record_rpc_client_tx(self, labels);
    }

    fn client_rx(&self, labels: &RpcMetricLabels, duration_ms: u64) {
        record_rpc_client_rx(self, labels, duration_ms);
    }

    fn client_error(&self, labels: &RpcMetricLabels, error_type: Option<String>, duration_ms: u64) {
        record_rpc_client_error(self, labels, error_type, duration_ms);
    }

    fn server_rx(&self, labels: &RpcMetricLabels) {
        record_rpc_server_rx(self, labels);
    }

    fn server_tx(&self, labels: &RpcMetricLabels, duration_ms: u64) {
        record_rpc_server_tx(self, labels, duration_ms);
    }

    fn server_error(
        &self,
        labels: &RpcMetricLabels,
        _error_type: Option<String>,
        duration_ms: u64,
    ) {
        record_rpc_server_error(self, labels, duration_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl StatsManager {
        pub(crate) fn cleanup_task_is_stopped(&self) -> bool {
            self.cleanup_task.lock().unwrap().is_none()
        }

        fn get_simple_counter(&self, name: MetricName) -> CounterHandle {
            self.get_counter(name, LabelSet::new())
        }

        fn get_metrics_by_prefix(&self, prefix: &str) -> Vec<MetricSnapshot> {
            self.get_all_metrics()
                .into_iter()
                .filter(|m| m.name.to_string().starts_with(prefix))
                .collect()
        }

        pub(crate) fn get_metric(
            &self,
            name: MetricName,
            labels: &LabelSet,
        ) -> Option<MetricSnapshot> {
            let key = MetricKey::new(name, labels.clone());

            if let Some(metric_data) = self.counters.get(&key) {
                let value = metric_data.counter.load(Ordering::Relaxed);
                Some(MetricSnapshot {
                    name,
                    labels: labels.clone(),
                    value,
                })
            } else {
                None
            }
        }

        fn metric_count(&self) -> usize {
            self.counters.len()
        }
    }

    #[test]
    fn cleanup_task_can_start_after_sync_construction() {
        let stats = StatsManager::new();
        assert!(stats.cleanup_task_is_stopped());

        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(async {
                stats.start_cleanup_task();
                assert!(!stats.cleanup_task_is_stopped());
                stats.stop_cleanup_task().await;
            });

        assert!(stats.cleanup_task_is_stopped());
    }

    #[test]
    fn cleanup_task_restarts_after_its_runtime_stops() {
        let first_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let stats = first_runtime.block_on(async {
            let stats = StatsManager::new();
            assert!(!stats.cleanup_task_is_stopped());
            stats
        });
        drop(first_runtime);
        assert!(
            stats
                .cleanup_task
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .is_finished()
        );

        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(async {
                stats.start_cleanup_task();
                assert!(
                    !stats
                        .cleanup_task
                        .lock()
                        .unwrap()
                        .as_ref()
                        .unwrap()
                        .is_finished()
                );
                stats.stop_cleanup_task().await;
            });
    }

    #[tokio::test]
    async fn test_label_set() {
        let labels = LabelSet::new()
            .with_label("peer_id", "peer1")
            .with_label("method", "ping");

        assert_eq!(labels.to_key(), "method=ping,peer_id=peer1");

        let instance_labels = LabelSet::new()
            .with_label_type(LabelType::NetworkName("default".to_string()))
            .with_label_type(LabelType::ToInstanceId(
                "87ede5a2-9c3d-492d-9bbe-989b9d07e742".to_string(),
            ))
            .with_label_type(LabelType::FromInstanceId(
                "9b7d4368-b688-4897-a1f4-b6caaed9e8a6".to_string(),
            ));

        assert_eq!(
            instance_labels.to_key(),
            "from_instance_id=9b7d4368-b688-4897-a1f4-b6caaed9e8a6,network_name=default,to_instance_id=87ede5a2-9c3d-492d-9bbe-989b9d07e742"
        );
    }

    #[test]
    fn counter_wraps_and_can_be_reset() {
        let stats = StatsManager::new();
        let counter = stats.get_simple_counter(MetricName::TrafficBytesTx);
        counter.set(u64::MAX - 1);
        counter.add(5);
        assert_eq!(counter.get(), 3);
        counter.reset();
        assert_eq!(counter.get(), 0);
        counter.set(u64::MAX);
        counter.inc();
        assert_eq!(counter.get(), 0);
    }

    #[tokio::test]
    async fn cloned_handles_count_concurrent_updates() {
        let stats = StatsManager::new();
        let counter = stats.get_simple_counter(MetricName::TrafficBytesTx);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let handle = counter.clone();
                scope.spawn(move || {
                    for _ in 0..1_000 {
                        handle.add(3);
                        handle.inc();
                    }
                });
            }
        });
        assert_eq!(counter.get(), 16_000);
        assert_eq!(stats.get_all_metrics()[0].value, 16_000);
    }

    #[tokio::test]
    async fn test_stats_manager() {
        let stats = StatsManager::new();

        let counter1 = stats.get_simple_counter(MetricName::PeerRpcClientTx);
        counter1.inc();
        counter1.add(5);

        let labels = LabelSet::new()
            .with_label("peer_id", "peer1")
            .with_label("method", "ping");
        let counter2 = stats.get_counter(MetricName::PeerRpcClientTx, labels.clone());
        counter2.add(3);

        let metrics = stats.get_all_metrics();
        assert_eq!(metrics.len(), 2);

        let simple_metric = metrics
            .iter()
            .find(|m| m.labels.labels().is_empty())
            .unwrap();
        assert_eq!(simple_metric.name, MetricName::PeerRpcClientTx);
        assert_eq!(simple_metric.value, 6);

        let labeled_metric = metrics
            .iter()
            .find(|m| !m.labels.labels().is_empty())
            .unwrap();
        assert_eq!(labeled_metric.name, MetricName::PeerRpcClientTx);
        assert_eq!(labeled_metric.value, 3);
        assert_eq!(labeled_metric.labels, labels);
    }

    #[tokio::test]
    async fn test_prometheus_export() {
        let stats = StatsManager::new();

        let counter1 = stats.get_simple_counter(MetricName::TrafficBytesTx);
        counter1.set(100);

        let labels = LabelSet::new().with_label("status", "success");
        let counter2 = stats.get_counter(MetricName::PeerRpcClientTx, labels);
        counter2.set(50);

        let traffic_labels = LabelSet::new()
            .with_label_type(LabelType::NetworkName("default".to_string()))
            .with_label_type(LabelType::ToInstanceId(
                "87ede5a2-9c3d-492d-9bbe-989b9d07e742".to_string(),
            ));
        let counter3 = stats.get_counter(MetricName::TrafficBytesTxByInstance, traffic_labels);
        counter3.set(25);

        let prometheus_output = stats.export_prometheus();

        assert!(prometheus_output.contains("# TYPE peer_rpc_client_tx counter"));
        assert!(prometheus_output.contains("peer_rpc_client_tx{status=\"success\"} 50"));
        assert!(prometheus_output.contains("# TYPE traffic_bytes_tx counter"));
        assert!(prometheus_output.contains("traffic_bytes_tx 100"));
        assert!(prometheus_output.contains("# TYPE traffic_bytes_tx_by_instance counter"));
        assert!(prometheus_output.contains(
            "traffic_bytes_tx_by_instance{network_name=\"default\",to_instance_id=\"87ede5a2-9c3d-492d-9bbe-989b9d07e742\"} 25"
        ));
    }

    #[tokio::test]
    async fn test_get_metric() {
        let stats = StatsManager::new();

        let labels = LabelSet::new().with_label("peer", "test");
        let counter = stats.get_counter(MetricName::PeerRpcClientTx, labels.clone());
        counter.set(42);

        let metric = stats
            .get_metric(MetricName::PeerRpcClientTx, &labels)
            .unwrap();
        assert_eq!(metric.value, 42);

        let non_existent = stats.get_metric(MetricName::PeerRpcErrors, &LabelSet::new());
        assert!(non_existent.is_none());
    }

    #[tokio::test]
    async fn test_metrics_by_prefix() {
        let stats = StatsManager::new();

        stats
            .get_simple_counter(MetricName::PeerRpcClientTx)
            .set(10);
        stats.get_simple_counter(MetricName::PeerRpcErrors).set(2);
        stats
            .get_simple_counter(MetricName::TrafficBytesTx)
            .set(100);

        let rpc_metrics = stats.get_metrics_by_prefix("peer_rpc");
        assert_eq!(rpc_metrics.len(), 2);

        let traffic_metrics = stats.get_metrics_by_prefix("traffic_");
        assert_eq!(traffic_metrics.len(), 1);
    }

    #[tokio::test]
    async fn test_cleanup_mechanism() {
        let stats = StatsManager::new();

        // 创建一些计数器
        let counter1 = stats.get_simple_counter(MetricName::PeerRpcClientTx);
        counter1.set(10);

        let labels = LabelSet::new().with_label("test", "value");
        let counter2 = stats.get_counter(MetricName::TrafficBytesTx, labels);
        counter2.set(20);

        // 验证计数器存在
        assert_eq!(stats.metric_count(), 2);

        // 注意：实际的清理测试需要等待3分钟，这在单元测试中不现实
        // 这里我们只验证清理机制的基本结构是否正确
        // 清理逻辑在后台线程中运行，会自动删除超过3分钟未更新的条目

        // 验证计数器仍然可以正常工作
        counter1.inc();
        assert_eq!(counter1.get(), 11);

        counter2.add(5);
        assert_eq!(counter2.get(), 25);
    }

    #[tokio::test]
    async fn test_cleanup_keeps_metrics_with_live_handles() {
        let stats = StatsManager::new();
        stats.stop_cleanup_task().await;
        stats.activity_epoch.store(0, Ordering::Relaxed);

        let counter = stats.get_simple_counter(MetricName::TrafficBytesForwarded);
        counter.set(1);

        let expired_epoch = METRIC_RETENTION_EPOCHS + 1;
        cleanup_metrics(&stats.counters, expired_epoch);

        assert_eq!(stats.metric_count(), 1);
        assert_eq!(stats.get_all_metrics().len(), 1);

        drop(counter);
        cleanup_metrics(&stats.counters, expired_epoch);
        assert_eq!(stats.metric_count(), 0);
    }

    #[tokio::test]
    async fn test_cleanup_retains_recently_updated_metrics_for_three_epochs() {
        let stats = StatsManager::new();
        stats.stop_cleanup_task().await;
        stats.activity_epoch.store(0, Ordering::Relaxed);

        let counter = stats.get_simple_counter(MetricName::TrafficBytesForwarded);
        counter.set(1);
        drop(counter);

        cleanup_metrics(&stats.counters, METRIC_RETENTION_EPOCHS);
        assert_eq!(stats.metric_count(), 1);

        cleanup_metrics(&stats.counters, METRIC_RETENTION_EPOCHS + 1);
        assert_eq!(stats.metric_count(), 0);
    }

    #[tokio::test]
    async fn test_prometheus_export_format() {
        let stats_manager = StatsManager::new();

        let counter = stats_manager.get_counter(
            MetricName::PeerRpcClientTx,
            LabelSet::new()
                .with_label_type(LabelType::SrcPeerId(123))
                .with_label_type(LabelType::ServiceName("test".to_string())),
        );
        counter.add(42);

        let prometheus_text = stats_manager.export_prometheus();

        println!("{}", prometheus_text);

        assert!(prometheus_text.contains("peer_rpc_client_tx"));
        assert!(prometheus_text.contains("42"));
        assert!(prometheus_text.contains("src_peer_id=\"123\""));
        assert!(prometheus_text.contains("service_name=\"test\""));
    }
}
