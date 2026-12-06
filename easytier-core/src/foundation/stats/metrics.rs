use std::fmt;

use serde::{Deserialize, Serialize};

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
