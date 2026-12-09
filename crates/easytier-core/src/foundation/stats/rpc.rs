use std::sync::Arc;

use super::{LabelSet, LabelType, MetricName, StatsManager};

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

impl StatsManager {
    fn record_rpc_completed(&self, metric: MetricName, labels: &RpcMetricLabels, duration_ms: u64) {
        let labels = rpc_labels_with_status(labels, RpcMetricStatus::Success);
        self.get_counter(metric, labels.clone()).inc();
        self.get_counter(MetricName::PeerRpcDuration, labels)
            .add(duration_ms);
    }

    fn record_rpc_error(
        &self,
        labels: &RpcMetricLabels,
        error_type: Option<String>,
        duration_ms: u64,
    ) {
        let mut labels = rpc_labels_with_status(labels, RpcMetricStatus::Error);
        if let Some(error_type) = error_type {
            labels = labels.with_label_type(LabelType::ErrorType(error_type));
        }
        self.get_counter(MetricName::PeerRpcErrors, labels.clone())
            .inc();
        self.get_counter(MetricName::PeerRpcDuration, labels)
            .add(duration_ms);
    }
}

impl RpcMetrics for StatsManager {
    fn client_tx(&self, labels: &RpcMetricLabels) {
        self.get_counter(MetricName::PeerRpcClientTx, rpc_base_labels(labels))
            .inc();
    }

    fn client_rx(&self, labels: &RpcMetricLabels, duration_ms: u64) {
        self.record_rpc_completed(MetricName::PeerRpcClientRx, labels, duration_ms);
    }

    fn client_error(&self, labels: &RpcMetricLabels, error_type: Option<String>, duration_ms: u64) {
        self.record_rpc_error(labels, error_type, duration_ms);
    }

    fn server_rx(&self, labels: &RpcMetricLabels) {
        self.get_counter(MetricName::PeerRpcServerRx, rpc_base_labels(labels))
            .inc();
    }

    fn server_tx(&self, labels: &RpcMetricLabels, duration_ms: u64) {
        self.record_rpc_completed(MetricName::PeerRpcServerTx, labels, duration_ms);
    }

    fn server_error(
        &self,
        labels: &RpcMetricLabels,
        _error_type: Option<String>,
        duration_ms: u64,
    ) {
        self.record_rpc_error(labels, None, duration_ms);
    }
}
