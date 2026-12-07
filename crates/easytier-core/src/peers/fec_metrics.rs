//! 每个组网实例的 UDP FEC 计数器。

use crate::foundation::stats::{CounterHandle, LabelSet, LabelType, MetricName, StatsManager};

#[derive(Clone)]
pub(crate) struct PeerConnFecMetrics {
    pub(super) tx_sources: CounterHandle,
    pub(super) tx_source_bytes: CounterHandle,
    pub(super) tx_repairs: CounterHandle,
    pub(super) tx_repair_bytes: CounterHandle,
    pub(super) rx_sources: CounterHandle,
    pub(super) rx_source_bytes: CounterHandle,
    pub(super) rx_repairs: CounterHandle,
    pub(super) rx_repair_bytes: CounterHandle,
    pub(super) recovered: CounterHandle,
}

impl PeerConnFecMetrics {
    pub(crate) fn new(stats_manager: &StatsManager, network_name: String) -> Self {
        let labels = LabelSet::new().with_label_type(LabelType::NetworkName(network_name));
        let counter = |name| stats_manager.get_counter(name, labels.clone());
        Self {
            tx_sources: counter(MetricName::UdpFecSourcePacketsTx),
            tx_source_bytes: counter(MetricName::UdpFecSourceBytesTx),
            tx_repairs: counter(MetricName::UdpFecRepairPacketsTx),
            tx_repair_bytes: counter(MetricName::UdpFecRepairBytesTx),
            rx_sources: counter(MetricName::UdpFecSourcePacketsRx),
            rx_source_bytes: counter(MetricName::UdpFecSourceBytesRx),
            rx_repairs: counter(MetricName::UdpFecRepairPacketsRx),
            rx_repair_bytes: counter(MetricName::UdpFecRepairBytesRx),
            recovered: counter(MetricName::UdpFecPacketsRecovered),
        }
    }
}
