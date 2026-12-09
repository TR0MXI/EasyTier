#[cfg(test)]
use std::time::Duration;
use std::{
    future::Future,
    sync::{Arc, atomic::Ordering},
};

use atomic_shim::AtomicU64;
use dashmap::DashMap;
use futures::future::BoxFuture;

use crate::config::PeerId;
use crate::foundation::small_map_shard_amount;
use crate::foundation::stats::{CounterHandle, LabelSet, LabelType, MetricName, StatsManager};
use crate::packet::traffic::{TrafficKind, traffic_kind};
use crate::packet::{PacketType, ZCPacket};
use crate::peers::util::shrink_dashmap;
use crate::proto::peer_rpc::RoutePeerInfo;

pub const UNKNOWN_INSTANCE_ID: &str = "unknown";
const DEFAULT_UNKNOWN_RETRY_COOLDOWN_MS: u64 = 3_000;

#[derive(Clone, Copy)]
pub enum InstanceLabelKind {
    To,
    From,
}

#[derive(Clone)]
struct TrafficCounters {
    bytes: CounterHandle,
    packets: CounterHandle,
}

impl TrafficCounters {
    fn add_sample(&self, bytes: u64, packets: u64) {
        self.bytes.add(bytes);
        self.packets.add(packets);
    }
}

enum CachedPeerTrafficCounters {
    Unknown {
        counters: TrafficCounters,
        next_retry_ms: AtomicU64,
    },
    Resolved(TrafficCounters),
}

impl CachedPeerTrafficCounters {
    fn add_sample(&self, bytes: u64, packets: u64) {
        match self {
            CachedPeerTrafficCounters::Unknown { counters, .. }
            | CachedPeerTrafficCounters::Resolved(counters) => counters.add_sample(bytes, packets),
        }
    }

    fn counters(&self) -> TrafficCounters {
        match self {
            CachedPeerTrafficCounters::Unknown { counters, .. }
            | CachedPeerTrafficCounters::Resolved(counters) => counters.clone(),
        }
    }

    fn is_resolved(&self) -> bool {
        matches!(self, CachedPeerTrafficCounters::Resolved(_))
    }

    fn should_skip_retry(&self, now_ms: u64) -> bool {
        match self {
            CachedPeerTrafficCounters::Resolved(_) => true,
            CachedPeerTrafficCounters::Unknown { next_retry_ms, .. } => {
                now_ms < next_retry_ms.load(Ordering::Relaxed)
            }
        }
    }

    fn bump_retry_deadline(&self, now_ms: u64, cooldown_ms: u64) {
        if let CachedPeerTrafficCounters::Unknown { next_retry_ms, .. } = self {
            next_retry_ms.store(now_ms.saturating_add(cooldown_ms), Ordering::Relaxed);
        }
    }
}

pub struct LogicalTrafficMetrics {
    stats_mgr: Arc<StatsManager>,
    network_name: String,
    instance_bytes_metric: MetricName,
    instance_packets_metric: MetricName,
    label_kind: InstanceLabelKind,
    total: TrafficCounters,
    per_peer: DashMap<PeerId, CachedPeerTrafficCounters>,
    clock: crate::foundation::time::CoarseClock,
    unknown_retry_cooldown_ms: u64,
}

impl LogicalTrafficMetrics {
    pub fn new(
        stats_mgr: Arc<StatsManager>,
        network_name: String,
        total_bytes_metric: MetricName,
        total_packets_metric: MetricName,
        instance_bytes_metric: MetricName,
        instance_packets_metric: MetricName,
        label_kind: InstanceLabelKind,
    ) -> Self {
        let label_set =
            LabelSet::new().with_label_type(LabelType::NetworkName(network_name.clone()));
        Self {
            total: TrafficCounters {
                bytes: stats_mgr.get_counter(total_bytes_metric, label_set.clone()),
                packets: stats_mgr.get_counter(total_packets_metric, label_set),
            },
            stats_mgr,
            network_name,
            instance_bytes_metric,
            instance_packets_metric,
            label_kind,
            per_peer: DashMap::with_shard_amount(small_map_shard_amount()),
            clock: crate::foundation::time::CoarseClock::new(),
            unknown_retry_cooldown_ms: DEFAULT_UNKNOWN_RETRY_COOLDOWN_MS,
        }
    }

    #[cfg(test)]
    fn with_unknown_retry_cooldown(mut self, cooldown: Duration) -> Self {
        self.unknown_retry_cooldown_ms = cooldown.as_millis().min(u64::MAX as u128) as u64;
        self
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    pub async fn record_with_resolver<F, Fut>(&self, peer_id: PeerId, bytes: u64, resolver: F)
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Option<String>>,
    {
        self.record_packets_with_resolver(peer_id, bytes, 1, resolver)
            .await;
    }

    async fn record_packets_with_resolver<F, Fut>(
        &self,
        peer_id: PeerId,
        bytes: u64,
        packets: u64,
        resolver: F,
    ) where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Option<String>>,
    {
        self.total.add_sample(bytes, packets);

        if let Some(entry) = self.per_peer.get(&peer_id) {
            if entry.value().is_resolved() {
                entry.value().add_sample(bytes, packets);
                return;
            }
            if self.unknown_retry_cooldown_ms > 0 {
                let now_ms = self.now_ms();
                if entry.value().should_skip_retry(now_ms) {
                    entry.value().add_sample(bytes, packets);
                    return;
                }
                // 先推进冷却截止时刻，避免并发包同时涌入异步解析。
                entry
                    .value()
                    .bump_retry_deadline(now_ms, self.unknown_retry_cooldown_ms);
            }
        }

        let resolved_instance_id = resolver().await;
        let counters = self.get_or_update_peer_counters(peer_id, resolved_instance_id.as_deref());
        counters.add_sample(bytes, packets);
    }

    fn get_or_update_peer_counters(
        &self,
        peer_id: PeerId,
        resolved_instance_id: Option<&str>,
    ) -> TrafficCounters {
        let now_ms = self.now_ms();
        match self.per_peer.entry(peer_id) {
            dashmap::Entry::Occupied(mut entry) => {
                if entry.get().is_resolved() {
                    return entry.get().counters();
                }
                let Some(instance_id) = resolved_instance_id else {
                    entry
                        .get()
                        .bump_retry_deadline(now_ms, self.unknown_retry_cooldown_ms);
                    return entry.get().counters();
                };
                let counters = self.build_peer_counters(instance_id);
                entry.insert(CachedPeerTrafficCounters::Resolved(counters.clone()));
                counters
            }
            dashmap::Entry::Vacant(entry) => {
                let counters =
                    self.build_peer_counters(resolved_instance_id.unwrap_or(UNKNOWN_INSTANCE_ID));
                let cached = if resolved_instance_id.is_some() {
                    CachedPeerTrafficCounters::Resolved(counters.clone())
                } else {
                    CachedPeerTrafficCounters::Unknown {
                        counters: counters.clone(),
                        next_retry_ms: AtomicU64::new(
                            now_ms.saturating_add(self.unknown_retry_cooldown_ms),
                        ),
                    }
                };
                entry.insert(cached);
                counters
            }
        }
    }

    pub fn remove_peer(&self, peer_id: PeerId) {
        self.per_peer.remove(&peer_id);
        shrink_dashmap(&self.per_peer, None);
    }

    pub fn clear_peer_cache(&self) {
        self.per_peer.clear();
        shrink_dashmap(&self.per_peer, None);
    }

    fn build_peer_counters(&self, instance_id: &str) -> TrafficCounters {
        let instance_label = match self.label_kind {
            InstanceLabelKind::To => LabelType::ToInstanceId(instance_id.to_string()),
            InstanceLabelKind::From => LabelType::FromInstanceId(instance_id.to_string()),
        };
        let label_set = LabelSet::new()
            .with_label_type(LabelType::NetworkName(self.network_name.clone()))
            .with_label_type(instance_label);
        TrafficCounters {
            bytes: self
                .stats_mgr
                .get_counter(self.instance_bytes_metric, label_set.clone()),
            packets: self
                .stats_mgr
                .get_counter(self.instance_packets_metric, label_set),
        }
    }
}

pub(crate) fn data_packet_payload_len(packet: &ZCPacket) -> Option<u64> {
    let header = packet.peer_manager_header()?;
    if header.packet_type == PacketType::ForeignNetworkPacket as u8 {
        if header.is_encrypted() {
            return Some(packet.payload_len() as u64);
        }
        return match packet.foreign_network_inner_packet_info() {
            Some((inner_header, payload_len))
                if traffic_kind(inner_header.packet_type) == TrafficKind::Data =>
            {
                Some(payload_len as u64)
            }
            Some(_) => None,
            None => Some(packet.payload_len() as u64),
        };
    }

    (traffic_kind(header.packet_type) == TrafficKind::Data).then(|| packet.payload_len() as u64)
}

#[derive(Clone)]
pub(crate) struct ForwardTrafficCounters {
    data: TrafficCounters,
    control: TrafficCounters,
}

impl ForwardTrafficCounters {
    pub(crate) fn new(stats: &StatsManager, labels: &LabelSet) -> Self {
        Self {
            data: TrafficCounters {
                bytes: stats.get_counter(MetricName::TrafficBytesForwarded, labels.clone()),
                packets: stats.get_counter(MetricName::TrafficPacketsForwarded, labels.clone()),
            },
            control: TrafficCounters {
                bytes: stats.get_counter(MetricName::TrafficControlBytesForwarded, labels.clone()),
                packets: stats
                    .get_counter(MetricName::TrafficControlPacketsForwarded, labels.clone()),
            },
        }
    }

    pub(crate) fn record(&self, packet_type: u8, bytes: u64, packets: u64) {
        let counters = match traffic_kind(packet_type) {
            TrafficKind::Data => &self.data,
            TrafficKind::Control => &self.control,
        };
        counters.bytes.add(bytes);
        counters.packets.add(packets);
    }
}

#[derive(Clone)]
struct TrafficMetricGroup {
    data: Arc<LogicalTrafficMetrics>,
    control: Arc<LogicalTrafficMetrics>,
}

impl TrafficMetricGroup {
    fn select(&self, kind: TrafficKind) -> &Arc<LogicalTrafficMetrics> {
        match kind {
            TrafficKind::Data => &self.data,
            TrafficKind::Control => &self.control,
        }
    }
}

type InstanceIdResolver = dyn Fn(PeerId) -> BoxFuture<'static, Option<String>> + Send + Sync;

pub struct TrafficMetricRecorder {
    my_peer_id: PeerId,
    tx_metrics: TrafficMetricGroup,
    rx_metrics: TrafficMetricGroup,
    resolve_instance_id: Arc<InstanceIdResolver>,
}

impl TrafficMetricRecorder {
    pub(crate) fn for_network<F, Fut>(
        my_peer_id: PeerId,
        stats_manager: Arc<StatsManager>,
        network_name: String,
        resolve_instance_id: F,
    ) -> Self
    where
        F: Fn(PeerId) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<String>> + Send + 'static,
    {
        Self::new(
            my_peer_id,
            Arc::new(LogicalTrafficMetrics::new(
                stats_manager.clone(),
                network_name.clone(),
                MetricName::TrafficBytesTx,
                MetricName::TrafficPacketsTx,
                MetricName::TrafficBytesTxByInstance,
                MetricName::TrafficPacketsTxByInstance,
                InstanceLabelKind::To,
            )),
            Arc::new(LogicalTrafficMetrics::new(
                stats_manager.clone(),
                network_name.clone(),
                MetricName::TrafficControlBytesTx,
                MetricName::TrafficControlPacketsTx,
                MetricName::TrafficControlBytesTxByInstance,
                MetricName::TrafficControlPacketsTxByInstance,
                InstanceLabelKind::To,
            )),
            Arc::new(LogicalTrafficMetrics::new(
                stats_manager.clone(),
                network_name.clone(),
                MetricName::TrafficBytesRx,
                MetricName::TrafficPacketsRx,
                MetricName::TrafficBytesRxByInstance,
                MetricName::TrafficPacketsRxByInstance,
                InstanceLabelKind::From,
            )),
            Arc::new(LogicalTrafficMetrics::new(
                stats_manager,
                network_name,
                MetricName::TrafficControlBytesRx,
                MetricName::TrafficControlPacketsRx,
                MetricName::TrafficControlBytesRxByInstance,
                MetricName::TrafficControlPacketsRxByInstance,
                InstanceLabelKind::From,
            )),
            resolve_instance_id,
        )
    }

    pub fn new<F, Fut>(
        my_peer_id: PeerId,
        tx_data: Arc<LogicalTrafficMetrics>,
        tx_control: Arc<LogicalTrafficMetrics>,
        rx_data: Arc<LogicalTrafficMetrics>,
        rx_control: Arc<LogicalTrafficMetrics>,
        resolve_instance_id: F,
    ) -> Self
    where
        F: Fn(PeerId) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<String>> + Send + 'static,
    {
        Self {
            my_peer_id,
            tx_metrics: TrafficMetricGroup {
                data: tx_data,
                control: tx_control,
            },
            rx_metrics: TrafficMetricGroup {
                data: rx_data,
                control: rx_control,
            },
            resolve_instance_id: Arc::new(move |peer_id| Box::pin(resolve_instance_id(peer_id))),
        }
    }

    pub(crate) async fn record_tx_batch(
        &self,
        peer_id: PeerId,
        packet_type: u8,
        bytes: u64,
        packets: u64,
    ) {
        if peer_id == self.my_peer_id {
            return;
        }
        self.tx_metrics
            .select(traffic_kind(packet_type))
            .record_packets_with_resolver(peer_id, bytes, packets, || {
                self.resolve_instance_id(peer_id)
            })
            .await;
    }

    pub async fn record_rx(&self, peer_id: PeerId, packet_type: u8, bytes: u64) {
        if peer_id == self.my_peer_id {
            return;
        }
        self.rx_metrics
            .select(traffic_kind(packet_type))
            .record_with_resolver(peer_id, bytes, || self.resolve_instance_id(peer_id))
            .await;
    }

    pub fn remove_peer(&self, peer_id: PeerId) {
        self.tx_metrics.data.remove_peer(peer_id);
        self.tx_metrics.control.remove_peer(peer_id);
        self.rx_metrics.data.remove_peer(peer_id);
        self.rx_metrics.control.remove_peer(peer_id);
    }

    pub fn clear_peer_cache(&self) {
        self.tx_metrics.data.clear_peer_cache();
        self.tx_metrics.control.clear_peer_cache();
        self.rx_metrics.data.clear_peer_cache();
        self.rx_metrics.control.clear_peer_cache();
    }

    fn resolve_instance_id(&self, peer_id: PeerId) -> BoxFuture<'static, Option<String>> {
        (self.resolve_instance_id)(peer_id)
    }
}

pub fn route_peer_info_instance_id(route_peer_info: &RoutePeerInfo) -> Option<String> {
    let instance_id = route_peer_info.inst_id.as_ref()?;
    let instance_id: uuid::Uuid = (*instance_id).into();
    if instance_id.is_nil() {
        None
    } else {
        Some(instance_id.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl LogicalTrafficMetrics {
        fn peer_cache_size(&self) -> usize {
            self.per_peer.len()
        }
    }

    fn network_labels(network_name: &str) -> LabelSet {
        LabelSet::new().with_label_type(LabelType::NetworkName(network_name.to_string()))
    }

    fn to_instance_labels(network_name: &str, instance_id: &str) -> LabelSet {
        LabelSet::new()
            .with_label_type(LabelType::NetworkName(network_name.to_string()))
            .with_label_type(LabelType::ToInstanceId(instance_id.to_string()))
    }

    fn packet_with_type(packet_type: PacketType, payload_len: usize) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(&vec![0; payload_len]);
        packet.fill_peer_manager_hdr(1, 2, packet_type as u8);
        packet
    }

    #[test]
    fn data_packet_payload_len_uses_easytier_payload() {
        let mut data_packet = packet_with_type(PacketType::Data, 1_024);
        data_packet.mut_peer_manager_header().unwrap().len.set(0);
        assert_eq!(data_packet_payload_len(&data_packet), Some(1_024));

        let control_packet = packet_with_type(PacketType::RpcReq, 128);
        assert_eq!(data_packet_payload_len(&control_packet), None);
    }

    #[test]
    fn data_packet_payload_len_unwraps_foreign_network_packet() {
        let network_name = "foreign".to_string();
        let mut inner_data = packet_with_type(PacketType::Data, 1_024);
        inner_data.mut_peer_manager_header().unwrap().len.set(0);
        let foreign_data = ZCPacket::new_for_foreign_network(&network_name, 2, &inner_data);
        assert!(!foreign_data.peer_manager_header().unwrap().is_encrypted());
        assert_eq!(data_packet_payload_len(&foreign_data), Some(1_024));

        let inner_control = packet_with_type(PacketType::RpcReq, 128);
        let foreign_control = ZCPacket::new_for_foreign_network(&network_name, 2, &inner_control);
        assert_eq!(data_packet_payload_len(&foreign_control), None);

        let malformed_foreign = packet_with_type(PacketType::ForeignNetworkPacket, 7);
        assert_eq!(
            data_packet_payload_len(&malformed_foreign),
            Some(malformed_foreign.payload_len() as u64)
        );
    }

    #[test]
    fn data_packet_payload_len_charges_encrypted_foreign_payload() {
        let network_name = "foreign".to_string();
        let inner_control = packet_with_type(PacketType::RpcReq, 128);
        let mut encrypted_foreign =
            ZCPacket::new_for_foreign_network(&network_name, 2, &inner_control);
        encrypted_foreign
            .mut_peer_manager_header()
            .unwrap()
            .set_encrypted(true);

        assert_eq!(
            data_packet_payload_len(&encrypted_foreign),
            Some(encrypted_foreign.payload_len() as u64)
        );
    }

    #[tokio::test]
    async fn logical_traffic_metrics_upgrade_unknown_instance_label() {
        let stats_mgr = Arc::new(StatsManager::new());
        let metrics = LogicalTrafficMetrics::new(
            stats_mgr.clone(),
            "default".to_string(),
            MetricName::TrafficBytesTx,
            MetricName::TrafficPacketsTx,
            MetricName::TrafficBytesTxByInstance,
            MetricName::TrafficPacketsTxByInstance,
            InstanceLabelKind::To,
        )
        .with_unknown_retry_cooldown(Duration::ZERO);
        let peer_id = 42;
        let resolved_instance_id = "87ede5a2-9c3d-492d-9bbe-989b9d07e742";

        metrics
            .record_with_resolver(peer_id, 100, || async { None })
            .await;
        metrics
            .record_with_resolver(peer_id, 200, || async {
                Some(resolved_instance_id.to_string())
            })
            .await;

        assert_eq!(
            stats_mgr
                .get_metric(MetricName::TrafficBytesTx, &network_labels("default"))
                .unwrap()
                .value,
            300
        );
        assert!(
            stats_mgr
                .get_metric(
                    MetricName::TrafficBytesTx,
                    &to_instance_labels("default", UNKNOWN_INSTANCE_ID),
                )
                .is_none()
        );
        assert!(
            stats_mgr
                .get_metric(
                    MetricName::TrafficBytesTx,
                    &to_instance_labels("default", resolved_instance_id),
                )
                .is_none()
        );
        assert_eq!(
            stats_mgr
                .get_metric(
                    MetricName::TrafficBytesTxByInstance,
                    &to_instance_labels("default", UNKNOWN_INSTANCE_ID),
                )
                .unwrap()
                .value,
            100
        );
        assert_eq!(
            stats_mgr
                .get_metric(
                    MetricName::TrafficBytesTxByInstance,
                    &to_instance_labels("default", resolved_instance_id),
                )
                .unwrap()
                .value,
            200
        );
        assert_eq!(
            stats_mgr
                .get_metric(
                    MetricName::TrafficPacketsTxByInstance,
                    &to_instance_labels("default", UNKNOWN_INSTANCE_ID),
                )
                .unwrap()
                .value,
            1
        );
        assert_eq!(
            stats_mgr
                .get_metric(
                    MetricName::TrafficPacketsTxByInstance,
                    &to_instance_labels("default", resolved_instance_id),
                )
                .unwrap()
                .value,
            1
        );
    }

    #[tokio::test]
    async fn logical_traffic_metrics_remove_peer_clears_cached_counters() {
        let stats_mgr = Arc::new(StatsManager::new());
        let metrics = LogicalTrafficMetrics::new(
            stats_mgr.clone(),
            "default".to_string(),
            MetricName::TrafficBytesTx,
            MetricName::TrafficPacketsTx,
            MetricName::TrafficBytesTxByInstance,
            MetricName::TrafficPacketsTxByInstance,
            InstanceLabelKind::To,
        )
        .with_unknown_retry_cooldown(Duration::ZERO);
        let peer_id = 42;
        let resolved_instance_id = "87ede5a2-9c3d-492d-9bbe-989b9d07e742";

        metrics
            .record_with_resolver(peer_id, 100, || async {
                Some(resolved_instance_id.to_string())
            })
            .await;
        metrics.remove_peer(peer_id);
        metrics
            .record_with_resolver(peer_id, 200, || async { None })
            .await;

        assert_eq!(
            stats_mgr
                .get_metric(MetricName::TrafficBytesTx, &network_labels("default"))
                .unwrap()
                .value,
            300
        );
        assert_eq!(
            stats_mgr
                .get_metric(
                    MetricName::TrafficBytesTxByInstance,
                    &to_instance_labels("default", resolved_instance_id),
                )
                .unwrap()
                .value,
            100
        );
        assert_eq!(
            stats_mgr
                .get_metric(
                    MetricName::TrafficBytesTxByInstance,
                    &to_instance_labels("default", UNKNOWN_INSTANCE_ID),
                )
                .unwrap()
                .value,
            200
        );
    }

    #[tokio::test]
    async fn logical_traffic_metrics_clear_peer_cache_resets_all_cached_peers() {
        let stats_mgr = Arc::new(StatsManager::new());
        let metrics = LogicalTrafficMetrics::new(
            stats_mgr,
            "default".to_string(),
            MetricName::TrafficBytesTx,
            MetricName::TrafficPacketsTx,
            MetricName::TrafficBytesTxByInstance,
            MetricName::TrafficPacketsTxByInstance,
            InstanceLabelKind::To,
        );

        metrics
            .record_with_resolver(1, 100, || async {
                Some("87ede5a2-9c3d-492d-9bbe-989b9d07e742".to_string())
            })
            .await;
        metrics
            .record_with_resolver(2, 200, || async { None })
            .await;

        assert_eq!(metrics.peer_cache_size(), 2);

        metrics.clear_peer_cache();

        assert_eq!(metrics.peer_cache_size(), 0);
    }

    #[tokio::test]
    async fn logical_traffic_metrics_throttles_unknown_peer_resolution() {
        use std::sync::atomic::AtomicUsize;

        let stats_mgr = Arc::new(StatsManager::new());
        let metrics = LogicalTrafficMetrics::new(
            stats_mgr,
            "default".to_string(),
            MetricName::TrafficBytesTx,
            MetricName::TrafficPacketsTx,
            MetricName::TrafficBytesTxByInstance,
            MetricName::TrafficPacketsTxByInstance,
            InstanceLabelKind::To,
        );
        let calls = Arc::new(AtomicUsize::new(0));
        for _ in 0..10 {
            let calls = calls.clone();
            metrics
                .record_with_resolver(99, 64, move || async move {
                    calls.fetch_add(1, Ordering::Relaxed);
                    None
                })
                .await;
        }
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }
}
