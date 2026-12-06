use super::*;
use crate::foundation::RapidDashMap;

const MAX_CACHED_CONTROL_NETWORKS: usize = 128;

#[derive(Clone)]
struct ControlTrafficCounters {
    tx_bytes: CounterHandle,
    tx_packets: CounterHandle,
    rx_bytes: CounterHandle,
    rx_packets: CounterHandle,
}

impl ControlTrafficCounters {
    fn new(stats_manager: &StatsManager, network_name: &str) -> Self {
        let labels =
            LabelSet::new().with_label_type(LabelType::NetworkName(network_name.to_owned()));
        Self {
            tx_bytes: stats_manager.get_counter(MetricName::TrafficControlBytesTx, labels.clone()),
            tx_packets: stats_manager
                .get_counter(MetricName::TrafficControlPacketsTx, labels.clone()),
            rx_bytes: stats_manager.get_counter(MetricName::TrafficControlBytesRx, labels.clone()),
            rx_packets: stats_manager.get_counter(MetricName::TrafficControlPacketsRx, labels),
        }
    }
}

pub(crate) struct PeerTraffic {
    pub(super) config: CoreRuntimeConfigStore,
    pub(super) stats_manager: Arc<StatsManager>,
    pub(super) send_queue_slots: Arc<AtomicSlotPool>,
    control_counters: RapidDashMap<String, ControlTrafficCounters>,
}

impl PeerTraffic {
    pub(super) fn new(
        config: CoreRuntimeConfigStore,
        stats_manager: Arc<StatsManager>,
        send_queue_slots: Arc<AtomicSlotPool>,
    ) -> Self {
        Self {
            config,
            stats_manager,
            send_queue_slots,
            control_counters: RapidDashMap::with_hasher_and_shard_amount(
                Default::default(),
                small_map_shard_amount(),
            ),
        }
    }
}

pub(super) struct PeerTrafficLimiters {
    pub(super) config: CoreRuntimeConfigStore,
    pub(super) limiter_state: Mutex<CoreLimiterState>,
}

#[async_trait::async_trait]
pub(crate) trait PeerRateLimits: Send + Sync {
    fn recv_limiter(&self, network_name: &str, is_foreign_network: bool) -> Option<ArcByteLimiter>;
    fn foreign_forward_limiter(&self, _network_name: &str) -> Option<ArcByteLimiter> {
        None
    }
    async fn stop(&self) {}
}

impl PeerTrafficLimiters {
    fn get_or_create_limiter(&self, key: &str, bps: u64) -> Option<ArcByteLimiter> {
        let mut state = self.limiter_state.lock();
        if state.stopped {
            return None;
        }
        let manager = state.manager.get_or_insert_with(TokenBucketManager::new);
        Some(manager.get_or_create(key, BucketConfig::with_default_capacity(bps)))
    }
}

#[async_trait::async_trait]
impl PeerRateLimits for PeerTrafficLimiters {
    async fn stop(&self) {
        let manager = {
            let mut state = self.limiter_state.lock();
            state.stopped = true;
            state.manager.take()
        };
        if let Some(manager) = manager {
            manager.stop().await;
        }
    }

    fn recv_limiter(&self, network_name: &str, is_foreign_network: bool) -> Option<ArcByteLimiter> {
        let limits = super::PeerTrafficLimits::from_snapshot(&self.config.snapshot().peer);
        let (key, bps) = if is_foreign_network && let Some(limit) = limits.foreign_relay_bps {
            (format!("peer:foreign:{network_name}:recv"), limit)
        } else {
            ("peer:instance:recv".to_owned(), limits.instance_recv_bps?)
        };
        self.get_or_create_limiter(&key, bps)
    }

    fn foreign_forward_limiter(&self, network_name: &str) -> Option<ArcByteLimiter> {
        let bps = super::PeerTrafficLimits::from_snapshot(&self.config.snapshot().peer)
            .foreign_relay_bps?;
        self.get_or_create_limiter(&format!("peer:foreign:{network_name}:forward"), bps)
    }
}

impl PeerTraffic {
    pub(crate) fn record_control_tx(&self, network_name: &str, bytes: u64) {
        if let Some(counters) = self.control_counters.get(network_name) {
            counters.tx_bytes.add(bytes);
            counters.tx_packets.inc();
            return;
        }
        let counters = self.get_or_create_control_counters(network_name);
        counters.tx_bytes.add(bytes);
        counters.tx_packets.inc();
    }

    pub(crate) fn record_control_rx(&self, network_name: &str, bytes: u64) {
        if let Some(counters) = self.control_counters.get(network_name) {
            counters.rx_bytes.add(bytes);
            counters.rx_packets.inc();
            return;
        }
        let counters = self.get_or_create_control_counters(network_name);
        counters.rx_bytes.add(bytes);
        counters.rx_packets.inc();
    }

    fn get_or_create_control_counters(&self, network_name: &str) -> ControlTrafficCounters {
        let counters = ControlTrafficCounters::new(&self.stats_manager, network_name);
        if self.control_counters.len() < MAX_CACHED_CONTROL_NETWORKS {
            self.control_counters
                .entry(network_name.to_owned())
                .or_insert_with(|| counters.clone())
                .clone()
        } else {
            counters
        }
    }

    pub(crate) fn udp_fec_metrics(&self) -> PeerConnFecMetrics {
        PeerConnFecMetrics::new(&self.stats_manager, self.network_name())
    }

    pub(crate) fn send_queue_full_counter(&self) -> CounterHandle {
        self.stats_manager.get_counter(
            MetricName::PeerSendQueueFull,
            LabelSet::new().with_label_type(LabelType::NetworkName(self.network_name())),
        )
    }

    pub(crate) fn send_queue_slots(&self) -> Arc<AtomicSlotPool> {
        self.send_queue_slots.clone()
    }

    fn network_name(&self) -> String {
        self.config
            .with_snapshot(|v| v.peer.runtime.network_identity.network_name.clone())
    }

    pub(crate) fn stats_manager(&self) -> Arc<StatsManager> {
        self.stats_manager.clone()
    }
}
