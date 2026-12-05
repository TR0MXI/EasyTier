use super::*;

pub(crate) struct PeerTraffic {
    pub(super) config: CoreRuntimeConfigStore,
    pub(super) stats_manager: Arc<StatsManager>,
    pub(super) send_queue_slots: Arc<Semaphore>,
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
        let mut state = self.limiter_state.lock().unwrap();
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
            let mut state = self.limiter_state.lock().unwrap();
            state.stopped = true;
            state.manager.take()
        };
        if let Some(manager) = manager {
            manager.stop().await;
        }
    }

    fn recv_limiter(&self, network_name: &str, is_foreign_network: bool) -> Option<ArcByteLimiter> {
        let limits = self.config.snapshot().peer.traffic_limits();
        let (key, bps) = if is_foreign_network && let Some(limit) = limits.foreign_relay_bps {
            (format!("peer:foreign:{network_name}:recv"), limit)
        } else {
            ("peer:instance:recv".to_owned(), limits.instance_recv_bps?)
        };
        self.get_or_create_limiter(&key, bps)
    }

    fn foreign_forward_limiter(&self, network_name: &str) -> Option<ArcByteLimiter> {
        let bps = self
            .config
            .snapshot()
            .peer
            .traffic_limits()
            .foreign_relay_bps?;
        self.get_or_create_limiter(&format!("peer:foreign:{network_name}:forward"), bps)
    }
}

impl PeerTraffic {
    pub(crate) fn record_control_tx(&self, network_name: &str, bytes: u64) {
        self.record_control_metric(
            network_name,
            bytes,
            MetricName::TrafficControlBytesTx,
            MetricName::TrafficControlPacketsTx,
        );
    }

    pub(crate) fn record_control_rx(&self, network_name: &str, bytes: u64) {
        self.record_control_metric(
            network_name,
            bytes,
            MetricName::TrafficControlBytesRx,
            MetricName::TrafficControlPacketsRx,
        );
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

    pub(crate) fn send_queue_slots(&self) -> Arc<Semaphore> {
        self.send_queue_slots.clone()
    }

    fn network_name(&self) -> String {
        self.config
            .with_snapshot(|v| v.peer.runtime.network_identity.network_name.clone())
    }

    fn record_control_metric(
        &self,
        network_name: &str,
        bytes: u64,
        bytes_metric: MetricName,
        packets_metric: MetricName,
    ) {
        let labels =
            LabelSet::new().with_label_type(LabelType::NetworkName(network_name.to_owned()));
        self.stats_manager
            .get_counter(bytes_metric, labels.clone())
            .add(bytes);
        self.stats_manager.get_counter(packets_metric, labels).inc();
    }

    pub(crate) fn stats_manager(&self) -> Arc<StatsManager> {
        self.stats_manager.clone()
    }
}
