use super::*;

impl StatsManager {
    pub(crate) fn cleanup_task_is_stopped(&self) -> bool {
        self.cleanup_task.lock().is_none()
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

    pub(crate) fn get_metric(&self, name: MetricName, labels: &LabelSet) -> Option<MetricSnapshot> {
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
    assert!(stats.cleanup_task.lock().as_ref().unwrap().is_finished());

    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async {
            stats.start_cleanup_task();
            assert!(!stats.cleanup_task.lock().as_ref().unwrap().is_finished());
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

#[test]
#[ignore = "release performance baseline"]
fn bench_stats_get_counter_hit() {
    let stats = StatsManager::new();
    let base_labels =
        LabelSet::new().with_label_type(LabelType::NetworkName("bench-network".to_string()));
    stats
        .get_counter(
            MetricName::TrafficBytesForeignForwardRx,
            base_labels.clone(),
        )
        .add(1);
    for sample in 0..10 {
        let start = std::time::Instant::now();
        for _ in 0..50_000 {
            let labels = LabelSet::new()
                .with_label_type(LabelType::NetworkName("bench-network".to_string()));
            let handle = stats.get_counter(MetricName::TrafficBytesForeignForwardRx, labels);
            handle.add(1200);
            std::hint::black_box(handle.get());
        }
        if sample > 0 {
            println!(
                "stats_get_counter_hit_ns {}",
                start.elapsed().as_nanos() / 50_000
            );
        }
    }
}
