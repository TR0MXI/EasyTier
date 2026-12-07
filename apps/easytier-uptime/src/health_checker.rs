use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::Context as _;
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use easytier::{
    common::config::{ConfigFileControl, NetworkIdentity, PeerConfig, TomlConfigLoader},
    instance::factory::{NativeInstanceManager, native_instance_manager},
    proto::api::instance::PeerRoutePair,
};
use serde::{Deserialize, Serialize};
use tokio_util::task::AbortOnDropHandle;
use tracing::{debug, error, info, instrument, warn};

use crate::db::{
    Db, HealthStats, HealthStatus,
    entity::shared_nodes,
    operations::{HealthOperations, NodeOperations, ProbeTarget},
};

pub struct HealthCheckOneNode {
    node_id: String,
}

struct InstanceCleanupGuard {
    manager: Arc<NativeInstanceManager>,
    instance_id: Option<uuid::Uuid>,
    runtime: tokio::runtime::Handle,
}

impl InstanceCleanupGuard {
    async fn cleanup(mut self) {
        let instance_id = self.instance_id.unwrap();
        let _ = self.manager.delete_network_instances([instance_id]).await;
        self.instance_id = None;
    }
}

impl Drop for InstanceCleanupGuard {
    fn drop(&mut self) {
        let Some(instance_id) = self.instance_id.take() else {
            return;
        };
        let manager = self.manager.clone();
        self.runtime.spawn(async move {
            let _ = manager.delete_network_instances([instance_id]).await;
        });
    }
}

fn find_direct_target_peer(pairs: &[PeerRoutePair]) -> Option<&PeerRoutePair> {
    pairs.iter().find(|pair| {
        // we disable p2p, so we only check direct connected peer
        pair.route.as_ref().is_some_and(|route| {
            !route
                .feature_flag
                .is_some_and(|flags| flags.is_public_server)
                && route.hostname != "HealthCheckNode"
        }) && pair.peer.as_ref().is_some_and(|peer| !peer.conns.is_empty())
    })
}

const BUCKET_SECONDS: i64 = 15 * 60;
const HEALTH_CHECK_RING_MAX_DURATION_SEC: i64 = 24 * 60 * 60;
const BUCKET_COUNT: usize = (HEALTH_CHECK_RING_MAX_DURATION_SEC / BUCKET_SECONDS) as usize;

fn bucket_id(time: DateTime<Utc>) -> i64 {
    time.timestamp().div_euclid(BUCKET_SECONDS)
}

fn bucket_index(id: i64) -> usize {
    id.rem_euclid(BUCKET_COUNT as i64) as usize
}

pub fn aligned_24h_window_start(now: DateTime<Utc>) -> DateTime<Utc> {
    let oldest = bucket_id(now) - BUCKET_COUNT as i64 + 1;
    DateTime::from_timestamp(oldest * BUCKET_SECONDS, 0)
        .expect("aligned 24h window start is a valid timestamp")
}

#[derive(Default, Copy, Clone)]
struct HealthBucket {
    id: i64,
    total: u64,
    healthy: u64,
    healthy_response_time_sum: i64,
    healthy_response_time_count: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct NodeHealthSnapshot {
    pub current_health_status: Option<String>,
    pub last_check_time: Option<DateTime<Utc>>,
    pub last_response_time: Option<i32>,
    pub health_percentage_24h: Option<f64>,
    pub health_record_total_counter_ring: Vec<u64>,
    pub health_record_healthy_counter_ring: Vec<u64>,
    pub ring_granularity: u32,
    pub ring_start_time: Option<DateTime<Utc>>,
}

struct HealthyMemRecord {
    node_id: i32,
    current_health_status: HealthStatus,
    last_error_info: Option<String>,
    last_check_time: DateTime<Utc>,
    last_response_time: Option<i32>,
    buckets: Vec<HealthBucket>,
}

impl HealthyMemRecord {
    fn new(node_id: i32) -> Self {
        Self {
            node_id,
            current_health_status: HealthStatus::Unknown,
            last_error_info: None,
            last_check_time: Utc::now(),
            last_response_time: None,
            buckets: vec![HealthBucket::default(); BUCKET_COUNT],
        }
    }

    fn from_db_records(node_id: i32, records: &[crate::db::entity::health_records::Model]) -> Self {
        Self::from_db_records_at(node_id, records, Utc::now())
    }

    fn from_db_records_at(
        node_id: i32,
        records: &[crate::db::entity::health_records::Model],
        now: DateTime<Utc>,
    ) -> Self {
        let newest = bucket_id(now);
        let mut mem_record = Self::new(node_id);
        let mut history = records
            .iter()
            .skip_while(|record| record.checked_at > now)
            .peekable();

        // The database returns the most recent check first.
        if let Some(latest) = history.peek() {
            mem_record.current_health_status = latest.get_status();
            mem_record.last_check_time = latest.checked_at.to_utc();
            mem_record.last_response_time =
                (latest.response_time != 0).then_some(latest.response_time);
            mem_record.last_error_info =
                (!latest.error_message.is_empty()).then(|| latest.error_message.clone());
        }
        for record in history {
            let id = bucket_id(record.checked_at.to_utc());
            if id <= newest - BUCKET_COUNT as i64 {
                break;
            }
            mem_record.count_check(
                id,
                record.is_healthy(),
                (record.response_time > 0).then_some(record.response_time),
            );
        }
        mem_record
    }

    fn count_check(&mut self, id: i64, healthy: bool, response_time: Option<i32>) {
        let bucket = &mut self.buckets[bucket_index(id)];
        if bucket.id != id {
            *bucket = HealthBucket {
                id,
                ..Default::default()
            };
        }
        bucket.total += 1;
        if healthy {
            bucket.healthy += 1;
            if let Some(rt) = response_time.filter(|&rt| rt > 0) {
                bucket.healthy_response_time_sum += i64::from(rt);
                bucket.healthy_response_time_count += 1;
            }
        }
    }

    fn update_health_status(
        &mut self,
        status: HealthStatus,
        response_time: Option<i32>,
        error_message: Option<String>,
        checked_at: DateTime<Utc>,
    ) {
        self.count_check(
            bucket_id(checked_at),
            status == HealthStatus::Healthy,
            response_time,
        );
        self.current_health_status = status;
        self.last_check_time = checked_at;
        self.last_response_time = response_time;
        self.last_error_info = error_message;
    }

    fn health_stats_24h(&self, now: DateTime<Utc>) -> HealthStats {
        let newest = bucket_id(now);
        let oldest = newest - BUCKET_COUNT as i64 + 1;
        let mut total_checks = 0;
        let mut healthy_count = 0;
        let mut response_time_sum = 0;
        let mut response_time_count = 0;

        for id in oldest..=newest {
            let bucket = &self.buckets[bucket_index(id)];
            if bucket.id == id {
                total_checks += bucket.total;
                healthy_count += bucket.healthy;
                response_time_sum += bucket.healthy_response_time_sum;
                response_time_count += bucket.healthy_response_time_count;
            }
        }

        if total_checks == 0 {
            return HealthStats::default();
        }

        let unhealthy_count = total_checks - healthy_count;
        let health_percentage = healthy_count as f64 / total_checks as f64 * 100.0;
        let average_response_time = (response_time_count > 0)
            .then(|| response_time_sum as f64 / response_time_count as f64);

        HealthStats {
            total_checks,
            healthy_count,
            unhealthy_count,
            health_percentage,
            average_response_time,
            uptime_percentage: health_percentage,
            last_check_time: Some(self.last_check_time),
            last_status: Some(self.current_health_status.clone()),
        }
    }

    fn snapshot(&self, now: DateTime<Utc>) -> NodeHealthSnapshot {
        let newest = bucket_id(now);
        let oldest = newest - BUCKET_COUNT as i64 + 1;
        let mut totals = Vec::with_capacity(BUCKET_COUNT);
        let mut healthy = Vec::with_capacity(BUCKET_COUNT);
        let mut total_checks = 0;
        let mut healthy_checks = 0;

        for id in (oldest..=newest).rev() {
            let bucket = &self.buckets[bucket_index(id)];
            let (total, successes) = if bucket.id == id {
                (bucket.total, bucket.healthy)
            } else {
                (0, 0)
            };
            totals.push(total);
            healthy.push(successes);
            total_checks += total;
            healthy_checks += successes;
        }

        NodeHealthSnapshot {
            current_health_status: Some(self.current_health_status.to_string()),
            last_check_time: Some(self.last_check_time),
            last_response_time: self.last_response_time,
            health_percentage_24h: Some(if total_checks == 0 {
                0.0
            } else {
                healthy_checks as f64 / total_checks as f64 * 100.0
            }),
            health_record_total_counter_ring: totals,
            health_record_healthy_counter_ring: healthy,
            ring_granularity: BUCKET_SECONDS as u32,
            ring_start_time: DateTime::from_timestamp(oldest * BUCKET_SECONDS, 0),
        }
    }
}

struct MonitoredNode {
    target: ProbeTarget,
    instance_id: uuid::Uuid,
    task: AbortOnDropHandle<()>,
}

pub struct HealthChecker {
    db: Db,
    probe_interval: Duration,
    instance_mgr: Arc<NativeInstanceManager>,
    monitored_nodes: DashMap<i32, MonitoredNode>,
    node_records: Arc<DashMap<i32, HealthyMemRecord>>,
}

impl HealthChecker {
    pub fn new(db: Db, probe_interval: Duration) -> Self {
        let instance_mgr = Arc::new(native_instance_manager());
        Self {
            db,
            probe_interval,
            instance_mgr,
            monitored_nodes: DashMap::new(),
            node_records: Arc::new(DashMap::new()),
        }
    }

    /// 启动时从数据库加载所有节点的健康记录到内存
    pub async fn load_health_records_from_db(&self) -> anyhow::Result<()> {
        info!("Loading health records from database...");

        // 获取所有活跃节点
        let nodes = NodeOperations::get_all_nodes(&self.db)
            .await
            .with_context(|| "Failed to get all nodes from database")?;

        let from_date =
            chrono::Utc::now() - chrono::Duration::seconds(HEALTH_CHECK_RING_MAX_DURATION_SEC);

        for node in nodes {
            // 获取每个节点最近的健康记录（用于初始化环形缓冲区）
            let records =
                HealthOperations::get_node_health_records(&self.db, node.id, Some(from_date), None)
                    .await
                    .with_context(|| {
                        format!("Failed to get health records for node {}", node.id)
                    })?;

            // 创建内存记录
            let mem_record = HealthyMemRecord::from_db_records(node.id, &records);
            self.node_records.insert(node.id, mem_record);

            debug!(
                "Loaded {} health records for node {} ({})",
                records.len(),
                node.id,
                node.name
            );
        }

        info!(
            "Loaded health records for {} nodes",
            self.node_records.len()
        );
        Ok(())
    }

    pub fn node_health_snapshot(&self, node_id: i32) -> NodeHealthSnapshot {
        self.node_records
            .get(&node_id)
            .map(|record| record.snapshot(Utc::now()))
            .unwrap_or_default()
    }

    pub fn node_health_stats_24h(&self, node_id: i32) -> Option<HealthStats> {
        self.node_records
            .get(&node_id)
            .map(|record| record.health_stats_24h(Utc::now()))
    }

    #[cfg(test)]
    pub(crate) fn seed_memory_record_for_test(
        &self,
        node_id: i32,
        records: &[crate::db::entity::health_records::Model],
    ) {
        self.node_records
            .insert(node_id, HealthyMemRecord::from_db_records(node_id, records));
    }

    /// 获取所有节点的当前健康状态（从内存）
    pub fn get_all_nodes_health_status(&self) -> Vec<(i32, HealthStatus, Option<String>)> {
        self.node_records
            .iter()
            .map(|entry| {
                let record = entry.value();
                (
                    record.node_id,
                    record.current_health_status.clone(),
                    record.last_error_info.clone(),
                )
            })
            .collect()
    }

    pub fn monitored_node_ids(&self) -> impl Iterator<Item = i32> + '_ {
        self.monitored_nodes.iter().map(|entry| *entry.key())
    }

    pub async fn sync_node(&self, target: ProbeTarget) -> anyhow::Result<()> {
        if self
            .monitored_nodes
            .get(&target.id)
            .is_some_and(|node| node.target == target)
        {
            return Ok(());
        }
        let cfg = Self::probe_config(&target)?;
        self.remove_node(target.id).await?;
        self.start_node(target, cfg).await
    }

    fn probe_config(target: &ProbeTarget) -> anyhow::Result<TomlConfigLoader> {
        let cfg = TomlConfigLoader::default();
        cfg.set_peers(vec![PeerConfig {
            uri: format!("{}://{}:{}", target.protocol, target.host, target.port)
                .parse()
                .with_context(|| "failed to parse peer uri")?,
            peer_public_key: None,
        }]);

        cfg.set_network_identity(NetworkIdentity::new(
            target.network_name.clone(),
            target.network_secret.clone(),
        ));

        cfg.set_hostname(Some("HealthCheckNode".to_string()));

        let mut flags = cfg.get_flags();
        flags.no_tun = true;
        flags.disable_p2p = true;
        flags.disable_udp_hole_punching = true;
        flags.disable_tcp_hole_punching = true;
        cfg.set_flags(flags);

        Ok(cfg)
    }

    pub async fn test_connection(
        &self,
        node_info: &shared_nodes::Model,
        max_time: Duration,
    ) -> anyhow::Result<()> {
        let cfg = Self::probe_config(&ProbeTarget::from(node_info))?;
        let instance_id = self
            .instance_mgr
            .run_network_instance(cfg, ConfigFileControl::STATIC_CONFIG)
            .with_context(|| "failed to run network instance")?;
        let cleanup = InstanceCleanupGuard {
            manager: self.instance_mgr.clone(),
            instance_id: Some(instance_id),
            runtime: tokio::runtime::Handle::current(),
        };

        let result = async {
            let now = Instant::now();
            let mut err = None;
            while now.elapsed() < max_time {
                match Self::test_node_healthy(instance_id, self.instance_mgr.clone()).await {
                    Ok(_) => {
                        return Ok(());
                    }
                    Err(e) => {
                        warn!(
                            protocol = %node_info.protocol,
                            host = %node_info.host,
                            port = node_info.port,
                            err = %e,
                            "test node healthy failed",
                        );
                        err = Some(e);
                    }
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(anyhow::anyhow!("test node healthy failed, err: {:?}", err))
        }
        .await;
        cleanup.cleanup().await;
        result
    }

    async fn start_node(&self, target: ProbeTarget, cfg: TomlConfigLoader) -> anyhow::Result<()> {
        let node_id = target.id;
        // 初始化内存记录（如果不存在）
        if !self.node_records.contains_key(&node_id) {
            // 从数据库加载历史记录
            let from_date =
                chrono::Utc::now() - chrono::Duration::seconds(HEALTH_CHECK_RING_MAX_DURATION_SEC);
            if let Ok(records) =
                HealthOperations::get_node_health_records(&self.db, node_id, Some(from_date), None)
                    .await
            {
                let mem_record = HealthyMemRecord::from_db_records(node_id, &records);
                self.node_records.insert(node_id, mem_record);
                info!(
                    "Initialized memory record for node {} with {} historical records",
                    node_id,
                    records.len()
                );
            } else {
                self.node_records
                    .insert(node_id, HealthyMemRecord::new(node_id));
                info!("Initialized new memory record for node {}", node_id);
            }
        }

        // 启动健康检查任务
        let inst_id = self
            .instance_mgr
            .run_network_instance(cfg, ConfigFileControl::STATIC_CONFIG)
            .with_context(|| "failed to run network instance")?;
        let task = AbortOnDropHandle::new(tokio::spawn(Self::node_health_check_task(
            node_id,
            inst_id,
            Arc::clone(&self.instance_mgr),
            self.db.clone(),
            Arc::clone(&self.node_records),
            self.probe_interval,
        )));
        self.monitored_nodes.insert(
            node_id,
            MonitoredNode {
                target,
                instance_id: inst_id,
                task,
            },
        );
        info!("Started health monitoring for node {}", node_id);

        Ok(())
    }

    pub async fn remove_node(&self, node_id: i32) -> anyhow::Result<()> {
        let Some((_, node)) = self.monitored_nodes.remove(&node_id) else {
            return Ok(());
        };
        drop(node.task);
        self.instance_mgr
            .delete_network_instances([node.instance_id])
            .await?;
        // 保留内存记录，不删除，以便后续查询历史数据
        info!(
            "Removed health check task for node {}, memory record retained",
            node_id
        );
        Ok(())
    }

    #[instrument(err, ret, skip(instance_mgr))]
    async fn test_node_healthy(
        inst_id: uuid::Uuid,
        instance_mgr: Arc<NativeInstanceManager>,
        // return version, response time on healthy, conn_count
    ) -> anyhow::Result<(String, u64, u32)> {
        let Some(instance) = instance_mgr.network_info(inst_id).await else {
            anyhow::bail!("healthy check node is not started");
        };

        let running = instance.running;
        // health check node is not running, update db
        if !running {
            anyhow::bail!("healthy check node is not running");
        }

        if let Some(err) = instance.error_msg {
            anyhow::bail!("healthy check node has error: {}", err);
        }

        let p = instance.peer_route_pairs;
        // dst node is not online
        let Some(dst_node) = find_direct_target_peer(&p) else {
            anyhow::bail!("dst node is not online");
        };

        let Some(route_info) = &dst_node.route else {
            anyhow::bail!("dst node route is not found");
        };

        let Some(peer_info) = &dst_node.peer else {
            anyhow::bail!("dst node peer is not found");
        };

        let version = route_info
            .version
            .clone()
            .split("-")
            .next()
            .unwrap_or("")
            .to_string();

        // 计算响应时间（这里可以根据实际需要实现）
        let response_time = peer_info
            .conns
            .iter()
            .filter_map(|x| x.stats)
            .map(|x| x.latency_us)
            .min()
            .unwrap_or(0);

        let peer_id = peer_info.peer_id;

        let conn_count = if let Some(summary) = instance.foreign_network_summary {
            summary
                .info_map
                .get(&peer_id)
                .map(|x| x.network_count)
                .unwrap_or(0)
        } else {
            0
        };

        Ok((version, response_time, conn_count))
    }

    async fn record_health_status_at(
        db: &Db,
        node_records: &Arc<DashMap<i32, HealthyMemRecord>>,
        node_id: i32,
        status: HealthStatus,
        response_time: Option<i32>,
        error_message: Option<String>,
        checked_at: DateTime<Utc>,
    ) {
        // 写入数据库
        if let Err(e) = HealthOperations::create_health_record(
            db,
            node_id,
            status.clone(),
            response_time,
            error_message.clone(),
            checked_at,
        )
        .await
        {
            error!("Failed to create health record for node {}: {}", node_id, e);
        }

        // 更新内存记录
        if let Some(mut record) = node_records.get_mut(&node_id) {
            record.update_health_status(status, response_time, error_message, checked_at);
        } else {
            let mut new_record = HealthyMemRecord::new(node_id);
            new_record.update_health_status(status, response_time, error_message, checked_at);
            node_records.insert(node_id, new_record);
        }
    }

    async fn node_health_check_task(
        node_id: i32,
        inst_id: uuid::Uuid,
        instance_mgr: Arc<NativeInstanceManager>,
        db: Db,
        node_records: Arc<DashMap<i32, HealthyMemRecord>>,
        probe_interval: Duration,
    ) {
        /// 记录健康状态到数据库和内存
        async fn record_health_status(
            db: &Db,
            node_records: &Arc<DashMap<i32, HealthyMemRecord>>,
            node_id: i32,
            status: HealthStatus,
            response_time: Option<i32>,
            error_message: Option<String>,
        ) {
            let checked_at = Utc::now();
            HealthChecker::record_health_status_at(
                db,
                node_records,
                node_id,
                status,
                response_time,
                error_message,
                checked_at,
            )
            .await;
        }
        let mut tick = tokio::time::interval(probe_interval);
        loop {
            tick.tick().await;

            match Self::test_node_healthy(inst_id, instance_mgr.clone()).await {
                Ok((version, response_time, conn_count)) => {
                    if let Err(e) = NodeOperations::update_node_status(
                        &db,
                        node_id,
                        Some((version, conn_count as i32)),
                    )
                    .await
                    {
                        error!("Failed to update node status for node {}: {}", node_id, e);
                    }

                    record_health_status(
                        &db,
                        &node_records,
                        node_id,
                        HealthStatus::Healthy,
                        Some(response_time as i32),
                        None,
                    )
                    .await;
                }
                Err(e) => {
                    if let Err(e) = NodeOperations::update_node_status(&db, node_id, None).await {
                        error!("Failed to update node status for node {}: {}", node_id, e);
                    }

                    record_health_status(
                        &db,
                        &node_records,
                        node_id,
                        HealthStatus::Unhealthy,
                        None,
                        Some(format!("inst id: {}, err: {}", inst_id, e)),
                    )
                    .await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::entity::health_records;

    #[test]
    fn snapshot_expires_both_counts_even_without_another_probe() {
        let mut record = HealthyMemRecord::new(1);
        let now = record.last_check_time;
        let id = bucket_id(now);
        record.count_check(bucket_id(now - chrono::Duration::hours(25)), true, None);
        record.count_check(id, false, None);

        let snapshot = record.snapshot(now);
        assert_eq!(snapshot.health_percentage_24h, Some(0.0));
        assert_eq!(snapshot.health_record_total_counter_ring[0], 1);
        assert_eq!(
            snapshot
                .health_record_total_counter_ring
                .iter()
                .sum::<u64>(),
            1
        );
        assert_eq!(
            snapshot.health_record_healthy_counter_ring,
            vec![0; BUCKET_COUNT]
        );

        let idle = record.snapshot(now + chrono::Duration::hours(24));
        assert_eq!(idle.last_check_time, Some(now));
        assert_eq!(idle.health_record_total_counter_ring, vec![0; BUCKET_COUNT]);
        assert_eq!(
            idle.health_record_healthy_counter_ring,
            vec![0; BUCKET_COUNT]
        );
        assert_eq!(idle.health_percentage_24h, Some(0.0));
    }

    #[test]
    fn restored_and_live_counts_use_the_same_window_across_wraparound() {
        let now = Utc::now();
        let id = bucket_id(now);
        let check = |bucket, status: HealthStatus| health_records::Model {
            id: 0,
            node_id: 1,
            status: status.to_string(),
            response_time: 0,
            error_message: String::new(),
            checked_at: DateTime::from_timestamp(bucket * BUCKET_SECONDS, 0)
                .unwrap()
                .fixed_offset(),
        };
        let records = [
            check(id, HealthStatus::Healthy),
            check(id - 1, HealthStatus::Unhealthy),
            check(id - BUCKET_COUNT as i64, HealthStatus::Healthy),
        ];
        let mut record = HealthyMemRecord::from_db_records(1, &records);
        record.count_check(id, false, None);
        record.count_check(id, false, None);
        let snapshot = record.snapshot(now);
        assert_eq!(&snapshot.health_record_total_counter_ring[..2], &[3, 1]);
        assert_eq!(&snapshot.health_record_healthy_counter_ring[..2], &[1, 0]);
        assert_eq!(snapshot.health_percentage_24h, Some(25.0));
        assert_eq!(
            bucket_id(snapshot.ring_start_time.unwrap()),
            id - BUCKET_COUNT as i64 + 1
        );

        record.count_check(id + BUCKET_COUNT as i64, false, None);
        let next_day = record.snapshot(now + chrono::Duration::hours(24));
        assert_eq!(
            next_day
                .health_record_total_counter_ring
                .iter()
                .sum::<u64>(),
            1
        );
        assert_eq!(next_day.health_percentage_24h, Some(0.0));
    }

    #[test]
    fn find_direct_target_peer_handles_missing_feature_flag_without_panicking() {
        use easytier::proto::{
            api::instance::{PeerConnInfo, PeerInfo, Route},
            common::PeerFeatureFlag,
        };

        let direct_peer = |peer_id| {
            Some(PeerInfo {
                peer_id,
                conns: vec![PeerConnInfo::default()],
                ..Default::default()
            })
        };

        let public_server = PeerRoutePair {
            route: Some(Route {
                peer_id: 1,
                hostname: "public-node".to_string(),
                feature_flag: Some(PeerFeatureFlag {
                    is_public_server: true,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            peer: direct_peer(1),
        };
        let self_probe = PeerRoutePair {
            route: Some(Route {
                peer_id: 2,
                hostname: "HealthCheckNode".to_string(),
                feature_flag: None,
                ..Default::default()
            }),
            peer: direct_peer(2),
        };
        let indirect_missing_flag = PeerRoutePair {
            route: Some(Route {
                peer_id: 3,
                hostname: "indirect-node".to_string(),
                feature_flag: None,
                ..Default::default()
            }),
            peer: Some(PeerInfo {
                peer_id: 3,
                conns: Vec::new(),
                ..Default::default()
            }),
        };
        let target_missing_flag = PeerRoutePair {
            route: Some(Route {
                peer_id: 4,
                hostname: "target-node".to_string(),
                feature_flag: None,
                ..Default::default()
            }),
            peer: direct_peer(4),
        };

        let pairs = [
            public_server.clone(),
            self_probe.clone(),
            indirect_missing_flag.clone(),
            target_missing_flag,
        ];
        let selected = find_direct_target_peer(&pairs).expect("should select direct peer");
        assert_eq!(selected.route.as_ref().unwrap().peer_id, 4);

        let no_match = [public_server, self_probe, indirect_missing_flag];
        assert!(find_direct_target_peer(&no_match).is_none());
    }

    #[tokio::test]
    async fn single_probe_shares_checked_at_between_db_and_memory() {
        use crate::api::CreateNodeRequest;

        let db = Db::memory_db().await;
        let node = NodeOperations::create_node(
            &db,
            CreateNodeRequest {
                name: "Boundary Node".to_string(),
                host: "boundary.example.com".to_string(),
                port: 11010,
                protocol: "tcp".to_string(),
                description: None,
                max_connections: 100,
                allow_relay: false,
                network_name: "net".to_string(),
                network_secret: Some("sec".to_string()),
                qq_number: None,
                wechat: None,
                mail: Some("ops@example.com".to_string()),
            },
        )
        .await
        .unwrap();

        // Pick a timestamp in the previous 15-minute bucket so Utc::now() is already across
        // the bucket boundary when recording completes.
        let now = Utc::now();
        let prev_bucket_end = DateTime::from_timestamp(bucket_id(now) * BUCKET_SECONDS - 1, 0)
            .expect("valid timestamp");
        let node_records = Arc::new(DashMap::new());

        HealthChecker::record_health_status_at(
            &db,
            &node_records,
            node.id,
            HealthStatus::Healthy,
            Some(42),
            None,
            prev_bucket_end,
        )
        .await;

        let db_records = HealthOperations::get_node_health_records(&db, node.id, None, None)
            .await
            .unwrap();
        assert_eq!(db_records.len(), 1);
        assert_eq!(db_records[0].checked_at.to_utc(), prev_bucket_end);

        let live_snapshot = node_records.get(&node.id).unwrap().snapshot(now);
        let restored_snapshot = HealthyMemRecord::from_db_records(node.id, &db_records).snapshot(now);

        assert_eq!(live_snapshot.last_check_time, Some(prev_bucket_end));
        assert_eq!(restored_snapshot.last_check_time, Some(prev_bucket_end));
        assert_eq!(
            live_snapshot.health_record_total_counter_ring,
            restored_snapshot.health_record_total_counter_ring
        );
        assert_eq!(
            live_snapshot.health_record_healthy_counter_ring,
            restored_snapshot.health_record_healthy_counter_ring
        );
        // Bucket 0 is current bucket (0 counts); bucket 1 is previous bucket (1 count).
        assert_eq!(&live_snapshot.health_record_total_counter_ring[..2], &[0, 1]);
    }

    #[tokio::test]
    async fn detail_24h_stats_matches_list_snapshot_for_bucket_boundary_sample() {
        use crate::api::CreateNodeRequest;

        let db = Db::memory_db().await;
        let node = NodeOperations::create_node(
            &db,
            CreateNodeRequest {
                name: "Sample Node".to_string(),
                host: "sample.example.com".to_string(),
                port: 11010,
                protocol: "tcp".to_string(),
                description: None,
                max_connections: 100,
                allow_relay: false,
                network_name: "net".to_string(),
                network_secret: Some("sec".to_string()),
                qq_number: None,
                wechat: None,
                mail: Some("ops@example.com".to_string()),
            },
        )
        .await
        .unwrap();

        // Fixed timestamp 5 minutes into a 15-minute bucket:
        // now            = 2026-12-07T10:05:00Z
        // now - 24h      = 2026-12-06T10:05:00Z
        // first bucket   = 2026-12-06T10:15:00Z
        let now = DateTime::parse_from_rfc3339("2026-12-07T10:05:00Z")
            .unwrap()
            .to_utc();
        let older_than_24h = now - chrono::Duration::hours(25);
        let within_24h_before_first_bucket =
            aligned_24h_window_start(now) - chrono::Duration::minutes(5);
        assert!(within_24h_before_first_bucket > now - chrono::Duration::hours(24));

        for (checked_at, status, rt) in [
            (older_than_24h, HealthStatus::Healthy, Some(20)),
            (within_24h_before_first_bucket, HealthStatus::Healthy, Some(30)),
            (now, HealthStatus::Unhealthy, None),
        ] {
            HealthOperations::create_health_record(&db, node.id, status, rt, None, checked_at)
                .await
                .unwrap();
        }

        let db_records_24h = HealthOperations::get_node_health_records(
            &db,
            node.id,
            Some(now - chrono::Duration::hours(24)),
            None,
        )
        .await
        .unwrap();
        // The 25h-old record must be excluded by RFC 3339 comparison.
        assert_eq!(db_records_24h.len(), 2);

        let mem = HealthyMemRecord::from_db_records_at(node.id, &db_records_24h, now);
        let list_snapshot = mem.snapshot(now);
        let detail_stats_mem = mem.health_stats_24h(now);
        let detail_stats_db_fallback = HealthOperations::get_health_stats_in_range(
            &db,
            node.id,
            aligned_24h_window_start(now),
            now,
        )
        .await
        .unwrap();

        assert_eq!(list_snapshot.health_percentage_24h, Some(0.0));
        assert_eq!(list_snapshot.health_record_total_counter_ring.iter().sum::<u64>(), 1);
        assert_eq!(list_snapshot.health_record_healthy_counter_ring.iter().sum::<u64>(), 0);

        for stats in [detail_stats_mem, detail_stats_db_fallback] {
            assert_eq!(stats.total_checks, 1);
            assert_eq!(stats.healthy_count, 0);
            assert_eq!(stats.unhealthy_count, 1);
            assert_eq!(stats.health_percentage, 0.0);
            assert_eq!(stats.uptime_percentage, 0.0);
        }

        let stats_48h = HealthOperations::get_health_stats_in_range(
            &db,
            node.id,
            now - chrono::Duration::hours(48),
            now,
        )
        .await
        .unwrap();
        assert_eq!(stats_48h.total_checks, 3);
        assert_eq!(stats_48h.healthy_count, 2);
        assert_eq!(stats_48h.average_response_time, Some(25.0));
    }
}
