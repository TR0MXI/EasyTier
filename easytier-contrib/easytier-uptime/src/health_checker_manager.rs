use std::{collections::HashSet, sync::Arc, time::Duration};

use anyhow::Context as _;
use tokio::time::interval;
use tracing::error;

use crate::{
    db::{Db, entity::shared_nodes, operations::NodeOperations},
    health_checker::HealthChecker,
};

/// HealthChecker的封装器，用于监控数据库中节点的添加和删除
pub struct HealthCheckerManager {
    health_checker: HealthChecker,
    db: Db,
    monitor_interval: Duration,
}

impl HealthCheckerManager {
    /// 创建新的HealthCheckerManager实例
    pub fn new(health_checker: HealthChecker, db: Db) -> Self {
        Self {
            health_checker,
            db,
            monitor_interval: Duration::from_secs(1), // 默认每1秒检查一次
        }
    }

    /// 设置监控间隔
    pub fn with_monitor_interval(mut self, interval: Duration) -> Self {
        self.monitor_interval = interval;
        self
    }

    /// 启动监控任务
    pub fn start_monitoring(self: Arc<Self>) {
        tokio::spawn(async move {
            let mut ticker = interval(self.monitor_interval);
            loop {
                ticker.tick().await;
                if let Err(e) = self.refresh_nodes().await {
                    error!("Error checking node changes: {}", e);
                }
            }
        });
    }

    /// 检查节点变化并更新监控
    async fn refresh_nodes(&self) -> anyhow::Result<()> {
        let targets = NodeOperations::get_probe_targets(&self.db)
            .await
            .context("Failed to get probe targets from database")?;

        let mut removed_nodes: HashSet<_> = self.health_checker.monitored_node_ids().collect();
        for target in targets {
            let node_id = target.id;
            removed_nodes.remove(&node_id);
            if let Err(e) = self.health_checker.sync_node(target).await {
                error!("Failed to monitor node {node_id}: {e:#}");
            }
        }

        for node_id in removed_nodes {
            if let Err(e) = self.health_checker.remove_node(node_id).await {
                error!(
                    "Failed to remove node {} from health checker: {}",
                    node_id, e
                );
            }
        }

        Ok(())
    }

    /// 获取当前监控的节点数量
    pub fn get_monitored_node_count(&self) -> usize {
        self.health_checker.monitored_node_ids().count()
    }

    /// 获取当前监控的节点ID列表
    pub fn get_monitored_nodes(&self) -> Vec<i32> {
        self.health_checker.monitored_node_ids().collect()
    }

    /// 获取节点的内存健康记录
    pub fn get_node_memory_record(
        &self,
        node_id: i32,
    ) -> Option<crate::health_checker::HealthyMemRecord> {
        self.health_checker.get_node_memory_record(node_id)
    }

    /// 获取节点的健康统计信息
    pub fn get_node_health_stats(
        &self,
        node_id: i32,
        hours: u64,
    ) -> Option<crate::db::HealthStats> {
        self.health_checker.get_node_health_stats(node_id, hours)
    }

    /// 获取所有节点的当前健康状态
    pub fn get_all_nodes_health_status(
        &self,
    ) -> Vec<(i32, crate::db::HealthStatus, Option<String>)> {
        self.health_checker.get_all_nodes_health_status()
    }

    pub async fn test_connection(
        &self,
        node_info: &shared_nodes::Model,
        max_time: Duration,
    ) -> anyhow::Result<()> {
        self.health_checker
            .test_connection(node_info, max_time)
            .await
    }
}
