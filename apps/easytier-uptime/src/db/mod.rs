pub mod cleanup;
pub mod entity;
pub mod operations;

use std::fmt;

use sea_orm::{
    ColumnTrait as _, DatabaseConnection, DbErr, EntityTrait, QueryFilter as _, Set,
    SqlxSqliteConnector, prelude::*,
};
use sea_orm_migration::MigratorTrait as _;
use serde::{Deserialize, Serialize};
use sqlx::{Sqlite, SqlitePool, migrate::MigrateDatabase as _};

use crate::migrator;

#[derive(Debug, Clone)]
pub struct Db {
    orm_db: DatabaseConnection,
}

impl Db {
    pub async fn new<T: ToString>(db_path: T) -> anyhow::Result<Self> {
        let db = Self::prepare_db(db_path.to_string().as_str()).await?;
        let orm_db = SqlxSqliteConnector::from_sqlx_sqlite_pool(db);

        // 运行数据库迁移
        migrator::Migrator::up(&orm_db, None).await?;

        // 优化 SQLite 性能
        Self::optimize_sqlite(&orm_db).await?;

        Ok(Self { orm_db })
    }

    #[cfg(test)]
    pub async fn memory_db() -> Self {
        Self::new(":memory:").await.unwrap()
    }

    #[tracing::instrument(ret)]
    async fn prepare_db(db_path: &str) -> anyhow::Result<SqlitePool> {
        if !Sqlite::database_exists(db_path).await.unwrap_or(false) {
            tracing::info!("Database not found, creating a new one");
            Sqlite::create_database(db_path).await?;
        }

        let db = sqlx::pool::PoolOptions::new()
            .max_lifetime(None)
            .idle_timeout(None)
            .connect(db_path)
            .await?;

        Ok(db)
    }

    async fn optimize_sqlite(db: &DatabaseConnection) -> Result<(), DbErr> {
        // 优化 SQLite 性能
        let pragmas = vec![
            "PRAGMA journal_mode = WAL",    // 使用 WAL 模式提高并发性能
            "PRAGMA synchronous = NORMAL",  // 平衡性能和数据安全
            "PRAGMA cache_size = 10000",    // 增加缓存大小
            "PRAGMA temp_store = memory",   // 临时存储使用内存
            "PRAGMA mmap_size = 268435456", // 内存映射大小 256MB
            "PRAGMA foreign_keys = ON",     // 启用外键约束
        ];

        for pragma in pragmas {
            db.execute_raw(sea_orm::Statement::from_string(
                sea_orm::DatabaseBackend::Sqlite,
                pragma.to_string(),
            ))
            .await?;
        }

        Ok(())
    }

    pub fn orm_db(&self) -> &DatabaseConnection {
        &self.orm_db
    }

    /// 获取数据库统计信息
    pub async fn get_database_stats(&self) -> anyhow::Result<DatabaseStats> {
        use entity::{health_records, shared_nodes};

        let node_count = shared_nodes::Entity::find().count(self.orm_db()).await?;

        let health_record_count = health_records::Entity::find().count(self.orm_db()).await?;

        let active_nodes_count = shared_nodes::Entity::find()
            .filter(shared_nodes::Column::IsActive.eq(true))
            .count(self.orm_db())
            .await?;

        Ok(DatabaseStats {
            total_nodes: node_count,
            active_nodes: active_nodes_count,
            total_health_records: health_record_count,
        })
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DatabaseStats {
    pub total_nodes: u64,
    pub active_nodes: u64,
    pub total_health_records: u64,
}

/// 健康状态枚举
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HealthStatus {
    /// 健康状态
    Healthy,
    /// 不健康状态
    Unhealthy,
    /// 超时状态
    Timeout,
    /// 连接错误
    ConnectionError,
    /// 未知错误
    Unknown,
}

impl fmt::Display for HealthStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HealthStatus::Healthy => write!(f, "healthy"),
            HealthStatus::Unhealthy => write!(f, "unhealthy"),
            HealthStatus::Timeout => write!(f, "timeout"),
            HealthStatus::ConnectionError => write!(f, "connection_error"),
            HealthStatus::Unknown => write!(f, "unknown"),
        }
    }
}

impl From<&str> for HealthStatus {
    fn from(s: &str) -> Self {
        if s.eq_ignore_ascii_case("healthy") {
            HealthStatus::Healthy
        } else if s.eq_ignore_ascii_case("unhealthy") {
            HealthStatus::Unhealthy
        } else if s.eq_ignore_ascii_case("timeout") {
            HealthStatus::Timeout
        } else if s.eq_ignore_ascii_case("connection_error") {
            HealthStatus::ConnectionError
        } else {
            HealthStatus::Unknown
        }
    }
}

impl From<String> for HealthStatus {
    fn from(s: String) -> Self {
        Self::from(s.as_str())
    }
}

/// 健康统计信息
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct HealthStats {
    /// 总检查次数
    pub total_checks: u64,
    /// 健康检查次数
    pub healthy_count: u64,
    /// 不健康检查次数
    pub unhealthy_count: u64,
    /// 健康百分比
    pub health_percentage: f64,
    /// 平均响应时间（毫秒）
    pub average_response_time: Option<f64>,
    /// 正常运行时间百分比
    pub uptime_percentage: f64,
    /// 最后检查时间
    pub last_check_time: Option<chrono::DateTime<chrono::Utc>>,
    /// 最后健康状态
    pub last_status: Option<HealthStatus>,
}

impl HealthStats {
    /// 从健康记录列表创建统计信息
    pub fn from_records(records: &[self::entity::health_records::Model]) -> Self {
        if records.is_empty() {
            return Self::default();
        }

        let total_checks = records.len() as u64;
        let mut healthy_count = 0u64;
        let mut response_time_sum = 0i64;
        let mut response_time_count = 0u64;
        for record in records {
            if record.is_healthy() {
                healthy_count += 1;
                if record.response_time > 0 {
                    response_time_sum += i64::from(record.response_time);
                    response_time_count += 1;
                }
            }
        }
        let unhealthy_count = total_checks - healthy_count;
        let health_percentage = (healthy_count as f64 / total_checks as f64) * 100.0;
        let average_response_time = (response_time_count > 0)
            .then(|| response_time_sum as f64 / response_time_count as f64);

        // 获取最后的检查信息（records 应该按时间倒序排列）
        let last_record = records.first();
        let last_check_time = last_record.map(|r| r.checked_at.into());
        let last_status = last_record.map(entity::health_records::Model::get_status);

        Self {
            total_checks,
            healthy_count,
            unhealthy_count,
            health_percentage,
            average_response_time,
            uptime_percentage: health_percentage,
            last_check_time,
            last_status,
        }
    }
}

/// Model 的扩展方法
impl entity::health_records::Model {
    /// 检查记录是否为健康状态
    pub fn is_healthy(&self) -> bool {
        matches!(self.get_status(), HealthStatus::Healthy)
    }

    /// 创建新的活动模型
    pub fn new_active_model(
        node_id: i32,
        status: HealthStatus,
        response_time: Option<i32>,
        error_message: Option<String>,
        checked_at: chrono::DateTime<chrono::Utc>,
    ) -> entity::health_records::ActiveModel {
        entity::health_records::ActiveModel {
            node_id: Set(node_id),
            status: Set(status.to_string()),
            response_time: Set(response_time.unwrap_or(0)),
            error_message: Set(error_message.unwrap_or_default()),
            checked_at: Set(checked_at.fixed_offset()),
            ..Default::default()
        }
    }

    /// 获取健康状态
    pub fn get_status(&self) -> HealthStatus {
        HealthStatus::from(self.status.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_database_creation() {
        let db = Db::memory_db().await;
        let stats = db.get_database_stats().await.unwrap();

        // 初始状态下应该没有记录
        assert_eq!(stats.total_nodes, 0);
        assert_eq!(stats.active_nodes, 0);
        assert_eq!(stats.total_health_records, 0);
    }
}
