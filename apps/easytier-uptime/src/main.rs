mod api;
mod config;
mod db;
mod health_checker;
mod health_checker_manager;
mod migrator;

use anyhow::Context;
use api::routes::create_routes;
use clap::Parser;
use config::AppConfig;
use db::Db;
use easytier::common::log;
use health_checker::HealthChecker;
use health_checker_manager::HealthCheckerManager;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::db::cleanup::{CleanupConfig, CleanupManager};

use mimalloc::MiMalloc;

#[global_allocator]
static GLOBAL_MIMALLOC: MiMalloc = MiMalloc;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Admin password for management access
    #[arg(long, env = "ADMIN_PASSWORD")]
    admin_password: Option<String>,
}

fn main() -> anyhow::Result<()> {
    // Load process environment before Tokio starts its worker threads.
    match dotenvy::from_path(".env") {
        Ok(()) => {}
        Err(error) if error.not_found() => {}
        Err(dotenvy::Error::LineParse(_, _)) => anyhow::bail!("invalid syntax in .env"),
        Err(error) => return Err(error).context("failed to load .env"),
    }
    let args = Args::parse();
    let mut config = AppConfig::from_env()?;
    if let Some(password) = args.admin_password {
        config.security.admin_password = password;
    }
    run(config)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn run(config: AppConfig) -> anyhow::Result<()> {
    let _ = log::init(&config.logging, false);
    tracing::info!(
        "Admin password configured: {}",
        !config.security.admin_password.is_empty()
    );

    // 创建数据库连接
    let db = Db::new(&config.database.path.to_string_lossy()).await?;

    // 获取数据库统计信息
    let stats = db.get_database_stats().await?;
    tracing::info!("Database initialized successfully!");
    tracing::info!("Database stats: {:?}", stats);

    // 创建配置目录
    let config_dir = PathBuf::from("./configs");
    tokio::fs::create_dir_all(&config_dir).await?;

    // 创建健康检查器和管理器
    let health_checker = HealthChecker::new(db.clone(), config.health_check.interval);
    let health_checker_manager = Arc::new(
        HealthCheckerManager::new(health_checker, db.clone())
            .with_monitor_interval(Duration::from_secs(1)),
    );

    let cleanup_manager = CleanupManager::new(db.clone(), CleanupConfig::default());
    cleanup_manager.start_auto_cleanup().await?;

    // 启动节点监控
    Arc::clone(&health_checker_manager).start_monitoring();
    tracing::info!("Health checker manager started successfully!");

    let monitored_count = health_checker_manager.get_monitored_node_count();
    tracing::info!("Currently monitoring {} nodes", monitored_count);

    // 创建应用状态
    let app = create_routes(&config).with_state(crate::api::handlers::AppState {
        db: db.clone(),
        health_checker_manager,
        security: Arc::new(config.security),
    });

    // 配置服务器地址
    let addr = config.server.addr;

    tracing::info!("Starting server on http://{}", addr);
    tracing::info!("Available endpoints:");
    tracing::info!("  GET  /health - Health check");
    tracing::info!("  GET  /node/:id - Get node connect URL");
    tracing::info!("  GET  /api/nodes - Get nodes (paginated, approved only)");
    tracing::info!("  POST /api/nodes - Create node (pending approval)");
    tracing::info!("  GET  /api/tags - Get all tags");
    tracing::info!("  POST /api/test_connection - Test node connection");
    tracing::info!("  GET  /api/nodes/:id/health - Get node health history");
    tracing::info!("  GET  /api/nodes/:id/health/stats - Get node health stats");
    tracing::info!("Admin endpoints:");
    tracing::info!("  POST /api/admin/login - Admin login");
    tracing::info!("  GET  /api/admin/verify - Verify admin token");
    tracing::info!("  GET  /api/admin/nodes - Get all nodes (including pending)");
    tracing::info!("  PUT  /api/admin/nodes/:id - Update node");
    tracing::info!("  PUT  /api/admin/nodes/:id/approve - Approve node");
    tracing::info!("  PUT  /api/admin/nodes/:id/revoke - Revoke node approval");
    tracing::info!("  DELETE /api/admin/nodes/:id - Delete node (admin only)");

    // 启动服务器
    let listener = tokio::net::TcpListener::bind(addr).await?;

    // 设置优雅关闭
    let shutdown_signal = Arc::new(tokio::sync::Notify::new());
    let server_shutdown_signal = shutdown_signal.clone();

    // 启动服务器任务
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                server_shutdown_signal.notified().await;
            })
            .await
            .unwrap();
    });

    // 等待 Ctrl+C 信号
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("Received shutdown signal");
        }
        _ = server_handle => {
            tracing::info!("Server task completed");
        }
    }

    // 优雅关闭
    tracing::info!("Shutting down gracefully...");
    shutdown_signal.notify_waiters();

    tracing::info!("Shutdown complete");
    Ok(())
}
