use std::env;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use easytier::common::config::{ConsoleLoggerConfig, FileLoggerConfig, LoggingConfig};

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub health_check: HealthCheckConfig,
    pub logging: LoggingConfig,
    pub cors: CorsConfig,
    pub security: SecurityConfig,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub addr: SocketAddr,
}

#[derive(Debug, Clone)]
pub struct DatabaseConfig {
    pub path: PathBuf,
    pub max_connections: u32,
}

#[derive(Debug, Clone)]
pub struct HealthCheckConfig {
    pub interval_seconds: u64,
    pub timeout_seconds: u64,
    pub max_retries: u32,
}

#[derive(Debug, Clone)]
pub struct CorsConfig {
    pub allowed_origins: Vec<String>,
    pub allowed_methods: Vec<String>,
    pub allowed_headers: Vec<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct SecurityConfig {
    pub enable_compression: bool,
    pub secret_key: String,
    pub jwt_secret: String,
    pub admin_password: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        let host = env::var("SERVER_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
        let port = env::var("SERVER_PORT")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(8080);
        let server_config = ServerConfig {
            addr: SocketAddr::new(host.parse::<IpAddr>().expect("invalid SERVER_HOST"), port),
            host,
            port,
        };

        let database_config = DatabaseConfig {
            path: PathBuf::from(
                env::var("DATABASE_PATH").unwrap_or_else(|_| "uptime.db".to_string()),
            ),
            max_connections: env::var("DATABASE_MAX_CONNECTIONS")
                .map(|s| s.parse().unwrap_or(10))
                .unwrap_or(10),
        };

        let health_check_config = HealthCheckConfig {
            interval_seconds: env::var("HEALTH_CHECK_INTERVAL")
                .map(|s| s.parse().unwrap_or(30))
                .unwrap_or(30),
            timeout_seconds: env::var("HEALTH_CHECK_TIMEOUT")
                .map(|s| s.parse().unwrap_or(10))
                .unwrap_or(10),
            max_retries: env::var("HEALTH_CHECK_RETRIES")
                .map(|s| s.parse().unwrap_or(3))
                .unwrap_or(3),
        };

        let log_level = env::var("LOG_LEVEL").unwrap_or_else(|_| "info".to_string());
        let logging_config = LoggingConfig {
            file_logger: Some(FileLoggerConfig {
                level: Some(log_level.clone()),
                file: Some("easytier-uptime.log".to_string()),
                ..Default::default()
            }),
            console_logger: Some(ConsoleLoggerConfig {
                level: Some(log_level),
            }),
        };

        let cors_config = CorsConfig {
            allowed_origins: env::var("CORS_ALLOWED_ORIGINS")
                .unwrap_or_else(|_| "http://localhost:3000,http://localhost:8080".to_string())
                .split(',')
                .map(|s| s.trim().to_string())
                .collect(),
            allowed_methods: env::var("CORS_ALLOWED_METHODS")
                .unwrap_or_else(|_| "GET,POST,PUT,DELETE,OPTIONS".to_string())
                .split(',')
                .map(|s| s.trim().to_string())
                .collect(),
            allowed_headers: env::var("CORS_ALLOWED_HEADERS")
                .unwrap_or_else(|_| "content-type,authorization".to_string())
                .split(',')
                .map(|s| s.trim().to_string())
                .collect(),
            enabled: env::var("ENABLE_CORS")
                .map(|s| s.parse().unwrap_or(true))
                .unwrap_or(true),
        };

        let security_config = SecurityConfig {
            enable_compression: env::var("ENABLE_COMPRESSION")
                .map(|s| s.parse().unwrap_or(true))
                .unwrap_or(true),
            secret_key: env::var("SECRET_KEY").unwrap_or_else(|_| "default-secret-key".to_string()),
            jwt_secret: env::var("JWT_SECRET").unwrap_or_else(|_| "default-jwt-secret".to_string()),
            admin_password: env::var("ADMIN_PASSWORD").unwrap_or_else(|_| "admin123".to_string()),
        };

        Self {
            server: server_config,
            database: database_config,
            health_check: health_check_config,
            logging: logging_config,
            cors: cors_config,
            security: security_config,
        }
    }
}

impl AppConfig {
    pub fn is_development(&self) -> bool {
        env::var("NODE_ENV").unwrap_or_else(|_| "development".to_string()) == "development"
    }

    pub fn is_production(&self) -> bool {
        env::var("NODE_ENV").unwrap_or_else(|_| "development".to_string()) == "production"
    }
}
