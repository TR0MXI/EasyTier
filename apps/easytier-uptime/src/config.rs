use std::env;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use axum::http::{HeaderName, HeaderValue, Method};
use easytier::common::config::{ConsoleLoggerConfig, FileLoggerConfig, LoggingConfig};
use tower_http::cors::CorsLayer;
use url::{Position, Url};

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub health_check: HealthCheckConfig,
    pub logging: LoggingConfig,
    pub cors: Option<CorsLayer>,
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
    pub interval: Duration,
    pub timeout_seconds: u64,
    pub max_retries: u32,
}

#[derive(Debug, Clone)]
pub struct SecurityConfig {
    pub enable_compression: bool,
    pub secret_key: String,
    pub jwt_secret: String,
    pub admin_password: String,
}

fn env_or(key: &str, default: &str) -> Result<String> {
    match env::var(key) {
        Ok(value) => Ok(value),
        Err(env::VarError::NotPresent) => Ok(default.to_owned()),
        Err(error) => Err(error).with_context(|| format!("invalid {key}")),
    }
}

fn cors_list<T>(key: &str, default: &str, parse: impl Fn(&str) -> Result<T>) -> Result<Vec<T>> {
    env_or(key, default)?
        .split(',')
        .map(str::trim)
        .map(|item| {
            ensure!(
                !item.is_empty() && item != "*",
                "{key} requires explicit, nonempty entries"
            );
            parse(item).with_context(|| format!("invalid entry in {key}"))
        })
        .collect()
}

fn parse_origin(value: &str) -> Result<HeaderValue> {
    let (scheme, authority) = value
        .split_once("://")
        .context("expected scheme://host[:port]")?;
    ensure!(
        !authority.contains(['/', '?', '#', '@', '*', '\\'])
            && !value.bytes().any(|b| b.is_ascii_control() || b == b' '),
        "expected scheme://host[:port]"
    );
    let url = Url::parse(value)?;
    ensure!(
        url.scheme().eq_ignore_ascii_case(scheme) && url.has_host(),
        "invalid origin"
    );
    Ok(url[..Position::BeforePath].parse()?)
}

fn cors_from_env() -> Result<Option<CorsLayer>> {
    if !env_or("ENABLE_CORS", "true")?
        .parse::<bool>()
        .context("invalid ENABLE_CORS")?
    {
        return Ok(None);
    }
    let origins = cors_list(
        "CORS_ALLOWED_ORIGINS",
        "http://localhost:3000,http://localhost:8080",
        parse_origin,
    )?;
    let methods = cors_list("CORS_ALLOWED_METHODS", "GET,POST,PUT,DELETE,OPTIONS", |s| {
        Ok(s.parse::<Method>()?)
    })?;
    let headers = cors_list("CORS_ALLOWED_HEADERS", "content-type,authorization", |s| {
        Ok(s.parse::<HeaderName>()?)
    })?;
    Ok(Some(
        CorsLayer::new()
            .allow_origin(origins)
            .allow_methods(methods)
            .allow_headers(headers)
            .allow_credentials(true),
    ))
}

impl AppConfig {
    pub fn from_env() -> Result<Self> {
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

        let seconds = env_or("HEALTH_CHECK_INTERVAL", "30")?
            .parse::<NonZeroU64>()
            .context("HEALTH_CHECK_INTERVAL must be a positive integer in seconds")?;
        let interval = Duration::from_secs(seconds.get());
        ensure!(
            Instant::now().checked_add(interval).is_some(),
            "HEALTH_CHECK_INTERVAL exceeds the timer range"
        );
        let health_check_config = HealthCheckConfig {
            interval,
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

        let security_config = SecurityConfig {
            enable_compression: env::var("ENABLE_COMPRESSION")
                .map(|s| s.parse().unwrap_or(true))
                .unwrap_or(true),
            secret_key: env::var("SECRET_KEY").unwrap_or_else(|_| "default-secret-key".to_string()),
            jwt_secret: env::var("JWT_SECRET").unwrap_or_else(|_| "default-jwt-secret".to_string()),
            admin_password: env::var("ADMIN_PASSWORD").unwrap_or_else(|_| "admin123".to_string()),
        };

        Ok(Self {
            server: server_config,
            database: database_config,
            health_check: health_check_config,
            logging: logging_config,
            cors: cors_from_env()?,
            security: security_config,
        })
    }

    pub fn is_development(&self) -> bool {
        env::var("NODE_ENV").unwrap_or_else(|_| "development".to_string()) == "development"
    }

    pub fn is_production(&self) -> bool {
        env::var("NODE_ENV").unwrap_or_else(|_| "development".to_string()) == "production"
    }
}
