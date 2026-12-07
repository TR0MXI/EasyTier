use std::ops::{Div, Mul};

use axum::Json;
use axum::extract::{Path, State};
use sea_orm::{
    ColumnTrait, Condition, EntityTrait, IntoActiveModel, ModelTrait, Order, PaginatorTrait,
    QueryFilter, QueryOrder, QuerySelect, Set, TryIntoModel,
};
use serde::Deserialize;
use validator::Validate;

use crate::api::{
    error::{ApiError, ApiResult},
    models::*,
};
use crate::config::SecurityConfig;
use crate::db::entity::{self, health_records, shared_nodes};
use crate::db::{Db, operations::*};
use crate::health_checker_manager::HealthCheckerManager;
use axum_extra::extract::Query;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub security: Arc<SecurityConfig>,
    pub health_checker_manager: Arc<HealthCheckerManager>,
}

pub async fn health_check() -> Json<ApiResponse<String>> {
    Json(ApiResponse::message("Service is healthy".to_string()))
}

pub async fn get_nodes(
    State(app_state): State<AppState>,
    Query(pagination): Query<PaginationParams>,
    Query(filters): Query<NodeFilterParams>,
) -> ApiResult<Json<ApiResponse<PaginatedResponse<NodeResponse>>>> {
    let (page, per_page, offset) = pagination.resolve(20)?;

    let mut query = entity::shared_nodes::Entity::find();

    // 普通用户只能看到已审核的节点
    query = query.filter(entity::shared_nodes::Column::IsApproved.eq(true));

    if let Some(is_active) = filters.is_active {
        query = query.filter(entity::shared_nodes::Column::IsActive.eq(is_active));
    }

    if let Some(protocol) = filters.protocol {
        query = query.filter(entity::shared_nodes::Column::Protocol.eq(protocol));
    }

    if let Some(search) = filters.search {
        query = query.filter(
            sea_orm::Condition::any()
                .add(entity::shared_nodes::Column::Name.contains(&search))
                .add(entity::shared_nodes::Column::Host.contains(&search))
                .add(entity::shared_nodes::Column::Description.contains(&search)),
        );
    }

    // 标签过滤（支持单标签与多标签 OR）
    if !filters.tags.is_empty() {
        let ids = NodeOperations::filter_node_ids_by_tags_any(&app_state.db, &filters.tags).await?;
        if ids.is_empty() {
            let response = PaginatedResponse::new(Vec::new(), 0, page, per_page);
            return Ok(Json(ApiResponse::success(response)));
        }
        query = query.filter(entity::shared_nodes::Column::Id.is_in(ids));
    }

    let total = query.clone().count(app_state.db.orm_db()).await?;
    if offset >= total {
        let response = PaginatedResponse::new(Vec::new(), total, page, per_page);
        return Ok(Json(ApiResponse::success(response)));
    }
    let nodes = query
        .order_by_asc(entity::shared_nodes::Column::Id)
        .limit(u64::from(per_page.get()))
        .offset(offset)
        .all(app_state.db.orm_db())
        .await?;

    let mut node_responses: Vec<NodeResponse> = nodes.into_iter().map(NodeResponse::from).collect();

    // 补充标签
    let ids: Vec<i32> = node_responses.iter().map(|n| n.id).collect();
    let tags_map = NodeOperations::get_nodes_tags_map(&app_state.db, &ids).await?;
    for n in &mut node_responses {
        n.tags = tags_map.get(&n.id).cloned().unwrap_or_default();
    }

    // 为每个节点添加健康状态信息
    for node_response in &mut node_responses {
        node_response.health = app_state
            .health_checker_manager
            .node_health_snapshot(node_response.id);
    }

    // remove sensitive information
    node_responses.iter_mut().for_each(|node| {
        node.network_name = None;
        node.network_secret = None;

        // make cur connection and max conn round to percentage
        if node.max_connections != 0 {
            node.current_connections = node.current_connections.mul(100).div(node.max_connections);
            node.max_connections = 100;
        } else {
            node.current_connections = 0;
            node.max_connections = 0;
        }

        node.wechat = None;
        node.qq_number = None;
        node.mail = None;
    });

    let response = PaginatedResponse::new(node_responses, total, page, per_page);
    Ok(Json(ApiResponse::success(response)))
}

pub async fn create_node(
    State(app_state): State<AppState>,
    Json(request): Json<CreateNodeRequest>,
) -> ApiResult<Json<ApiResponse<NodeResponse>>> {
    request.validate()?;

    let node = NodeOperations::create_node(&app_state.db, request).await?;

    Ok(Json(ApiResponse::success(NodeResponse::from(node))))
}

pub async fn test_connection(
    State(app_state): State<AppState>,
    Json(request): Json<CreateNodeRequest>,
) -> ApiResult<Json<ApiResponse<NodeResponse>>> {
    let mut node = NodeOperations::create_node_model(request);
    node.id = Set(0);
    let node = node.try_into_model()?;
    app_state
        .health_checker_manager
        .test_connection(&node, std::time::Duration::from_secs(5))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok(Json(ApiResponse::success(NodeResponse::from(node))))
}

pub async fn get_node(
    State(app_state): State<AppState>,
    Path(id): Path<i32>,
) -> ApiResult<Json<ApiResponse<NodeResponse>>> {
    let node = NodeOperations::get_node_by_id(&app_state.db, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Node with id {} not found", id)))?;

    let mut resp = NodeResponse::from(node);
    resp.tags = NodeOperations::get_node_tags(&app_state.db, resp.id).await?;

    Ok(Json(ApiResponse::success(resp)))
}

pub async fn get_node_health(
    State(app_state): State<AppState>,
    Path(node_id): Path<i32>,
    Query(pagination): Query<PaginationParams>,
    Query(filters): Query<HealthFilterParams>,
) -> ApiResult<Json<ApiResponse<PaginatedResponse<HealthRecordResponse>>>> {
    let (page, per_page, offset) = pagination.resolve(20)?;

    let mut query = entity::health_records::Entity::find()
        .filter(entity::health_records::Column::NodeId.eq(node_id));

    if let Some(status) = filters.status {
        query = query.filter(entity::health_records::Column::Status.eq(status));
    }

    if let Some(since) = filters.since {
        query = query.filter(entity::health_records::Column::CheckedAt.gte(since.fixed_offset()));
    }

    let total = query.clone().count(app_state.db.orm_db()).await?;
    if offset >= total {
        let response = PaginatedResponse::new(Vec::new(), total, page, per_page);
        return Ok(Json(ApiResponse::success(response)));
    }
    let records = query
        .order_by_desc(entity::health_records::Column::CheckedAt)
        .limit(u64::from(per_page.get()))
        .offset(offset)
        .all(app_state.db.orm_db())
        .await?;

    let record_responses: Vec<HealthRecordResponse> = records
        .into_iter()
        .map(HealthRecordResponse::from)
        .collect();

    let response = PaginatedResponse::new(record_responses, total, page, per_page);
    Ok(Json(ApiResponse::success(response)))
}

pub async fn get_node_health_stats(
    State(app_state): State<AppState>,
    Path(node_id): Path<i32>,
    Query(params): Query<HealthStatsParams>,
) -> ApiResult<Json<ApiResponse<HealthStatsResponse>>> {
    let stats = match params.hours {
        None | Some(24) => {
            if let Some(stats) = app_state
                .health_checker_manager
                .node_health_stats_24h(node_id)
            {
                stats
            } else {
                let now = Utc::now();
                let window_start = crate::health_checker::aligned_24h_window_start(now);
                HealthOperations::get_health_stats_in_range(
                    &app_state.db,
                    node_id,
                    window_start,
                    now,
                )
                .await?
            }
        }
        Some(hours) => HealthOperations::get_health_stats(&app_state.db, node_id, hours).await?,
    };

    Ok(Json(ApiResponse::success(HealthStatsResponse::from(stats))))
}

#[derive(Debug, Deserialize)]
pub struct HealthStatsParams {
    pub hours: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct InstanceFilterParams {
    pub node_id: Option<i32>,
    pub status: Option<String>,
}

// 管理员相关处理器
use axum::http::{HeaderMap, StatusCode};
use chrono::{Duration, Utc};
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::Serialize;

#[derive(Debug, Serialize, Deserialize)]
struct AdminClaims {
    sub: String,
    exp: usize,
    iat: usize,
}

pub async fn get_node_connect_url(
    State(app_state): State<AppState>,
    Path(id): Path<i32>,
) -> ApiResult<String> {
    let node = NodeOperations::get_node_by_id(&app_state.db, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Node with id {} not found", id)))?;
    let connect_url = format!("{}://{}:{}", node.protocol, node.host, node.port);
    Ok(connect_url)
}

pub async fn admin_login(
    State(app_state): State<AppState>,
    Json(request): Json<AdminLoginRequest>,
) -> ApiResult<Json<ApiResponse<AdminLoginResponse>>> {
    request
        .validate()
        .map_err(|e| ApiError::Validation(e.to_string()))?;

    if request.password != app_state.security.admin_password {
        return Err(ApiError::Unauthorized("Invalid password".to_string()));
    }

    let now = Utc::now();
    let expires_at = now + Duration::hours(24);

    let claims = AdminClaims {
        sub: "admin".to_string(),
        exp: expires_at.timestamp() as usize,
        iat: now.timestamp() as usize,
    };

    let key = EncodingKey::from_secret(app_state.security.jwt_secret.as_bytes())
        .map_err(|e| ApiError::Internal(format!("Invalid JWT signing key: {e}")))?;
    let token = encode(&Header::default(), &claims, &key)
        .map_err(|e| ApiError::Internal(format!("Token generation failed: {}", e)))?;

    Ok(Json(ApiResponse::success(AdminLoginResponse {
        token,
        expires_at,
    })))
}

pub async fn admin_get_nodes(
    State(app_state): State<AppState>,
    Query(pagination): Query<PaginationParams>,
    Query(filters): Query<AdminNodeFilterParams>,
    headers: HeaderMap,
) -> ApiResult<Json<ApiResponse<PaginatedResponse<NodeResponse>>>> {
    verify_admin_token(&headers, &app_state.security.jwt_secret)?;

    let (page, per_page, offset) = pagination.resolve(200)?;

    let mut query = entity::shared_nodes::Entity::find();

    if let Some(is_active) = filters.is_active {
        query = query.filter(entity::shared_nodes::Column::IsActive.eq(is_active));
    }

    if let Some(is_approved) = filters.is_approved {
        query = query.filter(entity::shared_nodes::Column::IsApproved.eq(is_approved));
    }

    if let Some(protocol) = filters.protocol {
        query = query.filter(entity::shared_nodes::Column::Protocol.eq(protocol));
    }

    if let Some(search) = filters.search {
        query = query.filter(
            sea_orm::Condition::any()
                .add(entity::shared_nodes::Column::Name.contains(&search))
                .add(entity::shared_nodes::Column::Host.contains(&search))
                .add(entity::shared_nodes::Column::Description.contains(&search)),
        );
    }

    // 标签过滤（支持单标签与多标签 OR）
    let mut filtered_ids: Option<Vec<i32>> = None;
    if let Some(tag) = filters.tag {
        let ids = NodeOperations::filter_node_ids_by_tag(&app_state.db, &tag).await?;
        filtered_ids = Some(ids);
    }
    if let Some(tags) = filters.tags
        && !tags.is_empty()
    {
        let ids_any = NodeOperations::filter_node_ids_by_tags_any(&app_state.db, &tags).await?;
        filtered_ids = match filtered_ids {
            Some(mut existing) => {
                existing.extend(ids_any);
                existing.sort();
                existing.dedup();
                Some(existing)
            }
            None => Some(ids_any),
        };
    }
    if let Some(ids) = filtered_ids {
        if ids.is_empty() {
            let response = PaginatedResponse::new(Vec::new(), 0, page, per_page);
            return Ok(Json(ApiResponse::success(response)));
        }
        query = query.filter(entity::shared_nodes::Column::Id.is_in(ids));
    }

    let total = query.clone().count(app_state.db.orm_db()).await?;
    if offset >= total {
        let response = PaginatedResponse::new(Vec::new(), total, page, per_page);
        return Ok(Json(ApiResponse::success(response)));
    }

    let nodes = query
        .order_by(entity::shared_nodes::Column::CreatedAt, Order::Desc)
        .offset(offset)
        .limit(u64::from(per_page.get()))
        .all(app_state.db.orm_db())
        .await?;

    let mut node_responses: Vec<NodeResponse> = nodes.into_iter().map(NodeResponse::from).collect();

    // 补充标签
    let ids: Vec<i32> = node_responses.iter().map(|n| n.id).collect();
    let tags_map = NodeOperations::get_nodes_tags_map(&app_state.db, &ids).await?;
    for n in &mut node_responses {
        n.tags = tags_map.get(&n.id).cloned().unwrap_or_default();
    }

    let response = PaginatedResponse::new(node_responses, total, page, per_page);
    Ok(Json(ApiResponse::success(response)))
}

pub async fn admin_approve_node(
    State(app_state): State<AppState>,
    Path(id): Path<i32>,
    headers: HeaderMap,
) -> ApiResult<Json<ApiResponse<NodeResponse>>> {
    verify_admin_token(&headers, &app_state.security.jwt_secret)?;

    let node = entity::shared_nodes::Entity::find_by_id(id)
        .one(app_state.db.orm_db())
        .await?
        .ok_or_else(|| ApiError::NotFound("Node not found".to_string()))?;

    let mut active_model = node.into_active_model();
    active_model.is_approved = sea_orm::Set(true);

    let updated_node = entity::shared_nodes::Entity::update(active_model)
        .exec(app_state.db.orm_db())
        .await?;

    let mut resp = NodeResponse::from(updated_node);
    resp.tags = NodeOperations::get_node_tags(&app_state.db, resp.id).await?;

    Ok(Json(ApiResponse::success(resp)))
}

pub async fn admin_update_node(
    State(app_state): State<AppState>,
    Path(id): Path<i32>,
    headers: HeaderMap,
    Json(request): Json<UpdateNodeRequest>,
) -> ApiResult<Json<ApiResponse<NodeResponse>>> {
    verify_admin_token(&headers, &app_state.security.jwt_secret)?;
    request.validate()?;

    let mut node = NodeOperations::get_node_by_id(&app_state.db, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Node with id {} not found", id)))?;

    let mut node = node.into_active_model();

    if let Some(name) = request.name {
        node.name = Set(name);
    }
    if let Some(host) = request.host {
        node.host = Set(host);
    }
    if let Some(port) = request.port {
        node.port = Set(port);
    }
    if let Some(protocol) = request.protocol {
        node.protocol = Set(protocol);
    }
    if let Some(description) = request.description {
        node.description = Set(description);
    }
    if let Some(max_connections) = request.max_connections {
        node.max_connections = Set(max_connections);
    }
    if let Some(is_active) = request.is_active {
        node.is_active = Set(is_active);
    }
    if let Some(allow_relay) = request.allow_relay {
        node.allow_relay = Set(allow_relay);
    }
    if let Some(network_name) = request.network_name {
        node.network_name = Set(network_name);
    }
    if let Some(network_secret) = request.network_secret {
        node.network_secret = Set(network_secret);
    }
    if let Some(wechat) = request.wechat {
        node.wechat = Set(wechat);
    }
    if let Some(mail) = request.mail {
        node.mail = Set(mail);
    }
    if let Some(qq_number) = request.qq_number {
        node.qq_number = Set(qq_number);
    }

    node.updated_at = Set(chrono::Utc::now().fixed_offset());

    tracing::info!("updated node: {:?}", node);

    let updated_node = entity::shared_nodes::Entity::update(node)
        .exec(app_state.db.orm_db())
        .await?;

    // 更新标签
    if let Some(tags) = request.tags {
        NodeOperations::set_node_tags(&app_state.db, updated_node.id, tags).await?;
    }

    let mut resp = NodeResponse::from(updated_node);
    resp.tags = NodeOperations::get_node_tags(&app_state.db, resp.id).await?;

    Ok(Json(ApiResponse::success(resp)))
}

pub async fn admin_revoke_approval(
    State(app_state): State<AppState>,
    Path(id): Path<i32>,
    headers: HeaderMap,
) -> ApiResult<Json<ApiResponse<NodeResponse>>> {
    verify_admin_token(&headers, &app_state.security.jwt_secret)?;

    let node = entity::shared_nodes::Entity::find_by_id(id)
        .one(app_state.db.orm_db())
        .await?
        .ok_or_else(|| ApiError::NotFound("Node not found".to_string()))?;

    let mut active_model = node.into_active_model();
    active_model.is_approved = sea_orm::Set(false);

    let updated_node = entity::shared_nodes::Entity::update(active_model)
        .exec(app_state.db.orm_db())
        .await?;

    let mut resp = NodeResponse::from(updated_node);
    resp.tags = NodeOperations::get_node_tags(&app_state.db, resp.id).await?;

    Ok(Json(ApiResponse::success(resp)))
}

pub async fn admin_delete_node(
    State(app_state): State<AppState>,
    Path(id): Path<i32>,
    headers: HeaderMap,
) -> ApiResult<Json<ApiResponse<String>>> {
    verify_admin_token(&headers, &app_state.security.jwt_secret)?;

    let node = entity::shared_nodes::Entity::find_by_id(id)
        .one(app_state.db.orm_db())
        .await?
        .ok_or_else(|| ApiError::NotFound("Node not found".to_string()))?;

    node.delete(app_state.db.orm_db()).await?;

    Ok(Json(ApiResponse::message(
        "Node deleted successfully".to_string(),
    )))
}

pub async fn admin_verify_token(
    State(app_state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<ApiResponse<String>>> {
    verify_admin_token(&headers, &app_state.security.jwt_secret)?;
    Ok(Json(ApiResponse::message("Token is valid".to_string())))
}

fn verify_admin_token(headers: &HeaderMap, jwt_secret: &str) -> ApiResult<()> {
    let auth_header = headers
        .get("authorization")
        .ok_or_else(|| ApiError::Unauthorized("Missing authorization header".to_string()))?;

    let auth_str = auth_header
        .to_str()
        .map_err(|_| ApiError::Unauthorized("Invalid authorization header".to_string()))?;

    let token = auth_str
        .strip_prefix("Bearer ")
        .ok_or_else(|| ApiError::Unauthorized("Invalid authorization format".to_string()))?;

    let key = DecodingKey::from_secret(jwt_secret.as_bytes())
        .map_err(|e| ApiError::Internal(format!("Invalid JWT verification key: {e}")))?;
    decode::<AdminClaims>(token, &key, &Validation::default())
        .map_err(|_| ApiError::Unauthorized("Invalid token".to_string()))?;

    Ok(())
}

pub async fn get_all_tags(
    State(app_state): State<AppState>,
) -> ApiResult<Json<ApiResponse<Vec<String>>>> {
    let tags = NodeOperations::get_all_tags(&app_state.db).await?;
    Ok(Json(ApiResponse::success(tags)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{db::HealthStatus, health_checker::HealthChecker};

    #[tokio::test]
    async fn health_stats_endpoint_uses_24h_snapshot_and_keeps_arbitrary_history() {
        let db = Db::memory_db().await;
        let node = NodeOperations::create_node(
            &db,
            CreateNodeRequest {
                name: "API Node".to_string(),
                host: "api.example.com".to_string(),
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

        let now = Utc::now();
        HealthOperations::create_health_record(
            &db,
            node.id,
            HealthStatus::Healthy,
            Some(40),
            None,
            now - Duration::hours(25),
        )
        .await
        .unwrap();
        HealthOperations::create_health_record(
            &db,
            node.id,
            HealthStatus::Unhealthy,
            None,
            Some("offline".to_string()),
            now - Duration::minutes(5),
        )
        .await
        .unwrap();

        let checker = HealthChecker::new(db.clone(), std::time::Duration::from_secs(30));
        let state = AppState {
            db: db.clone(),
            security: Arc::new(SecurityConfig {
                enable_compression: false,
                secret_key: "s".to_string(),
                jwt_secret: "j".to_string(),
                admin_password: "p".to_string(),
            }),
            health_checker_manager: Arc::new(HealthCheckerManager::new(checker, db.clone())),
        };

        // Fallback path before the node is loaded into memory still applies the 24h aligned window.
        let Json(fallback_24h) = get_node_health_stats(
            State(state.clone()),
            Path(node.id),
            Query(HealthStatsParams { hours: None }),
        )
        .await
        .unwrap();
        let fallback_stats = fallback_24h.data.unwrap();
        assert_eq!(fallback_stats.total_checks, 1);
        assert_eq!(fallback_stats.healthy_count, 0);
        assert_eq!(fallback_stats.health_percentage, 0.0);

        // Once loaded into memory, 24h stats reuse the list snapshot buckets.
        let recent_records = HealthOperations::get_node_health_records(
            &db,
            node.id,
            Some(now - Duration::hours(24)),
            None,
        )
        .await
        .unwrap();
        let seeded_checker = HealthChecker::new(db.clone(), std::time::Duration::from_secs(30));
        seeded_checker.seed_memory_record_for_test(node.id, &recent_records);
        let seeded_state = AppState {
            db,
            security: state.security,
            health_checker_manager: Arc::new(HealthCheckerManager::new(
                seeded_checker,
                state.db,
            )),
        };

        let Json(resp_24h) = get_node_health_stats(
            State(seeded_state.clone()),
            Path(node.id),
            Query(HealthStatsParams { hours: Some(24) }),
        )
        .await
        .unwrap();
        let stats_24h = resp_24h.data.unwrap();
        let snapshot = seeded_state
            .health_checker_manager
            .node_health_snapshot(node.id);
        assert_eq!(stats_24h.total_checks, 1);
        assert_eq!(stats_24h.healthy_count, 0);
        assert_eq!(Some(stats_24h.health_percentage), snapshot.health_percentage_24h);

        let Json(resp_48h) = get_node_health_stats(
            State(seeded_state),
            Path(node.id),
            Query(HealthStatsParams { hours: Some(48) }),
        )
        .await
        .unwrap();
        let stats_48h = resp_48h.data.unwrap();
        assert_eq!(stats_48h.total_checks, 2);
        assert_eq!(stats_48h.healthy_count, 1);
        assert_eq!(stats_48h.health_percentage, 50.0);
    }
}
