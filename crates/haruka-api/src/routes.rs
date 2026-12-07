use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::Router;
use bytes::Bytes;
use haruka_cache::{CacheInspectQuery, CacheStats, CacheStatusFilter, ScopedCache, ScopedCacheKey};
use haruka_pipeline::{
    HarukaConfig, PresetProfile, ValidationReport, compile_preset, compile_preset_for_config,
    compile_preset_to_config, validate_pipeline,
};
use haruka_proto::{
    DnsPacket, EcsSubnet, InboundProtocol, QueryContext, inject_ecs, min_ttl, rcode_mnemonic,
    summarize_answers,
};
use haruka_rules::{QuickRuleAction, RuleSetMeta, apply_quick_rule_action, write_file_atomic};
use haruka_pipeline::RuleSource;
use hickory_proto::rr::RecordType;
use serde::{Deserialize, Serialize};

use crate::auth::{
    ApiTokenView, RequiredAccess, build_session_cookie, clear_session_cookie, now_unix_secs,
    redact_config,
};
use crate::embed::serve_spa;
use crate::error::{ApiError, ApiResult};
use crate::observer::{LogFilterQuery, MetricsOverview};
use crate::state::ApiState;
use crate::ws::handle_ws_live;

/// Build the full Axum Router covering REST `/api/v1/*`, WebSocket `/api/v1/ws/live`,
/// and embedded SPA fallback.
pub fn build_api_router(state: Arc<ApiState>) -> Router {
    Router::new()
        // Public whitelist endpoints
        .route("/api/v1/health", get(health))
        .route("/api/v1/auth/status", get(auth_status))
        .route("/api/v1/auth/setup", post(auth_setup))
        .route("/api/v1/auth/login", post(auth_login))
        .route("/api/v1/auth/logout", post(auth_logout))
        // Authenticated auth & token management
        .route("/api/v1/auth/password", post(auth_password))
        .route("/api/v1/tokens", get(list_tokens).post(create_token))
        .route("/api/v1/tokens/{id}", delete(delete_token))
        // Configuration & Preset compiler
        .route("/api/v1/config", get(get_config))
        .route("/api/v1/config/validate", post(validate_config_handler))
        .route("/api/v1/config/apply", post(apply_config_handler))
        .route("/api/v1/config/preset/preview", post(preset_preview))
        // Rules & GeoData
        .route("/api/v1/rules", get(list_rules))
        .route(
            "/api/v1/rules/{id}/content",
            get(get_rule_content).put(put_rule_content),
        )
        .route("/api/v1/rules/quick-action", post(rules_quick_action))
        .route("/api/v1/geodata/update", post(geodata_update))
        .route("/api/v1/geodata/tasks/{id}", get(geodata_task_status))
        // Cache inspector & controls
        .route("/api/v1/cache", get(cache_inspect))
        .route("/api/v1/cache/refresh", post(cache_refresh))
        .route("/api/v1/cache/entry", delete(cache_delete_entry))
        .route("/api/v1/cache/flush", post(cache_flush))
        // Observability, logs, upstreams, interactive trace
        .route("/api/v1/stats/overview", get(stats_overview))
        .route("/api/v1/upstreams/health", get(upstreams_health))
        .route(
            "/api/v1/upstreams/{group_id}/{endpoint_idx}/probe",
            post(upstream_probe_exact),
        )
        .route("/api/v1/upstreams/{id}/probe", post(upstream_probe_short))
        .route("/api/v1/logs", get(list_logs))
        .route("/api/v1/logs/{id}/trace", get(get_log_trace))
        .route("/api/v1/trace/test", post(trace_test))
        // WebSocket live telemetry
        .route("/api/v1/ws/live", get(handle_ws_live))
        // Embedded SPA + non-API fallback
        .fallback(serve_spa)
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Health & Auth
// ---------------------------------------------------------------------------

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn auth_status(State(state): State<Arc<ApiState>>) -> impl IntoResponse {
    let (initialized, username) = state.auth.status().await;
    Json(serde_json::json!({
        "initialized": initialized,
        "username": username,
    }))
}

#[derive(Deserialize)]
struct SetupRequest {
    #[serde(default)]
    username: Option<String>,
    password: String,
}

async fn auth_setup(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<SetupRequest>,
) -> ApiResult<Response> {
    let (token, exp, username) = state.auth.setup(req.username, &req.password).await?;
    let ttl = state.auth.snapshot().await.jwt_ttl_secs.max(60);
    let cookie = build_session_cookie(&token, ttl);
    Ok((
        StatusCode::OK,
        [(header::SET_COOKIE, cookie)],
        Json(serde_json::json!({
            "initialized": true,
            "username": username,
            "token": token,
            "expires_at_unix": exp,
        })),
    )
        .into_response())
}

#[derive(Deserialize)]
struct LoginRequest {
    #[serde(default)]
    username: Option<String>,
    password: String,
}

async fn auth_login(
    State(state): State<Arc<ApiState>>,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Response> {
    let (token, exp, username) = state
        .auth
        .login(req.username.as_deref(), &req.password)
        .await?;
    let ttl = state.auth.snapshot().await.jwt_ttl_secs.max(60);
    let cookie = build_session_cookie(&token, ttl);
    Ok((
        StatusCode::OK,
        [(header::SET_COOKIE, cookie)],
        Json(serde_json::json!({
            "username": username,
            "token": token,
            "expires_at_unix": exp,
        })),
    )
        .into_response())
}

async fn auth_logout() -> Response {
    (
        StatusCode::OK,
        [(header::SET_COOKIE, clear_session_cookie())],
        Json(serde_json::json!({ "ok": true })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct ChangePasswordRequest {
    #[serde(alias = "current_password")]
    old_password: String,
    new_password: String,
}

async fn auth_password(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordRequest>,
) -> ApiResult<Response> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Admin)
        .await?;
    state
        .auth
        .change_password(&req.old_password, &req.new_password)
        .await?;
    Ok((
        StatusCode::OK,
        [(header::SET_COOKIE, clear_session_cookie())],
        Json(serde_json::json!({
            "ok": true,
            "sessions_invalidated": true,
        })),
    )
        .into_response())
}

async fn list_tokens(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Admin)
        .await?;
    let tokens: Vec<ApiTokenView> = state.auth.list_tokens().await;
    Ok(Json(serde_json::json!({ "tokens": tokens })))
}

#[derive(Deserialize)]
struct CreateTokenRequest {
    name: String,
    scopes: Vec<String>,
    #[serde(default)]
    expires_at_unix: Option<u64>,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

async fn create_token(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(req): Json<CreateTokenRequest>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Admin)
        .await?;
    let exp = req
        .expires_at_unix
        .or_else(|| req.ttl_secs.map(|s| now_unix_secs().saturating_add(s)));
    let (plaintext, view) = state.auth.create_token(req.name, req.scopes, exp).await?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "id": view.id,
            "name": view.name,
            "scopes": view.scopes,
            "expires_at_unix": view.expires_at_unix,
            "token": plaintext,
        })),
    ))
}

async fn delete_token(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Admin)
        .await?;
    state.auth.delete_token(&id).await?;
    Ok(Json(serde_json::json!({
        "deleted": true,
        "id": id,
    })))
}

// ---------------------------------------------------------------------------
// Configuration & Preset Preview
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ConfigFormatQuery {
    #[serde(default)]
    format: Option<String>,
}

async fn get_config(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(query): Query<ConfigFormatQuery>,
) -> ApiResult<Response> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Read)
        .await?;
    let safe_cfg = redact_config(&state.current_config());

    let fmt = query
        .format
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "json".to_string());

    match fmt.as_str() {
        "yaml" | "yml" => {
            let yaml = safe_cfg
                .to_yaml_string()
                .map_err(|e| ApiError::Internal(format!("YAML encode failed: {e}")))?;
            Ok((
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/yaml; charset=utf-8")],
                yaml,
            )
                .into_response())
        }
        "json" => Ok((StatusCode::OK, Json(safe_cfg)).into_response()),
        other => Err(ApiError::BadRequest(format!(
            "unsupported config format '{other}' (expected json or yaml)"
        ))),
    }
}

#[derive(Deserialize)]
struct WrappedConfigPayload {
    #[serde(default)]
    format: Option<String>,
    content: String,
}

fn parse_config_payload(
    headers: &HeaderMap,
    query_fmt: Option<&str>,
    body: &Bytes,
) -> ApiResult<HarukaConfig> {
    let text = std::str::from_utf8(body)
        .map_err(|e| ApiError::BadRequest(format!("config payload is not valid UTF-8: {e}")))?
        .trim();
    if text.is_empty() {
        return Err(ApiError::BadRequest("config payload cannot be empty".to_string()));
    }

    let ctype = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let fmt = query_fmt
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    if fmt == "yaml" || fmt == "yml" || ctype.contains("yaml") {
        return HarukaConfig::from_yaml_str(text)
            .map_err(|e| ApiError::BadRequest(format!("invalid YAML config: {e}")));
    }

    // Try JSON directly or wrapped `{ format, content }`, then fallback to YAML if JSON fails.
    if let Ok(cfg) = HarukaConfig::from_json_str(text) {
        return Ok(cfg);
    }
    if let Ok(wrapped) = serde_json::from_str::<WrappedConfigPayload>(text) {
        let inner_fmt = wrapped
            .format
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_else(|| "yaml".to_string());
        return match inner_fmt.as_str() {
            "json" => HarukaConfig::from_json_str(&wrapped.content)
                .map_err(|e| ApiError::BadRequest(format!("invalid JSON config: {e}"))),
            _ => HarukaConfig::from_yaml_str(&wrapped.content)
                .map_err(|e| ApiError::BadRequest(format!("invalid YAML config: {e}"))),
        };
    }

    HarukaConfig::from_yaml_str(text)
        .map_err(|e| ApiError::BadRequest(format!("invalid config JSON/YAML: {e}")))
}

async fn validate_config_handler(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(query): Query<ConfigFormatQuery>,
    body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Read)
        .await?;
    let mut cfg = parse_config_payload(&headers, query.format.as_deref(), &body)?;
    if cfg.mode == haruka_pipeline::ConfigMode::Preset {
        cfg.pipelines
            .insert("main".to_string(), compile_preset_for_config(&cfg));
    }
    let report = haruka_pipeline::validate_config(&cfg);
    Ok(Json(serde_json::json!({
        "valid": report.is_valid(),
        "strictly_valid": report.is_strictly_valid(),
        "report": report,
    })))
}

async fn apply_config_handler(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(query): Query<ConfigFormatQuery>,
    body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Write)
        .await?;
    let candidate = parse_config_payload(&headers, query.format.as_deref(), &body)?;
    let applied_cfg = state.apply_config(candidate).await?;
    Ok(Json(serde_json::json!({
        "applied": true,
        "config": applied_cfg,
    })))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PresetPreviewInput {
    Wrapped { profile: Box<PresetProfile> },
    Direct(Box<PresetProfile>),
}

async fn preset_preview(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(input): Json<PresetPreviewInput>,
) -> ApiResult<Json<serde_json::Value>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Read)
        .await?;
    let profile = match input {
        PresetPreviewInput::Wrapped { profile } => *profile,
        PresetPreviewInput::Direct(p) => *p,
    };
    let pipeline = compile_preset(&profile);
    let report: ValidationReport = validate_pipeline("main", &pipeline);
    let config = redact_config(&compile_preset_to_config(&profile));
    Ok(Json(serde_json::json!({
        "valid": report.is_valid(),
        "report": report,
        "pipeline": pipeline,
        "config": config,
    })))
}

// ---------------------------------------------------------------------------
// Rules & GeoData
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct RuleSetOverview {
    #[serde(flatten)]
    meta: RuleSetMeta,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<RuleSource>,
    editable: bool,
}

async fn list_rules(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Read)
        .await?;
    let cfg = state.current_config();
    let registry = state.rules_registry().await;
    let metas = registry.list_meta();
    let rules: Vec<RuleSetOverview> = metas
        .into_iter()
        .map(|meta| {
            let source = cfg.rule_sets.get(&meta.id).map(|rs| rs.source.clone());
            let editable = matches!(
                source,
                Some(RuleSource::File { .. }) | Some(RuleSource::Inline { .. })
            );
            RuleSetOverview {
                meta,
                source,
                editable,
            }
        })
        .collect();
    Ok(Json(serde_json::json!({ "rules": rules })))
}

async fn get_rule_content(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Read)
        .await?;
    let cfg = state.current_config();
    let rs = cfg
        .rule_sets
        .get(&id)
        .ok_or_else(|| ApiError::NotFound(format!("rule set '{id}' not found")))?;

    let (editable, content) = match &rs.source {
        RuleSource::Inline { entries } => (true, entries.join("\n")),
        _ => {
            let path = state.resolve_rule_file_path(&id, rs)?;
            let path_display = path.display().to_string();
            let text = tokio::task::spawn_blocking(move || {
                if path.exists() {
                    std::fs::read_to_string(&path)
                } else {
                    Ok(String::new())
                }
            })
            .await
            .map_err(|e| ApiError::Internal(format!("read join failed: {e}")))?
            .map_err(|e| ApiError::Internal(format!("failed reading {path_display}: {e}")))?;
            (true, text)
        }
    };

    Ok(Json(serde_json::json!({
        "id": id,
        "kind": rs.kind,
        "editable": editable,
        "content": content,
    })))
}

#[derive(Deserialize)]
struct PutRuleContentRequest {
    content: String,
}

async fn put_rule_content(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<PutRuleContentRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Write)
        .await?;
    let cfg = state.current_config();
    let rs = cfg
        .rule_sets
        .get(&id)
        .ok_or_else(|| ApiError::NotFound(format!("rule set '{id}' not found")))?
        .clone();

    if let RuleSource::Inline { .. } = rs.source {
        let entries: Vec<String> = req.content.lines().map(ToString::to_string).collect();
        state
            .update_inline_rule_entries(&id, rs.kind, entries)
            .await?;
        state.cache_manager().await.flush_all().await;
        return Ok(Json(serde_json::json!({
            "id": id,
            "reloaded": true,
            "cache_flushed": true,
        })));
    }

    let path = state.resolve_rule_file_path(&id, &rs)?;
    ApiState::validate_rule_text(rs.kind, &req.content)?;

    let file_mutex = state.path_mutex(&path);
    {
        let _guard = file_mutex.lock().await;
        let target = path.clone();
        let text = req.content.clone();
        tokio::task::spawn_blocking(move || write_file_atomic(&target, &text))
            .await
            .map_err(|e| ApiError::Internal(format!("write join failed: {e}")))?
            .map_err(|e| ApiError::Internal(format!("failed writing rule file: {e}")))?;
    }

    let registry = state.rules_registry().await;
    let report = registry.reload().await;
    state.cache_manager().await.flush_all().await;
    Ok(Json(serde_json::json!({
        "id": id,
        "reloaded": true,
        "cache_flushed": true,
        "version": report.version,
        "loaded": report.loaded,
        "failed": report.failed,
    })))
}

#[derive(Deserialize)]
struct QuickActionRequest {
    #[serde(default)]
    rule_set_id: Option<String>,
    action: QuickRuleAction,
    domain: String,
}

async fn apply_rule_mutation(
    state: &ApiState,
    rule_set_id: &str,
    rs: &haruka_pipeline::RuleSetConfig,
    action: QuickRuleAction,
    domain: &str,
) -> ApiResult<bool> {
    if let RuleSource::Inline { mut entries } = rs.source.clone() {
        let norm = haruka_rules::normalize_rule_domain(domain);
        if norm.is_empty() {
            return Err(ApiError::BadRequest("domain cannot be empty".to_string()));
        }
        let allow_rule = format!("@@||{norm}^");
        let block_rule = format!("||{norm}^");
        let before = entries.clone();
        entries.retain(|line| {
            let t = line.trim();
            !t.eq_ignore_ascii_case(&allow_rule)
                && !t.eq_ignore_ascii_case(&block_rule)
                && !t.eq_ignore_ascii_case(&norm)
        });
        match action {
            QuickRuleAction::Allow => entries.push(allow_rule),
            QuickRuleAction::Block => entries.push(block_rule),
            QuickRuleAction::Gray => entries.push(norm),
            QuickRuleAction::Remove => {}
        }
        let changed = entries != before;
        if changed {
            state
                .update_inline_rule_entries(rule_set_id, rs.kind, entries)
                .await?;
        }
        return Ok(changed);
    }

    let path = state.resolve_rule_file_path(rule_set_id, rs)?;
    let file_mutex = state.path_mutex(&path);
    let domain_owned = domain.to_string();
    let changed = {
        let _guard = file_mutex.lock().await;
        let target = path.clone();
        tokio::task::spawn_blocking(move || apply_quick_rule_action(&target, action, &domain_owned))
            .await
            .map_err(|e| ApiError::Internal(format!("quick-action join error: {e}")))?
            .map_err(|e| ApiError::BadRequest(format!("quick-action failed: {e}")))?
    };
    Ok(changed)
}

async fn rules_quick_action(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(req): Json<QuickActionRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Write)
        .await?;
    let cfg = state.current_config();

    let target_id = if let Some(id) = req.rule_set_id {
        id
    } else if cfg.rule_sets.contains_key(&cfg.preset_profile.adblock_rule_set) {
        cfg.preset_profile.adblock_rule_set.clone()
    } else {
        cfg.rule_sets
            .iter()
            .find(|(_, rs)| rs.kind == haruka_pipeline::RuleSetKind::Adblock)
            .map(|(k, _)| k.clone())
            .ok_or_else(|| {
                ApiError::NotFound("no target rule_set_id specified or adblock rule set found".into())
            })?
    };

    let rs = cfg
        .rule_sets
        .get(&target_id)
        .ok_or_else(|| ApiError::NotFound(format!("rule set '{target_id}' not found")))?
        .clone();

    let primary_changed = apply_rule_mutation(&state, &target_id, &rs, req.action, &req.domain).await?;
    let mut needs_file_reload = primary_changed && !matches!(rs.source, RuleSource::Inline { .. });

    // Maintain mutual exclusivity between custom_direct and custom_proxy when assigning Direct / Proxy.
    let opposite_id = if req.action == QuickRuleAction::Gray {
        if target_id == cfg.preset_profile.custom_direct_rule_set {
            Some(cfg.preset_profile.custom_proxy_rule_set.as_str())
        } else if target_id == cfg.preset_profile.custom_proxy_rule_set {
            Some(cfg.preset_profile.custom_direct_rule_set.as_str())
        } else {
            None
        }
    } else {
        None
    };

    let mut opposite_removed = false;
    if let Some(opp_id) = opposite_id
        && !opp_id.trim().is_empty()
        && let Some(opp_rs) = cfg.rule_sets.get(opp_id)
    {
        opposite_removed = apply_rule_mutation(
            &state,
            opp_id,
            opp_rs,
            QuickRuleAction::Remove,
            &req.domain,
        )
        .await?;
        if opposite_removed && !matches!(opp_rs.source, RuleSource::Inline { .. }) {
            needs_file_reload = true;
        }
    }

    let version = if needs_file_reload {
        state.rules_registry().await.reload().await.version
    } else {
        state.rules_registry().await.snapshot().version
    };

    // Always evict any stale cached responses (e.g. NXDOMAIN) for this domain.
    let evicted_cache_entries = state.cache_manager().await.evict_domain(&req.domain).await;

    Ok(Json(serde_json::json!({
        "rule_set_id": target_id,
        "action": req.action,
        "domain": req.domain,
        "changed": primary_changed || opposite_removed,
        "opposite_removed": opposite_removed,
        "evicted_cache_entries": evicted_cache_entries,
        "version": version,
    })))
}

#[derive(Deserialize)]
struct GeoDataUpdateRequest {
    url: String,
    #[serde(default, alias = "file")]
    target_path: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    github_proxy: Option<String>,
}

async fn geodata_update(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(req): Json<GeoDataUpdateRequest>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Write)
        .await?;
    let target = req.target_path.unwrap_or_else(|| "geosite.dat".to_string());
    let rules = state.rules_registry().await;
    let task = state
        .geodata
        .start_update(req.url, target, req.sha256, req.github_proxy, rules)?;
    Ok((StatusCode::ACCEPTED, Json(serde_json::json!(task))))
}

async fn geodata_task_status(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Read)
        .await?;
    let task = state
        .geodata
        .get_task(&id)
        .ok_or_else(|| ApiError::NotFound(format!("geodata task '{id}' not found")))?;
    Ok(Json(serde_json::json!(task)))
}

// ---------------------------------------------------------------------------
// Cache Inspection & Control
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct CacheListQueryParams {
    #[serde(default)]
    cache_id: Option<String>,
    #[serde(default, alias = "keyword")]
    q: Option<String>,
    #[serde(default)]
    qtype: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default = "default_page_one")]
    page: usize,
    #[serde(default = "default_page_size")]
    page_size: usize,
}

fn default_page_one() -> usize {
    1
}

fn default_page_size() -> usize {
    50
}

async fn resolve_target_cache(
    state: &ApiState,
    cache_id: Option<&str>,
) -> ApiResult<Arc<ScopedCache>> {
    let mgr = state.cache_manager().await;
    let chosen_id = if let Some(id) = cache_id.map(str::trim).filter(|s| !s.is_empty()) {
        id.to_string()
    } else {
        let pref = &state.current_config().preset_profile.cache_id;
        if mgr.get_cache(pref).is_some() {
            pref.clone()
        } else {
            mgr.cache_ids()
                .into_iter()
                .next()
                .ok_or_else(|| ApiError::NotFound("no cache configured".to_string()))?
        }
    };

    mgr.get_cache(&chosen_id)
        .ok_or_else(|| ApiError::NotFound(format!("cache '{chosen_id}' not found")))
}

async fn cache_inspect(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(params): Query<CacheListQueryParams>,
) -> ApiResult<Json<serde_json::Value>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::CacheRead)
        .await?;

    let status_filter = match params
        .status
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        None | Some("") | Some("all") => CacheStatusFilter::All,
        Some("fresh") => CacheStatusFilter::Fresh,
        Some("lazy") => CacheStatusFilter::Lazy,
        Some("prefetch") => CacheStatusFilter::Prefetch,
        Some(other) => {
            return Err(ApiError::BadRequest(format!(
                "unsupported cache status filter '{other}'"
            )));
        }
    };

    let mgr = state.cache_manager().await;
    let all_stats: Vec<CacheStats> = mgr.all_stats().await;
    let cache = resolve_target_cache(&state, params.cache_id.as_deref()).await?;
    let stats = cache.stats().await;
    let page = cache
        .query_entries(&CacheInspectQuery {
            keyword: params.q,
            qtype: params.qtype,
            status: status_filter,
            page: params.page,
            page_size: params.page_size,
        })
        .await;

    Ok(Json(serde_json::json!({
        "cache_id": cache.id(),
        "stats": stats,
        "all_stats": all_stats,
        "total": page.total,
        "page": page.page,
        "page_size": page.page_size,
        "entries": page.entries,
    })))
}

#[derive(Deserialize)]
struct CacheRefreshRequest {
    #[serde(default)]
    cache_id: Option<String>,
    #[serde(default)]
    display_key: Option<String>,
    #[serde(default)]
    key: Option<ScopedCacheKey>,
}

async fn cache_refresh(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(req): Json<CacheRefreshRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::CacheMutate)
        .await?;
    let cache = resolve_target_cache(&state, req.cache_id.as_deref()).await?;

    let key = if let Some(k) = req.key {
        k
    } else if let Some(ref dkey) = req.display_key {
        let mut found = None;
        let mut p = 1usize;
        loop {
            let page = cache
                .query_entries(&CacheInspectQuery {
                    page: p,
                    page_size: 500,
                    ..Default::default()
                })
                .await;
            if let Some(entry) = page.entries.into_iter().find(|e| e.display_key == *dkey) {
                found = Some(entry.key);
                break;
            }
            if p * 500 >= page.total {
                break;
            }
            p += 1;
        }
        found.ok_or_else(|| {
            ApiError::NotFound(format!("cache entry '{dkey}' not found in '{}'", cache.id()))
        })?
    } else {
        return Err(ApiError::BadRequest(
            "either 'key' or 'display_key' is required".to_string(),
        ));
    };

    let display_key = key.display_key();
    let refreshed = cache
        .refresh_entry(&key)
        .await
        .map_err(|e| ApiError::BadGateway(format!("cache refresh failed: {e}")))?;

    Ok(Json(serde_json::json!({
        "cache_id": cache.id(),
        "display_key": display_key,
        "refreshed": refreshed,
    })))
}

#[derive(Deserialize)]
struct CacheDeleteQuery {
    #[serde(default)]
    cache_id: Option<String>,
    #[serde(default)]
    display_key: Option<String>,
}

#[derive(Deserialize)]
struct CacheDeleteBody {
    #[serde(default)]
    cache_id: Option<String>,
    display_key: String,
}

async fn cache_delete_entry(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(query): Query<CacheDeleteQuery>,
    body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::CacheMutate)
        .await?;

    let (cache_id, display_key) = if let Some(dk) = query.display_key {
        (query.cache_id, dk)
    } else if !body.is_empty() {
        let parsed: CacheDeleteBody = serde_json::from_slice(&body)
            .map_err(|e| ApiError::BadRequest(format!("invalid delete body: {e}")))?;
        (parsed.cache_id.or(query.cache_id), parsed.display_key)
    } else {
        return Err(ApiError::BadRequest(
            "missing display_key query parameter or JSON body".to_string(),
        ));
    };

    let cache = resolve_target_cache(&state, cache_id.as_deref()).await?;
    let evicted = cache.evict_by_display_key(&display_key).await;

    Ok(Json(serde_json::json!({
        "cache_id": cache.id(),
        "display_key": display_key,
        "evicted": evicted,
    })))
}

#[derive(Default, Deserialize)]
struct CacheFlushBody {
    #[serde(default)]
    cache_id: Option<String>,
}

async fn cache_flush(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<serde_json::Value>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::CacheMutate)
        .await?;

    let parsed: CacheFlushBody = if body.is_empty() {
        CacheFlushBody::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|e| ApiError::BadRequest(format!("invalid flush body: {e}")))?
    };

    let mgr = state.cache_manager().await;
    if let Some(ref cid) = parsed.cache_id {
        let cache = mgr
            .get_cache(cid)
            .ok_or_else(|| ApiError::NotFound(format!("cache '{cid}' not found")))?;
        cache.flush().await;
        Ok(Json(serde_json::json!({
            "flushed": true,
            "cache_id": cid,
        })))
    } else {
        mgr.flush_all().await;
        Ok(Json(serde_json::json!({
            "flushed": true,
            "cache_id": serde_json::Value::Null,
        })))
    }
}

// ---------------------------------------------------------------------------
// Observability, Upstreams, Logs, and Interactive Waterfall Trace
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct StatsOverviewResponse {
    #[serde(flatten)]
    overview: MetricsOverview,
    caches: Vec<CacheStats>,
}

async fn stats_overview(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> ApiResult<Json<StatsOverviewResponse>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Read)
        .await?;
    let overview = state.observer.overview();
    let caches = state.cache_manager().await.all_stats().await;
    Ok(Json(StatsOverviewResponse { overview, caches }))
}

async fn upstreams_health(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> ApiResult<Json<serde_json::Value>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Read)
        .await?;
    let upstreams = state.upstream_pool().await;
    let endpoints = upstreams.health_snapshots().await;
    Ok(Json(serde_json::json!({ "endpoints": endpoints })))
}

async fn upstream_probe_exact(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Path((group_id, endpoint_idx)): Path<(String, usize)>,
) -> ApiResult<Json<serde_json::Value>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Write)
        .await?;
    let upstreams = state.upstream_pool().await;
    let snap = upstreams
        .probe_endpoint(&group_id, endpoint_idx)
        .await
        .map_err(|e| ApiError::NotFound(e.to_string()))?;
    Ok(Json(serde_json::json!({ "endpoint": snap })))
}

async fn upstream_probe_short(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Write)
        .await?;
    let (group_id, endpoint_idx) = if let Some((g, idx_s)) = id.split_once(':') {
        let idx = idx_s
            .parse::<usize>()
            .map_err(|_| ApiError::BadRequest(format!("invalid endpoint index '{idx_s}'")))?;
        (g.to_string(), idx)
    } else {
        (id, 0)
    };
    let upstreams = state.upstream_pool().await;
    let snap = upstreams
        .probe_endpoint(&group_id, endpoint_idx)
        .await
        .map_err(|e| ApiError::NotFound(e.to_string()))?;
    Ok(Json(serde_json::json!({ "endpoint": snap })))
}

#[derive(Deserialize)]
struct LogsQueryParams {
    #[serde(default, alias = "keyword")]
    q: Option<String>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default = "default_logs_limit")]
    limit: usize,
    #[serde(default)]
    offset: usize,
}

fn default_logs_limit() -> usize {
    100
}

async fn list_logs(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(params): Query<LogsQueryParams>,
) -> ApiResult<Json<crate::observer::LogsPage>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Read)
        .await?;
    let page = state.observer.query_logs(&LogFilterQuery {
        keyword: params.q,
        protocol: params.protocol,
        status: params.status,
        limit: params.limit,
        offset: params.offset,
    });
    Ok(Json(page))
}

async fn get_log_trace(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<haruka_server::QueryLogRecord>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Read)
        .await?;
    let rec = state
        .observer
        .get_trace(&id)
        .ok_or_else(|| ApiError::NotFound(format!("trace '{id}' not found")))?;
    Ok(Json(rec))
}

#[derive(Deserialize)]
struct TraceTestRequest {
    qname: String,
    #[serde(default)]
    qtype: Option<String>,
    #[serde(default)]
    client_ip: Option<IpAddr>,
    #[serde(default)]
    protocol: Option<InboundProtocol>,
    #[serde(default)]
    pipeline: Option<String>,
    #[serde(default)]
    ecs: Option<String>,
    #[serde(default)]
    dnssec_ok: Option<bool>,
}

async fn trace_test(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Json(req): Json<TraceTestRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    state
        .auth
        .authenticate(&headers, None, RequiredAccess::Read)
        .await?;

    let qtype_str = req.qtype.as_deref().unwrap_or("A").trim().to_ascii_uppercase();
    let qtype = RecordType::from_str(&qtype_str)
        .map_err(|e| ApiError::BadRequest(format!("invalid qtype '{qtype_str}': {e}")))?;
    let mut msg = DnsPacket::new_query(0xBEEF, req.qname.trim(), qtype)
        .map_err(|e| ApiError::BadRequest(format!("invalid qname '{}': {e}", req.qname)))?
        .into_message();

    if req.dnssec_ok.unwrap_or(false) {
        let edns = msg.edns.get_or_insert_with(hickory_proto::op::Edns::new);
        edns.set_dnssec_ok(true);
    }

    if let Some(ref ecs_str) = req.ecs {
        let ecs = EcsSubnet::from_cidr(ecs_str.trim())
            .map_err(|e| ApiError::BadRequest(format!("invalid ecs CIDR '{ecs_str}': {e}")))?;
        inject_ecs(&mut msg, ecs);
    }

    let client_ip = req.client_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let protocol = req.protocol.unwrap_or(InboundProtocol::InternalTest);
    let pipeline_name = req.pipeline.as_deref().unwrap_or("main");

    let snap = state.runtime.load_full();
    let exec = snap
        .executor(pipeline_name)
        .map_err(|e| ApiError::NotFound(e.to_string()))?;

    let mut ctx = QueryContext::from_message(msg, client_ip, protocol)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    if let Err(err) = exec.execute(&mut ctx).await {
        ctx.finalize_trace();
        return Err(ApiError::BadGateway(format!(
            "pipeline trace execution error: {err}"
        )));
    }

    let (rcode, answers, resp_min_ttl) = match &ctx.response {
        Some(resp) => (
            Some(rcode_mnemonic(resp.metadata.response_code)),
            summarize_answers(resp),
            min_ttl(resp),
        ),
        None => (None, Vec::new(), None),
    };

    let tags: BTreeMap<String, String> = ctx.tags.clone();

    Ok(Json(serde_json::json!({
        "trace_id": ctx.trace_id,
        "qname": ctx.original_qname_normalized,
        "qtype": ctx.qtype.to_string(),
        "rcode": rcode,
        "answers": answers,
        "min_ttl": resp_min_ttl,
        "dropped": ctx.dropped,
        "rejected": ctx.rejected,
        "tags": tags,
        "total_duration_us": ctx.trace.total_duration_us,
        "trace": ctx.trace,
    })))
}
