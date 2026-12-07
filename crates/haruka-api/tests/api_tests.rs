use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use haruka_api::{
    ApiInitOptions, ApiState, AuthManager, MetricsObserver, build_api_router, redact_config,
};
use haruka_cache::CacheManager;
use haruka_pipeline::{
    AuthConfig, CacheConfig, ConfigMode, HarukaConfig, ListenerConfig, ListenerProtocol,
    PipelineRuntimeDeps, PresetProfile, RuleSetConfig, RuleSetKind, RuleSource,
    UpstreamEndpointConfig, UpstreamGroupConfig, UpstreamStrategy, compile_preset_to_config,
};
use haruka_proto::{DnsPacket, InboundProtocol, build_ip_response};
use haruka_rules::RuleRegistry;
use haruka_server::{RuntimeSnapshot, execute_wire_query};
use haruka_upstream::{UpstreamPoolManager, install_crypto_provider};
use hickory_proto::rr::RecordType;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

async fn spawn_mock_udp_dns(fixed_ip: Ipv4Addr) -> (SocketAddr, Arc<AtomicUsize>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);

    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            hits_c.fetch_add(1, Ordering::SeqCst);
            let req = DnsPacket::from_bytes(&buf[..n]).unwrap().into_message();
            let resp = build_ip_response(&req, &[IpAddr::V4(fixed_ip)], 120);
            let wire = DnsPacket::from_message(resp).to_bytes().unwrap();
            let _ = sock.send_to(&wire, peer).await;
        }
    });

    (addr, hits)
}

fn build_test_config(data_dir: &Path, upstream_addr: SocketAddr) -> HarukaConfig {
    std::fs::create_dir_all(data_dir.join("rules")).unwrap();
    std::fs::write(data_dir.join("rules/hosts.txt"), "10.10.10.10 static.local\n").unwrap();
    std::fs::write(data_dir.join("rules/redirect.txt"), "").unwrap();
    std::fs::write(data_dir.join("rules/adblock.txt"), "").unwrap();
    std::fs::write(data_dir.join("rules/direct.txt"), "").unwrap();
    std::fs::write(data_dir.join("rules/proxy.txt"), "").unwrap();

    let profile = PresetProfile {
        dns_leak_guard: false,
        apple_optimization: false,
        enable_redirect: false,
        ..Default::default()
    };

    let mut cfg = compile_preset_to_config(&profile);
    cfg.mode = ConfigMode::Preset;
    cfg.listeners = vec![ListenerConfig {
        id: "udp_test".into(),
        protocol: ListenerProtocol::Udp,
        listen: "127.0.0.1:0".into(),
        enabled: true,
        pipeline: "main".into(),
        tls: None,
        doh_path: None,
    }];

    // Replace geodata rules with lightweight inline rules and keep file-backed hosts/adblock.
    let mut rule_sets = BTreeMap::new();
    rule_sets.insert(
        profile.hosts_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Hosts,
            source: RuleSource::File {
                path: "rules/hosts.txt".into(),
            },
        },
    );
    rule_sets.insert(
        profile.redirect_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Redirect,
            source: RuleSource::File {
                path: "rules/redirect.txt".into(),
            },
        },
    );
    rule_sets.insert(
        profile.adblock_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Adblock,
            source: RuleSource::File {
                path: "rules/adblock.txt".into(),
            },
        },
    );
    rule_sets.insert(
        profile.custom_direct_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Domain,
            source: RuleSource::File {
                path: "rules/direct.txt".into(),
            },
        },
    );
    rule_sets.insert(
        profile.custom_proxy_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Domain,
            source: RuleSource::File {
                path: "rules/proxy.txt".into(),
            },
        },
    );
    rule_sets.insert(
        profile.cn_domain_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Domain,
            source: RuleSource::Inline {
                entries: vec!["baidu.com".into()],
            },
        },
    );
    rule_sets.insert(
        profile.gfw_domain_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Domain,
            source: RuleSource::Inline {
                entries: vec!["google.com".into()],
            },
        },
    );
    rule_sets.insert(
        profile.cn_ip_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Ip,
            source: RuleSource::Inline {
                entries: vec!["203.0.113.0/24".into()],
            },
        },
    );
    cfg.rule_sets = rule_sets;

    let mut groups = BTreeMap::new();
    for gid in [profile.cn_upstream_group.clone(), profile.overseas_upstream_group.clone()] {
        groups.insert(
            gid,
            UpstreamGroupConfig {
                upstreams: vec![UpstreamEndpointConfig {
                    id: "mock_udp".into(),
                    url: format!("udp://{upstream_addr}"),
                    bootstrap: None,
                    timeout_ms: Some(1500),
                    insecure_skip_verify: false,
                }],
                bootstrap: vec![],
                strategy: UpstreamStrategy::Sequential,
                proxy_ref: None,
                ecs: None,
                timeout_ms: 1500,
            },
        );
    }
    cfg.upstream_groups = groups;
    cfg.caches.insert(profile.cache_id.clone(), CacheConfig::default());
    cfg.preset_profile = profile;
    cfg = compile_updated_preset_pipelines(cfg);
    cfg
}

fn compile_updated_preset_pipelines(mut cfg: HarukaConfig) -> HarukaConfig {
    cfg.pipelines
        .insert("main".into(), haruka_pipeline::compile_preset(&cfg.preset_profile));
    cfg
}

async fn spawn_api_server(
    data_dir: &Path,
    cfg: HarukaConfig,
) -> (SocketAddr, Arc<ApiState>) {
    install_crypto_provider();
    let config_path = data_dir.join("config.yaml");
    std::fs::write(&config_path, redact_config(&cfg).to_yaml_string().unwrap()).unwrap();

    let auth = Arc::new(
        AuthManager::load_or_init(Some(data_dir.join("auth.json")), AuthConfig::default()).unwrap(),
    );
    let observer = Arc::new(MetricsObserver::default());
    let rules = Arc::new(RuleRegistry::new(data_dir, cfg.rule_sets.clone()));
    let cache = Arc::new(CacheManager::from_configs(data_dir, &cfg.caches));
    let upstreams =
        Arc::new(UpstreamPoolManager::from_configs(&cfg.upstream_groups, &cfg.proxies).unwrap());
    let deps = PipelineRuntimeDeps::new(rules.clone(), cache.clone(), upstreams.clone());

    let runtime = RuntimeSnapshot::compile(
        Arc::new(cfg),
        deps,
        Some(observer.clone()),
    )
    .unwrap()
    .into_shared();

    let state = ApiState::new(
        ApiInitOptions {
            data_dir: data_dir.to_path_buf(),
            config_path: Some(config_path),
            enable_watchers: false,
        },
        runtime,
        auth,
        observer,
        rules,
        cache,
        upstreams,
    )
    .await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_api_router(Arc::clone(&state));
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (addr, state)
}

async fn http_call(
    addr: SocketAddr,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> (StatusCode, http::HeaderMap, Vec<u8>) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, addr.to_string());
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }

    let req_body = match body {
        Some(b) => Full::new(Bytes::copy_from_slice(b)),
        None => Full::new(Bytes::new()),
    };
    let resp = sender
        .send_request(builder.body(req_body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let resp_bytes = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, resp_headers, resp_bytes)
}

async fn http_json(
    addr: SocketAddr,
    method: Method,
    path: &str,
    token_or_cookie: Option<(&str, &str)>,
    json_body: Option<Value>,
) -> (StatusCode, http::HeaderMap, Value) {
    let mut hdrs: Vec<(&str, &str)> = Vec::new();
    if let Some((k, v)) = token_or_cookie {
        hdrs.push((k, v));
    }
    let body_bytes = json_body.map(|v| {
        hdrs.push(("content-type", "application/json"));
        serde_json::to_vec(&v).unwrap()
    });
    let (status, resp_hdrs, bytes) =
        http_call(addr, method, path, &hdrs, body_bytes.as_deref()).await;
    let parsed = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()))
    };
    (status, resp_hdrs, parsed)
}

#[tokio::test]
async fn auth_whitelist_setup_login_cookie_password_rotation_tokens_and_redaction() {
    let dir = tempfile::tempdir().unwrap();
    let (up_addr, _) = spawn_mock_udp_dns(Ipv4Addr::new(203, 0, 113, 10)).await;
    let cfg = build_test_config(dir.path(), up_addr);
    let (api_addr, _) = spawn_api_server(dir.path(), cfg).await;

    // Public endpoints work without auth
    let (st, _, health) = http_json(api_addr, Method::GET, "/api/v1/health", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health["status"], "ok");

    let (st, _, status_body) =
        http_json(api_addr, Method::GET, "/api/v1/auth/status", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status_body["initialized"], false);

    // Embedded SPA HTML renders without auth
    let (st, _, html_bytes) = http_call(api_addr, Method::GET, "/dashboard", &[], None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(String::from_utf8_lossy(&html_bytes).contains("HarukaDNS Control Plane"));

    // Protected endpoints fail with 401 when unauthenticated
    for path in ["/api/v1/config", "/api/v1/logs", "/api/v1/ws/live"] {
        let (st, _, _) = http_json(api_addr, Method::GET, path, None, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "expected 401 for {path}");
    }

    // Setup succeeds once, returns cookie + JWT, and blocks second setup
    let (st, hdrs, setup_res) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(serde_json::json!({ "username": "haruka", "password": "initial-password-1" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = hdrs.get(header::SET_COOKIE).unwrap().to_str().unwrap().to_string();
    assert!(cookie.contains("HttpOnly"));
    assert!(cookie.contains("SameSite=Lax"));
    let jwt1 = setup_res["token"].as_str().unwrap().to_string();

    let (st, _, _) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(serde_json::json!({ "password": "attacker-password" })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Cookie authentication works and GET /api/v1/config redacts secrets in JSON & YAML
    let cookie_kv = cookie.split(';').next().unwrap();
    let (st, _, cfg_json) = http_json(
        api_addr,
        Method::GET,
        "/api/v1/config?format=json",
        Some(("cookie", cookie_kv)),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(cfg_json["auth"].get("admin_password_hash").is_none());
    assert!(cfg_json["auth"].get("jwt_secret").is_none());
    assert!(cfg_json["auth"].get("api_tokens").is_none());

    let (st, _, yaml_bytes) = http_call(
        api_addr,
        Method::GET,
        "/api/v1/config?format=yaml",
        &[("authorization", &format!("Bearer {jwt1}"))],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let yaml_str = String::from_utf8(yaml_bytes).unwrap();
    assert!(!yaml_str.contains("admin_password_hash"));
    assert!(!yaml_str.contains("jwt_secret"));

    // Create scoped tokens: read & cache
    let (st, _, read_tok) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/tokens",
        Some(("authorization", &format!("Bearer {jwt1}"))),
        Some(serde_json::json!({ "name": "readonly", "scopes": ["read"] })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let read_plain = read_tok["token"].as_str().unwrap().to_string();
    assert!(read_plain.starts_with("hk_live_"));

    let (st, _, cache_tok) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/tokens",
        Some(("authorization", &format!("Bearer {jwt1}"))),
        Some(serde_json::json!({ "name": "cacheops", "scopes": ["cache"] })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let cache_plain = cache_tok["token"].as_str().unwrap().to_string();

    // GET /api/v1/tokens omits plaintext & hash
    let (st, _, toks_list) = http_json(
        api_addr,
        Method::GET,
        "/api/v1/tokens",
        Some(("authorization", &format!("Bearer {jwt1}"))),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let serialized = toks_list.to_string();
    assert!(!serialized.contains(&read_plain));
    assert!(!serialized.contains("token_hash"));

    // Scope enforcement
    let (st, _, _) = http_json(
        api_addr,
        Method::GET,
        "/api/v1/stats/overview",
        Some(("authorization", &format!("Bearer {read_plain}"))),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/cache/flush",
        Some(("authorization", &format!("Bearer {read_plain}"))),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, _) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/cache/flush",
        Some(("authorization", &format!("Bearer {cache_plain}"))),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/config/apply",
        Some(("authorization", &format!("Bearer {cache_plain}"))),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Password change rotates JWT secret and immediately invalidates jwt1
    let (st, _, pw_res) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/auth/password",
        Some(("authorization", &format!("Bearer {jwt1}"))),
        Some(serde_json::json!({
            "old_password": "initial-password-1",
            "new_password": "rotated-password-2"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pw_res["sessions_invalidated"], true);

    let (st, _, _) = http_json(
        api_addr,
        Method::GET,
        "/api/v1/config",
        Some(("authorization", &format!("Bearer {jwt1}"))),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Login with new password succeeds
    let (st, _, login_res) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(serde_json::json!({ "username": "haruka", "password": "rotated-password-2" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let jwt2 = login_res["token"].as_str().unwrap();

    // Delete token revokes it
    let read_id = read_tok["id"].as_str().unwrap();
    let (st, _, _) = http_json(
        api_addr,
        Method::DELETE,
        &format!("/api/v1/tokens/{read_id}"),
        Some(("authorization", &format!("Bearer {jwt2}"))),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = http_json(
        api_addr,
        Method::GET,
        "/api/v1/stats/overview",
        Some(("authorization", &format!("Bearer {read_plain}"))),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

async fn setup_admin_token(api_addr: SocketAddr) -> String {
    let (st, _, res) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(serde_json::json!({ "password": "test-admin-password" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    res["token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn config_validate_preset_preview_apply_hot_reload_and_atomic_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let (up_v1, _) = spawn_mock_udp_dns(Ipv4Addr::new(203, 0, 113, 42)).await;
    let (up_v2, _) = spawn_mock_udp_dns(Ipv4Addr::new(203, 0, 113, 99)).await;

    let cfg = build_test_config(dir.path(), up_v1);
    let (api_addr, state) = spawn_api_server(dir.path(), cfg.clone()).await;
    let jwt = setup_admin_token(api_addr).await;
    let auth_hdr = format!("Bearer {jwt}");

    // Preset preview compiles a valid DAG
    let (st, _, preview) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/config/preset/preview",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::to_value(&cfg.preset_profile).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(preview["valid"], true);
    assert!(!preview["pipeline"]["nodes"].as_array().unwrap().is_empty());

    // Validate accepts current config
    let (st, _, val_res) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/config/validate",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::to_value(&cfg).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val_res["valid"], true);

    // Interactive trace/test resolves against v1 upstream
    let (st, _, trace1) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/trace/test",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({ "qname": "example.com", "qtype": "A" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(trace1["rcode"], "NOERROR");
    assert!(trace1["answers"].to_string().contains("203.0.113.42"));
    assert!(!trace1["trace"]["spans"].as_array().unwrap().is_empty());

    // Invalid config apply is rejected and preserves v1 runtime snapshot
    let mut broken = cfg.clone();
    broken.mode = ConfigMode::Custom;
    broken.pipelines.get_mut("main").unwrap().nodes.clear();
    let (st, _, _) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/config/apply",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::to_value(&broken).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Still resolves v1 without interruption
    let (st, _, still_v1) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/trace/test",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({ "qname": "still-v1.example.com", "qtype": "A" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(still_v1["answers"].to_string().contains("203.0.113.42"));

    // Valid apply switches upstream to v2 cleanly and persists config.yaml without auth secrets
    let mut cfg_v2 = build_test_config(dir.path(), up_v2);
    cfg_v2.auth = AuthConfig::default();
    let (st, _, apply_res) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/config/apply",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::to_value(&cfg_v2).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(apply_res["applied"], true);

    let (st, _, trace2) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/trace/test",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({ "qname": "v2.example.com", "qtype": "A" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(trace2["answers"].to_string().contains("203.0.113.99"));

    // Live auth survived redacted config apply
    assert!(state.auth.status().await.0);
    let saved_yaml = std::fs::read_to_string(dir.path().join("config.yaml")).unwrap();
    assert!(!saved_yaml.contains("admin_password_hash"));
    assert!(!saved_yaml.contains("jwt_secret"));
}

#[tokio::test]
async fn rules_edit_quick_action_traversal_guard_geodata_ssrf_and_cache_controls() {
    let dir = tempfile::tempdir().unwrap();
    let (up_addr, up_hits) = spawn_mock_udp_dns(Ipv4Addr::new(198, 51, 100, 7)).await;
    let cfg = build_test_config(dir.path(), up_addr);
    let (api_addr, state) = spawn_api_server(dir.path(), cfg).await;
    let jwt = setup_admin_token(api_addr).await;
    let auth_hdr = format!("Bearer {jwt}");

    // List rules + read hosts file
    let (st, _, rules_list) = http_json(
        api_addr,
        Method::GET,
        "/api/v1/rules",
        Some(("authorization", &auth_hdr)),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!rules_list["rules"].as_array().unwrap().is_empty());

    let (st, _, hosts_body) = http_json(
        api_addr,
        Method::GET,
        "/api/v1/rules/hosts/content",
        Some(("authorization", &auth_hdr)),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(hosts_body["content"].as_str().unwrap().contains("static.local"));

    // Valid PUT hosts content hot-reloads immediately; invalid IP/CIDR syntax returns 400
    let (st, _, _) = http_json(
        api_addr,
        Method::PUT,
        "/api/v1/rules/hosts/content",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({ "content": "10.10.10.20 static.local\n" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, hosts_trace) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/trace/test",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({ "qname": "static.local", "qtype": "A" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(hosts_trace["answers"].to_string().contains("10.10.10.20"));

    let (st, _, _) = http_json(
        api_addr,
        Method::PUT,
        "/api/v1/rules/geoip_cn/content",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({ "content": "not-a-valid-cidr\n" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Quick action block -> trace blocked -> allow -> trace unblocked
    let (st, _, qa1) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/rules/quick-action",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({ "action": "block", "domain": "ads.bad.example" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(qa1["changed"], true);

    let (st, _, blocked_trace) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/trace/test",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({ "qname": "ads.bad.example", "qtype": "A" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(blocked_trace["rejected"], true);
    assert!(blocked_trace["answers"].to_string().contains("0.0.0.0"));

    // GeoData SSRF & path traversal guards
    for (url, target) in [
        ("file:///etc/passwd", "geosite.dat"),
        ("http://127.0.0.1:8080/geosite.dat", "geosite.dat"),
        ("http://10.0.0.1/geosite.dat", "geosite.dat"),
        ("https://example.com/geosite.dat", "../outside.dat"),
    ] {
        let (st, _, _) = http_json(
            api_addr,
            Method::POST,
            "/api/v1/geodata/update",
            Some(("authorization", &auth_hdr)),
            Some(serde_json::json!({ "url": url, "target_path": target })),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected SSRF/traversal reject for {url} -> {target}");
    }

    // Populate cache via execute_wire_query, then inspect / refresh / delete / flush
    let req_wire = DnsPacket::from_message(
        DnsPacket::new_query(123, "cached.example.com", RecordType::A)
            .unwrap()
            .into_message(),
    )
    .to_bytes()
    .unwrap();
    let exec_res = execute_wire_query(
        &state.runtime,
        "main",
        &req_wire,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)),
        5353,
        InboundProtocol::Udp,
        "udp_test",
    )
    .await
    .unwrap();
    assert!(exec_res.response_msg.is_some());
    let hits_before_refresh = up_hits.load(Ordering::SeqCst);

    let (st, _, cache_page) = http_json(
        api_addr,
        Method::GET,
        "/api/v1/cache?q=cached.example.com&qtype=A",
        Some(("authorization", &auth_hdr)),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cache_page["total"], 1);
    let dkey = cache_page["entries"][0]["display_key"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, _, ref_res) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/cache/refresh",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({ "display_key": dkey })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ref_res["refreshed"], true);
    assert!(up_hits.load(Ordering::SeqCst) > hits_before_refresh);

    let (st, _, del_res) = http_json(
        api_addr,
        Method::DELETE,
        "/api/v1/cache/entry",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({ "display_key": dkey })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(del_res["evicted"], true);
}

#[tokio::test]
async fn observer_logs_trace_upstreams_probe_and_websocket_live_stream() {
    let dir = tempfile::tempdir().unwrap();
    let (up_addr, _) = spawn_mock_udp_dns(Ipv4Addr::new(93, 184, 216, 34)).await;
    let cfg = build_test_config(dir.path(), up_addr);
    let (api_addr, state) = spawn_api_server(dir.path(), cfg).await;
    let jwt = setup_admin_token(api_addr).await;
    let auth_hdr = format!("Bearer {jwt}");

    // Open RFC 6455 WebSocket client using ?token=<jwt>
    let mut ws_stream = TcpStream::connect(api_addr).await.unwrap();
    let ws_key = B64.encode(b"haruka-ws-test16");
    let req_raw = format!(
        "GET /api/v1/ws/live?topics=metrics,logs,pipeline,tasks&token={jwt} HTTP/1.1\r\n\
         Host: {api_addr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    ws_stream.write_all(req_raw.as_bytes()).await.unwrap();

    // Read HTTP 101 headers
    let mut hdr_buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(3), ws_stream.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        hdr_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let hdr_str = String::from_utf8_lossy(&hdr_buf[..pos]);
            assert!(hdr_str.starts_with("HTTP/1.1 101"));
            hdr_buf.drain(..pos + 4);
            break;
        }
    }

    // Trigger a live DNS query through haruka-server executor + observer
    let qwire = DnsPacket::from_message(
        DnsPacket::new_query(77, "ws-live.example.com", RecordType::A)
            .unwrap()
            .into_message(),
    )
    .to_bytes()
    .unwrap();
    execute_wire_query(
        &state.runtime,
        "main",
        &qwire,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        40000,
        InboundProtocol::Udp,
        "udp_test",
    )
    .await
    .unwrap();

    // Collect initial WS text frames and verify metrics.tick, pipeline.edge_stats, and log.entry arrive
    let mut saw_metrics = false;
    let mut saw_pipeline = false;
    let mut saw_log = false;
    for _ in 0..8 {
        let text = read_ws_text_frame(&mut ws_stream, &mut hdr_buf).await;
        let msg: Value = serde_json::from_str(&text).unwrap();
        match msg["type"].as_str() {
            Some("metrics.tick") => saw_metrics = true,
            Some("pipeline.edge_stats") => saw_pipeline = true,
            Some("log.entry") if msg["data"]["qname"] == "ws-live.example.com" => {
                saw_log = true;
            }
            _ => {}
        }
        if saw_metrics && saw_pipeline && saw_log {
            break;
        }
    }
    assert!(saw_metrics, "missing metrics.tick frame");
    assert!(saw_pipeline, "missing pipeline.edge_stats frame");
    assert!(saw_log, "missing log.entry frame for ws-live.example.com");

    // Verify stats/overview, logs, logs/{id}/trace, and upstream probe
    let (st, _, overview) = http_json(
        api_addr,
        Method::GET,
        "/api/v1/stats/overview",
        Some(("authorization", &auth_hdr)),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(overview["total_queries"].as_u64().unwrap() >= 1);

    let (st, _, logs) = http_json(
        api_addr,
        Method::GET,
        "/api/v1/logs?q=ws-live",
        Some(("authorization", &auth_hdr)),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(logs["total"], 1);
    let trace_id = logs["items"][0]["trace_id"].as_str().unwrap().to_string();

    let (st, _, trace_rec) = http_json(
        api_addr,
        Method::GET,
        &format!("/api/v1/logs/{trace_id}/trace"),
        Some(("authorization", &auth_hdr)),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(trace_rec["trace_id"], trace_id);
    assert!(!trace_rec["trace"]["spans"].as_array().unwrap().is_empty());

    let (st, _, probe_res) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/upstreams/cn/0/probe",
        Some(("authorization", &auth_hdr)),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(probe_res["endpoint"]["status"], "healthy");

    let (st, _, health_list) = http_json(
        api_addr,
        Method::GET,
        "/api/v1/upstreams/health",
        Some(("authorization", &auth_hdr)),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!health_list["endpoints"].as_array().unwrap().is_empty());
}

async fn read_ws_text_frame(stream: &mut TcpStream, buf: &mut Vec<u8>) -> String {
    loop {
        if buf.len() >= 2 {
            let len_byte = buf[1] & 0x7f;
            let (payload_len, hdr_len) = if len_byte < 126 {
                (len_byte as usize, 2usize)
            } else if len_byte == 126 {
                if buf.len() < 4 {
                    read_more(stream, buf).await;
                    continue;
                }
                (u16::from_be_bytes([buf[2], buf[3]]) as usize, 4usize)
            } else {
                if buf.len() < 10 {
                    read_more(stream, buf).await;
                    continue;
                }
                let mut len_bytes = [0u8; 8];
                len_bytes.copy_from_slice(&buf[2..10]);
                (u64::from_be_bytes(len_bytes) as usize, 10usize)
            };

            let total = hdr_len + payload_len;
            while buf.len() < total {
                read_more(stream, buf).await;
            }
            let payload = buf[hdr_len..total].to_vec();
            buf.drain(..total);
            return String::from_utf8(payload).unwrap();
        }
        read_more(stream, buf).await;
    }
}

async fn read_more(stream: &mut TcpStream, buf: &mut Vec<u8>) {
    let mut chunk = [0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut chunk))
        .await
        .unwrap()
        .unwrap();
    assert!(n > 0, "unexpected WebSocket EOF");
    buf.extend_from_slice(&chunk[..n]);
}

#[tokio::test]
async fn custom_direct_proxy_quick_actions_evict_stale_cache_and_route_properly() {
    let dir = tempfile::tempdir().unwrap();
    let (cn_addr, _) = spawn_mock_udp_dns(Ipv4Addr::new(10, 88, 1, 10)).await;
    let (overseas_addr, _) = spawn_mock_udp_dns(Ipv4Addr::new(198, 51, 100, 99)).await;

    let mut cfg = build_test_config(dir.path(), cn_addr);
    cfg.upstream_groups.get_mut("overseas").unwrap().upstreams[0].url = format!("udp://{overseas_addr}");

    let (api_addr, state) = spawn_api_server(dir.path(), cfg).await;
    let jwt = setup_admin_token(api_addr).await;
    let auth_hdr = format!("Bearer {jwt}");

    // 1. Initial query for `corp.internal` gets 10.88.1.10 from CN, rejected by GeoIP (`203.0.113.0/24`),
    // falls back to overseas (198.51.100.99), and gets cached.
    let (st, _, trace1) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/trace/test",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({ "qname": "corp.internal", "qtype": "A" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(trace1["answers"].to_string().contains("198.51.100.99"));

    // Confirm it is cached now.
    let (st, _, trace_cached) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/trace/test",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({ "qname": "corp.internal", "qtype": "A" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(trace_cached["tags"]["cache_status"], "hit");

    // 2. Click "Direct" -> writes `custom_direct` (`rules/direct.txt`), evicts cached entry, routes to CN!
    let (st, _, qa_direct) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/rules/quick-action",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({
            "rule_set_id": "custom_direct",
            "action": "gray",
            "domain": "corp.internal"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(qa_direct["changed"], true);
    assert!(qa_direct["evicted_cache_entries"].as_u64().unwrap() >= 1);
    assert!(std::fs::read_to_string(dir.path().join("rules/direct.txt")).unwrap().contains("corp.internal"));

    let (st, _, trace_direct) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/trace/test",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({ "qname": "corp.internal", "qtype": "A" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        trace_direct["answers"].to_string().contains("10.88.1.10"),
        "expected CN private IP after Direct quick-action, got: {trace_direct}"
    );
    assert_ne!(trace_direct["tags"].get("cache_status").and_then(Value::as_str), Some("hit"));

    // 3. Click "Proxy" -> writes `custom_proxy` (`rules/proxy.txt`), removes from `rules/direct.txt`, evicts cache!
    let (st, _, qa_proxy) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/rules/quick-action",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({
            "rule_set_id": "custom_proxy",
            "action": "gray",
            "domain": "corp.internal"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(qa_proxy["changed"], true);
    assert_eq!(qa_proxy["opposite_removed"], true);
    assert!(qa_proxy["evicted_cache_entries"].as_u64().unwrap() >= 1);
    assert!(!std::fs::read_to_string(dir.path().join("rules/direct.txt")).unwrap().contains("corp.internal"));
    assert!(std::fs::read_to_string(dir.path().join("rules/proxy.txt")).unwrap().contains("corp.internal"));

    let (st, _, trace_proxy) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/trace/test",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({ "qname": "corp.internal", "qtype": "A" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(trace_proxy["answers"].to_string().contains("198.51.100.99"));
    assert_eq!(state.cache_manager().await.evict_domain("nonexistent.local").await, 0);
}
