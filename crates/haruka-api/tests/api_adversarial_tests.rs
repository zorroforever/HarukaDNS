use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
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
    NodeConfig, PipelineEdge, PipelineGraph, PipelineNode, PipelineRuntimeDeps, PresetProfile,
    RuleSetConfig, RuleSetKind, RuleSource, UpstreamEndpointConfig, UpstreamGroupConfig,
    UpstreamStrategy, compile_preset_to_config,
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

async fn spawn_mock_udp_dns(fixed_ip: Ipv4Addr) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();

    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let req = DnsPacket::from_bytes(&buf[..n]).unwrap().into_message();
            let resp = build_ip_response(&req, &[IpAddr::V4(fixed_ip)], 120);
            let wire = DnsPacket::from_message(resp).to_bytes().unwrap();
            let _ = sock.send_to(&wire, peer).await;
        }
    });

    addr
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
    cfg.pipelines
        .insert("main".into(), haruka_pipeline::compile_preset(&cfg.preset_profile));
    cfg
}

async fn spawn_api_server(data_dir: &Path, cfg: HarukaConfig) -> (SocketAddr, Arc<ApiState>) {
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

    let runtime = RuntimeSnapshot::compile(Arc::new(cfg), deps, Some(observer.clone()))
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
    auth_header: Option<(&str, &str)>,
    json_body: Option<Value>,
) -> (StatusCode, http::HeaderMap, Value) {
    let mut hdrs: Vec<(&str, &str)> = Vec::new();
    if let Some((k, v)) = auth_header {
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
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()))
    };
    (status, resp_hdrs, parsed)
}

#[tokio::test]
async fn auth_adversarial_401_403_token_scopes_password_rotation_and_spa_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let up_addr = spawn_mock_udp_dns(Ipv4Addr::new(203, 0, 113, 10)).await;
    let cfg = build_test_config(dir.path(), up_addr);
    let (api_addr, _) = spawn_api_server(dir.path(), cfg).await;

    // 1. Unauthenticated access to all protected routes returns 401
    for path in [
        "/api/v1/config",
        "/api/v1/cache",
        "/api/v1/logs",
        "/api/v1/ws/live",
    ] {
        let (st, _, _) = http_json(api_addr, Method::GET, path, None, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "expected 401 for {path}");
    }

    // 2. SPA fallback: `/` and `/studio` return 200 HTML; `/api/v1/nonexistent` returns 404 JSON (NOT HTML!)
    for spa_path in ["/", "/studio"] {
        let (st, hdrs, html) = http_call(api_addr, Method::GET, spa_path, &[], None).await;
        assert_eq!(st, StatusCode::OK, "SPA path {spa_path} must return 200");
        let ct = hdrs
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.contains("text/html"), "SPA path {spa_path} content-type={ct}");
        assert!(String::from_utf8_lossy(&html).contains("<html"));
    }

    let (st, hdrs, err_404) =
        http_json(api_addr, Method::GET, "/api/v1/nonexistent", None, None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let ct_404 = hdrs
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ct_404.contains("application/json"));
    assert!(err_404.is_object(), "404 /api/v1/* must be JSON object");

    // 3. Setup once -> 200 + JWT + HttpOnly Cookie; second setup -> 409 Conflict
    let (st, hdrs, setup_res) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(serde_json::json!({ "username": "admin", "password": "strong-password-1" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let jwt1 = setup_res["token"].as_str().unwrap().to_string();
    let cookie = hdrs.get(header::SET_COOKIE).unwrap().to_str().unwrap().to_string();
    assert!(cookie.contains("HttpOnly"));

    let (st, _, _) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(serde_json::json!({ "password": "overwrite-attempt" })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Wrong password login -> 401
    let (st, _, _) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(serde_json::json!({ "username": "admin", "password": "wrong-password" })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 4. Issue read-only `hk_live_` token: can read stats/overview, gets 403 on config/apply & DELETE cache/entry
    let (st, _, read_tok) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/tokens",
        Some(("authorization", &format!("Bearer {jwt1}"))),
        Some(serde_json::json!({ "name": "ci-reader", "scopes": ["read"] })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let read_plain = read_tok["token"].as_str().unwrap().to_string();
    let read_id = read_tok["id"].as_str().unwrap().to_string();
    assert!(read_plain.starts_with("hk_live_"));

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
        "/api/v1/config/apply",
        Some(("authorization", &format!("Bearer {read_plain}"))),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, _) = http_json(
        api_addr,
        Method::DELETE,
        "/api/v1/cache/entry",
        Some(("authorization", &format!("Bearer {read_plain}"))),
        Some(serde_json::json!({ "display_key": "any" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 5. Password rotation invalidates jwt1 immediately (401)
    let (st, _, _) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/auth/password",
        Some(("authorization", &format!("Bearer {jwt1}"))),
        Some(serde_json::json!({
            "old_password": "strong-password-1",
            "new_password": "rotated-password-2"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = http_json(
        api_addr,
        Method::GET,
        "/api/v1/config",
        Some(("authorization", &format!("Bearer {jwt1}"))),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Login with rotated password -> new JWT, revoke read token -> read_plain returns 401
    let (st, _, login_res) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(serde_json::json!({ "username": "admin", "password": "rotated-password-2" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let jwt2 = login_res["token"].as_str().unwrap().to_string();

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

#[tokio::test]
async fn config_cyclic_dag_rollback_secrets_redaction_and_concurrent_quick_actions() {
    let dir = tempfile::tempdir().unwrap();
    let up_v1 = spawn_mock_udp_dns(Ipv4Addr::new(198, 51, 100, 11)).await;
    let up_v2 = spawn_mock_udp_dns(Ipv4Addr::new(198, 51, 100, 22)).await;

    let cfg = build_test_config(dir.path(), up_v1);
    let (api_addr, _state) = spawn_api_server(dir.path(), cfg.clone()).await;

    let (st, _, setup) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(serde_json::json!({ "password": "admin-pw-123" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let jwt = setup["token"].as_str().unwrap().to_string();
    let auth_hdr = format!("Bearer {jwt}");

    // 1. GET /api/v1/config must redact all auth secrets
    let (st, _, cfg_resp) = http_json(
        api_addr,
        Method::GET,
        "/api/v1/config",
        Some(("authorization", &auth_hdr)),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cfg_str = cfg_resp.to_string();
    assert!(!cfg_str.contains("admin_password_hash"));
    assert!(!cfg_str.contains("jwt_secret"));
    assert!(!cfg_str.contains("token_hash"));

    let disk_before = std::fs::read_to_string(dir.path().join("config.yaml")).unwrap();

    // 2. Submit cyclic DAG in /api/v1/config/apply -> 400, online DNS & disk config untouched
    let mut cyclic_cfg = cfg.clone();
    cyclic_cfg.mode = ConfigMode::Custom;
    cyclic_cfg.pipelines.insert(
        "main".into(),
        PipelineGraph {
            nodes: vec![
                PipelineNode::new("entry", NodeConfig::Entry {}),
                PipelineNode::new("m1", NodeConfig::ResponseModifier {
                    ipv6_policy: Default::default(),
                    prefer_ipv4_probe_group_id: None,
                    ttl_min: None,
                    ttl_max: None,
                    ttl_fixed: None,
                    ddns_rule_set_id: None,
                    ddns_ttl: None,
                    cloudflare_opt: None,
                }),
                PipelineNode::new("m2", NodeConfig::ResponseModifier {
                    ipv6_policy: Default::default(),
                    prefer_ipv4_probe_group_id: None,
                    ttl_min: None,
                    ttl_max: None,
                    ttl_fixed: None,
                    ddns_rule_set_id: None,
                    ddns_ttl: None,
                    cloudflare_opt: None,
                }),
            ],
            edges: vec![
                PipelineEdge::new("entry", "next", "m1"),
                PipelineEdge::new("m1", "next", "m2"),
                PipelineEdge::new("m2", "next", "m1"), // cycle!
            ],
        },
    );

    let (st, _, apply_err) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/config/apply",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::to_value(&cyclic_cfg).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(apply_err.to_string().contains("cycle") || apply_err["error"].is_string());

    // Disk config & live v1 resolution intact
    let disk_after_reject = std::fs::read_to_string(dir.path().join("config.yaml")).unwrap();
    assert_eq!(disk_before, disk_after_reject);

    let (st, _, tr_v1) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/trace/test",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({ "qname": "check-v1.test", "qtype": "A" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(tr_v1["answers"].to_string().contains("198.51.100.11"));

    // 3. Apply valid v2 config -> takes effect immediately
    let mut cfg_v2 = build_test_config(dir.path(), up_v2);
    cfg_v2.auth = AuthConfig::default();
    let (st, _, _) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/config/apply",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::to_value(&cfg_v2).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, tr_v2) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/trace/test",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({ "qname": "check-v2.test", "qtype": "A" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(tr_v2["answers"].to_string().contains("198.51.100.22"));

    // 4. Path traversal guard on geodata/update (both relative `../` and absolute `..` bypasses)
    for bad_target in [
        "../escape.dat",
        "rules/../../escape.dat",
        "/data/rules/../../etc/passwd",
    ] {
        let (st, _, _) = http_json(
            api_addr,
            Method::POST,
            "/api/v1/geodata/update",
            Some(("authorization", &auth_hdr)),
            Some(serde_json::json!({
                "url": "https://example.com/geosite.dat",
                "target_path": bad_target
            })),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for {bad_target}");
    }

    // 5. Concurrent quick-action (10 simultaneous block requests) -> zero lost writes & hot-reload works!
    let mut qa_tasks = Vec::new();
    for i in 0..10 {
        let auth_hdr = auth_hdr.clone();
        qa_tasks.push(tokio::spawn(async move {
            http_json(
                api_addr,
                Method::POST,
                "/api/v1/rules/quick-action",
                Some(("authorization", &auth_hdr)),
                Some(serde_json::json!({
                    "action": "block",
                    "domain": format!("conc-ad-{i}.example")
                })),
            )
            .await
        }));
    }
    for t in qa_tasks {
        let (st, _, res) = t.await.unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(res["changed"], true);
    }

    let adblock_disk = std::fs::read_to_string(dir.path().join("rules/adblock.txt")).unwrap();
    for i in 0..10 {
        assert!(
            adblock_disk.contains(&format!("||conc-ad-{i}.example^")),
            "concurrent quick-action lost write for conc-ad-{i}.example"
        );
    }

    let (st, _, tr_blocked) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/trace/test",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({ "qname": "conc-ad-7.example", "qtype": "A" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(tr_blocked["rejected"], true);
}

#[tokio::test]
async fn cache_pagination_evict_flush_logs_trace_and_ws_live_events() {
    let dir = tempfile::tempdir().unwrap();
    let up_addr = spawn_mock_udp_dns(Ipv4Addr::new(93, 184, 216, 34)).await;
    let cfg = build_test_config(dir.path(), up_addr);
    let (api_addr, state) = spawn_api_server(dir.path(), cfg).await;

    let (st, _, setup) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/auth/setup",
        None,
        Some(serde_json::json!({ "password": "ws-test-password" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let jwt = setup["token"].as_str().unwrap().to_string();
    let auth_hdr = format!("Bearer {jwt}");

    // Connect authenticated WebSocket to `/api/v1/ws/live?topics=metrics,logs`
    let mut ws = TcpStream::connect(api_addr).await.unwrap();
    let ws_key = B64.encode(b"haruka-adv-ws-16");
    let req_raw = format!(
        "GET /api/v1/ws/live?topics=metrics,logs&token={jwt} HTTP/1.1\r\n\
         Host: {api_addr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    ws.write_all(req_raw.as_bytes()).await.unwrap();

    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(3), ws.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            assert!(String::from_utf8_lossy(&buf[..pos]).starts_with("HTTP/1.1 101"));
            buf.drain(..pos + 4);
            break;
        }
    }

    // Generate 3 distinct cached DNS queries via execute_wire_query
    for domain in ["p1.ws.example", "p2.ws.example", "p3.ws.example"] {
        let qwire = DnsPacket::from_message(
            DnsPacket::new_query(10, domain, RecordType::A)
                .unwrap()
                .into_message(),
        )
        .to_bytes()
        .unwrap();
        execute_wire_query(
            &state.runtime,
            "main",
            &qwire,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            53000,
            InboundProtocol::Udp,
            "udp_test",
        )
        .await
        .unwrap();
    }

    // Verify WS pushes both metrics.tick and log.entry
    let mut saw_metrics = false;
    let mut saw_log = false;
    for _ in 0..10 {
        let text = read_ws_text_frame(&mut ws, &mut buf).await;
        let msg: Value = serde_json::from_str(&text).unwrap();
        match msg["type"].as_str() {
            Some("metrics.tick") => saw_metrics = true,
            Some("log.entry") if msg["data"]["qname"] == "p3.ws.example" => saw_log = true,
            _ => {}
        }
        if saw_metrics && saw_log {
            break;
        }
    }
    assert!(saw_metrics && saw_log, "expected metrics.tick and log.entry on WS");

    // Verify /api/v1/logs + /api/v1/logs/{id}/trace
    let (st, _, logs) = http_json(
        api_addr,
        Method::GET,
        "/api/v1/logs?q=p2.ws.example",
        Some(("authorization", &auth_hdr)),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(logs["total"], 1);
    let trace_id = logs["items"][0]["trace_id"].as_str().unwrap().to_string();

    let (st, _, trace_res) = http_json(
        api_addr,
        Method::GET,
        &format!("/api/v1/logs/{trace_id}/trace"),
        Some(("authorization", &auth_hdr)),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!trace_res["trace"]["spans"].as_array().unwrap().is_empty());

    // Cache pagination (page_size=2, status=fresh) -> evict 1 -> flush all
    let (st, _, page1) = http_json(
        api_addr,
        Method::GET,
        "/api/v1/cache?status=fresh&page=1&page_size=2",
        Some(("authorization", &auth_hdr)),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(page1["total"], 3);
    assert_eq!(page1["entries"].as_array().unwrap().len(), 2);

    let first_key = page1["entries"][0]["display_key"].as_str().unwrap();
    let (st, _, evict_res) = http_json(
        api_addr,
        Method::DELETE,
        "/api/v1/cache/entry",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({ "display_key": first_key })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(evict_res["evicted"], true);

    let (st, _, flush_res) = http_json(
        api_addr,
        Method::POST,
        "/api/v1/cache/flush",
        Some(("authorization", &auth_hdr)),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(flush_res["flushed"], true);

    let (st, _, after_flush) = http_json(
        api_addr,
        Method::GET,
        "/api/v1/cache",
        Some(("authorization", &auth_hdr)),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(after_flush["total"], 0);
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
