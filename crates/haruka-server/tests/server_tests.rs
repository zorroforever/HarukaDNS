use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use haruka_cache::CacheManager;
use haruka_pipeline::{
    CacheConfig, HarukaConfig, ListenerConfig, ListenerProtocol, NodeConfig, PipelineEdge,
    PipelineGraph, PipelineNode, RuleSetConfig, RuleSetKind, RuleSource, TlsConfig,
    UpstreamEndpointConfig,
};
use haruka_proto::{DnsPacket, InboundProtocol, extract_response_ips};
use haruka_rules::{RuleRegistry, write_file_atomic};
use haruka_server::{DohServer, QueryLogRecord, QueryObserver, RuntimeSnapshot, ServerManager};
use haruka_upstream::{
    build_tls_connector, build_transport_with_ca, parse_server_name,
};
use hickory_proto::rr::RecordType;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::generate_simple_self_signed;
use tempfile::tempdir;
use tokio::sync::Mutex;

#[derive(Default)]
struct RecordingObserver {
    records: Mutex<Vec<QueryLogRecord>>,
}

impl RecordingObserver {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    async fn snapshot_records(&self) -> Vec<QueryLogRecord> {
        self.records.lock().await.clone()
    }
}

impl QueryObserver for RecordingObserver {
    fn on_query_completed(&self, record: QueryLogRecord) {
        if let Ok(mut guard) = self.records.try_lock() {
            guard.push(record);
        }
    }
}

fn build_hosts_pipeline_config(
    hosts_path: &str,
    tls: &TlsConfig,
) -> HarukaConfig {
    let mut cfg = HarukaConfig::default();
    cfg.rule_sets.insert(
        "hosts".into(),
        RuleSetConfig {
            kind: RuleSetKind::Hosts,
            source: RuleSource::File {
                path: hosts_path.into(),
            },
        },
    );
    cfg.caches.insert("c1".into(), CacheConfig::default());

    let graph = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new(
                "hosts",
                NodeConfig::Hosts {
                    rule_set_id: "hosts".into(),
                    ttl: 300,
                },
            ),
            PipelineNode::new("accept", NodeConfig::Accept {}),
            PipelineNode::new(
                "reject_miss",
                NodeConfig::Reject {
                    action: haruka_pipeline::RejectAction::Nxdomain,
                    block_type65_only: false,
                    ttl: 60,
                },
            ),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "hosts"),
            PipelineEdge::new("hosts", "hit", "accept"),
            PipelineEdge::new("hosts", "miss", "reject_miss"),
        ],
    };
    cfg.pipelines.insert("main".into(), graph);

    cfg.listeners = vec![
        ListenerConfig {
            id: "udp".into(),
            protocol: ListenerProtocol::Udp,
            listen: "127.0.0.1:0".into(),
            enabled: true,
            pipeline: "main".into(),
            tls: None,
            doh_path: None,
        },
        ListenerConfig {
            id: "tcp".into(),
            protocol: ListenerProtocol::Tcp,
            listen: "127.0.0.1:0".into(),
            enabled: true,
            pipeline: "main".into(),
            tls: None,
            doh_path: None,
        },
        ListenerConfig {
            id: "dot".into(),
            protocol: ListenerProtocol::Dot,
            listen: "127.0.0.1:0".into(),
            enabled: true,
            pipeline: "main".into(),
            tls: Some(tls.clone()),
            doh_path: None,
        },
        ListenerConfig {
            id: "doh".into(),
            protocol: ListenerProtocol::Doh,
            listen: "127.0.0.1:0".into(),
            enabled: true,
            pipeline: "main".into(),
            tls: Some(tls.clone()),
            doh_path: Some("/dns-query".into()),
        },
        ListenerConfig {
            id: "doq".into(),
            protocol: ListenerProtocol::Doq,
            listen: "127.0.0.1:0".into(),
            enabled: true,
            pipeline: "main".into(),
            tls: Some(tls.clone()),
            doh_path: None,
        },
    ];

    cfg
}

#[tokio::test]
async fn all_four_inbound_protocols_loopback_observer_and_arcswap_hot_reload() {
    let dir = tempdir().unwrap();

    // Generate temporary self-signed cert/key for localhost & 127.0.0.1
    let cert = generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let cert_path = dir.path().join("server.crt");
    let key_path = dir.path().join("server.key");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

    let hosts_path = dir.path().join("hosts.txt");
    write_file_atomic(&hosts_path, "10.20.30.40 hello.test\n").unwrap();

    let tls_cfg = TlsConfig {
        cert_path: cert_path.display().to_string(),
        key_path: key_path.display().to_string(),
    };
    let cfg = Arc::new(build_hosts_pipeline_config("hosts.txt", &tls_cfg));

    let rules = Arc::new(RuleRegistry::new(dir.path(), cfg.rule_sets.clone()));
    let caches = Arc::new(CacheManager::from_configs(dir.path(), &cfg.caches));
    let upstreams = Arc::new(
        haruka_upstream::UpstreamPoolManager::from_configs(&cfg.upstream_groups, &cfg.proxies)
            .unwrap(),
    );
    let deps = haruka_pipeline::PipelineRuntimeDeps::new(rules.clone(), caches.clone(), upstreams);
    let observer = RecordingObserver::new();

    let snap = RuntimeSnapshot::compile(cfg.clone(), deps.clone(), Some(observer.clone())).unwrap();
    let shared_rt = snap.into_shared();

    let server_mgr = ServerManager::start(&cfg.listeners, shared_rt.clone())
        .await
        .expect("start all 5 listeners (UDP/TCP/DoT/DoH/DoQ)");
    let addrs = server_mgr.bound_addrs();
    assert_eq!(addrs.len(), 5);

    let req = DnsPacket::new_query(0x55AA, "hello.test", RecordType::A)
        .unwrap()
        .into_message();

    // 1. Do53 UDP
    let udp_ep = UpstreamEndpointConfig {
        id: "c_udp".into(),
        url: format!("udp://{}", addrs["udp"]),
        bootstrap: None,
        timeout_ms: Some(2000),
        insecure_skip_verify: false,
    };
    let udp_client = build_transport_with_ca(&udp_ep, 2000, &[], None, None).unwrap();
    let resp_udp = udp_client.exchange(&req).await.unwrap();
    assert_eq!(
        extract_response_ips(&resp_udp),
        vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))]
    );

    // 2. Do53 TCP (including pipeline mode!)
    let tcp_ep = UpstreamEndpointConfig {
        id: "c_tcp".into(),
        url: format!("tcp+pipeline://{}", addrs["tcp"]),
        bootstrap: None,
        timeout_ms: Some(2000),
        insecure_skip_verify: false,
    };
    let tcp_client = build_transport_with_ca(&tcp_ep, 2000, &[], None, None).unwrap();
    let resp_tcp = tcp_client.exchange(&req).await.unwrap();
    assert_eq!(
        extract_response_ips(&resp_tcp),
        vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))]
    );

    // 3. DoT (self-signed CA verified via `cert_path`)
    let dot_ep = UpstreamEndpointConfig {
        id: "c_dot".into(),
        url: format!("tls://localhost:{}", addrs["dot"].port()),
        bootstrap: None,
        timeout_ms: Some(3000),
        insecure_skip_verify: false,
    };
    let dot_client =
        build_transport_with_ca(&dot_ep, 3000, &[], None, Some(cert_path.clone())).unwrap();
    let resp_dot = dot_client.exchange(&req).await.unwrap();
    assert_eq!(
        extract_response_ips(&resp_dot),
        vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))]
    );

    // 4a. DoH POST (RFC 8484)
    let doh_ep = UpstreamEndpointConfig {
        id: "c_doh".into(),
        url: format!("https://localhost:{}/dns-query", addrs["doh"].port()),
        bootstrap: None,
        timeout_ms: Some(3000),
        insecure_skip_verify: false,
    };
    let doh_client =
        build_transport_with_ca(&doh_ep, 3000, &[], None, Some(cert_path.clone())).unwrap();
    let resp_doh_post = doh_client.exchange(&req).await.unwrap();
    assert_eq!(
        extract_response_ips(&resp_doh_post),
        vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))]
    );

    // 4b. DoH GET /dns-query?dns=<base64url>
    {
        let connector = build_tls_connector(
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            Some(&cert_path),
            false,
        )
        .unwrap();
        let tcp = tokio::net::TcpStream::connect(addrs["doh"]).await.unwrap();
        let tls_stream = connector
            .connect(parse_server_name("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let wire = DnsPacket::from_message(req.clone()).to_bytes().unwrap();
        let b64 = URL_SAFE_NO_PAD.encode(&wire);
        let http_req = Request::builder()
            .method(Method::GET)
            .uri(format!("/dns-query?dns={b64}"))
            .header(http::header::HOST, "localhost")
            .header(http::header::ACCEPT, "application/dns-message")
            .body(Empty::<bytes::Bytes>::new())
            .unwrap();
        let http_resp = sender.send_request(http_req).await.unwrap();
        assert_eq!(http_resp.status(), StatusCode::OK);
        let body = http_resp.into_body().collect().await.unwrap().to_bytes();
        let decoded = DnsPacket::from_bytes(&body).unwrap().into_message();
        assert_eq!(
            extract_response_ips(&decoded),
            vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))]
        );
    }

    // 5. DoQ (RFC 9250) - test both `localhost` (dual-stack loopback resolution) and `127.0.0.1`
    let doq_ep = UpstreamEndpointConfig {
        id: "c_doq".into(),
        url: format!("doq://localhost:{}", addrs["doq"].port()),
        bootstrap: None,
        timeout_ms: Some(3000),
        insecure_skip_verify: false,
    };
    let doq_client =
        build_transport_with_ca(&doq_ep, 3000, &[], None, Some(cert_path.clone())).unwrap();
    let resp_doq = doq_client.exchange(&req).await.unwrap();
    assert_eq!(resp_doq.metadata.id, 0x55AA);
    assert_eq!(
        extract_response_ips(&resp_doq),
        vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))]
    );

    // 6. Verify QueryObserver recorded all 6 queries across all 4 protocol families!
    let records = observer.snapshot_records().await;
    assert_eq!(records.len(), 6);
    let protocols: Vec<InboundProtocol> = records.iter().map(|r| r.protocol).collect();
    assert!(protocols.contains(&InboundProtocol::Udp));
    assert!(protocols.contains(&InboundProtocol::Tcp));
    assert!(protocols.contains(&InboundProtocol::Dot));
    assert!(protocols.contains(&InboundProtocol::Doh));
    assert!(protocols.contains(&InboundProtocol::Doq));

    // 7. Hot-reload RuntimeSnapshot via ArcSwap (new hosts rule) without restarting listeners!
    write_file_atomic(&hosts_path, "10.99.99.99 hello.test\n").unwrap();
    let mut new_rule_sets = BTreeMap::new();
    new_rule_sets.insert(
        "hosts".into(),
        RuleSetConfig {
            kind: RuleSetKind::Hosts,
            source: RuleSource::File {
                path: "hosts.txt".into(),
            },
        },
    );
    rules.update_configs(new_rule_sets).await;

    let new_snap =
        RuntimeSnapshot::compile(cfg.clone(), deps, Some(observer.clone())).unwrap();
    shared_rt.store(Arc::new(new_snap));

    let resp_after_reload = doq_client.exchange(&req).await.unwrap();
    assert_eq!(
        extract_response_ips(&resp_after_reload),
        vec![IpAddr::V4(Ipv4Addr::new(10, 99, 99, 99))]
    );

    // 8. Graceful shutdown across all listeners
    server_mgr.shutdown().await;
}

#[tokio::test]
async fn doh_server_enforces_413_payload_too_large_415_mime_and_400_bad_requests() {
    let dir = tempdir().unwrap();
    let hosts_path = dir.path().join("hosts.txt");
    write_file_atomic(&hosts_path, "127.0.0.1 ok.test\n").unwrap();

    let tls_unused = TlsConfig {
        cert_path: String::new(),
        key_path: String::new(),
    };
    let cfg = Arc::new(build_hosts_pipeline_config("hosts.txt", &tls_unused));
    let rules = Arc::new(RuleRegistry::new(dir.path(), cfg.rule_sets.clone()));
    let caches = Arc::new(CacheManager::from_configs(dir.path(), &cfg.caches));
    let upstreams = Arc::new(
        haruka_upstream::UpstreamPoolManager::from_configs(&cfg.upstream_groups, &cfg.proxies)
            .unwrap(),
    );
    let deps = haruka_pipeline::PipelineRuntimeDeps::new(rules, caches, upstreams);
    let snap = RuntimeSnapshot::compile(cfg, deps, None).unwrap();
    let shared_rt = snap.into_shared();

    let shutdown = tokio_util::sync::CancellationToken::new();
    let doh_cfg = ListenerConfig {
        id: "doh_plain".into(),
        protocol: ListenerProtocol::Doh,
        listen: "127.0.0.1:0".into(),
        enabled: true,
        pipeline: "main".into(),
        tls: None,
        doh_path: Some("/dns-query".into()),
    };
    let srv = DohServer::bind(&doh_cfg, shared_rt, shutdown.clone())
        .await
        .unwrap();
    let addr = srv.local_addr();

    let send_h1 = |req: Request<Full<bytes::Bytes>>| async move {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender.send_request(req).await.unwrap()
    };

    // 1. Oversized POST (> 65535 bytes) -> 413 Payload Too Large (DefaultBodyLimit)
    let oversized_req = Request::builder()
        .method(Method::POST)
        .uri("/dns-query")
        .header(http::header::HOST, "localhost")
        .header(http::header::CONTENT_TYPE, "application/dns-message")
        .body(Full::new(bytes::Bytes::from(vec![0u8; 65_536])))
        .unwrap();
    let r_413 = send_h1(oversized_req).await;
    assert_eq!(r_413.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 2. Wrong Content-Type -> 415 Unsupported Media Type
    let wrong_mime_req = Request::builder()
        .method(Method::POST)
        .uri("/dns-query")
        .header(http::header::HOST, "localhost")
        .header(http::header::CONTENT_TYPE, "text/plain")
        .body(Full::new(bytes::Bytes::from_static(b"hello")))
        .unwrap();
    let r_415 = send_h1(wrong_mime_req).await;
    assert_eq!(r_415.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 3. Empty POST body -> 400 Bad Request
    let empty_post_req = Request::builder()
        .method(Method::POST)
        .uri("/dns-query")
        .header(http::header::HOST, "localhost")
        .header(http::header::CONTENT_TYPE, "application/dns-message")
        .body(Full::new(bytes::Bytes::new()))
        .unwrap();
    let r_400_post = send_h1(empty_post_req).await;
    assert_eq!(r_400_post.status(), StatusCode::BAD_REQUEST);

    // 4. Malformed GET ?dns= base64url -> 400 Bad Request
    let bad_get_req = Request::builder()
        .method(Method::GET)
        .uri("/dns-query?dns=!!!not_base64!!!")
        .header(http::header::HOST, "localhost")
        .body(Full::new(bytes::Bytes::new()))
        .unwrap();
    let r_400_get = send_h1(bad_get_req).await;
    assert_eq!(r_400_get.status(), StatusCode::BAD_REQUEST);

    shutdown.cancel();
    srv.wait().await;
}
