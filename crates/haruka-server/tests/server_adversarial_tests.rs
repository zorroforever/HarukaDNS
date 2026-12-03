use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use haruka_cache::CacheManager;
use haruka_pipeline::{
    CacheConfig, HarukaConfig, ListenerConfig, ListenerProtocol, NodeConfig, PipelineEdge,
    PipelineGraph, PipelineNode, RejectAction, RuleMatchMode, RuleSetConfig, RuleSetKind,
    RuleSource, TlsConfig, UpstreamEndpointConfig,
};
use haruka_proto::{DnsPacket, SpanStatus, extract_response_ips};
use haruka_rules::{RuleRegistry, write_file_atomic};
use haruka_server::{
    DotServer, QueryLogRecord, QueryObserver, RuntimeSnapshot, ServerManager, TcpServer,
};
use haruka_upstream::{
    build_tls_connector, build_transport_with_ca, install_crypto_provider, parse_server_name,
    read_dns_frame, write_dns_frame,
};
use hickory_proto::rr::RecordType;
use rcgen::generate_simple_self_signed;
use tempfile::tempdir;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

#[derive(Default)]
struct TraceObserver {
    records: Mutex<Vec<QueryLogRecord>>,
}

impl TraceObserver {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    async fn take_all(&self) -> Vec<QueryLogRecord> {
        std::mem::take(&mut *self.records.lock().await)
    }
}

impl QueryObserver for TraceObserver {
    fn on_query_completed(&self, record: QueryLogRecord) {
        if let Ok(mut guard) = self.records.try_lock() {
            guard.push(record);
        }
    }
}

fn make_hosts_config(hosts_path: &str) -> HarukaConfig {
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
    cfg.pipelines.insert(
        "main".into(),
        PipelineGraph {
            nodes: vec![
                PipelineNode::new("entry", NodeConfig::Entry {}),
                PipelineNode::new("hosts", NodeConfig::Hosts {
                    rule_set_id: "hosts".into(),
                    ttl: 300,
                }),
                PipelineNode::new("accept", NodeConfig::Accept {}),
                PipelineNode::new("rej", NodeConfig::Reject {
                    action: RejectAction::Nxdomain,
                    block_type65_only: false,
                    ttl: 60,
                }),
            ],
            edges: vec![
                PipelineEdge::new("entry", "next", "hosts"),
                PipelineEdge::new("hosts", "hit", "accept"),
                PipelineEdge::new("hosts", "miss", "rej"),
            ],
        },
    );
    cfg
}

#[tokio::test]
async fn tcp_and_dot_survive_malformed_short_frames_and_half_open_connections() {
    install_crypto_provider();
    let dir = tempdir().unwrap();
    let hosts_path = dir.path().join("hosts.txt");
    write_file_atomic(&hosts_path, "10.10.20.30 ok.test\n").unwrap();

    let cert = generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let cert_path = dir.path().join("dot.crt");
    let key_path = dir.path().join("dot.key");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

    let cfg = Arc::new(make_hosts_config("hosts.txt"));
    let rules = Arc::new(RuleRegistry::new(dir.path(), cfg.rule_sets.clone()));
    let caches = Arc::new(CacheManager::from_configs(dir.path(), &cfg.caches));
    let upstreams = Arc::new(
        haruka_upstream::UpstreamPoolManager::from_configs(&cfg.upstream_groups, &cfg.proxies)
            .unwrap(),
    );
    let deps = haruka_pipeline::PipelineRuntimeDeps::new(rules, caches, upstreams);
    let shared_rt = RuntimeSnapshot::compile(cfg, deps, None)
        .unwrap()
        .into_shared();

    let shutdown = tokio_util::sync::CancellationToken::new();

    // 1. Bind TcpServer & DotServer
    let tcp_srv = TcpServer::bind(
        &ListenerConfig {
            id: "tcp".into(),
            protocol: ListenerProtocol::Tcp,
            listen: "127.0.0.1:0".into(),
            enabled: true,
            pipeline: "main".into(),
            tls: None,
            doh_path: None,
        },
        shared_rt.clone(),
        shutdown.clone(),
    )
    .await
    .unwrap();
    let tcp_addr = tcp_srv.local_addr();

    let dot_srv = DotServer::bind(
        &ListenerConfig {
            id: "dot".into(),
            protocol: ListenerProtocol::Dot,
            listen: "127.0.0.1:0".into(),
            enabled: true,
            pipeline: "main".into(),
            tls: Some(TlsConfig {
                cert_path: cert_path.display().to_string(),
                key_path: key_path.display().to_string(),
            }),
            doh_path: None,
        },
        shared_rt,
        shutdown.clone(),
    )
    .await
    .unwrap();
    let dot_addr = dot_srv.local_addr();

    // Send malformed frames & half-open connections to TcpServer:
    // a) 0-length frame (0x00, 0x00)
    {
        let mut s = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
        let _ = s.write_all(&[0x00, 0x00]).await;
    }
    // b) 1-byte truncated length prefix (0x00) + immediate close
    {
        let mut s = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
        let _ = s.write_all(&[0x00]).await;
    }
    // c) Half-open silent connection held open while legitimate queries run
    let _half_open_tcp = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();

    // Send malformed frame & half-open TLS connection to DotServer:
    let connector = build_tls_connector(vec![b"dot".to_vec()], Some(&cert_path), false).unwrap();
    {
        let tcp = tokio::net::TcpStream::connect(dot_addr).await.unwrap();
        let mut tls = connector
            .connect(parse_server_name("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let _ = tls.write_all(&[0x00, 0x03, 0xFF, 0xEE]).await; // truncated body
    }
    let _half_open_dot = tokio::net::TcpStream::connect(dot_addr).await.unwrap();

    // Legitimate TCP + DoT queries MUST succeed immediately without blocking!
    let req = DnsPacket::new_query(0x7777, "ok.test", RecordType::A)
        .unwrap()
        .into_message();
    let tcp_client = build_transport_with_ca(
        &UpstreamEndpointConfig {
            id: "c_tcp".into(),
            url: format!("tcp://{tcp_addr}"),
            bootstrap: None,
            timeout_ms: Some(2000),
            insecure_skip_verify: false,
        },
        2000,
        &[],
        None,
        None,
    )
    .unwrap();
    let r_tcp = tcp_client.exchange(&req).await.unwrap();
    assert_eq!(extract_response_ips(&r_tcp), vec![IpAddr::V4(Ipv4Addr::new(10, 10, 20, 30))]);

    let dot_client = build_transport_with_ca(
        &UpstreamEndpointConfig {
            id: "c_dot".into(),
            url: format!("tls://localhost:{}", dot_addr.port()),
            bootstrap: None,
            timeout_ms: Some(2000),
            insecure_skip_verify: false,
        },
        2000,
        &[],
        None,
        Some(cert_path),
    )
    .unwrap();
    let r_dot = dot_client.exchange(&req).await.unwrap();
    assert_eq!(extract_response_ips(&r_dot), vec![IpAddr::V4(Ipv4Addr::new(10, 10, 20, 30))]);

    shutdown.cancel();
    tcp_srv.wait().await;
    dot_srv.wait().await;
}

#[tokio::test]
async fn tcp_single_connection_pipelining_multiple_frames() {
    let dir = tempdir().unwrap();
    let hosts_path = dir.path().join("hosts.txt");
    write_file_atomic(&hosts_path, "10.0.0.55 pipe.test\n").unwrap();

    let cfg = Arc::new(make_hosts_config("hosts.txt"));
    let rules = Arc::new(RuleRegistry::new(dir.path(), cfg.rule_sets.clone()));
    let caches = Arc::new(CacheManager::from_configs(dir.path(), &cfg.caches));
    let upstreams = Arc::new(
        haruka_upstream::UpstreamPoolManager::from_configs(&cfg.upstream_groups, &cfg.proxies)
            .unwrap(),
    );
    let deps = haruka_pipeline::PipelineRuntimeDeps::new(rules, caches, upstreams);
    let shared_rt = RuntimeSnapshot::compile(cfg, deps, None)
        .unwrap()
        .into_shared();

    let shutdown = tokio_util::sync::CancellationToken::new();
    let tcp_srv = TcpServer::bind(
        &ListenerConfig {
            id: "tcp".into(),
            protocol: ListenerProtocol::Tcp,
            listen: "127.0.0.1:0".into(),
            enabled: true,
            pipeline: "main".into(),
            tls: None,
            doh_path: None,
        },
        shared_rt,
        shutdown.clone(),
    )
    .await
    .unwrap();

    let mut conn = tokio::net::TcpStream::connect(tcp_srv.local_addr())
        .await
        .unwrap();

    // Write 6 DNS frames back-to-back on a single TCP connection.
    for id in 0x1001..=0x1006u16 {
        let wire = DnsPacket::new_query(id, "pipe.test", RecordType::A)
            .unwrap()
            .to_bytes()
            .unwrap();
        write_dns_frame(&mut conn, &wire).await.unwrap();
    }

    // Read all 6 responses and verify each ID & IP.
    let mut seen_ids = HashMap::new();
    for _ in 0..6 {
        let frame = read_dns_frame(&mut conn).await.unwrap();
        let resp = DnsPacket::from_bytes(&frame).unwrap().into_message();
        seen_ids.insert(resp.metadata.id, extract_response_ips(&resp));
    }
    for id in 0x1001..=0x1006u16 {
        assert_eq!(
            seen_ids.get(&id),
            Some(&vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 55))])
        );
    }

    drop(conn);
    shutdown.cancel();
    tcp_srv.wait().await;
}

#[tokio::test]
async fn server_manager_arcswap_hotswap_adds_adblock_and_observer_captures_query_trace() {
    install_crypto_provider();
    let dir = tempdir().unwrap();

    let cert = generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let cert_path = dir.path().join("srv.crt");
    let key_path = dir.path().join("srv.key");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

    let hosts_path = dir.path().join("hosts.txt");
    let adblock_path = dir.path().join("adblock.txt");
    write_file_atomic(&hosts_path, "114.114.114.114 ads.hot.test\n").unwrap();
    write_file_atomic(&adblock_path, "||other-ad.test^\n").unwrap();

    let build_cfg = || {
        let mut cfg = HarukaConfig::default();
        cfg.rule_sets.insert(
            "hosts".into(),
            RuleSetConfig {
                kind: RuleSetKind::Hosts,
                source: RuleSource::File {
                    path: "hosts.txt".into(),
                },
            },
        );
        cfg.rule_sets.insert(
            "adblock".into(),
            RuleSetConfig {
                kind: RuleSetKind::Adblock,
                source: RuleSource::File {
                    path: "adblock.txt".into(),
                },
            },
        );
        cfg.caches.insert("c1".into(), CacheConfig::default());
        cfg.pipelines.insert(
            "main".into(),
            PipelineGraph {
                nodes: vec![
                    PipelineNode::new("entry", NodeConfig::Entry {}),
                    PipelineNode::new("route_ad", NodeConfig::RuleRouter {
                        domain_rule_sets: vec!["adblock".into()],
                        qtypes: vec![],
                        client_ip_rule_sets: vec![],
                        protocols: vec![],
                        match_mode: RuleMatchMode::Any,
                    }),
                    PipelineNode::new("reject_ad", NodeConfig::Reject {
                        action: RejectAction::NullIp,
                        block_type65_only: false,
                        ttl: 60,
                    }),
                    PipelineNode::new("hosts", NodeConfig::Hosts {
                        rule_set_id: "hosts".into(),
                        ttl: 300,
                    }),
                    PipelineNode::new("accept", NodeConfig::Accept {}),
                ],
                edges: vec![
                    PipelineEdge::new("entry", "next", "route_ad"),
                    PipelineEdge::new("route_ad", "match", "reject_ad"),
                    PipelineEdge::new("route_ad", "miss", "hosts"),
                    PipelineEdge::new("hosts", "hit", "accept"),
                    PipelineEdge::new("hosts", "miss", "accept"),
                ],
            },
        );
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
                id: "doh".into(),
                protocol: ListenerProtocol::Doh,
                listen: "127.0.0.1:0".into(),
                enabled: true,
                pipeline: "main".into(),
                tls: Some(TlsConfig {
                    cert_path: cert_path.display().to_string(),
                    key_path: key_path.display().to_string(),
                }),
                doh_path: Some("/dns-query".into()),
            },
        ];
        cfg
    };

    let cfg = Arc::new(build_cfg());
    let rules = Arc::new(RuleRegistry::new(dir.path(), cfg.rule_sets.clone()));
    let caches = Arc::new(CacheManager::from_configs(dir.path(), &cfg.caches));
    let upstreams = Arc::new(
        haruka_upstream::UpstreamPoolManager::from_configs(&cfg.upstream_groups, &cfg.proxies)
            .unwrap(),
    );
    let deps = haruka_pipeline::PipelineRuntimeDeps::new(rules.clone(), caches, upstreams);
    let observer = TraceObserver::new();

    let shared_rt = RuntimeSnapshot::compile(cfg.clone(), deps.clone(), Some(observer.clone()))
        .unwrap()
        .into_shared();
    let srv_mgr = ServerManager::start(&cfg.listeners, shared_rt.clone())
        .await
        .unwrap();
    let addrs = srv_mgr.bound_addrs();

    let udp_client = build_transport_with_ca(
        &UpstreamEndpointConfig {
            id: "c_udp".into(),
            url: format!("udp://{}", addrs["udp"]),
            bootstrap: None,
            timeout_ms: Some(2000),
            insecure_skip_verify: false,
        },
        2000,
        &[],
        None,
        None,
    )
    .unwrap();

    let doh_client = build_transport_with_ca(
        &UpstreamEndpointConfig {
            id: "c_doh".into(),
            url: format!("https://localhost:{}/dns-query", addrs["doh"].port()),
            bootstrap: None,
            timeout_ms: Some(2000),
            insecure_skip_verify: false,
        },
        2000,
        &[],
        None,
        Some(cert_path),
    )
    .unwrap();

    let req = DnsPacket::new_query(0x4242, "ads.hot.test", RecordType::A)
        .unwrap()
        .into_message();

    // 1. Before hot-swap: `ads.hot.test` resolves to 114.114.114.114.
    let r_before = udp_client.exchange(&req).await.unwrap();
    assert_eq!(
        extract_response_ips(&r_before),
        vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]
    );
    let logs_before = observer.take_all().await;
    assert_eq!(logs_before.len(), 1);
    assert!(!logs_before[0].rejected);
    assert!(logs_before[0].trace.spans.iter().any(|s| s.node_id == "hosts" && s.status == SpanStatus::Hit));

    // 2. Hot-swap RuntimeSnapshot adding `||ads.hot.test^` to AdBlock rule set!
    write_file_atomic(&adblock_path, "||other-ad.test^\n||ads.hot.test^\n").unwrap();
    let mut new_rs = BTreeMap::new();
    new_rs.insert(
        "hosts".into(),
        RuleSetConfig {
            kind: RuleSetKind::Hosts,
            source: RuleSource::File {
                path: "hosts.txt".into(),
            },
        },
    );
    new_rs.insert(
        "adblock".into(),
        RuleSetConfig {
            kind: RuleSetKind::Adblock,
            source: RuleSource::File {
                path: "adblock.txt".into(),
            },
        },
    );
    rules.update_configs(new_rs).await;
    let new_snap = RuntimeSnapshot::compile(cfg, deps, Some(observer.clone())).unwrap();
    shared_rt.store(Arc::new(new_snap));

    // 3. Immediately after hot-swap: both UDP and DoH return 0.0.0.0 and QueryObserver captures full QueryTrace!
    let r_after_udp = udp_client.exchange(&req).await.unwrap();
    let r_after_doh = doh_client.exchange(&req).await.unwrap();
    assert_eq!(extract_response_ips(&r_after_udp), vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]);
    assert_eq!(extract_response_ips(&r_after_doh), vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]);

    let logs_after = observer.take_all().await;
    assert_eq!(logs_after.len(), 2);
    for rec in &logs_after {
        assert!(rec.rejected);
        assert_eq!(rec.trace.final_rcode.as_deref(), Some("NOERROR"));
        assert!(
            rec.trace
                .spans
                .iter()
                .any(|s| s.node_id == "route_ad" && s.status == SpanStatus::Matched)
        );
        assert!(
            rec.trace
                .spans
                .iter()
                .any(|s| s.node_id == "reject_ad" && s.status == SpanStatus::Rejected)
        );
    }

    // 4. Graceful shutdown exits cleanly.
    srv_mgr.shutdown().await;
}
