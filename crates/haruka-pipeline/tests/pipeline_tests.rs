use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use haruka_pipeline::{
    CacheLookupResult, CacheProvider, CloudflareModifierConfig, CloudflarePresetConfig,
    HarukaConfig, Ipv6Policy, ListenerConfig, ListenerProtocol, NodeConfig, PipelineEdge,
    PipelineError, PipelineExecutor, PipelineGraph, PipelineNode, PipelineResult,
    PipelineRuntimeDeps, PresetProfile, PresetScenario, ProxyConfig, ProxyKind, RejectAction,
    RuleMatchMode, RuleProvider, UpstreamEndpointConfig, UpstreamGroupConfig, UpstreamProvider,
    UpstreamResponse, ValidationCode, compile_preset, compile_preset_to_config, validate_config,
    validate_pipeline,
};
use haruka_proto::{
    DnsPacket, InboundProtocol, QueryContext, SpanStatus, build_ip_response, build_noerror,
    extract_response_ips, parse_fqdn,
};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use tokio::sync::RwLock;

// ============================================================================
// Offline Mock Providers
// ============================================================================

#[derive(Default)]
struct MockRules {
    domains: HashMap<String, HashSet<String>>,
    ips: HashMap<String, HashSet<IpAddr>>,
    hosts: HashMap<String, HashMap<String, Vec<IpAddr>>>,
    redirects: HashMap<String, HashMap<String, String>>,
}

#[async_trait]
impl RuleProvider for MockRules {
    async fn match_domain(&self, rule_set_id: &str, domain: &str) -> PipelineResult<bool> {
        Ok(self
            .domains
            .get(rule_set_id)
            .map(|set| {
                set.iter()
                    .any(|rule| domain == rule || domain.ends_with(&format!(".{rule}")))
            })
            .unwrap_or(false))
    }

    async fn match_ip(&self, rule_set_id: &str, ip: IpAddr) -> PipelineResult<bool> {
        Ok(self
            .ips
            .get(rule_set_id)
            .map(|set| set.contains(&ip))
            .unwrap_or(false))
    }

    async fn lookup_hosts(
        &self,
        rule_set_id: &str,
        domain: &str,
        _qtype: RecordType,
    ) -> PipelineResult<Option<Vec<IpAddr>>> {
        Ok(self
            .hosts
            .get(rule_set_id)
            .and_then(|map| map.get(domain))
            .cloned())
    }

    async fn lookup_redirect(
        &self,
        rule_set_id: &str,
        domain: &str,
    ) -> PipelineResult<Option<String>> {
        Ok(self
            .redirects
            .get(rule_set_id)
            .and_then(|map| map.get(domain))
            .cloned())
    }
}

type MockCacheKey = (String, String, String, RecordType);
type MockCacheEntry = (Message, bool, bool); // (msg, lazy, needs_prefetch)

#[derive(Default)]
struct MockCache {
    entries: RwLock<HashMap<MockCacheKey, MockCacheEntry>>,
    gets: AtomicUsize,
    puts: AtomicUsize,
}

impl MockCache {
    async fn insert_entry(
        &self,
        cache_id: &str,
        node_id: &str,
        qname: &str,
        qtype: RecordType,
        entry: MockCacheEntry,
    ) {
        self.entries.write().await.insert(
            (
                cache_id.to_string(),
                node_id.to_string(),
                qname.to_string(),
                qtype,
            ),
            entry,
        );
    }

    fn get_count(&self) -> usize {
        self.gets.load(Ordering::SeqCst)
    }

    fn put_count(&self) -> usize {
        self.puts.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl CacheProvider for MockCache {
    async fn get(
        &self,
        cache_id: &str,
        node_id: &str,
        ctx: &QueryContext,
    ) -> PipelineResult<CacheLookupResult> {
        self.gets.fetch_add(1, Ordering::SeqCst);
        let key = (
            cache_id.to_string(),
            node_id.to_string(),
            ctx.current_qname_normalized(),
            ctx.qtype,
        );
        let guard = self.entries.read().await;
        match guard.get(&key) {
            None => Ok(CacheLookupResult::Miss),
            Some((msg, false, needs_prefetch)) => Ok(CacheLookupResult::Fresh {
                response: msg.clone(),
                remaining_ttl: 120,
                needs_prefetch: *needs_prefetch,
            }),
            Some((msg, true, _)) => Ok(CacheLookupResult::Lazy {
                response: msg.clone(),
                return_ttl: 5,
            }),
        }
    }

    async fn put(
        &self,
        cache_id: &str,
        node_id: &str,
        ctx: &QueryContext,
        response: &Message,
    ) -> PipelineResult<()> {
        self.puts.fetch_add(1, Ordering::SeqCst);
        let key = (
            cache_id.to_string(),
            node_id.to_string(),
            ctx.current_qname_normalized(),
            ctx.qtype,
        );
        self.entries
            .write()
            .await
            .insert(key, (response.clone(), false, false));
        Ok(())
    }
}

#[derive(Clone)]
struct MockUpstreamBehavior {
    delay_ms: u64,
    ips: Vec<IpAddr>,
    ttl: u32,
    fail: bool,
    upstream_id: String,
}

struct MockUpstreams {
    /// Key: (group_id, qname_normalized, qtype) OR fallback (group_id, "*", qtype) OR (group_id, "*", ANY)
    behaviors: HashMap<(String, String, RecordType), MockUpstreamBehavior>,
    calls: RwLock<HashMap<String, usize>>,
}

impl MockUpstreams {
    fn new() -> Self {
        Self {
            behaviors: HashMap::new(),
            calls: RwLock::new(HashMap::new()),
        }
    }

    fn set_default(&mut self, group: &str, behavior: MockUpstreamBehavior) {
        self.behaviors
            .insert((group.to_string(), "*".to_string(), RecordType::ANY), behavior);
    }

    fn set_for(
        &mut self,
        group: &str,
        domain: &str,
        qtype: RecordType,
        behavior: MockUpstreamBehavior,
    ) {
        self.behaviors
            .insert((group.to_string(), domain.to_string(), qtype), behavior);
    }

    async fn call_count(&self, group: &str) -> usize {
        *self.calls.read().await.get(group).unwrap_or(&0)
    }
}

#[async_trait]
impl UpstreamProvider for MockUpstreams {
    async fn query(
        &self,
        group_id: &str,
        request: &Message,
        _ctx: &QueryContext,
    ) -> PipelineResult<UpstreamResponse> {
        {
            let mut guard = self.calls.write().await;
            *guard.entry(group_id.to_string()).or_insert(0) += 1;
        }

        let q = &request.queries[0];
        let qname = haruka_proto::normalize_domain_name(q.name());
        let qtype = q.query_type();

        let behavior = self
            .behaviors
            .get(&(group_id.to_string(), qname.clone(), qtype))
            .or_else(|| {
                self.behaviors
                    .get(&(group_id.to_string(), "*".to_string(), qtype))
            })
            .or_else(|| {
                self.behaviors
                    .get(&(group_id.to_string(), "*".to_string(), RecordType::ANY))
            })
            .cloned()
            .ok_or_else(|| PipelineError::UpstreamProvider {
                group_id: group_id.to_string(),
                message: format!("no mock behavior configured for {group_id} ({qname} {qtype})"),
            })?;

        if behavior.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(behavior.delay_ms)).await;
        }

        if behavior.fail {
            return Err(PipelineError::UpstreamProvider {
                group_id: group_id.to_string(),
                message: "simulated upstream network failure".to_string(),
            });
        }

        let msg = build_ip_response(request, &behavior.ips, behavior.ttl);
        Ok(UpstreamResponse {
            message: msg,
            upstream_id: behavior.upstream_id,
            server_addr: Some("127.0.0.1:5353".to_string()),
            rtt_us: behavior.delay_ms * 1000,
        })
    }
}

fn make_ctx(domain: &str, qtype: RecordType, client_ip: IpAddr) -> QueryContext {
    let req = DnsPacket::new_query(0xabcd, domain, qtype)
        .unwrap()
        .into_message();
    QueryContext::from_message(req, client_ip, InboundProtocol::Udp).unwrap()
}

// ============================================================================
// 1. Config Serialization (JSON + YAML) & UI Lossless Tests
// ============================================================================

#[test]
fn config_json_and_yaml_roundtrip_preserves_ui_metadata() {
    let mut profile = PresetProfile::for_scenario(PresetScenario::CnSplit);
    profile.stream_media_split = true;
    profile.cloudflare_opt = Some(CloudflarePresetConfig {
        enabled: true,
        cidrs: Vec::new(),
        preferred_v4: vec![Ipv4Addr::new(104, 16, 0, 1)],
        preferred_v6: Vec::new(),
        max_ips: Some(2),
    });

    let mut cfg = compile_preset_to_config(&profile);
    cfg.proxies.insert(
        "local_socks".to_string(),
        ProxyConfig {
            kind: ProxyKind::Socks5,
            addr: "127.0.0.1:1080".to_string(),
            username: Some("user".to_string()),
            password: Some("pass".to_string()),
        },
    );

    // Attach extra @xyflow/react metadata on entry node to verify lossless serialization.
    if let Some(entry) = cfg.pipelines.get_mut("main").and_then(|g| g.nodes.first_mut()) {
        let mut ui = entry.ui.clone().unwrap();
        ui.collapsed = Some(true);
        ui.extra
            .insert("selected".to_string(), serde_json::json!(true));
        entry.ui = Some(ui);
    }

    let json = cfg.to_json_string_pretty().expect("serialize JSON");
    let from_json = HarukaConfig::from_json_str(&json).expect("deserialize JSON");
    assert_eq!(cfg, from_json);

    let yaml = cfg.to_yaml_string().expect("serialize YAML");
    let from_yaml = HarukaConfig::from_yaml_str(&yaml).expect("deserialize YAML");
    assert_eq!(cfg, from_yaml);

    let entry_ui = from_yaml.pipelines["main"].nodes[0].ui.as_ref().unwrap();
    assert_eq!(entry_ui.collapsed, Some(true));
    assert_eq!(
        entry_ui.extra.get("selected"),
        Some(&serde_json::json!(true))
    );
}

// ============================================================================
// 2. Validator Tests (Entry, Refs, Kahn+DFS Cycle, Reachability, Illegal Combos)
// ============================================================================

#[test]
fn validator_detects_missing_and_multiple_entries() {
    let empty_graph = PipelineGraph::default();
    let r = validate_pipeline("main", &empty_graph);
    assert!(!r.is_valid());
    assert!(r.has_error_code(ValidationCode::MissingEntry));

    let two_entries = PipelineGraph {
        nodes: vec![
            PipelineNode::new("e1", NodeConfig::Entry {}),
            PipelineNode::new("e2", NodeConfig::Entry {}),
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("e1", "next", "acc"),
            PipelineEdge::new("e2", "next", "acc"),
        ],
    };
    let r2 = validate_pipeline("main", &two_entries);
    assert!(!r2.is_valid());
    assert!(r2.has_error_code(ValidationCode::MultipleEntries));
}

#[test]
fn validator_kahn_and_three_color_dfs_pinpoints_cycle_nodes() {
    let cyclic = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new(
                "r1",
                NodeConfig::RuleRouter {
                    domain_rule_sets: vec!["s1".into()],
                    qtypes: vec![],
                    client_ip_rule_sets: vec![],
                    protocols: vec![],
                    match_mode: RuleMatchMode::Any,
                },
            ),
            PipelineNode::new(
                "r2",
                NodeConfig::RuleRouter {
                    domain_rule_sets: vec!["s2".into()],
                    qtypes: vec![],
                    client_ip_rule_sets: vec![],
                    protocols: vec![],
                    match_mode: RuleMatchMode::Any,
                },
            ),
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "r1"),
            PipelineEdge::new("r1", "match", "acc"),
            PipelineEdge::new("r1", "miss", "r2"),
            PipelineEdge::new("r2", "match", "acc"),
            PipelineEdge::new("r2", "miss", "r1"), // cycle: r1 -> r2 -> r1
        ],
    };

    let report = validate_pipeline("main", &cyclic);
    assert!(!report.is_valid());
    let cycle_issue = report
        .errors
        .iter()
        .find(|i| i.code == ValidationCode::CycleDetected)
        .expect("CycleDetected error expected");
    assert_eq!(cycle_issue.cycle_nodes.len(), 2);
    assert!(cycle_issue.cycle_nodes.contains(&"r1".to_string()));
    assert!(cycle_issue.cycle_nodes.contains(&"r2".to_string()));
}

#[test]
fn validator_reports_unreachable_nodes_and_non_terminating_paths() {
    let graph = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new(
                "u1",
                NodeConfig::UpstreamPool {
                    group_id: "cn".into(),
                    verify_resp_ip_in: Some("geoip_cn".into()),
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                },
            ),
            PipelineNode::new("acc", NodeConfig::Accept {}),
            PipelineNode::new("orphan", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "u1"),
            PipelineEdge::new("u1", "ok", "acc"),
            // Missing `invalid_resp` on `u1` which has `verify_resp_ip_in`!
        ],
    };

    let report = validate_pipeline("main", &graph);
    assert!(!report.is_valid());
    assert!(report.has_error_code(ValidationCode::NonTerminatingPath));
    assert!(report.has_warning_code(ValidationCode::UnreachableNode));
}

#[test]
fn validator_detects_illegal_proxy_protocol_and_missing_refs() {
    let mut cfg = compile_preset_to_config(&PresetProfile::for_scenario(PresetScenario::CnSplit));

    // Add an HTTP proxy and assign it to an upstream group containing UDP and DoQ endpoints.
    cfg.proxies.insert(
        "http_proxy".to_string(),
        ProxyConfig {
            kind: ProxyKind::Http,
            addr: "127.0.0.1:8080".to_string(),
            username: None,
            password: None,
        },
    );
    cfg.upstream_groups.insert(
        "bad_group".to_string(),
        UpstreamGroupConfig {
            upstreams: vec![
                UpstreamEndpointConfig {
                    id: "bad_udp".into(),
                    url: "udp://8.8.8.8:53".into(),
                    bootstrap: None,
                    timeout_ms: None,
                    insecure_skip_verify: false,
                },
                UpstreamEndpointConfig {
                    id: "bad_doq".into(),
                    url: "quic://dns.adguard-dns.com:853".into(),
                    bootstrap: None,
                    timeout_ms: None,
                    insecure_skip_verify: false,
                },
            ],
            proxy_ref: Some("http_proxy".into()),
            ..UpstreamGroupConfig::default()
        },
    );

    // Also add a DoT listener missing TLS config, and remove a referenced rule set.
    cfg.listeners.push(ListenerConfig {
        id: "dot_no_tls".into(),
        protocol: ListenerProtocol::Dot,
        listen: "0.0.0.0:853".into(),
        enabled: true,
        pipeline: "main".into(),
        tls: None,
        doh_path: None,
    });
    cfg.rule_sets.remove("adblock");

    let report = validate_config(&cfg);
    assert!(!report.is_valid());
    assert!(report.has_error_code(ValidationCode::IncompatibleProxyProtocol));
    assert!(report.has_error_code(ValidationCode::MissingTlsConfig));
    assert!(report.has_error_code(ValidationCode::MissingRuleSetRef));

    // Verify SOCKS5 + UDP and HTTP + HTTPS are allowed.
    let mut ok_cfg =
        compile_preset_to_config(&PresetProfile::for_scenario(PresetScenario::AdblockOnly));
    ok_cfg.proxies.insert(
        "socks".into(),
        ProxyConfig {
            kind: ProxyKind::Socks5,
            addr: "127.0.0.1:1080".into(),
            username: None,
            password: None,
        },
    );
    ok_cfg.proxies.insert(
        "http".into(),
        ProxyConfig {
            kind: ProxyKind::Http,
            addr: "127.0.0.1:8080".into(),
            username: None,
            password: None,
        },
    );
    ok_cfg.upstream_groups.get_mut("cn").unwrap().proxy_ref = Some("socks".into());
    ok_cfg
        .upstream_groups
        .get_mut("overseas")
        .unwrap()
        .proxy_ref = Some("http".into());
    let ok_report = validate_config(&ok_cfg);
    assert!(ok_report.is_strictly_valid(), "unexpected issues: {ok_report:?}");
}

// ============================================================================
// 3. Preset -> DAG Compiler Tests
// ============================================================================

#[test]
fn preset_compiler_all_scenarios_are_deterministic_and_strictly_valid() {
    let scenarios = [
        PresetScenario::CnSplit,
        PresetScenario::PureIpv4Transparent,
        PresetScenario::AntiLeak,
        PresetScenario::AdblockOnly,
    ];

    for scenario in scenarios {
        for leak_guard in [false, true] {
            for adblock in [false, true] {
                let mut profile = PresetProfile::for_scenario(scenario);
                profile.dns_leak_guard = leak_guard;
                profile.adblock = adblock;
                profile.stream_media_split = true;

                let g1 = compile_preset(&profile);
                let g2 = compile_preset(&profile);
                assert_eq!(
                    serde_json::to_string(&g1).unwrap(),
                    serde_json::to_string(&g2).unwrap(),
                    "preset compilation must be deterministic"
                );

                // Every node must have UI coordinates and label.
                for node in &g1.nodes {
                    let ui = node.ui.as_ref().expect("compiled node must include ui meta");
                    assert!(ui.label.is_some());
                }

                let cfg = compile_preset_to_config(&profile);
                let report = validate_config(&cfg);
                assert!(
                    report.is_strictly_valid(),
                    "scenario={scenario:?} leak_guard={leak_guard} adblock={adblock} failed validation: {report:?}"
                );
            }
        }
    }
}

// ============================================================================
// 4. Async DAG Executor Tests (All 10 Nodes + FallbackRace + TraceSpan)
// ============================================================================

#[tokio::test]
async fn executor_hosts_hit_and_trace() {
    let mut rules = MockRules::default();
    rules.hosts.insert(
        "hosts".into(),
        HashMap::from([(
            "nas.lan".into(),
            vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))],
        )]),
    );

    let deps = PipelineRuntimeDeps::new(
        Arc::new(rules),
        Arc::new(MockCache::default()),
        Arc::new(MockUpstreams::new()),
    );

    let graph = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new(
                "hosts",
                NodeConfig::Hosts {
                    rule_set_id: "hosts".into(),
                    ttl: 600,
                },
            ),
            PipelineNode::new("acc", NodeConfig::Accept {}),
            PipelineNode::new(
                "rej",
                NodeConfig::Reject {
                    action: RejectAction::Nxdomain,
                    block_type65_only: false,
                    ttl: 60,
                },
            ),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "hosts"),
            PipelineEdge::new("hosts", "hit", "acc"),
            PipelineEdge::new("hosts", "miss", "rej"),
        ],
    };

    let exec = PipelineExecutor::try_new("main", graph, deps).expect("valid graph");
    let mut ctx = make_ctx("nas.lan", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
    exec.execute(&mut ctx).await.unwrap();

    let resp = ctx.response.as_ref().unwrap();
    assert_eq!(
        extract_response_ips(resp),
        vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))]
    );
    assert_eq!(resp.answers[0].ttl, 600);
    assert_eq!(ctx.trace.spans[1].status, SpanStatus::Hit);
}

#[tokio::test]
async fn executor_redirect_cname_and_cache_writeback_and_hit() {
    let mut rules = MockRules::default();
    rules.redirects.insert(
        "redirect".into(),
        HashMap::from([("alias.example.com".into(), "real.example.net".into())]),
    );

    let cache = Arc::new(MockCache::default());
    let mut upstreams = MockUpstreams::new();
    upstreams.set_for(
        "cn",
        "real.example.net",
        RecordType::A,
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
            ttl: 300,
            fail: false,
            upstream_id: "alidns".into(),
        },
    );
    let upstreams = Arc::new(upstreams);

    let deps = PipelineRuntimeDeps::new(Arc::new(rules), cache.clone(), upstreams.clone());

    // Place cache BEFORE redirect so cache stores original_qname with CNAME already attached!
    let graph = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new(
                "cache_main",
                NodeConfig::Cache {
                    cache_id: "c1".into(),
                    write_back: true,
                    skip_rule_sets: vec![],
                },
            ),
            PipelineNode::new(
                "redirect",
                NodeConfig::Redirect {
                    rule_set_id: "redirect".into(),
                    cname_ttl: 120,
                },
            ),
            PipelineNode::new(
                "up_cn",
                NodeConfig::UpstreamPool {
                    group_id: "cn".into(),
                    verify_resp_ip_in: None,
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                },
            ),
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "cache_main"),
            PipelineEdge::new("cache_main", "hit", "acc"),
            PipelineEdge::new("cache_main", "miss", "redirect"),
            PipelineEdge::new("redirect", "rewritten", "up_cn"),
            PipelineEdge::new("redirect", "miss", "up_cn"),
            PipelineEdge::new("up_cn", "ok", "acc"),
        ],
    };

    let exec = PipelineExecutor::try_new("main", graph, deps).expect("valid");

    // 1st query: cache miss -> redirect -> upstream -> CNAME attached -> cache write-back.
    let mut ctx1 = make_ctx(
        "alias.example.com",
        RecordType::A,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );
    exec.execute(&mut ctx1).await.unwrap();

    let resp1 = ctx1.response.as_ref().unwrap();
    assert_eq!(
        resp1.queries[0].name(),
        &parse_fqdn("alias.example.com").unwrap()
    );
    assert_eq!(resp1.answers.len(), 2);
    assert_eq!(resp1.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(resp1.answers[1].record_type(), RecordType::A);
    assert_eq!(upstreams.call_count("cn").await, 1);
    assert_eq!(cache.put_count(), 1);

    // 2nd query: cache hit -> upstream NOT called again.
    let mut ctx2 = make_ctx(
        "alias.example.com",
        RecordType::A,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );
    exec.execute(&mut ctx2).await.unwrap();

    assert_eq!(upstreams.call_count("cn").await, 1);
    assert_eq!(ctx2.tags.get("cache_status").map(String::as_str), Some("hit"));
    assert_eq!(ctx2.trace.spans[1].status, SpanStatus::Hit);
    assert_eq!(ctx2.response.as_ref().unwrap().answers.len(), 2);

    // 3rd query: lazy hit returns HitLazy span status.
    let lazy_msg = build_ip_response(
        &DnsPacket::new_query(1, "lazy.example.com", RecordType::A)
            .unwrap()
            .into_message(),
        &[IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
        5,
    );
    cache
        .insert_entry("c1", "cache_main", "lazy.example.com", RecordType::A, (lazy_msg, true, false))
        .await;
    let mut ctx3 = make_ctx(
        "lazy.example.com",
        RecordType::A,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );
    exec.execute(&mut ctx3).await.unwrap();
    assert_eq!(ctx3.trace.spans[1].status, SpanStatus::HitLazy);
}

#[tokio::test]
async fn executor_rule_router_and_reject_modes_including_type65() {
    let mut rules = MockRules::default();
    rules
        .domains
        .insert("ads".into(), HashSet::from(["doubleclick.net".into()]));
    rules.ips.insert(
        "lan_clients".into(),
        HashSet::from([IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))]),
    );

    let mut upstreams = MockUpstreams::new();
    upstreams.set_default(
        "cn",
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))],
            ttl: 120,
            fail: false,
            upstream_id: "cn1".into(),
        },
    );

    let deps = PipelineRuntimeDeps::new(
        Arc::new(rules),
        Arc::new(MockCache::default()),
        Arc::new(upstreams),
    );

    let graph = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new(
                "block_t65",
                NodeConfig::Reject {
                    action: RejectAction::NullIp,
                    block_type65_only: true,
                    ttl: 60,
                },
            ),
            PipelineNode::new(
                "router_ads",
                NodeConfig::RuleRouter {
                    domain_rule_sets: vec!["ads".into()],
                    qtypes: vec!["A".into()],
                    client_ip_rule_sets: vec!["lan_clients".into()],
                    protocols: vec![],
                    match_mode: RuleMatchMode::All,
                },
            ),
            PipelineNode::new(
                "reject_ads",
                NodeConfig::Reject {
                    action: RejectAction::NullIp,
                    block_type65_only: false,
                    ttl: 30,
                },
            ),
            PipelineNode::new(
                "up_cn",
                NodeConfig::UpstreamPool {
                    group_id: "cn".into(),
                    verify_resp_ip_in: None,
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                },
            ),
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "block_t65"),
            PipelineEdge::new("block_t65", "done", "router_ads"),
            PipelineEdge::new("router_ads", "match", "reject_ads"),
            PipelineEdge::new("router_ads", "miss", "up_cn"),
            PipelineEdge::new("up_cn", "ok", "acc"),
        ],
    };

    let exec = PipelineExecutor::try_new("main", graph, deps).expect("valid");

    // 1. HTTPS (Type 65) query gets blocked immediately by `block_t65`.
    let mut ctx_t65 = make_ctx(
        "ok.example.com",
        RecordType::HTTPS,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
    );
    exec.execute(&mut ctx_t65).await.unwrap();
    assert!(ctx_t65.rejected);
    assert_eq!(ctx_t65.trace.spans[1].status, SpanStatus::Rejected);
    assert!(ctx_t65.response.as_ref().unwrap().answers.is_empty());

    // 2. A query from 10.0.0.5 to sub.doubleclick.net matches ALL criteria -> NullIp 0.0.0.0.
    let mut ctx_ad = make_ctx(
        "stats.doubleclick.net",
        RecordType::A,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
    );
    exec.execute(&mut ctx_ad).await.unwrap();
    assert!(ctx_ad.rejected);
    assert_eq!(ctx_ad.trace.spans[1].status, SpanStatus::Skipped);
    assert_eq!(ctx_ad.trace.spans[2].status, SpanStatus::Matched);
    assert_eq!(
        extract_response_ips(ctx_ad.response.as_ref().unwrap()),
        vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]
    );

    // 3. A query from non-LAN client 10.0.0.99 misses RuleMatchMode::All -> resolves via upstream.
    let mut ctx_other = make_ctx(
        "stats.doubleclick.net",
        RecordType::A,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99)),
    );
    exec.execute(&mut ctx_other).await.unwrap();
    assert!(!ctx_other.rejected);
    assert_eq!(
        extract_response_ips(ctx_other.response.as_ref().unwrap()),
        vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))]
    );
}

#[tokio::test]
async fn executor_upstream_verify_resp_ip_routes_invalid_resp_to_fallback() {
    let mut rules = MockRules::default();
    rules.ips.insert(
        "geoip_cn".into(),
        HashSet::from([IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]),
    );

    let mut upstreams = MockUpstreams::new();
    // CN upstream returns a non-CN / polluted IP.
    upstreams.set_default(
        "cn",
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))],
            ttl: 60,
            fail: false,
            upstream_id: "cn_isp".into(),
        },
    );
    // Overseas upstream returns the genuine IP.
    upstreams.set_default(
        "overseas",
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(142, 250, 190, 78))],
            ttl: 300,
            fail: false,
            upstream_id: "cf_doh".into(),
        },
    );

    let deps = PipelineRuntimeDeps::new(
        Arc::new(rules),
        Arc::new(MockCache::default()),
        Arc::new(upstreams),
    );

    let graph = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new(
                "up_cn",
                NodeConfig::UpstreamPool {
                    group_id: "cn".into(),
                    verify_resp_ip_in: Some("geoip_cn".into()),
                    verify_resp_ip_not_in: None,
                    require_non_empty: true,
                },
            ),
            PipelineNode::new(
                "up_overseas",
                NodeConfig::UpstreamPool {
                    group_id: "overseas".into(),
                    verify_resp_ip_in: None,
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                },
            ),
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "up_cn"),
            PipelineEdge::new("up_cn", "ok", "acc"),
            PipelineEdge::new("up_cn", "invalid_resp", "up_overseas"),
            PipelineEdge::new("up_overseas", "ok", "acc"),
        ],
    };

    let exec = PipelineExecutor::try_new("main", graph, deps).expect("valid");
    let mut ctx = make_ctx("google.com", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
    exec.execute(&mut ctx).await.unwrap();

    assert_eq!(
        extract_response_ips(ctx.response.as_ref().unwrap()),
        vec![IpAddr::V4(Ipv4Addr::new(142, 250, 190, 78))]
    );
    assert_eq!(ctx.trace.spans[1].status, SpanStatus::InvalidResponse);
    assert_eq!(ctx.trace.spans[1].branch.as_deref(), Some("invalid_resp"));
    assert_eq!(ctx.trace.spans[2].status, SpanStatus::Ok);
}

fn build_race_graph(threshold_ms: u64, always_standby: bool) -> PipelineGraph {
    PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new(
                "race",
                NodeConfig::FallbackRace {
                    threshold_ms,
                    always_standby,
                    secondary_timeout_ms: None,
                },
            ),
            PipelineNode::new(
                "p_cn",
                NodeConfig::UpstreamPool {
                    group_id: "cn".into(),
                    verify_resp_ip_in: Some("geoip_cn".into()),
                    verify_resp_ip_not_in: None,
                    require_non_empty: true,
                },
            ),
            PipelineNode::new(
                "s_os",
                NodeConfig::UpstreamPool {
                    group_id: "overseas".into(),
                    verify_resp_ip_in: None,
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                },
            ),
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "race"),
            PipelineEdge::new("race", "primary", "p_cn"),
            PipelineEdge::new("race", "secondary", "s_os"),
            PipelineEdge::new("race", "done", "acc"),
        ],
    }
}

#[tokio::test]
async fn executor_fallback_race_lazy_and_always_standby_and_cancellation() {
    let mut rules_base = MockRules::default();
    rules_base.ips.insert(
        "geoip_cn".into(),
        HashSet::from([IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]),
    );
    let rules = Arc::new(rules_base);

    // Case A: always_standby = false, primary fast (5ms < 80ms) -> secondary never called!
    {
        let mut up = MockUpstreams::new();
        up.set_default(
            "cn",
            MockUpstreamBehavior {
                delay_ms: 5,
                ips: vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))],
                ttl: 60,
                fail: false,
                upstream_id: "cn_fast".into(),
            },
        );
        up.set_default(
            "overseas",
            MockUpstreamBehavior {
                delay_ms: 5,
                ips: vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))],
                ttl: 60,
                fail: false,
                upstream_id: "os_fast".into(),
            },
        );
        let up = Arc::new(up);
        let deps = PipelineRuntimeDeps::new(rules.clone(), Arc::new(MockCache::default()), up.clone());
        let exec = PipelineExecutor::try_new("main", build_race_graph(80, false), deps).unwrap();

        let mut ctx = make_ctx("baidu.com", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
        exec.execute(&mut ctx).await.unwrap();

        assert_eq!(
            extract_response_ips(ctx.response.as_ref().unwrap()),
            vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]
        );
        assert_eq!(up.call_count("overseas").await, 0);
        let race_span = &ctx.trace.spans[1];
        assert_eq!(race_span.children.len(), 2);
        assert_eq!(race_span.children[0].status, SpanStatus::Ok);
        assert_eq!(race_span.children[1].status, SpanStatus::Skipped);
    }

    // Case B: always_standby = false, primary slow (300ms > 35ms), secondary fast (10ms) -> secondary wins & cancels primary!
    {
        let mut up = MockUpstreams::new();
        up.set_default(
            "cn",
            MockUpstreamBehavior {
                delay_ms: 300,
                ips: vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))],
                ttl: 60,
                fail: false,
                upstream_id: "cn_slow".into(),
            },
        );
        up.set_default(
            "overseas",
            MockUpstreamBehavior {
                delay_ms: 10,
                ips: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
                ttl: 60,
                fail: false,
                upstream_id: "os_fast".into(),
            },
        );
        let up = Arc::new(up);
        let deps = PipelineRuntimeDeps::new(rules.clone(), Arc::new(MockCache::default()), up.clone());
        let exec = PipelineExecutor::try_new("main", build_race_graph(35, false), deps).unwrap();

        let mut ctx = make_ctx("slow.example.com", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
        exec.execute(&mut ctx).await.unwrap();

        assert_eq!(
            extract_response_ips(ctx.response.as_ref().unwrap()),
            vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]
        );
        assert_eq!(ctx.tags.get("race_winner").map(String::as_str), Some("secondary"));
        let race_span = &ctx.trace.spans[1];
        assert_eq!(race_span.children[0].status, SpanStatus::Cancelled);
        assert_eq!(race_span.children[1].status, SpanStatus::Ok);
        // Should finish well before primary's 300ms delay because primary was cancelled.
        assert!(ctx.elapsed_ms() < 200);
    }

    // Case C: always_standby = true, secondary finishes in 5ms, primary finishes in 25ms (< 90ms threshold)
    // -> primary still wins (respecting primary preference within threshold)!
    {
        let mut up = MockUpstreams::new();
        up.set_default(
            "cn",
            MockUpstreamBehavior {
                delay_ms: 25,
                ips: vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))],
                ttl: 60,
                fail: false,
                upstream_id: "cn_med".into(),
            },
        );
        up.set_default(
            "overseas",
            MockUpstreamBehavior {
                delay_ms: 5,
                ips: vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))],
                ttl: 60,
                fail: false,
                upstream_id: "os_instant".into(),
            },
        );
        let up = Arc::new(up);
        let deps = PipelineRuntimeDeps::new(rules.clone(), Arc::new(MockCache::default()), up.clone());
        let exec = PipelineExecutor::try_new("main", build_race_graph(90, true), deps).unwrap();

        let mut ctx = make_ctx("prefer-cn.com", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
        exec.execute(&mut ctx).await.unwrap();

        assert_eq!(up.call_count("overseas").await, 1);
        assert_eq!(ctx.tags.get("race_winner").map(String::as_str), Some("primary"));
        assert_eq!(
            extract_response_ips(ctx.response.as_ref().unwrap()),
            vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]
        );
        let race_span = &ctx.trace.spans[1];
        assert_eq!(race_span.children[0].status, SpanStatus::Ok);
        assert_eq!(race_span.children[1].status, SpanStatus::Cancelled);
    }

    // Case D: always_standby = true, primary fails GeoIP check (5ms) -> immediately uses standby secondary!
    {
        let mut up = MockUpstreams::new();
        up.set_default(
            "cn",
            MockUpstreamBehavior {
                delay_ms: 5,
                ips: vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))], // not in geoip_cn
                ttl: 60,
                fail: false,
                upstream_id: "cn_poisoned".into(),
            },
        );
        up.set_default(
            "overseas",
            MockUpstreamBehavior {
                delay_ms: 15,
                ips: vec![IpAddr::V4(Ipv4Addr::new(142, 250, 1, 1))],
                ttl: 60,
                fail: false,
                upstream_id: "os_clean".into(),
            },
        );
        let up = Arc::new(up);
        let deps = PipelineRuntimeDeps::new(rules.clone(), Arc::new(MockCache::default()), up.clone());
        let exec = PipelineExecutor::try_new("main", build_race_graph(200, true), deps).unwrap();

        let mut ctx = make_ctx("blocked.example.com", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
        exec.execute(&mut ctx).await.unwrap();

        assert_eq!(ctx.tags.get("race_winner").map(String::as_str), Some("secondary"));
        assert_eq!(
            extract_response_ips(ctx.response.as_ref().unwrap()),
            vec![IpAddr::V4(Ipv4Addr::new(142, 250, 1, 1))]
        );
        assert!(ctx.elapsed_ms() < 150);
        let race_span = &ctx.trace.spans[1];
        assert_eq!(race_span.children[0].status, SpanStatus::InvalidResponse);
        assert_eq!(race_span.children[1].status, SpanStatus::Ok);
    }
}

#[tokio::test]
async fn executor_response_modifier_prefer_ipv4_ttl_ddns_and_cf_opt() {
    let mut rules = MockRules::default();
    rules
        .domains
        .insert("ddns".into(), HashSet::from(["home.ddns.example".into()]));

    let mut up = MockUpstreams::new();
    // Dual-stack domain: has both A and AAAA.
    up.set_for(
        "default",
        "dual.example.com",
        RecordType::AAAA,
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![IpAddr::V6(Ipv6Addr::from_str("2001:db8::1").unwrap())],
            ttl: 10,
            fail: false,
            upstream_id: "u1".into(),
        },
    );
    up.set_for(
        "default",
        "dual.example.com",
        RecordType::A,
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
            ttl: 10,
            fail: false,
            upstream_id: "u1".into(),
        },
    );

    // IPv6-only domain: AAAA exists, A returns empty answers.
    up.set_for(
        "default",
        "v6only.example.com",
        RecordType::AAAA,
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![IpAddr::V6(Ipv6Addr::from_str("2001:db8::6").unwrap())],
            ttl: 10,
            fail: false,
            upstream_id: "u1".into(),
        },
    );
    up.set_for(
        "default",
        "v6only.example.com",
        RecordType::A,
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![],
            ttl: 10,
            fail: false,
            upstream_id: "u1".into(),
        },
    );

    // DDNS + Cloudflare domain.
    up.set_for(
        "default",
        "home.ddns.example",
        RecordType::A,
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229))],
            ttl: 7200,
            fail: false,
            upstream_id: "u1".into(),
        },
    );

    let deps = PipelineRuntimeDeps::new(
        Arc::new(rules),
        Arc::new(MockCache::default()),
        Arc::new(up),
    );

    let preferred_cf = vec![
        Ipv4Addr::new(104, 16, 8, 8),
        Ipv4Addr::new(104, 16, 9, 9),
    ];

    let graph = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new(
                "up",
                NodeConfig::UpstreamPool {
                    group_id: "default".into(),
                    verify_resp_ip_in: None,
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                },
            ),
            PipelineNode::new(
                "mod",
                NodeConfig::ResponseModifier {
                    ipv6_policy: Ipv6Policy::PreferIpv4,
                    prefer_ipv4_probe_group_id: Some("default".into()),
                    ttl_min: Some(60),
                    ttl_max: Some(3600),
                    ttl_fixed: None,
                    ddns_rule_set_id: Some("ddns".into()),
                    ddns_ttl: Some(15),
                    cloudflare_opt: Some(CloudflareModifierConfig {
                        enabled: true,
                        cidrs: Vec::new(),
                        preferred_v4: preferred_cf.clone(),
                        preferred_v6: Vec::new(),
                        max_ips: Some(1),
                    }),
                },
            ),
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "up"),
            PipelineEdge::new("up", "ok", "mod"),
            PipelineEdge::new("mod", "next", "acc"),
        ],
    };

    let exec = PipelineExecutor::try_new("main", graph, deps).unwrap();

    // 1. Dual-stack AAAA -> stripped because A probe succeeded.
    let mut ctx_dual = make_ctx(
        "dual.example.com",
        RecordType::AAAA,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );
    exec.execute(&mut ctx_dual).await.unwrap();
    assert!(ctx_dual.response.as_ref().unwrap().answers.is_empty());

    // 2. IPv6-only AAAA -> preserved AND TTL clamped up from 10 -> 60.
    let mut ctx_v6only = make_ctx(
        "v6only.example.com",
        RecordType::AAAA,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );
    exec.execute(&mut ctx_v6only).await.unwrap();
    let v6_resp = ctx_v6only.response.as_ref().unwrap();
    assert_eq!(v6_resp.answers.len(), 1);
    assert_eq!(v6_resp.answers[0].ttl, 60);

    // 3. DDNS + Cloudflare -> TTL overridden to 15 AND IP replaced with preferred pool.
    let mut ctx_ddns = make_ctx(
        "home.ddns.example",
        RecordType::A,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );
    exec.execute(&mut ctx_ddns).await.unwrap();
    let ddns_resp = ctx_ddns.response.as_ref().unwrap();
    assert_eq!(ddns_resp.answers.len(), 1);
    assert_eq!(ddns_resp.answers[0].ttl, 15);
    let ips = extract_response_ips(ddns_resp);
    match ips[0] {
        IpAddr::V4(v4) => assert!(preferred_cf.contains(&v4)),
        IpAddr::V6(_) => panic!("expected preferred IPv4"),
    }
}

#[tokio::test]
async fn executor_runs_compiled_cn_split_preset_end_to_end() {
    let profile = PresetProfile::for_scenario(PresetScenario::CnSplit);
    let graph = compile_preset(&profile);

    let mut rules = MockRules::default();
    rules
        .domains
        .insert("geosite_cn".into(), HashSet::from(["taobao.com".into()]));
    rules
        .domains
        .insert("geosite_gfw".into(), HashSet::from(["github.com".into()]));
    rules.ips.insert(
        "geoip_cn".into(),
        HashSet::from([IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]),
    );

    let mut up = MockUpstreams::new();
    up.set_default(
        "cn",
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))],
            ttl: 30,
            fail: false,
            upstream_id: "alidns".into(),
        },
    );
    up.set_default(
        "overseas",
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4))],
            ttl: 600,
            fail: false,
            upstream_id: "cloudflare".into(),
        },
    );

    let deps = PipelineRuntimeDeps::new(
        Arc::new(rules),
        Arc::new(MockCache::default()),
        Arc::new(up),
    );

    let exec = PipelineExecutor::try_new("main", graph, deps).expect("compiled preset valid");

    let mut ctx = make_ctx("github.com", RecordType::A, IpAddr::V4(Ipv4Addr::new(10, 10, 10, 2)));
    exec.execute(&mut ctx).await.unwrap();

    assert_eq!(
        extract_response_ips(ctx.response.as_ref().unwrap()),
        vec![IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4))]
    );
    assert_eq!(ctx.trace.final_rcode.as_deref(), Some("NOERROR"));
    assert!(ctx.trace.spans.len() >= 6);

    // Ensure full trace serializes cleanly for the Frontend Waterfall view.
    let serialized = serde_json::to_string_pretty(&ctx.trace).expect("serialize trace");
    assert!(serialized.contains("route_gfw"));
    assert!(serialized.contains("upstream_overseas"));
    assert!(serialized.contains("accept"));

    // Verify helper types compile cleanly with unused warnings avoided.
    let _dummy_msg = build_noerror(
        &ctx.request,
        vec![
            Record::from_rdata(
                parse_fqdn("dummy.test").unwrap(),
                60,
                RData::A(A(Ipv4Addr::LOCALHOST)),
            ),
            Record::from_rdata(
                parse_fqdn("dummy.test").unwrap(),
                60,
                RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
            ),
        ],
    );
    assert_eq!(_dummy_msg.metadata.response_code, ResponseCode::NoError);
}


// ============================================================================
// 5. Code Review Fix Verification Tests
// ============================================================================

#[tokio::test]
async fn executor_cache_node_id_isolation_prefetch_and_skip_rule_sets() {
    let mut rules = MockRules::default();
    rules
        .domains
        .insert("ddns".into(), HashSet::from(["home.ddns.net".into()]));
    rules
        .domains
        .insert("branch_a".into(), HashSet::from(["a.example.com".into()]));

    let cache = Arc::new(MockCache::default());
    let mut upstreams = MockUpstreams::new();
    upstreams.set_default(
        "group_a",
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
            ttl: 120,
            fail: false,
            upstream_id: "up_a".into(),
        },
    );
    upstreams.set_default(
        "group_b",
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            ttl: 120,
            fail: false,
            upstream_id: "up_b".into(),
        },
    );

    let deps = PipelineRuntimeDeps::new(Arc::new(rules), cache.clone(), Arc::new(upstreams));

    // Two distinct cache nodes (`cache_a` and `cache_b`) sharing the same `cache_id = "shared"`.
    let graph = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new(
                "split",
                NodeConfig::RuleRouter {
                    domain_rule_sets: vec!["branch_a".into()],
                    qtypes: vec![],
                    client_ip_rule_sets: vec![],
                    protocols: vec![],
                    match_mode: RuleMatchMode::Any,
                },
            ),
            PipelineNode::new(
                "cache_a",
                NodeConfig::Cache {
                    cache_id: "shared".into(),
                    write_back: true,
                    skip_rule_sets: vec!["ddns".into()],
                },
            ),
            PipelineNode::new(
                "cache_b",
                NodeConfig::Cache {
                    cache_id: "shared".into(),
                    write_back: true,
                    skip_rule_sets: vec!["ddns".into()],
                },
            ),
            PipelineNode::new(
                "up_a",
                NodeConfig::UpstreamPool {
                    group_id: "group_a".into(),
                    verify_resp_ip_in: None,
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                },
            ),
            PipelineNode::new(
                "up_b",
                NodeConfig::UpstreamPool {
                    group_id: "group_b".into(),
                    verify_resp_ip_in: None,
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                },
            ),
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "split"),
            PipelineEdge::new("split", "match", "cache_a"),
            PipelineEdge::new("split", "miss", "cache_b"),
            PipelineEdge::new("cache_a", "hit", "acc"),
            PipelineEdge::new("cache_a", "miss", "up_a"),
            PipelineEdge::new("cache_b", "hit", "acc"),
            PipelineEdge::new("cache_b", "miss", "up_b"),
            PipelineEdge::new("up_a", "ok", "acc"),
            PipelineEdge::new("up_b", "ok", "acc"),
        ],
    };

    let exec = PipelineExecutor::try_new("main", graph, deps).expect("valid");

    // 1. Pre-populate `cache_a` and `cache_b` under the SAME `cache_id` ("shared") and SAME domain
    //    with different IPs to prove node_id isolation works, and set `needs_prefetch = true` on `cache_a`.
    let msg_a = build_ip_response(
        &DnsPacket::new_query(1, "a.example.com", RecordType::A)
            .unwrap()
            .into_message(),
        &[IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))],
        100,
    );
    let msg_b = build_ip_response(
        &DnsPacket::new_query(1, "a.example.com", RecordType::A)
            .unwrap()
            .into_message(),
        &[IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2))],
        100,
    );
    cache
        .insert_entry("shared", "cache_a", "a.example.com", RecordType::A, (msg_a, false, true))
        .await;
    cache
        .insert_entry("shared", "cache_b", "a.example.com", RecordType::A, (msg_b, false, false))
        .await;

    let mut ctx_a = make_ctx("a.example.com", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
    exec.execute(&mut ctx_a).await.unwrap();
    assert_eq!(
        extract_response_ips(ctx_a.response.as_ref().unwrap()),
        vec![IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))]
    );
    let cache_span_a = &ctx_a.trace.spans[2];
    assert_eq!(cache_span_a.status, SpanStatus::Hit);
    assert_eq!(
        cache_span_a.metadata.get("needs_prefetch"),
        Some(&serde_json::json!(true))
    );

    // 2. DDNS domain matches `skip_rule_sets` -> bypasses both cache.get and cache.put!
    let gets_before = cache.get_count();
    let puts_before = cache.put_count();
    let mut ctx_ddns = make_ctx("home.ddns.net", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
    exec.execute(&mut ctx_ddns).await.unwrap();
    assert_eq!(cache.get_count(), gets_before);
    assert_eq!(cache.put_count(), puts_before);
    assert_eq!(
        ctx_ddns.tags.get("cache_status").map(String::as_str),
        Some("skipped")
    );
    assert_eq!(ctx_ddns.trace.spans[2].status, SpanStatus::Skipped);
    assert_eq!(ctx_ddns.trace.spans[2].branch.as_deref(), Some("miss"));

    // 3. Validator rejects unknown `skip_rule_sets` reference in full config validation.
    let mut cfg = compile_preset_to_config(&PresetProfile::for_scenario(PresetScenario::AdblockOnly));
    if let Some(main) = cfg.pipelines.get_mut("main") {
        for node in &mut main.nodes {
            if let NodeConfig::Cache { skip_rule_sets, .. } = &mut node.config {
                skip_rule_sets.push("missing_ddns_rs".to_string());
            }
        }
    }
    let report = validate_config(&cfg);
    assert!(!report.is_valid());
    assert!(report.has_error_code(ValidationCode::MissingRuleSetRef));
}

#[tokio::test]
async fn executor_prefer_ipv4_uses_actual_upstream_group_to_prevent_dns_leak() {
    let mut rules = MockRules::default();
    rules
        .domains
        .insert("gfw".into(), HashSet::from(["v6overseas.example".into()]));

    let mut up = MockUpstreams::new();
    // If CN upstream were mistakenly probed for an overseas domain, it would return a poisoned A record!
    up.set_for(
        "cn",
        "v6overseas.example",
        RecordType::A,
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 66))],
            ttl: 60,
            fail: false,
            upstream_id: "cn_poison".into(),
        },
    );
    // Overseas upstream returns AAAA, and has NO A record (IPv6-only overseas host).
    up.set_for(
        "overseas",
        "v6overseas.example",
        RecordType::AAAA,
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![IpAddr::V6(Ipv6Addr::from_str("2001:db8:abcd::1").unwrap())],
            ttl: 300,
            fail: false,
            upstream_id: "os_doh".into(),
        },
    );
    up.set_for(
        "overseas",
        "v6overseas.example",
        RecordType::A,
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![],
            ttl: 300,
            fail: false,
            upstream_id: "os_doh".into(),
        },
    );

    let up = Arc::new(up);
    let deps = PipelineRuntimeDeps::new(Arc::new(rules), Arc::new(MockCache::default()), up.clone());

    let graph = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new(
                "up_overseas",
                NodeConfig::UpstreamPool {
                    group_id: "overseas".into(),
                    verify_resp_ip_in: None,
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                },
            ),
            PipelineNode::new(
                "mod",
                NodeConfig::ResponseModifier {
                    ipv6_policy: Ipv6Policy::PreferIpv4,
                    // Static fallback points to "cn", but executor MUST prefer actual `upstream_group` ("overseas")!
                    prefer_ipv4_probe_group_id: Some("cn".into()),
                    ttl_min: None,
                    ttl_max: None,
                    ttl_fixed: None,
                    ddns_rule_set_id: None,
                    ddns_ttl: None,
                    cloudflare_opt: None,
                },
            ),
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "up_overseas"),
            PipelineEdge::new("up_overseas", "ok", "mod"),
            PipelineEdge::new("mod", "next", "acc"),
        ],
    };

    let exec = PipelineExecutor::try_new("main", graph, deps).unwrap();
    let mut ctx = make_ctx(
        "v6overseas.example",
        RecordType::AAAA,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    );
    exec.execute(&mut ctx).await.unwrap();

    // Zero queries leaked to `cn`, 2 queries to `overseas` (initial AAAA + A probe).
    assert_eq!(up.call_count("cn").await, 0);
    assert_eq!(up.call_count("overseas").await, 2);
    // Overseas AAAA preserved because overseas A probe returned empty.
    assert_eq!(
        extract_response_ips(ctx.response.as_ref().unwrap()),
        vec![IpAddr::V6(Ipv6Addr::from_str("2001:db8:abcd::1").unwrap())]
    );
    assert_eq!(
        ctx.trace.spans[2].metadata.get("prefer_ipv4_probe_group"),
        Some(&serde_json::json!("overseas"))
    );

    // Also verify AntiLeak preset compiler defaults `prefer_ipv4_probe_group_id` to overseas.
    let mut anti_leak = PresetProfile::for_scenario(PresetScenario::AntiLeak);
    anti_leak.ipv6_policy = Ipv6Policy::PreferIpv4;
    let compiled = compile_preset(&anti_leak);
    let modifier_node = compiled
        .nodes
        .iter()
        .find(|n| n.id == "response_modifier")
        .unwrap();
    if let NodeConfig::ResponseModifier {
        prefer_ipv4_probe_group_id,
        ..
    } = &modifier_node.config
    {
        assert_eq!(
            prefer_ipv4_probe_group_id.as_deref(),
            Some(anti_leak.overseas_upstream_group.as_str())
        );
    } else {
        panic!("expected ResponseModifier node");
    }
}

#[tokio::test]
async fn executor_redirect_does_not_prepend_cname_on_servfail_or_reject() {
    let mut rules = MockRules::default();
    rules.redirects.insert(
        "redirect".into(),
        HashMap::from([("alias.test".into(), "target.test".into())]),
    );

    let mut up = MockUpstreams::new();
    up.set_default(
        "failing",
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![],
            ttl: 60,
            fail: true,
            upstream_id: "down".into(),
        },
    );

    let rules = Arc::new(rules);
    let deps_fail = PipelineRuntimeDeps::new(
        rules.clone(),
        Arc::new(MockCache::default()),
        Arc::new(up),
    );

    // 1. Redirect -> failing upstream (SERVFAIL): question restored, NO CNAME inserted.
    let graph_servfail = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new(
                "redirect",
                NodeConfig::Redirect {
                    rule_set_id: "redirect".into(),
                    cname_ttl: 120,
                },
            ),
            PipelineNode::new(
                "up",
                NodeConfig::UpstreamPool {
                    group_id: "failing".into(),
                    verify_resp_ip_in: None,
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                },
            ),
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "redirect"),
            PipelineEdge::new("redirect", "rewritten", "up"),
            PipelineEdge::new("redirect", "miss", "up"),
            PipelineEdge::new("up", "ok", "acc"),
        ],
    };

    let exec_sf = PipelineExecutor::try_new("main", graph_servfail, deps_fail).unwrap();
    let mut ctx_sf = make_ctx("alias.test", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
    exec_sf.execute(&mut ctx_sf).await.unwrap();
    let resp_sf = ctx_sf.response.as_ref().unwrap();
    assert_eq!(resp_sf.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(resp_sf.queries[0].name(), &parse_fqdn("alias.test").unwrap());
    assert!(resp_sf.answers.is_empty());

    // 2. Redirect -> Reject (NullIp & Refused): question restored, NO CNAME inserted.
    for action in [RejectAction::NullIp, RejectAction::Refused] {
        let deps_rej = PipelineRuntimeDeps::new(
            rules.clone(),
            Arc::new(MockCache::default()),
            Arc::new(MockUpstreams::new()),
        );
        let graph_rej = PipelineGraph {
            nodes: vec![
                PipelineNode::new("entry", NodeConfig::Entry {}),
                PipelineNode::new(
                    "redirect",
                    NodeConfig::Redirect {
                        rule_set_id: "redirect".into(),
                        cname_ttl: 120,
                    },
                ),
                PipelineNode::new(
                    "rej",
                    NodeConfig::Reject {
                        action,
                        block_type65_only: false,
                        ttl: 60,
                    },
                ),
            ],
            edges: vec![
                PipelineEdge::new("entry", "next", "redirect"),
                PipelineEdge::new("redirect", "rewritten", "rej"),
                PipelineEdge::new("redirect", "miss", "rej"),
            ],
        };

        let exec_rej = PipelineExecutor::try_new("main", graph_rej, deps_rej).unwrap();
        let mut ctx_rej = make_ctx("alias.test", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
        exec_rej.execute(&mut ctx_rej).await.unwrap();
        let resp_rej = ctx_rej.response.as_ref().unwrap();
        assert_eq!(
            resp_rej.queries[0].name(),
            &parse_fqdn("alias.test").unwrap()
        );
        assert!(
            resp_rej
                .answers
                .iter()
                .all(|r| r.record_type() != RecordType::CNAME),
            "rejected response must never contain a prepended CNAME"
        );
    }
}

#[tokio::test]
async fn executor_rule_router_protocol_filtering() {
    let mut up = MockUpstreams::new();
    up.set_default(
        "encrypted_only",
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
            ttl: 60,
            fail: false,
            upstream_id: "enc".into(),
        },
    );
    up.set_default(
        "plain_udp",
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))],
            ttl: 60,
            fail: false,
            upstream_id: "udp".into(),
        },
    );

    let deps = PipelineRuntimeDeps::new(
        Arc::new(MockRules::default()),
        Arc::new(MockCache::default()),
        Arc::new(up),
    );

    let graph = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new(
                "proto_router",
                NodeConfig::RuleRouter {
                    domain_rule_sets: vec![],
                    qtypes: vec![],
                    client_ip_rule_sets: vec![],
                    protocols: vec![InboundProtocol::Doh, InboundProtocol::Doq],
                    match_mode: RuleMatchMode::All,
                },
            ),
            PipelineNode::new(
                "up_enc",
                NodeConfig::UpstreamPool {
                    group_id: "encrypted_only".into(),
                    verify_resp_ip_in: None,
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                },
            ),
            PipelineNode::new(
                "up_plain",
                NodeConfig::UpstreamPool {
                    group_id: "plain_udp".into(),
                    verify_resp_ip_in: None,
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                },
            ),
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "proto_router"),
            PipelineEdge::new("proto_router", "match", "up_enc"),
            PipelineEdge::new("proto_router", "miss", "up_plain"),
            PipelineEdge::new("up_enc", "ok", "acc"),
            PipelineEdge::new("up_plain", "ok", "acc"),
        ],
    };

    let exec = PipelineExecutor::try_new("main", graph, deps).unwrap();

    // DoH client matches `proto_router`.
    let req_doh = DnsPacket::new_query(1, "example.com", RecordType::A)
        .unwrap()
        .into_message();
    let mut ctx_doh = QueryContext::from_message(
        req_doh,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundProtocol::Doh,
    )
    .unwrap();
    exec.execute(&mut ctx_doh).await.unwrap();
    assert_eq!(
        extract_response_ips(ctx_doh.response.as_ref().unwrap()),
        vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]
    );
    assert_eq!(ctx_doh.trace.spans[1].status, SpanStatus::Matched);

    // Plain UDP client misses `proto_router`.
    let mut ctx_udp = make_ctx("example.com", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
    exec.execute(&mut ctx_udp).await.unwrap();
    assert_eq!(
        extract_response_ips(ctx_udp.response.as_ref().unwrap()),
        vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))]
    );
    assert_eq!(ctx_udp.trace.spans[1].status, SpanStatus::Miss);
}

#[tokio::test]
async fn executor_fallback_race_secondary_timeout_emits_timeout_span() {
    let mut up = MockUpstreams::new();
    up.set_default(
        "cn",
        MockUpstreamBehavior {
            delay_ms: 5,
            ips: vec![],
            ttl: 60,
            fail: true,
            upstream_id: "cn_err".into(),
        },
    );
    up.set_default(
        "overseas",
        MockUpstreamBehavior {
            delay_ms: 250,
            ips: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
            ttl: 60,
            fail: false,
            upstream_id: "os_slow".into(),
        },
    );

    let deps = PipelineRuntimeDeps::new(
        Arc::new(MockRules::default()),
        Arc::new(MockCache::default()),
        Arc::new(up),
    );

    let graph = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new(
                "race",
                NodeConfig::FallbackRace {
                    threshold_ms: 50,
                    always_standby: false,
                    secondary_timeout_ms: Some(25),
                },
            ),
            PipelineNode::new(
                "p_cn",
                NodeConfig::UpstreamPool {
                    group_id: "cn".into(),
                    verify_resp_ip_in: None,
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                },
            ),
            PipelineNode::new(
                "s_os",
                NodeConfig::UpstreamPool {
                    group_id: "overseas".into(),
                    verify_resp_ip_in: None,
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                },
            ),
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "race"),
            PipelineEdge::new("race", "primary", "p_cn"),
            PipelineEdge::new("race", "secondary", "s_os"),
            PipelineEdge::new("race", "done", "acc"),
        ],
    };

    let exec = PipelineExecutor::try_new("main", graph, deps).unwrap();
    let mut ctx = make_ctx("timeout.test", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
    exec.execute(&mut ctx).await.unwrap();

    assert_eq!(
        ctx.response.as_ref().unwrap().metadata.response_code,
        ResponseCode::ServFail
    );
    let race_span = &ctx.trace.spans[1];
    assert_eq!(race_span.status, SpanStatus::Error);
    assert_eq!(race_span.children.len(), 2);
    assert_eq!(race_span.children[0].status, SpanStatus::Error);
    assert_eq!(race_span.children[1].status, SpanStatus::Timeout);
}

#[tokio::test]
async fn executor_error_paths_record_error_span_and_finalize_trace() {
    let mut rules = MockRules::default();
    // Invalid domain name triggers `parse_fqdn` error inside `Redirect`.
    rules.redirects.insert(
        "redirect".into(),
        HashMap::from([("bad.test".into(), "invalid..label".into())]),
    );

    let deps = PipelineRuntimeDeps::new(
        Arc::new(rules),
        Arc::new(MockCache::default()),
        Arc::new(MockUpstreams::new()),
    );

    let graph = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new(
                "redirect",
                NodeConfig::Redirect {
                    rule_set_id: "redirect".into(),
                    cname_ttl: 60,
                },
            ),
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "redirect"),
            PipelineEdge::new("redirect", "rewritten", "acc"),
            PipelineEdge::new("redirect", "miss", "acc"),
        ],
    };

    let exec = PipelineExecutor::try_new("main", graph, deps).unwrap();
    let mut ctx = make_ctx("bad.test", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
    let res = exec.execute(&mut ctx).await;
    assert!(res.is_err());

    // Redirect error span was recorded and trace was finalized even on Err.
    assert_eq!(ctx.trace.spans.len(), 2);
    assert_eq!(ctx.trace.spans[1].node_id, "redirect");
    assert_eq!(ctx.trace.spans[1].status, SpanStatus::Error);
}

#[tokio::test]
async fn custom_direct_and_custom_proxy_override_geosite_cn_and_fallback() {
    // Legacy PresetProfile YAML missing `custom_direct_rule_set` & `custom_proxy_rule_set` defaults cleanly.
    let legacy_profile: PresetProfile =
        serde_yaml_ng::from_str("scenario: cn_split\n").expect("deserialize legacy PresetProfile");
    assert_eq!(legacy_profile.custom_direct_rule_set, "custom_direct");
    assert_eq!(legacy_profile.custom_proxy_rule_set, "custom_proxy");

    let graph = compile_preset(&legacy_profile);
    let mut rules = MockRules::default();
    // Put a CN domain in `geosite_cn` AND in `custom_proxy` -> `custom_proxy` must win!
    rules
        .domains
        .insert("geosite_cn".into(), HashSet::from(["override-proxy.cn".into()]));
    rules
        .domains
        .insert("custom_proxy".into(), HashSet::from(["override-proxy.cn".into()]));
    // Put an intranet domain in `custom_direct` -> goes straight to `cn` without GeoIP rejection.
    rules
        .domains
        .insert("custom_direct".into(), HashSet::from(["git.corp.internal".into()]));
    rules.ips.insert(
        "geoip_cn".into(),
        HashSet::from([IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]),
    );

    let mut up = MockUpstreams::new();
    up.set_default(
        "cn",
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))],
            ttl: 60,
            fail: false,
            upstream_id: "corp_cn".into(),
        },
    );
    up.set_default(
        "overseas",
        MockUpstreamBehavior {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))],
            ttl: 300,
            fail: false,
            upstream_id: "overseas_cf".into(),
        },
    );

    let deps = PipelineRuntimeDeps::new(
        Arc::new(rules),
        Arc::new(MockCache::default()),
        Arc::new(up),
    );
    let exec = PipelineExecutor::try_new("main", graph, deps).unwrap();

    // 1. custom_direct hits CN upstream directly with private IP (no GeoIP rejection).
    let mut ctx_direct = make_ctx("git.corp.internal", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
    exec.execute(&mut ctx_direct).await.unwrap();
    assert_eq!(
        extract_response_ips(ctx_direct.response.as_ref().unwrap()),
        vec![IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))]
    );

    // 2. custom_proxy overrides geosite_cn and routes to overseas upstream.
    let mut ctx_proxy = make_ctx("override-proxy.cn", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
    exec.execute(&mut ctx_proxy).await.unwrap();
    assert_eq!(
        extract_response_ips(ctx_proxy.response.as_ref().unwrap()),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))]
    );
}
