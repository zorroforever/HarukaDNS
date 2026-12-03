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
    PipelineRuntimeDeps, PresetProfile, PresetScenario, ProxyConfig, ProxyKind,
    RuleMatchMode, RuleProvider, UpstreamEndpointConfig, UpstreamGroupConfig, UpstreamProvider,
    UpstreamResponse, ValidationCode, compile_preset, compile_preset_to_config, validate_config,
    validate_pipeline,
};
use haruka_proto::{
    DnsPacket, InboundProtocol, QueryContext, SpanStatus, build_ip_response, build_noerror,
    extract_response_ips, normalize_domain_name, parse_fqdn,
};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::{A, CNAME};
use hickory_proto::rr::{RData, Record, RecordType};
use tokio::sync::RwLock;

// ============================================================================
// Offline Mock Providers (Zero Network Dependencies)
// ============================================================================

#[derive(Default)]
struct AdvMockRules {
    domains: HashMap<String, HashSet<String>>,
    ips: HashMap<String, HashSet<IpAddr>>,
    hosts: HashMap<String, HashMap<String, Vec<IpAddr>>>,
    redirects: HashMap<String, HashMap<String, String>>,
}

#[async_trait]
impl RuleProvider for AdvMockRules {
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

type CacheKey = (String, String, String, RecordType);

#[derive(Default)]
struct AdvMockCache {
    entries: RwLock<HashMap<CacheKey, Message>>,
    gets: AtomicUsize,
    puts: AtomicUsize,
}

impl AdvMockCache {
    fn get_count(&self) -> usize {
        self.gets.load(Ordering::SeqCst)
    }

    fn put_count(&self) -> usize {
        self.puts.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl CacheProvider for AdvMockCache {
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
            Some(msg) => Ok(CacheLookupResult::Fresh {
                response: msg.clone(),
                remaining_ttl: 120,
                needs_prefetch: false,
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
        self.entries.write().await.insert(key, response.clone());
        Ok(())
    }
}

#[derive(Clone)]
struct UpstreamReply {
    delay_ms: u64,
    ips: Vec<IpAddr>,
    cname: Option<String>,
    ttl: u32,
    fail: bool,
    upstream_id: String,
}

#[derive(Default)]
struct AdvMockUpstreams {
    behaviors: HashMap<(String, String, RecordType), UpstreamReply>,
    observed_queries: RwLock<Vec<(String, String, RecordType)>>,
}

impl AdvMockUpstreams {
    fn set_default(&mut self, group: &str, reply: UpstreamReply) {
        self.behaviors
            .insert((group.to_string(), "*".to_string(), RecordType::ANY), reply);
    }

    fn set_for(&mut self, group: &str, domain: &str, qtype: RecordType, reply: UpstreamReply) {
        self.behaviors
            .insert((group.to_string(), domain.to_string(), qtype), reply);
    }

    async fn observed(&self) -> Vec<(String, String, RecordType)> {
        self.observed_queries.read().await.clone()
    }

    async fn call_count(&self, group: &str) -> usize {
        self.observed_queries
            .read()
            .await
            .iter()
            .filter(|(g, _, _)| g == group)
            .count()
    }
}

#[async_trait]
impl UpstreamProvider for AdvMockUpstreams {
    async fn query(
        &self,
        group_id: &str,
        request: &Message,
        _ctx: &QueryContext,
    ) -> PipelineResult<UpstreamResponse> {
        let q = &request.queries[0];
        let qname = normalize_domain_name(q.name());
        let qtype = q.query_type();

        self.observed_queries
            .write()
            .await
            .push((group_id.to_string(), qname.clone(), qtype));

        let reply = self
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
                message: format!("unconfigured mock upstream {group_id} for {qname} {qtype}"),
            })?;

        if reply.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(reply.delay_ms)).await;
        }

        if reply.fail {
            return Err(PipelineError::UpstreamProvider {
                group_id: group_id.to_string(),
                message: format!("simulated failure on {}", reply.upstream_id),
            });
        }

        let msg = if let Some(cname_target) = &reply.cname {
            let mut records = Vec::new();
            let target_name = parse_fqdn(cname_target).unwrap();
            records.push(Record::from_rdata(
                q.name().clone(),
                reply.ttl,
                RData::CNAME(CNAME(target_name.clone())),
            ));
            for ip in &reply.ips {
                if let IpAddr::V4(v4) = ip {
                    records.push(Record::from_rdata(
                        target_name.clone(),
                        reply.ttl,
                        RData::A(A(*v4)),
                    ));
                }
            }
            build_noerror(request, records)
        } else {
            build_ip_response(request, &reply.ips, reply.ttl)
        };

        Ok(UpstreamResponse {
            message: msg,
            upstream_id: reply.upstream_id,
            server_addr: Some("127.0.0.1:5353".to_string()),
            rtt_us: reply.delay_ms * 1000,
        })
    }
}

fn make_ctx(id: u16, domain: &str, qtype: RecordType) -> QueryContext {
    let req = DnsPacket::new_query(id, domain, qtype)
        .unwrap()
        .into_message();
    QueryContext::from_message(req, IpAddr::V4(Ipv4Addr::LOCALHOST), InboundProtocol::Udp).unwrap()
}

// ============================================================================
// 1. DAG Validator Adversarial Suite
// ============================================================================

#[test]
fn validator_adversarial_entries_and_cycles_2node_4node_and_self_loop() {
    // 0 entries
    let no_entry = PipelineGraph {
        nodes: vec![PipelineNode::new("acc", NodeConfig::Accept {})],
        edges: vec![],
    };
    let rep0 = validate_pipeline("main", &no_entry);
    assert!(!rep0.is_valid());
    assert!(rep0.has_error_code(ValidationCode::MissingEntry));

    // 3 entries -> MultipleEntries lists all 3 entry node IDs
    let three_entries = PipelineGraph {
        nodes: vec![
            PipelineNode::new("e1", NodeConfig::Entry {}),
            PipelineNode::new("e2", NodeConfig::Entry {}),
            PipelineNode::new("e3", NodeConfig::Entry {}),
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("e1", "next", "acc"),
            PipelineEdge::new("e2", "next", "acc"),
            PipelineEdge::new("e3", "next", "acc"),
        ],
    };
    let rep3 = validate_pipeline("main", &three_entries);
    assert!(!rep3.is_valid());
    let multi = rep3
        .errors
        .iter()
        .find(|i| i.code == ValidationCode::MultipleEntries)
        .expect("MultipleEntries expected");
    assert_eq!(multi.node_ids, vec!["e1", "e2", "e3"]);

    // 2-node cycle: r1 -> r2 -> r1
    let cycle2 = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new("r1", NodeConfig::RuleRouter {
                domain_rule_sets: vec![],
                qtypes: vec![],
                client_ip_rule_sets: vec![],
                protocols: vec![],
                match_mode: RuleMatchMode::Any,
            }),
            PipelineNode::new("r2", NodeConfig::RuleRouter {
                domain_rule_sets: vec![],
                qtypes: vec![],
                client_ip_rule_sets: vec![],
                protocols: vec![],
                match_mode: RuleMatchMode::Any,
            }),
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "r1"),
            PipelineEdge::new("r1", "match", "acc"),
            PipelineEdge::new("r1", "miss", "r2"),
            PipelineEdge::new("r2", "match", "acc"),
            PipelineEdge::new("r2", "miss", "r1"),
        ],
    };
    let rep_c2 = validate_pipeline("main", &cycle2);
    let c2_issue = rep_c2
        .errors
        .iter()
        .find(|i| i.code == ValidationCode::CycleDetected)
        .expect("2-node cycle expected");
    let c2_set: HashSet<&str> = c2_issue.cycle_nodes.iter().map(String::as_str).collect();
    assert_eq!(c2_set, HashSet::from(["r1", "r2"]));

    // 4-node deep cycle: entry -> n1 -> n2 -> n3 -> n4 -> n1 (entry must NOT be in cycle_nodes)
    let cycle4 = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new("n1", NodeConfig::ResponseModifier {
                ipv6_policy: Ipv6Policy::Normal,
                prefer_ipv4_probe_group_id: None,
                ttl_min: None,
                ttl_max: None,
                ttl_fixed: None,
                ddns_rule_set_id: None,
                ddns_ttl: None,
                cloudflare_opt: None,
            }),
            PipelineNode::new("n2", NodeConfig::ResponseModifier {
                ipv6_policy: Ipv6Policy::Normal,
                prefer_ipv4_probe_group_id: None,
                ttl_min: None,
                ttl_max: None,
                ttl_fixed: None,
                ddns_rule_set_id: None,
                ddns_ttl: None,
                cloudflare_opt: None,
            }),
            PipelineNode::new("n3", NodeConfig::ResponseModifier {
                ipv6_policy: Ipv6Policy::Normal,
                prefer_ipv4_probe_group_id: None,
                ttl_min: None,
                ttl_max: None,
                ttl_fixed: None,
                ddns_rule_set_id: None,
                ddns_ttl: None,
                cloudflare_opt: None,
            }),
            PipelineNode::new("n4", NodeConfig::ResponseModifier {
                ipv6_policy: Ipv6Policy::Normal,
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
            PipelineEdge::new("entry", "next", "n1"),
            PipelineEdge::new("n1", "next", "n2"),
            PipelineEdge::new("n2", "next", "n3"),
            PipelineEdge::new("n3", "next", "n4"),
            PipelineEdge::new("n4", "next", "n1"),
        ],
    };
    let rep_c4 = validate_pipeline("main", &cycle4);
    assert!(!rep_c4.is_valid());
    let c4_issue = rep_c4
        .errors
        .iter()
        .find(|i| i.code == ValidationCode::CycleDetected)
        .expect("4-node cycle expected");
    assert_eq!(c4_issue.cycle_nodes.len(), 4);
    let c4_set: HashSet<&str> = c4_issue.cycle_nodes.iter().map(String::as_str).collect();
    assert_eq!(c4_set, HashSet::from(["n1", "n2", "n3", "n4"]));
    assert!(!c4_set.contains("entry"));

    // Self-loop: n1 -> n1
    let self_loop = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new("loop_self", NodeConfig::ResponseModifier {
                ipv6_policy: Ipv6Policy::Normal,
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
            PipelineEdge::new("entry", "next", "loop_self"),
            PipelineEdge::new("loop_self", "next", "loop_self"),
        ],
    };
    let rep_self = validate_pipeline("main", &self_loop);
    let self_issue = rep_self
        .errors
        .iter()
        .find(|i| i.code == ValidationCode::CycleDetected)
        .expect("self-loop cycle expected");
    assert_eq!(self_issue.cycle_nodes, vec!["loop_self"]);
}

#[test]
fn validator_adversarial_unreachable_dangling_and_structural_errors() {
    // Unreachable single node + unreachable 2-node island + dangling dead-ends on active nodes.
    let graph = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new("hosts", NodeConfig::Hosts {
                rule_set_id: "h".into(),
                ttl: 60,
            }),
            PipelineNode::new("mod_bad_ttl", NodeConfig::ResponseModifier {
                ipv6_policy: Ipv6Policy::Normal,
                prefer_ipv4_probe_group_id: None,
                ttl_min: Some(600),
                ttl_max: Some(60), // inverted!
                ttl_fixed: None,
                ddns_rule_set_id: None,
                ddns_ttl: None,
                cloudflare_opt: None,
            }),
            PipelineNode::new("orphan_single", NodeConfig::Accept {}),
            PipelineNode::new("island_a", NodeConfig::Hosts {
                rule_set_id: "h".into(),
                ttl: 60,
            }),
            PipelineNode::new("island_b", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "hosts"),
            // hosts.hit -> mod_bad_ttl (which has no `next` edge -> NonTerminatingPath!)
            // hosts.miss -> unwired (NonTerminatingPath!)
            PipelineEdge::new("hosts", "hit", "mod_bad_ttl"),
            // Invalid handle on hosts
            PipelineEdge::new("hosts", "bogus_handle", "orphan_single"),
            // Dangling edge endpoint
            PipelineEdge::new("mod_bad_ttl", "next", "nonexistent_node"),
            // Disconnected island
            PipelineEdge::new("island_a", "hit", "island_b"),
            PipelineEdge::new("island_a", "miss", "island_b"),
        ],
    };

    let rep = validate_pipeline("main", &graph);
    assert!(!rep.is_valid());
    assert!(rep.has_error_code(ValidationCode::InvalidTtlRange));
    assert!(rep.has_error_code(ValidationCode::InvalidSourceHandle));
    assert!(rep.has_error_code(ValidationCode::DanglingEdgeEndpoint));
    assert!(rep.has_error_code(ValidationCode::NonTerminatingPath));
    assert!(rep.has_warning_code(ValidationCode::UnreachableNode));

    let unreachable_ids: HashSet<&str> = rep
        .warnings
        .iter()
        .filter(|w| w.code == ValidationCode::UnreachableNode)
        .flat_map(|w| w.node_ids.iter().map(String::as_str))
        .collect();
    assert_eq!(
        unreachable_ids,
        HashSet::from(["orphan_single", "island_a", "island_b"])
    );

    // Duplicate node ID + duplicate handle edge + identical fallback_race branches
    let dup_graph = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new("race", NodeConfig::FallbackRace {
                threshold_ms: 100,
                always_standby: false,
                secondary_timeout_ms: None,
            }),
            PipelineNode::new("up1", NodeConfig::UpstreamPool {
                group_id: "cn".into(),
                verify_resp_ip_in: None,
                verify_resp_ip_not_in: None,
                require_non_empty: false,
            }),
            PipelineNode::new("up1", NodeConfig::Accept {}), // duplicate id!
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "race"),
            PipelineEdge::new("entry", "next", "acc"), // duplicate handle!
            PipelineEdge::new("race", "primary", "up1"),
            PipelineEdge::new("race", "secondary", "up1"), // identical branches!
            PipelineEdge::new("race", "done", "acc"),
        ],
    };
    let dup_rep = validate_pipeline("main", &dup_graph);
    assert!(dup_rep.has_error_code(ValidationCode::DuplicateNodeId));
    assert!(dup_rep.has_error_code(ValidationCode::DuplicateHandleEdge));
    assert!(dup_rep.has_warning_code(ValidationCode::IdenticalRaceBranches));
}

#[test]
fn validator_adversarial_missing_refs_and_http_proxy_conflicts() {
    let mut cfg = HarukaConfig::default();

    // Listener pointing to unknown pipeline + DoQ listener missing TLS.
    cfg.listeners.push(ListenerConfig {
        id: "udp_bad_pipe".into(),
        protocol: ListenerProtocol::Udp,
        listen: "0.0.0.0:5353".into(),
        enabled: true,
        pipeline: "missing_pipeline".into(),
        tls: None,
        doh_path: None,
    });
    cfg.listeners.push(ListenerConfig {
        id: "doq_no_tls".into(),
        protocol: ListenerProtocol::Doq,
        listen: "0.0.0.0:853".into(),
        enabled: true,
        pipeline: "main".into(),
        tls: None,
        doh_path: None,
    });

    // HTTP proxy assigned to UDP, QUIC, DoQ, H3, DoH3 upstreams -> all must trigger IncompatibleProxyProtocol.
    cfg.proxies.insert(
        "http_p".into(),
        ProxyConfig {
            kind: ProxyKind::Http,
            addr: "127.0.0.1:8080".into(),
            username: None,
            password: None,
        },
    );
    cfg.upstream_groups.insert(
        "http_bad_protocols".into(),
        UpstreamGroupConfig {
            upstreams: vec![
                UpstreamEndpointConfig {
                    id: "u_udp".into(),
                    url: "udp://8.8.8.8:53".into(),
                    bootstrap: None,
                    timeout_ms: None,
                    insecure_skip_verify: false,
                },
                UpstreamEndpointConfig {
                    id: "u_quic".into(),
                    url: "quic://dns.adguard-dns.com:853".into(),
                    bootstrap: None,
                    timeout_ms: None,
                    insecure_skip_verify: false,
                },
                UpstreamEndpointConfig {
                    id: "u_doq".into(),
                    url: "doq://dns.adguard-dns.com:853".into(),
                    bootstrap: None,
                    timeout_ms: None,
                    insecure_skip_verify: false,
                },
                UpstreamEndpointConfig {
                    id: "u_h3".into(),
                    url: "h3://1.1.1.1/dns-query".into(),
                    bootstrap: None,
                    timeout_ms: None,
                    insecure_skip_verify: false,
                },
                UpstreamEndpointConfig {
                    id: "u_doh3".into(),
                    url: "doh3://1.1.1.1/dns-query".into(),
                    bootstrap: None,
                    timeout_ms: None,
                    insecure_skip_verify: false,
                },
            ],
            proxy_ref: Some("http_p".into()),
            ..UpstreamGroupConfig::default()
        },
    );
    // Empty upstream group + missing proxy ref.
    cfg.upstream_groups.insert(
        "empty_and_bad_proxy".into(),
        UpstreamGroupConfig {
            upstreams: vec![],
            proxy_ref: Some("ghost_proxy".into()),
            ..UpstreamGroupConfig::default()
        },
    );

    // Pipeline referencing nonexistent rule_set_id, cache_id, and group_id.
    cfg.pipelines.insert(
        "main".into(),
        PipelineGraph {
            nodes: vec![
                PipelineNode::new("entry", NodeConfig::Entry {}),
                PipelineNode::new("cache_bad", NodeConfig::Cache {
                    cache_id: "no_such_cache".into(),
                    write_back: true,
                    skip_rule_sets: vec!["no_such_ddns_rs".into()],
                }),
                PipelineNode::new("up_bad", NodeConfig::UpstreamPool {
                    group_id: "no_such_group".into(),
                    verify_resp_ip_in: Some("no_such_geoip".into()),
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                }),
                PipelineNode::new("mod_bad", NodeConfig::ResponseModifier {
                    ipv6_policy: Ipv6Policy::PreferIpv4,
                    prefer_ipv4_probe_group_id: Some("no_such_probe_group".into()),
                    ttl_min: None,
                    ttl_max: None,
                    ttl_fixed: None,
                    ddns_rule_set_id: Some("no_such_ddns_mod_rs".into()),
                    ddns_ttl: Some(5),
                    cloudflare_opt: None,
                }),
                PipelineNode::new("acc", NodeConfig::Accept {}),
            ],
            edges: vec![
                PipelineEdge::new("entry", "next", "cache_bad"),
                PipelineEdge::new("cache_bad", "hit", "acc"),
                PipelineEdge::new("cache_bad", "miss", "up_bad"),
                PipelineEdge::new("up_bad", "ok", "mod_bad"),
                PipelineEdge::new("up_bad", "invalid_resp", "mod_bad"),
                PipelineEdge::new("mod_bad", "next", "acc"),
            ],
        },
    );

    let report = validate_config(&cfg);
    assert!(!report.is_valid());
    assert!(report.has_error_code(ValidationCode::MissingPipelineRef));
    assert!(report.has_error_code(ValidationCode::MissingTlsConfig));
    assert!(report.has_error_code(ValidationCode::EmptyUpstreamGroup));
    assert!(report.has_error_code(ValidationCode::MissingProxyRef));
    assert!(report.has_error_code(ValidationCode::MissingCacheRef));
    assert!(report.has_error_code(ValidationCode::MissingRuleSetRef));
    assert!(report.has_error_code(ValidationCode::MissingUpstreamGroupRef));

    let incompat_count = report
        .errors
        .iter()
        .filter(|i| i.code == ValidationCode::IncompatibleProxyProtocol)
        .count();
    assert_eq!(
        incompat_count, 5,
        "all 5 UDP/QUIC/DoQ/H3/DoH3 endpoints under HTTP proxy must be rejected"
    );
}

// ============================================================================
// 2. Preset Compiler Full Matrix & YAML <-> JSON Lossless Roundtrip
// ============================================================================

#[test]
fn preset_compiler_full_matrix_validation_determinism_and_yaml_json_roundtrip() {
    let scenarios = [
        PresetScenario::CnSplit,
        PresetScenario::PureIpv4Transparent,
        PresetScenario::AntiLeak,
        PresetScenario::AdblockOnly,
    ];
    let cf_variants = [
        None,
        Some(CloudflarePresetConfig {
            enabled: false,
            cidrs: vec![],
            preferred_v4: vec![],
            preferred_v6: vec![],
            max_ips: None,
        }),
        Some(CloudflarePresetConfig {
            enabled: true,
            cidrs: vec!["104.16.0.0/13".into()],
            preferred_v4: vec![Ipv4Addr::new(104, 16, 1, 1), Ipv4Addr::new(104, 16, 1, 2)],
            preferred_v6: vec![Ipv6Addr::from_str("2606:4700::1").unwrap()],
            max_ips: Some(2),
        }),
    ];

    let mut tested_combos = 0usize;

    for scenario in scenarios {
        for apple_opt in [false, true] {
            for stream_split in [false, true] {
                for block_type65 in [false, true] {
                    for cf_opt in &cf_variants {
                        for leak_guard in [false, true] {
                            let mut profile = PresetProfile::for_scenario(scenario);
                            profile.apple_optimization = apple_opt;
                            profile.stream_media_split = stream_split;
                            profile.block_type65 = block_type65;
                            profile.cloudflare_opt = cf_opt.clone();
                            profile.dns_leak_guard = leak_guard;
                            profile.ttl_min = Some(30);
                            profile.ttl_max = Some(3600);

                            // 1. Determinism of node IDs, edges, and coordinates.
                            let g1 = compile_preset(&profile);
                            let g2 = compile_preset(&profile);
                            assert_eq!(g1, g2, "non-deterministic compile for {profile:?}");
                            for node in &g1.nodes {
                                let ui = node.ui.as_ref().expect("compiled node must have ui");
                                assert!(ui.x.is_finite() && ui.y.is_finite());
                                assert!(
                                    ui.label.as_deref().map(|s| !s.is_empty()).unwrap_or(false)
                                );
                            }

                            // 2. Full config strictly valid (0 errors, 0 warnings).
                            let cfg = compile_preset_to_config(&profile);
                            let report = validate_config(&cfg);
                            assert!(
                                report.is_strictly_valid(),
                                "combo failed validation (scenario={scenario:?}, apple={apple_opt}, stream={stream_split}, t65={block_type65}, leak={leak_guard}): {report:?}"
                            );

                            // 3. Lossless YAML <-> JSON roundtrip.
                            let yaml = cfg.to_yaml_string().expect("serialize YAML");
                            let from_yaml =
                                HarukaConfig::from_yaml_str(&yaml).expect("deserialize YAML");
                            let json = from_yaml.to_json_string_pretty().expect("serialize JSON");
                            let from_json =
                                HarukaConfig::from_json_str(&json).expect("deserialize JSON");
                            assert_eq!(cfg, from_yaml);
                            assert_eq!(cfg, from_json);

                            tested_combos += 1;
                        }
                    }
                }
            }
        }
    }

    // Also test minimal preset with all optional pre-stages disabled (hosts, redirect, adblock, cache, block_type65 = false).
    for scenario in scenarios {
        let mut minimal = PresetProfile::for_scenario(scenario);
        minimal.block_type65 = false;
        minimal.enable_hosts = false;
        minimal.enable_redirect = false;
        minimal.adblock = false;
        minimal.enable_cache = false;
        minimal.ipv6_policy = Ipv6Policy::PreferIpv4;

        let cfg = compile_preset_to_config(&minimal);
        let report = validate_config(&cfg);
        assert!(
            report.is_strictly_valid(),
            "minimal preset {scenario:?} failed validation: {report:?}"
        );
        tested_combos += 1;
    }

    assert_eq!(tested_combos, 4 * 2 * 2 * 2 * 3 * 2 + 4);
}

// ============================================================================
// 3. Executor End-to-End: Hosts, Redirect, Cache + skip_rule_sets (DDNS)
// ============================================================================

#[tokio::test]
async fn executor_e2e_hosts_shortcircuit_redirect_cache_and_ddns_skip() {
    let mut rules = AdvMockRules::default();
    rules.hosts.insert(
        "hosts".into(),
        HashMap::from([(
            "router.lan".into(),
            vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1))],
        )]),
    );
    rules.redirects.insert(
        "redirect".into(),
        HashMap::from([("alias.service.local".into(), "backend.cdn.net".into())]),
    );
    rules.domains.insert(
        "ddns".into(),
        HashSet::from(["home.ddns.example".into()]),
    );

    let cache = Arc::new(AdvMockCache::default());
    let mut up = AdvMockUpstreams::default();
    up.set_for(
        "main_up",
        "backend.cdn.net",
        RecordType::A,
        UpstreamReply {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
            cname: None,
            ttl: 300,
            fail: false,
            upstream_id: "up1".into(),
        },
    );
    up.set_for(
        "main_up",
        "home.ddns.example",
        RecordType::A,
        UpstreamReply {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))],
            cname: None,
            ttl: 3600,
            fail: false,
            upstream_id: "up1".into(),
        },
    );
    let up = Arc::new(up);

    let deps = PipelineRuntimeDeps::new(Arc::new(rules), cache.clone(), up.clone());

    let graph = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new("hosts", NodeConfig::Hosts {
                rule_set_id: "hosts".into(),
                ttl: 600,
            }),
            PipelineNode::new("cache", NodeConfig::Cache {
                cache_id: "c1".into(),
                write_back: true,
                skip_rule_sets: vec!["ddns".into()],
            }),
            PipelineNode::new("redirect", NodeConfig::Redirect {
                rule_set_id: "redirect".into(),
                cname_ttl: 90,
            }),
            PipelineNode::new("up", NodeConfig::UpstreamPool {
                group_id: "main_up".into(),
                verify_resp_ip_in: None,
                verify_resp_ip_not_in: None,
                require_non_empty: false,
            }),
            PipelineNode::new("mod", NodeConfig::ResponseModifier {
                ipv6_policy: Ipv6Policy::Normal,
                prefer_ipv4_probe_group_id: None,
                ttl_min: Some(60),
                ttl_max: Some(1800),
                ttl_fixed: None,
                ddns_rule_set_id: Some("ddns".into()),
                ddns_ttl: Some(5),
                cloudflare_opt: None,
            }),
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "hosts"),
            PipelineEdge::new("hosts", "hit", "acc"),
            PipelineEdge::new("hosts", "miss", "cache"),
            PipelineEdge::new("cache", "hit", "acc"),
            PipelineEdge::new("cache", "miss", "redirect"),
            PipelineEdge::new("redirect", "rewritten", "up"),
            PipelineEdge::new("redirect", "miss", "up"),
            PipelineEdge::new("up", "ok", "mod"),
            PipelineEdge::new("mod", "next", "acc"),
        ],
    };

    let exec = PipelineExecutor::try_new("main", graph, deps).expect("valid DAG");

    // 1. Hosts short-circuit: zero cache/upstream calls.
    let mut ctx_host = make_ctx(0x101, "router.lan", RecordType::A);
    exec.execute(&mut ctx_host).await.unwrap();
    let host_resp = ctx_host.response.as_ref().unwrap();
    assert_eq!(
        extract_response_ips(host_resp),
        vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 1))]
    );
    assert_eq!(host_resp.answers[0].ttl, 600);
    assert_eq!(cache.get_count(), 0);
    assert_eq!(cache.put_count(), 0);
    assert_eq!(up.call_count("main_up").await, 0);

    // 2. Redirect + Cache Miss -> upstream receives `backend.cdn.net`, response restores `alias.service.local` + CNAME, writes back to cache.
    let mut ctx_r1 = make_ctx(0x201, "alias.service.local", RecordType::A);
    exec.execute(&mut ctx_r1).await.unwrap();
    let r1 = ctx_r1.response.as_ref().unwrap();
    assert_eq!(
        r1.queries[0].name(),
        &parse_fqdn("alias.service.local").unwrap()
    );
    assert_eq!(r1.answers.len(), 2);
    assert_eq!(r1.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(r1.answers[0].ttl, 90);
    assert_eq!(r1.answers[1].record_type(), RecordType::A);
    assert_eq!(
        up.observed().await,
        vec![("main_up".to_string(), "backend.cdn.net".to_string(), RecordType::A)]
    );
    assert_eq!(cache.get_count(), 1);
    assert_eq!(cache.put_count(), 1);

    // 3. Second request for `alias.service.local` with a NEW DNS ID -> direct Cache Hit, upstream untouched, ID rewritten.
    let mut ctx_r2 = make_ctx(0x202, "alias.service.local", RecordType::A);
    exec.execute(&mut ctx_r2).await.unwrap();
    let r2 = ctx_r2.response.as_ref().unwrap();
    assert_eq!(r2.metadata.id, 0x202);
    assert_eq!(r2.answers.len(), 2);
    assert_eq!(up.call_count("main_up").await, 1);
    assert_eq!(cache.get_count(), 2);
    assert_eq!(cache.put_count(), 1);
    assert_eq!(ctx_r2.tags.get("cache_status").map(String::as_str), Some("hit"));

    // 4. DDNS domain matches `skip_rule_sets`: 2 consecutive queries NEVER call cache.get or cache.put, always hit upstream, and get fixed 5s TTL.
    let gets_before = cache.get_count();
    let puts_before = cache.put_count();
    for id in [0x301, 0x302] {
        let mut ctx_ddns = make_ctx(id, "home.ddns.example", RecordType::A);
        exec.execute(&mut ctx_ddns).await.unwrap();
        let resp = ctx_ddns.response.as_ref().unwrap();
        assert_eq!(resp.answers[0].ttl, 5);
        assert_eq!(
            ctx_ddns.tags.get("cache_status").map(String::as_str),
            Some("skipped")
        );
    }
    assert_eq!(cache.get_count(), gets_before);
    assert_eq!(cache.put_count(), puts_before);
    assert_eq!(up.call_count("main_up").await, 3); // 1 redirect + 2 ddns
}

// ============================================================================
// 4. Executor: strip_aaaa vs prefer_ipv4 (Pure IPv6 vs Dual-Stack)
// ============================================================================

#[tokio::test]
async fn executor_strip_aaaa_vs_prefer_ipv4_pure_v6_and_dual_stack() {
    let mut up = AdvMockUpstreams::default();
    // Pure IPv6 host: has AAAA, empty A.
    up.set_for(
        "up",
        "v6only.test",
        RecordType::AAAA,
        UpstreamReply {
            delay_ms: 0,
            ips: vec![IpAddr::V6(Ipv6Addr::from_str("2001:db8::6").unwrap())],
            cname: None,
            ttl: 120,
            fail: false,
            upstream_id: "u1".into(),
        },
    );
    up.set_for(
        "up",
        "v6only.test",
        RecordType::A,
        UpstreamReply {
            delay_ms: 0,
            ips: vec![],
            cname: None,
            ttl: 120,
            fail: false,
            upstream_id: "u1".into(),
        },
    );
    // Dual-stack host: has both AAAA and A.
    up.set_for(
        "up",
        "dual.test",
        RecordType::AAAA,
        UpstreamReply {
            delay_ms: 0,
            ips: vec![IpAddr::V6(Ipv6Addr::from_str("2001:db8::46").unwrap())],
            cname: None,
            ttl: 120,
            fail: false,
            upstream_id: "u1".into(),
        },
    );
    up.set_for(
        "up",
        "dual.test",
        RecordType::A,
        UpstreamReply {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))],
            cname: None,
            ttl: 120,
            fail: false,
            upstream_id: "u1".into(),
        },
    );
    let up = Arc::new(up);

    let make_graph = |policy: Ipv6Policy| PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new("up", NodeConfig::UpstreamPool {
                group_id: "up".into(),
                verify_resp_ip_in: None,
                verify_resp_ip_not_in: None,
                require_non_empty: false,
            }),
            PipelineNode::new("mod", NodeConfig::ResponseModifier {
                ipv6_policy: policy,
                prefer_ipv4_probe_group_id: Some("up".into()),
                ttl_min: None,
                ttl_max: None,
                ttl_fixed: None,
                ddns_rule_set_id: None,
                ddns_ttl: None,
                cloudflare_opt: None,
            }),
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "up"),
            PipelineEdge::new("up", "ok", "mod"),
            PipelineEdge::new("mod", "next", "acc"),
        ],
    };

    // StripAaaa: strips AAAA even for pure IPv6 host, with zero A probe queries.
    let deps_strip = PipelineRuntimeDeps::new(
        Arc::new(AdvMockRules::default()),
        Arc::new(AdvMockCache::default()),
        up.clone(),
    );
    let exec_strip =
        PipelineExecutor::try_new("strip", make_graph(Ipv6Policy::StripAaaa), deps_strip).unwrap();
    let mut ctx_v6_strip = make_ctx(0x401, "v6only.test", RecordType::AAAA);
    exec_strip.execute(&mut ctx_v6_strip).await.unwrap();
    assert!(ctx_v6_strip.response.as_ref().unwrap().answers.is_empty());
    assert_eq!(up.call_count("up").await, 1); // no A probe sent

    // PreferIpv4: pure IPv6 keeps AAAA; dual-stack suppresses AAAA.
    let deps_pref = PipelineRuntimeDeps::new(
        Arc::new(AdvMockRules::default()),
        Arc::new(AdvMockCache::default()),
        up.clone(),
    );
    let exec_pref =
        PipelineExecutor::try_new("pref", make_graph(Ipv6Policy::PreferIpv4), deps_pref).unwrap();

    let mut ctx_v6_pref = make_ctx(0x402, "v6only.test", RecordType::AAAA);
    exec_pref.execute(&mut ctx_v6_pref).await.unwrap();
    assert_eq!(
        extract_response_ips(ctx_v6_pref.response.as_ref().unwrap()),
        vec![IpAddr::V6(Ipv6Addr::from_str("2001:db8::6").unwrap())]
    );

    let mut ctx_dual_pref = make_ctx(0x403, "dual.test", RecordType::AAAA);
    exec_pref.execute(&mut ctx_dual_pref).await.unwrap();
    assert!(ctx_dual_pref.response.as_ref().unwrap().answers.is_empty());
}

// ============================================================================
// 5. Executor: FallbackRace 4 Scenarios + Nested QueryTrace Span Verification
// ============================================================================

fn build_race_dag(threshold_ms: u64, always_standby: bool) -> PipelineGraph {
    PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new("race", NodeConfig::FallbackRace {
                threshold_ms,
                always_standby,
                secondary_timeout_ms: None,
            }),
            PipelineNode::new("p_cn", NodeConfig::UpstreamPool {
                group_id: "cn".into(),
                verify_resp_ip_in: Some("geoip_cn".into()),
                verify_resp_ip_not_in: None,
                require_non_empty: true,
            }),
            PipelineNode::new("s_os", NodeConfig::UpstreamPool {
                group_id: "overseas".into(),
                verify_resp_ip_in: None,
                verify_resp_ip_not_in: None,
                require_non_empty: false,
            }),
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
async fn executor_fallback_race_four_outcomes_and_nested_trace_spans() {
    let mut rules = AdvMockRules::default();
    rules.ips.insert(
        "geoip_cn".into(),
        HashSet::from([IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]),
    );
    let rules = Arc::new(rules);

    // Scenario 1: Primary fast & GeoIP:CN valid -> primary wins.
    {
        let mut up = AdvMockUpstreams::default();
        up.set_default(
            "cn",
            UpstreamReply {
                delay_ms: 5,
                ips: vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))],
                cname: None,
                ttl: 60,
                fail: false,
                upstream_id: "cn_ok".into(),
            },
        );
        up.set_default(
            "overseas",
            UpstreamReply {
                delay_ms: 5,
                ips: vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))],
                cname: None,
                ttl: 60,
                fail: false,
                upstream_id: "os_ok".into(),
            },
        );
        let deps = PipelineRuntimeDeps::new(rules.clone(), Arc::new(AdvMockCache::default()), Arc::new(up));
        let exec = PipelineExecutor::try_new("main", build_race_dag(100, false), deps).unwrap();

        let mut ctx = make_ctx(0x501, "cn.example.com", RecordType::A);
        exec.execute(&mut ctx).await.unwrap();

        assert_eq!(ctx.tags.get("race_winner").map(String::as_str), Some("primary"));
        assert_eq!(
            extract_response_ips(ctx.response.as_ref().unwrap()),
            vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]
        );
        assert_eq!(ctx.trace.final_rcode.as_deref(), Some("NOERROR"));
        let race_span = &ctx.trace.spans[1];
        assert_eq!(race_span.node_id, "race");
        assert_eq!(race_span.status, SpanStatus::Ok);
        assert_eq!(race_span.metadata.get("winner"), Some(&serde_json::json!("primary")));
        assert_eq!(race_span.children.len(), 2);
        assert_eq!(race_span.children[0].status, SpanStatus::Ok);
        assert_eq!(race_span.children[1].status, SpanStatus::Skipped);
        assert!(ctx.trace.total_duration_us >= race_span.duration_us);
    }

    // Scenario 2: Primary returns non-CN IP (invalid_resp) -> switches to secondary and secondary wins.
    {
        let mut up = AdvMockUpstreams::default();
        up.set_default(
            "cn",
            UpstreamReply {
                delay_ms: 5,
                ips: vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))], // not in geoip_cn
                cname: None,
                ttl: 60,
                fail: false,
                upstream_id: "cn_polluted".into(),
            },
        );
        up.set_default(
            "overseas",
            UpstreamReply {
                delay_ms: 10,
                ips: vec![IpAddr::V4(Ipv4Addr::new(142, 250, 190, 78))],
                cname: None,
                ttl: 60,
                fail: false,
                upstream_id: "os_clean".into(),
            },
        );
        let deps = PipelineRuntimeDeps::new(rules.clone(), Arc::new(AdvMockCache::default()), Arc::new(up));
        let exec = PipelineExecutor::try_new("main", build_race_dag(150, false), deps).unwrap();

        let mut ctx = make_ctx(0x502, "overseas.example.com", RecordType::A);
        exec.execute(&mut ctx).await.unwrap();

        assert_eq!(ctx.tags.get("race_winner").map(String::as_str), Some("secondary"));
        assert_eq!(
            extract_response_ips(ctx.response.as_ref().unwrap()),
            vec![IpAddr::V4(Ipv4Addr::new(142, 250, 190, 78))]
        );
        let race_span = &ctx.trace.spans[1];
        assert_eq!(race_span.status, SpanStatus::Ok);
        assert_eq!(race_span.metadata.get("winner"), Some(&serde_json::json!("secondary")));
        assert_eq!(race_span.children[0].status, SpanStatus::InvalidResponse);
        assert_eq!(race_span.children[1].status, SpanStatus::Ok);
    }

    // Scenario 3: Primary times out threshold_ms (40ms) with always_standby=true -> standby secondary (10ms) wins immediately at threshold!
    {
        let mut up = AdvMockUpstreams::default();
        up.set_default(
            "cn",
            UpstreamReply {
                delay_ms: 300,
                ips: vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))],
                cname: None,
                ttl: 60,
                fail: false,
                upstream_id: "cn_slow".into(),
            },
        );
        up.set_default(
            "overseas",
            UpstreamReply {
                delay_ms: 10,
                ips: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
                cname: None,
                ttl: 60,
                fail: false,
                upstream_id: "os_standby".into(),
            },
        );
        let deps = PipelineRuntimeDeps::new(rules.clone(), Arc::new(AdvMockCache::default()), Arc::new(up));
        let exec = PipelineExecutor::try_new("main", build_race_dag(40, true), deps).unwrap();

        let mut ctx = make_ctx(0x503, "standby.example.com", RecordType::A);
        exec.execute(&mut ctx).await.unwrap();

        assert_eq!(ctx.tags.get("race_winner").map(String::as_str), Some("secondary"));
        assert_eq!(
            extract_response_ips(ctx.response.as_ref().unwrap()),
            vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]
        );
        assert!(
            ctx.elapsed_ms() < 200,
            "standby secondary should cancel slow primary well before 300ms (elapsed={}ms)",
            ctx.elapsed_ms()
        );
        let race_span = &ctx.trace.spans[1];
        assert_eq!(race_span.metadata.get("always_standby"), Some(&serde_json::json!(true)));
        assert_eq!(race_span.metadata.get("threshold_ms"), Some(&serde_json::json!(40)));
        assert_eq!(race_span.children[0].status, SpanStatus::Cancelled);
        assert_eq!(race_span.children[1].status, SpanStatus::Ok);
    }

    // Scenario 4: Both primary and secondary fail -> graceful SERVFAIL without Err.
    {
        let mut up = AdvMockUpstreams::default();
        up.set_default(
            "cn",
            UpstreamReply {
                delay_ms: 5,
                ips: vec![],
                cname: None,
                ttl: 60,
                fail: true,
                upstream_id: "cn_down".into(),
            },
        );
        up.set_default(
            "overseas",
            UpstreamReply {
                delay_ms: 5,
                ips: vec![],
                cname: None,
                ttl: 60,
                fail: true,
                upstream_id: "os_down".into(),
            },
        );
        let deps = PipelineRuntimeDeps::new(rules.clone(), Arc::new(AdvMockCache::default()), Arc::new(up));
        let exec = PipelineExecutor::try_new("main", build_race_dag(50, true), deps).unwrap();

        let mut ctx = make_ctx(0x504, "bothfail.example.com", RecordType::A);
        exec.execute(&mut ctx).await.unwrap();

        assert_eq!(
            ctx.response.as_ref().unwrap().metadata.response_code,
            ResponseCode::ServFail
        );
        assert_eq!(ctx.trace.final_rcode.as_deref(), Some("SERVFAIL"));
        let race_span = &ctx.trace.spans[1];
        assert_eq!(race_span.status, SpanStatus::Error);
        assert_eq!(race_span.children.len(), 2);
        assert_eq!(race_span.children[0].status, SpanStatus::Error);
        assert_eq!(race_span.children[1].status, SpanStatus::Error);

        // Nested trace serializes cleanly for UI Waterfall.
        let json = serde_json::to_string(&ctx.trace).expect("serialize QueryTrace");
        let parsed: haruka_proto::QueryTrace = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.spans[1].children.len(), 2);
    }
}

// ============================================================================
// 6. Executor: Cloudflare IP Optimization & End-to-End Shuffle Verification
// ============================================================================

#[tokio::test]
async fn executor_cloudflare_opt_replaces_cidrs_preserves_cname_and_shuffles() {
    let mut up = AdvMockUpstreams::default();
    up.set_for(
        "default",
        "site.cf.example",
        RecordType::A,
        UpstreamReply {
            delay_ms: 0,
            ips: vec![
                IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229)),
                IpAddr::V4(Ipv4Addr::new(172, 67, 1, 10)),
            ],
            cname: Some("site.cf.example.cdn.cloudflare.net".into()),
            ttl: 180,
            fail: false,
            upstream_id: "os".into(),
        },
    );
    up.set_for(
        "default",
        "noncf.example",
        RecordType::A,
        UpstreamReply {
            delay_ms: 0,
            ips: vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))],
            cname: None,
            ttl: 180,
            fail: false,
            upstream_id: "os".into(),
        },
    );

    let preferred_pool = vec![
        Ipv4Addr::new(104, 16, 1, 1),
        Ipv4Addr::new(104, 16, 1, 2),
        Ipv4Addr::new(104, 16, 1, 3),
        Ipv4Addr::new(104, 16, 1, 4),
        Ipv4Addr::new(104, 16, 1, 5),
        Ipv4Addr::new(104, 16, 1, 6),
    ];

    let deps = PipelineRuntimeDeps::new(
        Arc::new(AdvMockRules::default()),
        Arc::new(AdvMockCache::default()),
        Arc::new(up),
    );

    let graph = PipelineGraph {
        nodes: vec![
            PipelineNode::new("entry", NodeConfig::Entry {}),
            PipelineNode::new("up", NodeConfig::UpstreamPool {
                group_id: "default".into(),
                verify_resp_ip_in: None,
                verify_resp_ip_not_in: None,
                require_non_empty: false,
            }),
            PipelineNode::new("mod", NodeConfig::ResponseModifier {
                ipv6_policy: Ipv6Policy::Normal,
                prefer_ipv4_probe_group_id: None,
                ttl_min: None,
                ttl_max: None,
                ttl_fixed: None,
                ddns_rule_set_id: None,
                ddns_ttl: None,
                cloudflare_opt: Some(CloudflareModifierConfig {
                    enabled: true,
                    cidrs: vec![], // uses default Cloudflare CIDRs
                    preferred_v4: preferred_pool.clone(),
                    preferred_v6: vec![],
                    max_ips: Some(3),
                }),
            }),
            PipelineNode::new("acc", NodeConfig::Accept {}),
        ],
        edges: vec![
            PipelineEdge::new("entry", "next", "up"),
            PipelineEdge::new("up", "ok", "mod"),
            PipelineEdge::new("mod", "next", "acc"),
        ],
    };

    let exec = PipelineExecutor::try_new("main", graph, deps).unwrap();

    // Non-Cloudflare IP stays untouched.
    let mut ctx_noncf = make_ctx(0x600, "noncf.example", RecordType::A);
    exec.execute(&mut ctx_noncf).await.unwrap();
    assert_eq!(
        extract_response_ips(ctx_noncf.response.as_ref().unwrap()),
        vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))]
    );

    // Cloudflare domain: run 24 times to verify replacement, CNAME preservation, and shuffling variance.
    let mut distinct_orders: HashSet<Vec<IpAddr>> = HashSet::new();
    for i in 0..24u16 {
        let mut ctx_cf = make_ctx(0x601 + i, "site.cf.example", RecordType::A);
        exec.execute(&mut ctx_cf).await.unwrap();
        let resp = ctx_cf.response.as_ref().unwrap();
        assert_eq!(resp.answers.len(), 4); // 1 CNAME + 3 preferred A records
        assert_eq!(resp.answers[0].record_type(), RecordType::CNAME);

        let ips = extract_response_ips(resp);
        assert_eq!(ips.len(), 3);
        for ip in &ips {
            match ip {
                IpAddr::V4(v4) => assert!(preferred_pool.contains(v4)),
                IpAddr::V6(_) => panic!("expected IPv4 from preferred pool"),
            }
        }
        distinct_orders.insert(ips);
    }

    assert!(
        distinct_orders.len() > 1,
        "Cloudflare IP shuffling must produce varied orderings across runs"
    );
}
