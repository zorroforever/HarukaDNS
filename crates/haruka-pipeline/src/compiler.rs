use std::collections::BTreeMap;

use crate::config::{
    CacheConfig, ConfigMode, HarukaConfig, PresetProfile, PresetScenario, RuleSetConfig,
    RuleSetKind, RuleSource, UpstreamEndpointConfig, UpstreamGroupConfig, UpstreamStrategy,
};
use crate::ir::{
    CloudflareModifierConfig, Ipv6Policy, NodeConfig, NodeUiMeta, PipelineEdge, PipelineGraph,
    PipelineNode, RejectAction, RuleMatchMode,
};

const COL_STEP: f64 = 280.0;
const ROW_STEP: f64 = 150.0;

/// Deterministically compile a `PresetProfile` into a standard `PipelineGraph`
/// with stable semantic node IDs and pre-computed `@xyflow/react` `(x, y)` coordinates.
pub fn compile_preset(profile: &PresetProfile) -> PipelineGraph {
    compile_preset_with_rule_sets(profile, None)
}

/// Compile a `HarukaConfig`'s preset profile into the `"main"` `PipelineGraph`,
/// emitting `custom_direct` / `custom_proxy` routers only when those rule sets exist in `cfg.rule_sets`
/// so legacy configs lacking those entries remain valid without `MissingRuleSetRef`.
pub fn compile_preset_for_config(cfg: &HarukaConfig) -> PipelineGraph {
    compile_preset_with_rule_sets(&cfg.preset_profile, Some(&cfg.rule_sets))
}

fn compile_preset_with_rule_sets(
    profile: &PresetProfile,
    available_rule_sets: Option<&BTreeMap<String, RuleSetConfig>>,
) -> PipelineGraph {
    let mut nodes: Vec<PipelineNode> = Vec::new();
    let mut edges: Vec<PipelineEdge> = Vec::new();
    let mut col: f64 = 0.0;

    let mut add_node = |id: &str, config: NodeConfig, x: f64, y: f64, label: &str| {
        nodes.push(PipelineNode::new(id, config).with_ui(NodeUiMeta::at(x, y, label)));
    };

    // 1. Unique Entry
    add_node("entry", NodeConfig::Entry {}, col * COL_STEP, 0.0, "Entry");
    let mut prev_id = "entry".to_string();
    let mut prev_handle = "next".to_string();
    col += 1.0;

    // 2. Optional Type 65 (HTTPS/SVCB) fast inline reject
    if profile.block_type65 {
        add_node(
            "block_type65",
            NodeConfig::Reject {
                action: RejectAction::NullIp,
                block_type65_only: true,
                ttl: 60,
            },
            col * COL_STEP,
            0.0,
            "Block HTTPS/SVCB (Type 64/65)",
        );
        edges.push(PipelineEdge::new(&prev_id, &prev_handle, "block_type65"));
        prev_id = "block_type65".to_string();
        prev_handle = "done".to_string();
        col += 1.0;
    }

    // 3. Optional Hosts
    let hosts_hit_target_later = profile.enable_hosts;
    if profile.enable_hosts {
        add_node(
            "hosts",
            NodeConfig::Hosts {
                rule_set_id: profile.hosts_rule_set.clone(),
                ttl: 300,
            },
            col * COL_STEP,
            0.0,
            "Static Hosts",
        );
        edges.push(PipelineEdge::new(&prev_id, &prev_handle, "hosts"));
        prev_id = "hosts".to_string();
        prev_handle = "miss".to_string();
        col += 1.0;
    }

    // 4. Optional Redirect
    let redirect_node_id = if profile.enable_redirect {
        add_node(
            "redirect",
            NodeConfig::Redirect {
                rule_set_id: profile.redirect_rule_set.clone(),
                cname_ttl: 300,
            },
            col * COL_STEP,
            0.0,
            "Domain Redirect",
        );
        edges.push(PipelineEdge::new(&prev_id, &prev_handle, "redirect"));
        prev_id = "redirect".to_string();
        prev_handle = "miss".to_string();
        col += 1.0;
        Some("redirect".to_string())
    } else {
        None
    };

    // 5. Optional AdBlock router -> reject_ad
    if profile.adblock {
        add_node(
            "route_adblock",
            NodeConfig::RuleRouter {
                domain_rule_sets: vec![profile.adblock_rule_set.clone()],
                qtypes: Vec::new(),
                client_ip_rule_sets: Vec::new(),
                protocols: Vec::new(),
                match_mode: RuleMatchMode::Any,
            },
            col * COL_STEP,
            0.0,
            "AdBlock Filter",
        );
        edges.push(PipelineEdge::new(&prev_id, &prev_handle, "route_adblock"));
        if let Some(ref redir_id) = redirect_node_id {
            edges.push(PipelineEdge::new(redir_id, "rewritten", "route_adblock"));
        }

        add_node(
            "reject_ad",
            NodeConfig::Reject {
                action: RejectAction::NullIp,
                block_type65_only: false,
                ttl: 60,
            },
            col * COL_STEP,
            -ROW_STEP,
            "Reject Ads (Null IP)",
        );
        edges.push(PipelineEdge::new("route_adblock", "match", "reject_ad"));

        prev_id = "route_adblock".to_string();
        prev_handle = "miss".to_string();
        col += 1.0;
    }

    // 6. Optional Scoped Cache
    let cache_hit_needs_edge = profile.enable_cache;
    if profile.enable_cache {
        add_node(
            "cache_main",
            NodeConfig::Cache {
                cache_id: profile.cache_id.clone(),
                write_back: true,
                skip_rule_sets: Vec::new(),
            },
            col * COL_STEP,
            0.0,
            "Scoped Lazy Cache",
        );
        edges.push(PipelineEdge::new(&prev_id, &prev_handle, "cache_main"));
        if !profile.adblock
            && let Some(ref redir_id) = redirect_node_id
        {
            edges.push(PipelineEdge::new(redir_id, "rewritten", "cache_main"));
        }
        prev_id = "cache_main".to_string();
        prev_handle = "miss".to_string();
        col += 1.0;
    }

    // Track whether `redirect.rewritten` still needs wiring into the next stage.
    let mut pending_redirect_rewritten = if !profile.adblock && !profile.enable_cache {
        redirect_node_id
    } else {
        None
    };

    let mut connect_prev = |edges: &mut Vec<PipelineEdge>,
                            prev_id: &str,
                            prev_handle: &str,
                            target: &str| {
        edges.push(PipelineEdge::new(prev_id, prev_handle, target));
        if let Some(redir) = pending_redirect_rewritten.take() {
            edges.push(PipelineEdge::new(redir, "rewritten", target));
        }
    };

    // Determine effective IPv6 policy.
    let effective_ipv6_policy = match profile.scenario {
        PresetScenario::PureIpv4Transparent if profile.ipv6_policy == Ipv6Policy::Normal => {
            Ipv6Policy::StripAaaa
        }
        _ => profile.ipv6_policy,
    };

    // 7. High-priority manual Direct / Proxy domain rules (when present) + Scenario routing.
    // All resolution exits flow into `response_modifier` -> `accept`.
    let mut resolution_exits: Vec<(String, String)> = Vec::new();
    let max_col: f64;

    let custom_direct_id = profile.custom_direct_rule_set.trim();
    if !custom_direct_id.is_empty()
        && available_rule_sets.is_none_or(|rs| rs.contains_key(custom_direct_id))
    {
        add_node(
            "route_custom_direct",
            NodeConfig::RuleRouter {
                domain_rule_sets: vec![custom_direct_id.to_string()],
                qtypes: Vec::new(),
                client_ip_rule_sets: Vec::new(),
                protocols: Vec::new(),
                match_mode: RuleMatchMode::Any,
            },
            col * COL_STEP,
            0.0,
            "Custom Direct Rules",
        );
        connect_prev(&mut edges, &prev_id, &prev_handle, "route_custom_direct");

        add_node(
            "upstream_custom_direct",
            NodeConfig::UpstreamPool {
                group_id: profile.cn_upstream_group.clone(),
                verify_resp_ip_in: None,
                verify_resp_ip_not_in: None,
                require_non_empty: false,
            },
            col * COL_STEP,
            -ROW_STEP,
            "Custom Direct Upstream",
        );
        edges.push(PipelineEdge::new(
            "route_custom_direct",
            "match",
            "upstream_custom_direct",
        ));
        resolution_exits.push(("upstream_custom_direct".to_string(), "ok".to_string()));

        prev_id = "route_custom_direct".to_string();
        prev_handle = "miss".to_string();
        col += 1.0;
    }

    let custom_proxy_id = profile.custom_proxy_rule_set.trim();
    if !custom_proxy_id.is_empty()
        && available_rule_sets.is_none_or(|rs| rs.contains_key(custom_proxy_id))
    {
        add_node(
            "route_custom_proxy",
            NodeConfig::RuleRouter {
                domain_rule_sets: vec![custom_proxy_id.to_string()],
                qtypes: Vec::new(),
                client_ip_rule_sets: Vec::new(),
                protocols: Vec::new(),
                match_mode: RuleMatchMode::Any,
            },
            col * COL_STEP,
            0.0,
            "Custom Proxy Rules",
        );
        connect_prev(&mut edges, &prev_id, &prev_handle, "route_custom_proxy");

        add_node(
            "upstream_custom_proxy",
            NodeConfig::UpstreamPool {
                group_id: profile.overseas_upstream_group.clone(),
                verify_resp_ip_in: None,
                verify_resp_ip_not_in: None,
                require_non_empty: false,
            },
            col * COL_STEP,
            ROW_STEP,
            "Custom Proxy Upstream",
        );
        edges.push(PipelineEdge::new(
            "route_custom_proxy",
            "match",
            "upstream_custom_proxy",
        ));
        resolution_exits.push(("upstream_custom_proxy".to_string(), "ok".to_string()));

        prev_id = "route_custom_proxy".to_string();
        prev_handle = "miss".to_string();
        col += 1.0;
    }

    match profile.scenario {
        PresetScenario::CnSplit => {
            // Optional Apple optimization -> CN direct
            if profile.apple_optimization {
                add_node(
                    "route_apple",
                    NodeConfig::RuleRouter {
                        domain_rule_sets: vec![profile.apple_rule_set.clone()],
                        qtypes: Vec::new(),
                        client_ip_rule_sets: Vec::new(),
                        protocols: Vec::new(),
                        match_mode: RuleMatchMode::Any,
                    },
                    col * COL_STEP,
                    0.0,
                    "Apple CDN Split",
                );
                connect_prev(&mut edges, &prev_id, &prev_handle, "route_apple");

                add_node(
                    "upstream_apple_cn",
                    NodeConfig::UpstreamPool {
                        group_id: profile.cn_upstream_group.clone(),
                        verify_resp_ip_in: None,
                        verify_resp_ip_not_in: None,
                        require_non_empty: false,
                    },
                    col * COL_STEP,
                    -ROW_STEP,
                    "CN DNS (Apple)",
                );
                edges.push(PipelineEdge::new("route_apple", "match", "upstream_apple_cn"));
                resolution_exits.push(("upstream_apple_cn".to_string(), "ok".to_string()));

                prev_id = "route_apple".to_string();
                prev_handle = "miss".to_string();
                col += 1.0;
            }

            // Optional Streaming Media split -> Overseas
            if profile.stream_media_split {
                add_node(
                    "route_stream",
                    NodeConfig::RuleRouter {
                        domain_rule_sets: vec![profile.stream_media_rule_set.clone()],
                        qtypes: Vec::new(),
                        client_ip_rule_sets: Vec::new(),
                        protocols: Vec::new(),
                        match_mode: RuleMatchMode::Any,
                    },
                    col * COL_STEP,
                    0.0,
                    "Streaming Media Split",
                );
                connect_prev(&mut edges, &prev_id, &prev_handle, "route_stream");

                add_node(
                    "upstream_stream_overseas",
                    NodeConfig::UpstreamPool {
                        group_id: profile.overseas_upstream_group.clone(),
                        verify_resp_ip_in: None,
                        verify_resp_ip_not_in: None,
                        require_non_empty: false,
                    },
                    col * COL_STEP,
                    ROW_STEP,
                    "Overseas DNS (Stream)",
                );
                edges.push(PipelineEdge::new(
                    "route_stream",
                    "match",
                    "upstream_stream_overseas",
                ));
                resolution_exits.push(("upstream_stream_overseas".to_string(), "ok".to_string()));

                prev_id = "route_stream".to_string();
                prev_handle = "miss".to_string();
                col += 1.0;
            }

            // Explicit CN domain router
            add_node(
                "route_cn",
                NodeConfig::RuleRouter {
                    domain_rule_sets: vec![profile.cn_domain_rule_set.clone()],
                    qtypes: Vec::new(),
                    client_ip_rule_sets: Vec::new(),
                    protocols: Vec::new(),
                    match_mode: RuleMatchMode::Any,
                },
                col * COL_STEP,
                0.0,
                "CN Domains (GeoSite)",
            );
            connect_prev(&mut edges, &prev_id, &prev_handle, "route_cn");

            add_node(
                "upstream_cn",
                NodeConfig::UpstreamPool {
                    group_id: profile.cn_upstream_group.clone(),
                    verify_resp_ip_in: None,
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                },
                col * COL_STEP,
                -ROW_STEP,
                "CN Upstream Pool",
            );
            edges.push(PipelineEdge::new("route_cn", "match", "upstream_cn"));
            resolution_exits.push(("upstream_cn".to_string(), "ok".to_string()));

            prev_id = "route_cn".to_string();
            prev_handle = "miss".to_string();
            col += 1.0;

            // Explicit GFW / Overseas domain router
            add_node(
                "route_gfw",
                NodeConfig::RuleRouter {
                    domain_rule_sets: vec![profile.gfw_domain_rule_set.clone()],
                    qtypes: Vec::new(),
                    client_ip_rule_sets: Vec::new(),
                    protocols: Vec::new(),
                    match_mode: RuleMatchMode::Any,
                },
                col * COL_STEP,
                0.0,
                "Overseas / GFW Domains",
            );
            edges.push(PipelineEdge::new(&prev_id, &prev_handle, "route_gfw"));

            add_node(
                "upstream_overseas",
                NodeConfig::UpstreamPool {
                    group_id: profile.overseas_upstream_group.clone(),
                    verify_resp_ip_in: None,
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                },
                col * COL_STEP,
                ROW_STEP,
                "Overseas Upstream Pool",
            );
            edges.push(PipelineEdge::new("route_gfw", "match", "upstream_overseas"));
            resolution_exits.push(("upstream_overseas".to_string(), "ok".to_string()));

            col += 1.0;

            // Unmatched domains: FallbackRace (DNS Leak Guard) or CN+GeoIP fallback
            if profile.dns_leak_guard {
                add_node(
                    "fallback_cn_overseas",
                    NodeConfig::FallbackRace {
                        threshold_ms: profile.fallback_threshold_ms,
                        always_standby: profile.fallback_always_standby,
                        secondary_timeout_ms: None,
                    },
                    col * COL_STEP,
                    0.0,
                    "Fallback Race (CN vs Overseas)",
                );
                edges.push(PipelineEdge::new("route_gfw", "miss", "fallback_cn_overseas"));

                add_node(
                    "race_primary_cn",
                    NodeConfig::UpstreamPool {
                        group_id: profile.cn_upstream_group.clone(),
                        verify_resp_ip_in: Some(profile.cn_ip_rule_set.clone()),
                        verify_resp_ip_not_in: None,
                        require_non_empty: true,
                    },
                    (col + 0.6) * COL_STEP,
                    -ROW_STEP,
                    "Primary: CN + GeoIP Verify",
                );
                add_node(
                    "race_secondary_overseas",
                    NodeConfig::UpstreamPool {
                        group_id: profile.overseas_upstream_group.clone(),
                        verify_resp_ip_in: None,
                        verify_resp_ip_not_in: None,
                        require_non_empty: false,
                    },
                    (col + 0.6) * COL_STEP,
                    ROW_STEP,
                    "Secondary: Overseas DNS",
                );

                edges.push(PipelineEdge::new(
                    "fallback_cn_overseas",
                    "primary",
                    "race_primary_cn",
                ));
                edges.push(PipelineEdge::new(
                    "fallback_cn_overseas",
                    "secondary",
                    "race_secondary_overseas",
                ));
                resolution_exits.push(("fallback_cn_overseas".to_string(), "done".to_string()));
                max_col = col + 1.5;
            } else {
                add_node(
                    "upstream_fallback_cn",
                    NodeConfig::UpstreamPool {
                        group_id: profile.cn_upstream_group.clone(),
                        verify_resp_ip_in: Some(profile.cn_ip_rule_set.clone()),
                        verify_resp_ip_not_in: None,
                        require_non_empty: true,
                    },
                    col * COL_STEP,
                    0.0,
                    "CN DNS + GeoIP Check",
                );
                edges.push(PipelineEdge::new("route_gfw", "miss", "upstream_fallback_cn"));
                edges.push(PipelineEdge::new(
                    "upstream_fallback_cn",
                    "invalid_resp",
                    "upstream_overseas",
                ));
                edges.push(PipelineEdge::new(
                    "upstream_fallback_cn",
                    "error",
                    "upstream_overseas",
                ));
                resolution_exits.push(("upstream_fallback_cn".to_string(), "ok".to_string()));
                max_col = col + 1.0;
            }
        }

        PresetScenario::PureIpv4Transparent => {
            if profile.dns_leak_guard {
                add_node(
                    "fallback_ipv4",
                    NodeConfig::FallbackRace {
                        threshold_ms: profile.fallback_threshold_ms,
                        always_standby: profile.fallback_always_standby,
                        secondary_timeout_ms: None,
                    },
                    col * COL_STEP,
                    0.0,
                    "Transparent Race",
                );
                connect_prev(&mut edges, &prev_id, &prev_handle, "fallback_ipv4");

                add_node(
                    "race_primary_cn",
                    NodeConfig::UpstreamPool {
                        group_id: profile.cn_upstream_group.clone(),
                        verify_resp_ip_in: Some(profile.cn_ip_rule_set.clone()),
                        verify_resp_ip_not_in: None,
                        require_non_empty: true,
                    },
                    (col + 0.6) * COL_STEP,
                    -ROW_STEP,
                    "Primary: CN DNS",
                );
                add_node(
                    "race_secondary_overseas",
                    NodeConfig::UpstreamPool {
                        group_id: profile.overseas_upstream_group.clone(),
                        verify_resp_ip_in: None,
                        verify_resp_ip_not_in: None,
                        require_non_empty: false,
                    },
                    (col + 0.6) * COL_STEP,
                    ROW_STEP,
                    "Secondary: Overseas DNS",
                );
                edges.push(PipelineEdge::new("fallback_ipv4", "primary", "race_primary_cn"));
                edges.push(PipelineEdge::new(
                    "fallback_ipv4",
                    "secondary",
                    "race_secondary_overseas",
                ));
                resolution_exits.push(("fallback_ipv4".to_string(), "done".to_string()));
                max_col = col + 1.5;
            } else {
                add_node(
                    "upstream_primary",
                    NodeConfig::UpstreamPool {
                        group_id: profile.cn_upstream_group.clone(),
                        verify_resp_ip_in: None,
                        verify_resp_ip_not_in: None,
                        require_non_empty: false,
                    },
                    col * COL_STEP,
                    0.0,
                    "Primary Upstream Pool",
                );
                connect_prev(&mut edges, &prev_id, &prev_handle, "upstream_primary");
                resolution_exits.push(("upstream_primary".to_string(), "ok".to_string()));
                max_col = col + 1.0;
            }
        }

        PresetScenario::AntiLeak => {
            // Only explicit CN domains go to CN DNS (with GeoIP verification); all else goes Overseas.
            add_node(
                "route_cn_strict",
                NodeConfig::RuleRouter {
                    domain_rule_sets: vec![profile.cn_domain_rule_set.clone()],
                    qtypes: Vec::new(),
                    client_ip_rule_sets: Vec::new(),
                    protocols: Vec::new(),
                    match_mode: RuleMatchMode::Any,
                },
                col * COL_STEP,
                0.0,
                "Strict CN Allowlist",
            );
            connect_prev(&mut edges, &prev_id, &prev_handle, "route_cn_strict");

            add_node(
                "upstream_cn_verified",
                NodeConfig::UpstreamPool {
                    group_id: profile.cn_upstream_group.clone(),
                    verify_resp_ip_in: Some(profile.cn_ip_rule_set.clone()),
                    verify_resp_ip_not_in: None,
                    require_non_empty: true,
                },
                (col + 1.0) * COL_STEP,
                -ROW_STEP,
                "CN DNS (GeoIP Verified)",
            );
            add_node(
                "upstream_overseas_strict",
                NodeConfig::UpstreamPool {
                    group_id: profile.overseas_upstream_group.clone(),
                    verify_resp_ip_in: None,
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                },
                (col + 1.0) * COL_STEP,
                ROW_STEP,
                "Overseas Encrypted DNS",
            );

            edges.push(PipelineEdge::new(
                "route_cn_strict",
                "match",
                "upstream_cn_verified",
            ));
            edges.push(PipelineEdge::new(
                "route_cn_strict",
                "miss",
                "upstream_overseas_strict",
            ));
            edges.push(PipelineEdge::new(
                "upstream_cn_verified",
                "invalid_resp",
                "upstream_overseas_strict",
            ));
            edges.push(PipelineEdge::new(
                "upstream_cn_verified",
                "error",
                "upstream_overseas_strict",
            ));

            resolution_exits.push(("upstream_cn_verified".to_string(), "ok".to_string()));
            resolution_exits.push(("upstream_overseas_strict".to_string(), "ok".to_string()));
            max_col = col + 2.0;
        }

        PresetScenario::AdblockOnly => {
            add_node(
                "upstream_default",
                NodeConfig::UpstreamPool {
                    group_id: profile.cn_upstream_group.clone(),
                    verify_resp_ip_in: None,
                    verify_resp_ip_not_in: None,
                    require_non_empty: false,
                },
                col * COL_STEP,
                0.0,
                "Default Upstream Pool",
            );
            connect_prev(&mut edges, &prev_id, &prev_handle, "upstream_default");
            resolution_exits.push(("upstream_default".to_string(), "ok".to_string()));
            max_col = col + 1.0;
        }
    }

    // 8. Response Modifier -> Accept
    let cf_mod = profile
        .cloudflare_opt
        .as_ref()
        .filter(|c| c.enabled)
        .map(|c| CloudflareModifierConfig {
            enabled: true,
            cidrs: c.cidrs.clone(),
            preferred_v4: c.preferred_v4.clone(),
            preferred_v6: c.preferred_v6.clone(),
            max_ips: c.max_ips,
        });

    let prefer_probe = if effective_ipv6_policy == Ipv6Policy::PreferIpv4 {
        match profile.scenario {
            PresetScenario::AntiLeak => Some(profile.overseas_upstream_group.clone()),
            _ => Some(profile.cn_upstream_group.clone()),
        }
    } else {
        None
    };

    add_node(
        "response_modifier",
        NodeConfig::ResponseModifier {
            ipv6_policy: effective_ipv6_policy,
            prefer_ipv4_probe_group_id: prefer_probe,
            ttl_min: profile.ttl_min,
            ttl_max: profile.ttl_max,
            ttl_fixed: None,
            ddns_rule_set_id: None,
            ddns_ttl: None,
            cloudflare_opt: cf_mod,
        },
        max_col * COL_STEP,
        0.0,
        "Response Modifier",
    );

    add_node(
        "accept",
        NodeConfig::Accept {},
        (max_col + 1.0) * COL_STEP,
        0.0,
        "Accept",
    );

    for (src, handle) in resolution_exits {
        edges.push(PipelineEdge::new(src, handle, "response_modifier"));
    }
    edges.push(PipelineEdge::new("response_modifier", "next", "accept"));

    // Wire direct hit fast-paths (hosts / cache) straight to `accept`.
    if hosts_hit_target_later {
        edges.push(PipelineEdge::new("hosts", "hit", "accept"));
    }
    if cache_hit_needs_edge {
        edges.push(PipelineEdge::new("cache_main", "hit", "accept"));
    }

    PipelineGraph { nodes, edges }
}

/// Build a complete, self-consistent `HarukaConfig` for a given `PresetProfile`
/// with matching default rule sets, upstream groups, cache, and compiled `"main"` pipeline.
pub fn compile_preset_to_config(profile: &PresetProfile) -> HarukaConfig {
    let mut cfg = HarukaConfig {
        mode: ConfigMode::Preset,
        preset_profile: profile.clone(),
        ..HarukaConfig::default()
    };

    // Default rule sets covering all preset references.
    let mut rule_sets = BTreeMap::new();
    rule_sets.insert(
        profile.hosts_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Hosts,
            source: RuleSource::Inline {
                entries: Vec::new(),
            },
        },
    );
    rule_sets.insert(
        profile.redirect_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Redirect,
            source: RuleSource::Inline {
                entries: Vec::new(),
            },
        },
    );
    rule_sets.insert(
        profile.adblock_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Adblock,
            source: RuleSource::Inline {
                entries: Vec::new(),
            },
        },
    );
    if !profile.custom_direct_rule_set.trim().is_empty() {
        rule_sets.insert(
            profile.custom_direct_rule_set.clone(),
            RuleSetConfig {
                kind: RuleSetKind::Domain,
                source: RuleSource::Inline {
                    entries: Vec::new(),
                },
            },
        );
    }
    if !profile.custom_proxy_rule_set.trim().is_empty() {
        rule_sets.insert(
            profile.custom_proxy_rule_set.clone(),
            RuleSetConfig {
                kind: RuleSetKind::Domain,
                source: RuleSource::Inline {
                    entries: Vec::new(),
                },
            },
        );
    }
    rule_sets.insert(
        profile.cn_domain_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Domain,
            source: RuleSource::Geodata {
                file: "data/geosite.dat".to_string(),
                tag: "cn".to_string(),
            },
        },
    );
    rule_sets.insert(
        profile.gfw_domain_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Domain,
            source: RuleSource::Geodata {
                file: "data/geosite.dat".to_string(),
                tag: "geolocation-!cn".to_string(),
            },
        },
    );
    rule_sets.insert(
        profile.cn_ip_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Ip,
            source: RuleSource::Geodata {
                file: "data/geoip.dat".to_string(),
                tag: "cn".to_string(),
            },
        },
    );
    rule_sets.insert(
        profile.apple_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Domain,
            source: RuleSource::Geodata {
                file: "data/geosite.dat".to_string(),
                tag: "apple-cn".to_string(),
            },
        },
    );
    rule_sets.insert(
        profile.stream_media_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Domain,
            source: RuleSource::Geodata {
                file: "data/geosite.dat".to_string(),
                tag: "category-entertainment".to_string(),
            },
        },
    );
    cfg.rule_sets = rule_sets;

    // Default upstream groups.
    let mut upstream_groups = BTreeMap::new();
    upstream_groups.insert(
        profile.cn_upstream_group.clone(),
        UpstreamGroupConfig {
            upstreams: vec![
                UpstreamEndpointConfig {
                    id: "alidns_doh".to_string(),
                    url: "https://223.5.5.5/dns-query".to_string(),
                    bootstrap: None,
                    timeout_ms: Some(2000),
                    insecure_skip_verify: false,
                },
                UpstreamEndpointConfig {
                    id: "dnspod_udp".to_string(),
                    url: "udp://119.29.29.29:53".to_string(),
                    bootstrap: None,
                    timeout_ms: Some(2000),
                    insecure_skip_verify: false,
                },
            ],
            bootstrap: vec!["223.5.5.5:53".to_string()],
            strategy: UpstreamStrategy::Concurrent,
            proxy_ref: None,
            ecs: profile.ecs.clone(),
            timeout_ms: 2500,
        },
    );
    upstream_groups.insert(
        profile.overseas_upstream_group.clone(),
        UpstreamGroupConfig {
            upstreams: vec![
                UpstreamEndpointConfig {
                    id: "cloudflare_doh".to_string(),
                    url: "https://1.1.1.1/dns-query".to_string(),
                    bootstrap: None,
                    timeout_ms: Some(3000),
                    insecure_skip_verify: false,
                },
                UpstreamEndpointConfig {
                    id: "google_dot".to_string(),
                    url: "tls://8.8.8.8:853".to_string(),
                    bootstrap: None,
                    timeout_ms: Some(3000),
                    insecure_skip_verify: false,
                },
            ],
            bootstrap: vec!["1.1.1.1:53".to_string()],
            strategy: UpstreamStrategy::Concurrent,
            proxy_ref: None,
            ecs: None,
            timeout_ms: 3500,
        },
    );
    cfg.upstream_groups = upstream_groups;

    // Default cache.
    cfg.caches
        .insert(profile.cache_id.clone(), CacheConfig::default());

    // Compiled main pipeline.
    cfg.pipelines
        .insert("main".to_string(), compile_preset(profile));

    cfg
}
