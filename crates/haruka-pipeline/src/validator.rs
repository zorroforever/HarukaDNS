use std::collections::{HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::config::{HarukaConfig, ListenerProtocol, ProxyKind};
use crate::ir::{NodeConfig, PipelineGraph};

/// Machine-readable diagnostic codes emitted by the pipeline and config validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationCode {
    DuplicateNodeId,
    MissingEntry,
    MultipleEntries,
    DanglingEdgeEndpoint,
    InvalidSourceHandle,
    DuplicateHandleEdge,
    CycleDetected,
    UnreachableNode,
    NonTerminatingPath,
    IdenticalRaceBranches,
    InvalidTtlRange,
    MissingPipelineRef,
    MissingRuleSetRef,
    MissingCacheRef,
    MissingUpstreamGroupRef,
    MissingProxyRef,
    IncompatibleProxyProtocol,
    MissingTlsConfig,
    EmptyUpstreamGroup,
}

/// Single structured validation error or warning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub code: ValidationCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipeline: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub node_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cycle_nodes: Vec<String>,
    pub message: String,
}

/// Aggregated validation result for a pipeline graph or full `HarukaConfig`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<ValidationIssue>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<ValidationIssue>,
}

impl ValidationReport {
    pub fn new() -> Self {
        Self {
            valid: true,
            errors: Vec::new(),
            warnings: Vec::new(),
        }
    }

    pub fn push_error(&mut self, issue: ValidationIssue) {
        self.valid = false;
        self.errors.push(issue);
    }

    pub fn push_warning(&mut self, issue: ValidationIssue) {
        self.warnings.push(issue);
    }

    pub fn merge(&mut self, other: ValidationReport) {
        if !other.valid {
            self.valid = false;
        }
        self.errors.extend(other.errors);
        self.warnings.extend(other.warnings);
    }

    pub fn is_valid(&self) -> bool {
        self.valid && self.errors.is_empty()
    }

    pub fn is_strictly_valid(&self) -> bool {
        self.is_valid() && self.warnings.is_empty()
    }

    pub fn has_error_code(&self, code: ValidationCode) -> bool {
        self.errors.iter().any(|i| i.code == code)
    }

    pub fn has_warning_code(&self, code: ValidationCode) -> bool {
        self.warnings.iter().any(|i| i.code == code)
    }
}

/// Validate a standalone `PipelineGraph`:
/// - unique node IDs
/// - exactly one `entry` node
/// - valid edge endpoints, legal source handles, and no duplicate `(source, source_handle)`
/// - zero cycles via Kahn's topological sort + 3-color DFS returning `cycle_nodes`
/// - reachability from `entry` (unreachable nodes reported as `UnreachableNode` warnings)
/// - path termination (no dangling required handles on active nodes)
/// - local node parameter sanity (TTL range, identical race branches)
pub fn validate_pipeline(pipeline_name: &str, graph: &PipelineGraph) -> ValidationReport {
    let mut report = ValidationReport::new();
    let pname = Some(pipeline_name.to_string());

    // 1. Index nodes and detect duplicate IDs + entry count.
    let mut id_to_idx: HashMap<&str, usize> = HashMap::with_capacity(graph.nodes.len());
    let mut entry_indices: Vec<usize> = Vec::new();

    for (idx, node) in graph.nodes.iter().enumerate() {
        if id_to_idx.insert(node.id.as_str(), idx).is_some() {
            report.push_error(ValidationIssue {
                code: ValidationCode::DuplicateNodeId,
                pipeline: pname.clone(),
                node_ids: vec![node.id.clone()],
                cycle_nodes: Vec::new(),
                message: format!("duplicate node id '{}'", node.id),
            });
        }
        if matches!(node.config, NodeConfig::Entry {}) {
            entry_indices.push(idx);
        }

        // Local node parameter checks.
        if let NodeConfig::ResponseModifier {
            ttl_min: Some(min),
            ttl_max: Some(max),
            ..
        } = &node.config
            && min > max
        {
            report.push_error(ValidationIssue {
                code: ValidationCode::InvalidTtlRange,
                pipeline: pname.clone(),
                node_ids: vec![node.id.clone()],
                cycle_nodes: Vec::new(),
                message: format!(
                    "response_modifier '{}' has ttl_min ({min}) > ttl_max ({max})",
                    node.id
                ),
            });
        }
    }

    match entry_indices.len() {
        0 => report.push_error(ValidationIssue {
            code: ValidationCode::MissingEntry,
            pipeline: pname.clone(),
            node_ids: Vec::new(),
            cycle_nodes: Vec::new(),
            message: format!("pipeline '{pipeline_name}' must contain exactly one entry node"),
        }),
        1 => {}
        _ => report.push_error(ValidationIssue {
            code: ValidationCode::MultipleEntries,
            pipeline: pname.clone(),
            node_ids: entry_indices
                .iter()
                .map(|&i| graph.nodes[i].id.clone())
                .collect(),
            cycle_nodes: Vec::new(),
            message: format!(
                "pipeline '{pipeline_name}' has {} entry nodes; expected exactly 1",
                entry_indices.len()
            ),
        }),
    }

    // 2. Validate edges and build adjacency structures.
    let n = graph.nodes.len();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut outgoing_handles: Vec<HashMap<&str, usize>> = vec![HashMap::new(); n];

    for edge in &graph.edges {
        let src_opt = id_to_idx.get(edge.source.as_str()).copied();
        let dst_opt = id_to_idx.get(edge.target.as_str()).copied();

        let (Some(src), Some(dst)) = (src_opt, dst_opt) else {
            let mut missing = Vec::new();
            if src_opt.is_none() {
                missing.push(edge.source.clone());
            }
            if dst_opt.is_none() {
                missing.push(edge.target.clone());
            }
            report.push_error(ValidationIssue {
                code: ValidationCode::DanglingEdgeEndpoint,
                pipeline: pname.clone(),
                node_ids: missing,
                cycle_nodes: Vec::new(),
                message: format!(
                    "edge '{}' references unknown node(s): '{}' -> '{}'",
                    edge.id, edge.source, edge.target
                ),
            });
            continue;
        };

        let src_node = &graph.nodes[src];
        let allowed = src_node.config.allowed_handles();
        if !allowed.contains(&edge.source_handle.as_str()) {
            report.push_error(ValidationIssue {
                code: ValidationCode::InvalidSourceHandle,
                pipeline: pname.clone(),
                node_ids: vec![src_node.id.clone()],
                cycle_nodes: Vec::new(),
                message: format!(
                    "edge '{}' uses invalid handle '{}' on {} node '{}' (allowed: {:?})",
                    edge.id,
                    edge.source_handle,
                    src_node.config.type_name(),
                    src_node.id,
                    allowed
                ),
            });
            continue;
        }

        if outgoing_handles[src]
            .insert(edge.source_handle.as_str(), dst)
            .is_some()
        {
            report.push_error(ValidationIssue {
                code: ValidationCode::DuplicateHandleEdge,
                pipeline: pname.clone(),
                node_ids: vec![src_node.id.clone()],
                cycle_nodes: Vec::new(),
                message: format!(
                    "node '{}' has multiple outgoing edges for handle '{}'",
                    src_node.id, edge.source_handle
                ),
            });
        }

        adj[src].push(dst);
    }

    // 3. Cycle detection: Kahn's topological sort + 3-color DFS to pinpoint cycle_nodes.
    if has_cycle_kahn(n, &adj) {
        let cycles = find_cycles_dfs(graph, &adj);
        for cycle in cycles {
            report.push_error(ValidationIssue {
                code: ValidationCode::CycleDetected,
                pipeline: pname.clone(),
                node_ids: cycle.clone(),
                cycle_nodes: cycle.clone(),
                message: format!("cycle detected involving nodes: {}", cycle.join(" -> ")),
            });
        }
    }

    // 4. Reachability from unique entry + termination checks.
    if entry_indices.len() == 1 {
        let entry_idx = entry_indices[0];
        let reachable = bfs_reachable(entry_idx, &adj);

        for (idx, node) in graph.nodes.iter().enumerate() {
            if !reachable.contains(&idx) {
                report.push_warning(ValidationIssue {
                    code: ValidationCode::UnreachableNode,
                    pipeline: pname.clone(),
                    node_ids: vec![node.id.clone()],
                    cycle_nodes: Vec::new(),
                    message: format!("node '{}' is not reachable from entry", node.id),
                });
            }
        }

        // Identify nodes executing inside any `fallback_race` primary/secondary sub-branch.
        let race_subbranch_nodes = collect_race_subbranch_nodes(graph, &reachable, &outgoing_handles, &adj);

        // Warn if a fallback_race points primary & secondary to the exact same node.
        for &idx in &reachable {
            if matches!(graph.nodes[idx].config, NodeConfig::FallbackRace { .. })
                && let (Some(&p), Some(&s)) = (
                    outgoing_handles[idx].get("primary"),
                    outgoing_handles[idx].get("secondary"),
                )
                && p == s
            {
                report.push_warning(ValidationIssue {
                    code: ValidationCode::IdenticalRaceBranches,
                    pipeline: pname.clone(),
                    node_ids: vec![graph.nodes[idx].id.clone(), graph.nodes[p].id.clone()],
                    cycle_nodes: Vec::new(),
                    message: format!(
                        "fallback_race '{}' targets the same node '{}' on both primary and secondary",
                        graph.nodes[idx].id, graph.nodes[p].id
                    ),
                });
            }
        }

        // Check required outgoing handles (no dangling execution paths).
        for &idx in &reachable {
            let node = &graph.nodes[idx];
            let in_race = race_subbranch_nodes.contains(&idx);
            let handles = &outgoing_handles[idx];
            let required = required_handles_for(&node.config, in_race);

            for req_handle in required {
                if !handles.contains_key(req_handle) {
                    report.push_error(ValidationIssue {
                        code: ValidationCode::NonTerminatingPath,
                        pipeline: pname.clone(),
                        node_ids: vec![node.id.clone()],
                        cycle_nodes: Vec::new(),
                        message: format!(
                            "{} node '{}' has unwired required handle '{}'",
                            node.config.type_name(),
                            node.id,
                            req_handle
                        ),
                    });
                }
            }
        }
    }

    report
}

/// Validate a full `HarukaConfig`, including cross-references, proxy/protocol compatibility,
/// listener TLS requirements, and every pipeline DAG.
pub fn validate_config(config: &HarukaConfig) -> ValidationReport {
    let mut report = ValidationReport::new();

    // 1. Validate listeners -> pipeline references and TLS requirements.
    for listener in &config.listeners {
        if !listener.enabled {
            continue;
        }
        if !config.pipelines.contains_key(&listener.pipeline) {
            report.push_error(ValidationIssue {
                code: ValidationCode::MissingPipelineRef,
                pipeline: Some(listener.pipeline.clone()),
                node_ids: Vec::new(),
                cycle_nodes: Vec::new(),
                message: format!(
                    "listener '{}' references unknown pipeline '{}'",
                    listener.id, listener.pipeline
                ),
            });
        }
        if matches!(
            listener.protocol,
            ListenerProtocol::Dot | ListenerProtocol::Doq
        ) && listener.tls.is_none()
        {
            report.push_error(ValidationIssue {
                code: ValidationCode::MissingTlsConfig,
                pipeline: None,
                node_ids: Vec::new(),
                cycle_nodes: Vec::new(),
                message: format!(
                    "listener '{}' ({:?}) requires TLS certificate and key configuration",
                    listener.id, listener.protocol
                ),
            });
        }
    }

    // 2. Validate upstream groups -> proxy refs & illegal protocol/proxy combinations.
    for (group_id, group) in &config.upstream_groups {
        if group.upstreams.is_empty() {
            report.push_error(ValidationIssue {
                code: ValidationCode::EmptyUpstreamGroup,
                pipeline: None,
                node_ids: Vec::new(),
                cycle_nodes: Vec::new(),
                message: format!("upstream group '{group_id}' contains no upstream endpoints"),
            });
        }

        if let Some(proxy_id) = &group.proxy_ref {
            match config.proxies.get(proxy_id) {
                None => report.push_error(ValidationIssue {
                    code: ValidationCode::MissingProxyRef,
                    pipeline: None,
                    node_ids: Vec::new(),
                    cycle_nodes: Vec::new(),
                    message: format!(
                        "upstream group '{group_id}' references unknown proxy '{proxy_id}'"
                    ),
                }),
                Some(proxy) if proxy.kind == ProxyKind::Http => {
                    for ep in &group.upstreams {
                        if is_udp_or_quic_url(&ep.url) {
                            report.push_error(ValidationIssue {
                                code: ValidationCode::IncompatibleProxyProtocol,
                                pipeline: None,
                                node_ids: Vec::new(),
                                cycle_nodes: Vec::new(),
                                message: format!(
                                    "upstream group '{group_id}' endpoint '{}' ({}) uses UDP/QUIC and cannot tunnel through HTTP proxy '{proxy_id}'",
                                    ep.id, ep.url
                                ),
                            });
                        }
                    }
                }
                Some(_) => {}
            }
        }
    }

    // 3. Validate each pipeline DAG and verify all config references from nodes.
    for (pipeline_name, graph) in &config.pipelines {
        report.merge(validate_pipeline(pipeline_name, graph));

        for node in &graph.nodes {
            validate_node_config_refs(config, pipeline_name, &node.id, &node.config, &mut report);
        }
    }

    report
}

fn validate_node_config_refs(
    config: &HarukaConfig,
    pipeline_name: &str,
    node_id: &str,
    node_cfg: &NodeConfig,
    report: &mut ValidationReport,
) {
    let check_rs = |rs_id: &str, report: &mut ValidationReport| {
        if !config.rule_sets.contains_key(rs_id) {
            report.push_error(ValidationIssue {
                code: ValidationCode::MissingRuleSetRef,
                pipeline: Some(pipeline_name.to_string()),
                node_ids: vec![node_id.to_string()],
                cycle_nodes: Vec::new(),
                message: format!("node '{node_id}' references unknown rule_set '{rs_id}'"),
            });
        }
    };

    let check_group = |group_id: &str, report: &mut ValidationReport| {
        if !config.upstream_groups.contains_key(group_id) {
            report.push_error(ValidationIssue {
                code: ValidationCode::MissingUpstreamGroupRef,
                pipeline: Some(pipeline_name.to_string()),
                node_ids: vec![node_id.to_string()],
                cycle_nodes: Vec::new(),
                message: format!(
                    "node '{node_id}' references unknown upstream_group '{group_id}'"
                ),
            });
        }
    };

    match node_cfg {
        NodeConfig::Hosts { rule_set_id, .. } | NodeConfig::Redirect { rule_set_id, .. } => {
            check_rs(rule_set_id, report);
        }
        NodeConfig::Cache {
            cache_id,
            skip_rule_sets,
            ..
        } => {
            if !config.caches.contains_key(cache_id) {
                report.push_error(ValidationIssue {
                    code: ValidationCode::MissingCacheRef,
                    pipeline: Some(pipeline_name.to_string()),
                    node_ids: vec![node_id.to_string()],
                    cycle_nodes: Vec::new(),
                    message: format!("node '{node_id}' references unknown cache '{cache_id}'"),
                });
            }
            for rs in skip_rule_sets {
                check_rs(rs, report);
            }
        }
        NodeConfig::RuleRouter {
            domain_rule_sets,
            client_ip_rule_sets,
            ..
        } => {
            for rs in domain_rule_sets.iter().chain(client_ip_rule_sets.iter()) {
                check_rs(rs, report);
            }
        }
        NodeConfig::UpstreamPool {
            group_id,
            verify_resp_ip_in,
            verify_resp_ip_not_in,
            ..
        } => {
            check_group(group_id, report);
            if let Some(rs) = verify_resp_ip_in {
                check_rs(rs, report);
            }
            if let Some(rs) = verify_resp_ip_not_in {
                check_rs(rs, report);
            }
        }
        NodeConfig::ResponseModifier {
            prefer_ipv4_probe_group_id,
            ddns_rule_set_id,
            ..
        } => {
            if let Some(gid) = prefer_ipv4_probe_group_id {
                check_group(gid, report);
            }
            if let Some(rs) = ddns_rule_set_id {
                check_rs(rs, report);
            }
        }
        NodeConfig::Entry {}
        | NodeConfig::Reject { .. }
        | NodeConfig::FallbackRace { .. }
        | NodeConfig::Accept {} => {}
    }
}

fn is_udp_or_quic_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.starts_with("udp://")
        || lower.starts_with("quic://")
        || lower.starts_with("doq://")
        || lower.starts_with("h3://")
        || lower.starts_with("doh3://")
}

/// Kahn's algorithm: returns `true` iff the directed graph contains at least one cycle.
fn has_cycle_kahn(n: usize, adj: &[Vec<usize>]) -> bool {
    let mut in_degree = vec![0usize; n];
    for neighbors in adj {
        for &v in neighbors {
            in_degree[v] += 1;
        }
    }

    let mut queue: VecDeque<usize> = (0..n).filter(|&i| in_degree[i] == 0).collect();
    let mut visited = 0usize;

    while let Some(u) = queue.pop_front() {
        visited += 1;
        for &v in &adj[u] {
            in_degree[v] -= 1;
            if in_degree[v] == 0 {
                queue.push_back(v);
            }
        }
    }

    visited < n
}

/// 3-color DFS (`0 = White`, `1 = Gray`, `2 = Black`) to extract exact ordered cycle node lists.
fn find_cycles_dfs(graph: &PipelineGraph, adj: &[Vec<usize>]) -> Vec<Vec<String>> {
    let n = graph.nodes.len();
    let mut color = vec![0u8; n];
    let mut stack: Vec<usize> = Vec::new();
    let mut stack_pos: Vec<Option<usize>> = vec![None; n];
    let mut seen_cycles: HashSet<Vec<String>> = HashSet::new();
    let mut cycles: Vec<Vec<String>> = Vec::new();

    #[allow(clippy::too_many_arguments)]
    fn dfs(
        u: usize,
        graph: &PipelineGraph,
        adj: &[Vec<usize>],
        color: &mut [u8],
        stack: &mut Vec<usize>,
        stack_pos: &mut [Option<usize>],
        seen_cycles: &mut HashSet<Vec<String>>,
        cycles: &mut Vec<Vec<String>>,
    ) {
        color[u] = 1; // Gray
        stack_pos[u] = Some(stack.len());
        stack.push(u);

        for &v in &adj[u] {
            match color[v] {
                0 => dfs(v, graph, adj, color, stack, stack_pos, seen_cycles, cycles),
                1 => {
                    if let Some(pos) = stack_pos[v] {
                        let cycle_ids: Vec<String> = stack[pos..]
                            .iter()
                            .map(|&idx| graph.nodes[idx].id.clone())
                            .collect();
                        let canonical = canonicalize_cycle(&cycle_ids);
                        if seen_cycles.insert(canonical) {
                            cycles.push(cycle_ids);
                        }
                    }
                }
                _ => {}
            }
        }

        stack.pop();
        stack_pos[u] = None;
        color[u] = 2; // Black
    }

    for i in 0..n {
        if color[i] == 0 {
            dfs(
                i,
                graph,
                adj,
                &mut color,
                &mut stack,
                &mut stack_pos,
                &mut seen_cycles,
                &mut cycles,
            );
        }
    }

    cycles
}

/// Rotate cycle so lexicographically smallest node ID comes first (for deduplication).
fn canonicalize_cycle(cycle: &[String]) -> Vec<String> {
    if cycle.is_empty() {
        return Vec::new();
    }
    let min_pos = cycle
        .iter()
        .enumerate()
        .min_by(|(_, a), (_, b)| a.cmp(b))
        .map(|(i, _)| i)
        .unwrap_or(0);
    let mut rotated = Vec::with_capacity(cycle.len());
    rotated.extend_from_slice(&cycle[min_pos..]);
    rotated.extend_from_slice(&cycle[..min_pos]);
    rotated
}

fn bfs_reachable(start: usize, adj: &[Vec<usize>]) -> HashSet<usize> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(start);
    queue.push_back(start);

    while let Some(u) = queue.pop_front() {
        for &v in &adj[u] {
            if visited.insert(v) {
                queue.push_back(v);
            }
        }
    }
    visited
}

/// Collect nodes that belong to any `fallback_race`'s `primary` or `secondary` sub-branch.
fn collect_race_subbranch_nodes(
    graph: &PipelineGraph,
    reachable: &HashSet<usize>,
    outgoing_handles: &[HashMap<&str, usize>],
    adj: &[Vec<usize>],
) -> HashSet<usize> {
    let mut sub_nodes = HashSet::new();
    let mut queue = VecDeque::new();

    for &idx in reachable {
        if matches!(graph.nodes[idx].config, NodeConfig::FallbackRace { .. }) {
            for handle in ["primary", "secondary"] {
                if let Some(&target) = outgoing_handles[idx].get(handle)
                    && sub_nodes.insert(target)
                {
                    queue.push_back(target);
                }
            }
        }
    }

    while let Some(u) = queue.pop_front() {
        if graph.nodes[u].config.is_terminal() {
            continue;
        }
        for &v in &adj[u] {
            if sub_nodes.insert(v) {
                queue.push_back(v);
            }
        }
    }

    sub_nodes
}

fn required_handles_for(config: &NodeConfig, in_race_subbranch: bool) -> Vec<&'static str> {
    match config {
        NodeConfig::Entry {} => vec!["next"],
        NodeConfig::Hosts { .. } => vec!["hit", "miss"],
        NodeConfig::Redirect { .. } => vec!["rewritten", "miss"],
        NodeConfig::Cache { .. } => vec!["hit", "miss"],
        NodeConfig::RuleRouter { .. } => vec!["match", "miss"],
        NodeConfig::Reject {
            block_type65_only, ..
        } => {
            if *block_type65_only {
                vec!["done"]
            } else {
                vec![]
            }
        }
        NodeConfig::UpstreamPool {
            verify_resp_ip_in,
            verify_resp_ip_not_in,
            ..
        } => {
            if in_race_subbranch {
                vec![]
            } else if verify_resp_ip_in.is_some() || verify_resp_ip_not_in.is_some() {
                vec!["ok", "invalid_resp"]
            } else {
                vec!["ok"]
            }
        }
        NodeConfig::FallbackRace { .. } => vec!["primary", "secondary", "done"],
        NodeConfig::ResponseModifier { .. } => {
            if in_race_subbranch {
                vec![]
            } else {
                vec!["next"]
            }
        }
        NodeConfig::Accept {} => vec![],
    }
}
