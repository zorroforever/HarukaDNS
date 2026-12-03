use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::str::FromStr;
use std::time::Duration;

use haruka_proto::{
    InboundProtocol, QueryContext, SpanStatus, TraceSpan, TtlClampPolicy, attach_redirect_cname,
    build_ip_response, build_null_ip, build_nxdomain, build_refused, build_servfail, clamp_ttl,
    default_cloudflare_cidrs, extract_response_ips, has_a_records, has_aaaa_records,
    is_svcb_or_https, optimize_cloudflare_ips_with_default_rng, parse_fqdn, rcode_mnemonic,
    strip_aaaa,
};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use ipnet::IpNet;
use serde_json::json;

use crate::error::{PipelineError, PipelineResult};
use crate::ir::{Ipv6Policy, NodeConfig, PipelineGraph, RejectAction, RuleMatchMode};
use crate::traits::{CacheLookupResult, PipelineRuntimeDeps};
use crate::validator::{ValidationReport, validate_pipeline};

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Actions accumulated along the execution path and executed in LIFO order before finalization.
enum UnwindAction {
    RedirectCname {
        original_qname: Name,
        target_qname: Name,
        cname_ttl: u32,
    },
    CacheWriteBack {
        cache_id: String,
        node_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SubBranchOutcome {
    Success,
    InvalidResponse,
    Rejected,
    Timeout(u64),
    Failed(String),
}

struct SubBranchRun {
    outcome: SubBranchOutcome,
    ctx: QueryContext,
    start_offset_us: u64,
    duration_us: u64,
}

/// Compiled async DAG executor capable of running any validated `PipelineGraph`
/// while emitting full Waterfall `TraceSpan` hierarchies.
pub struct PipelineExecutor {
    graph: PipelineGraph,
    entry_idx: usize,
    edges: Vec<HashMap<String, usize>>,
    deps: PipelineRuntimeDeps,
    max_hops: usize,
}

impl PipelineExecutor {
    /// Validate `graph` and build an executor, returning `Err(ValidationReport)` if invalid.
    pub fn try_new(
        pipeline_name: &str,
        graph: PipelineGraph,
        deps: PipelineRuntimeDeps,
    ) -> Result<Self, ValidationReport> {
        let report = validate_pipeline(pipeline_name, &graph);
        if !report.is_valid() {
            return Err(report);
        }
        Self::new_unchecked(graph, deps).map_err(|_| report)
    }

    /// Build an executor from a graph that has already been validated.
    pub fn new_unchecked(
        graph: PipelineGraph,
        deps: PipelineRuntimeDeps,
    ) -> PipelineResult<Self> {
        let mut id_to_idx = HashMap::with_capacity(graph.nodes.len());
        let mut entry_idx = None;
        for (idx, node) in graph.nodes.iter().enumerate() {
            id_to_idx.insert(node.id.as_str(), idx);
            if matches!(node.config, NodeConfig::Entry {}) {
                entry_idx = Some(idx);
            }
        }

        let entry_idx = entry_idx.ok_or_else(|| PipelineError::MissingEntry("pipeline".into()))?;
        let mut edges = vec![HashMap::new(); graph.nodes.len()];
        for edge in &graph.edges {
            if let (Some(&src), Some(&dst)) = (
                id_to_idx.get(edge.source.as_str()),
                id_to_idx.get(edge.target.as_str()),
            ) {
                edges[src].insert(edge.source_handle.clone(), dst);
            }
        }

        let max_hops = graph.nodes.len().saturating_mul(2).saturating_add(16);
        Ok(Self {
            graph,
            entry_idx,
            edges,
            deps,
            max_hops,
        })
    }

    /// Borrow the underlying `PipelineGraph`.
    pub fn graph(&self) -> &PipelineGraph {
        &self.graph
    }

    /// Execute the pipeline from its `entry` node, mutating `ctx` in place and populating `ctx.trace`.
    pub async fn execute(&self, ctx: &mut QueryContext) -> PipelineResult<()> {
        let res = self.execute_from(self.entry_idx, ctx, false).await;
        ctx.finalize_trace();
        res.map(|_| ())
    }

    fn execute_from<'a>(
        &'a self,
        start_idx: usize,
        ctx: &'a mut QueryContext,
        is_subbranch: bool,
    ) -> BoxFuture<'a, PipelineResult<SubBranchOutcome>> {
        Box::pin(async move {
            let mut current_idx = start_idx;
            let mut hops = 0usize;
            let mut unwind_stack: Vec<UnwindAction> = Vec::new();

            loop {
                hops += 1;
                if hops > self.max_hops {
                    self.run_unwind(&mut unwind_stack, ctx).await;
                    return Err(PipelineError::MaxHopsExceeded(self.max_hops));
                }

                let node = &self.graph.nodes[current_idx];
                let node_id = node.id.clone();
                let node_type = node.config.type_name();
                let node_label = node.label();
                let span_start_us = ctx.elapsed_us();

                match &node.config {
                    NodeConfig::Entry {} => {
                        let duration_us = ctx.elapsed_us().saturating_sub(span_start_us);
                        let span = TraceSpan::new(
                            &node_id,
                            node_type,
                            SpanStatus::Ok,
                            span_start_us,
                            duration_us,
                        )
                        .with_label(node_label)
                        .with_branch("next")
                        .with_detail(format!(
                            "client={} proto={} qname={} qtype={}",
                            ctx.client_ip,
                            ctx.protocol.as_str(),
                            ctx.original_qname_normalized,
                            ctx.qtype
                        ));
                        ctx.record_span(span);

                        if let Some(&next) = self.edges[current_idx].get("next") {
                            current_idx = next;
                        } else {
                            self.run_unwind(&mut unwind_stack, ctx).await;
                            return Ok(SubBranchOutcome::Failed("entry missing next edge".into()));
                        }
                    }

                    NodeConfig::Hosts { rule_set_id, ttl } => {
                        let qname = ctx.current_qname_normalized();
                        let lookup = self
                            .deps
                            .rules
                            .lookup_hosts(rule_set_id, &qname, ctx.qtype)
                            .await;
                        let duration_us = ctx.elapsed_us().saturating_sub(span_start_us);

                        match lookup {
                            Ok(Some(ips)) if !ips.is_empty() => {
                                let resp = build_ip_response(&ctx.request, &ips, *ttl);
                                let answer_count = resp.answers.len();
                                ctx.set_response(resp);
                                ctx.set_tag("hosts_hit", rule_set_id.clone());

                                let span = TraceSpan::new(
                                    &node_id,
                                    node_type,
                                    SpanStatus::Hit,
                                    span_start_us,
                                    duration_us,
                                )
                                .with_label(node_label)
                                .with_branch("hit")
                                .with_detail(format!(
                                    "hosts '{rule_set_id}' matched {answer_count} record(s)"
                                ))
                                .with_meta("rule_set_id", rule_set_id.clone())
                                .with_meta("answer_count", answer_count);
                                ctx.record_span(span);

                                if let Some(&next) = self.edges[current_idx].get("hit") {
                                    current_idx = next;
                                } else {
                                    self.run_unwind(&mut unwind_stack, ctx).await;
                                    return Ok(SubBranchOutcome::Success);
                                }
                            }
                            Ok(_) => {
                                let span = TraceSpan::new(
                                    &node_id,
                                    node_type,
                                    SpanStatus::Miss,
                                    span_start_us,
                                    duration_us,
                                )
                                .with_label(node_label)
                                .with_branch("miss")
                                .with_meta("rule_set_id", rule_set_id.clone());
                                ctx.record_span(span);

                                if let Some(&next) = self.edges[current_idx].get("miss") {
                                    current_idx = next;
                                } else {
                                    self.run_unwind(&mut unwind_stack, ctx).await;
                                    return Ok(SubBranchOutcome::Failed(
                                        "hosts miss unwired".into(),
                                    ));
                                }
                            }
                            Err(err) => {
                                let span = TraceSpan::new(
                                    &node_id,
                                    node_type,
                                    SpanStatus::Error,
                                    span_start_us,
                                    duration_us,
                                )
                                .with_label(node_label)
                                .with_detail(err.to_string());
                                ctx.record_span(span);
                                self.run_unwind(&mut unwind_stack, ctx).await;
                                return Err(err);
                            }
                        }
                    }

                    NodeConfig::Redirect {
                        rule_set_id,
                        cname_ttl,
                    } => {
                        let qname = ctx.current_qname_normalized();
                        let lookup = self.deps.rules.lookup_redirect(rule_set_id, &qname).await;
                        let duration_us = ctx.elapsed_us().saturating_sub(span_start_us);

                        match lookup {
                            Ok(Some(target_domain)) => {
                                let original_name = ctx.current_qname().clone();
                                let target_name = match parse_fqdn(&target_domain) {
                                    Ok(name) => name,
                                    Err(err) => {
                                        let pipeline_err = PipelineError::from(err);
                                        let span = TraceSpan::new(
                                            &node_id,
                                            node_type,
                                            SpanStatus::Error,
                                            span_start_us,
                                            duration_us,
                                        )
                                        .with_label(node_label)
                                        .with_detail(pipeline_err.to_string());
                                        ctx.record_span(span);
                                        self.run_unwind(&mut unwind_stack, ctx).await;
                                        return Err(pipeline_err);
                                    }
                                };
                                ctx.rewrite_qname(target_name.clone());
                                ctx.set_tag("rewritten_qname", target_domain.clone());
                                unwind_stack.push(UnwindAction::RedirectCname {
                                    original_qname: original_name,
                                    target_qname: target_name,
                                    cname_ttl: *cname_ttl,
                                });

                                let span = TraceSpan::new(
                                    &node_id,
                                    node_type,
                                    SpanStatus::Matched,
                                    span_start_us,
                                    duration_us,
                                )
                                .with_label(node_label)
                                .with_branch("rewritten")
                                .with_detail(format!("{qname} -> {target_domain}"))
                                .with_meta("rule_set_id", rule_set_id.clone())
                                .with_meta("target", target_domain);
                                ctx.record_span(span);

                                if let Some(&next) = self.edges[current_idx].get("rewritten") {
                                    current_idx = next;
                                } else {
                                    self.run_unwind(&mut unwind_stack, ctx).await;
                                    return Ok(SubBranchOutcome::Failed(
                                        "redirect rewritten unwired".into(),
                                    ));
                                }
                            }
                            Ok(None) => {
                                let span = TraceSpan::new(
                                    &node_id,
                                    node_type,
                                    SpanStatus::Miss,
                                    span_start_us,
                                    duration_us,
                                )
                                .with_label(node_label)
                                .with_branch("miss")
                                .with_meta("rule_set_id", rule_set_id.clone());
                                ctx.record_span(span);

                                if let Some(&next) = self.edges[current_idx].get("miss") {
                                    current_idx = next;
                                } else {
                                    self.run_unwind(&mut unwind_stack, ctx).await;
                                    return Ok(SubBranchOutcome::Failed(
                                        "redirect miss unwired".into(),
                                    ));
                                }
                            }
                            Err(err) => {
                                let span = TraceSpan::new(
                                    &node_id,
                                    node_type,
                                    SpanStatus::Error,
                                    span_start_us,
                                    duration_us,
                                )
                                .with_label(node_label)
                                .with_detail(err.to_string());
                                ctx.record_span(span);
                                self.run_unwind(&mut unwind_stack, ctx).await;
                                return Err(err);
                            }
                        }
                    }

                    NodeConfig::Cache {
                        cache_id,
                        write_back,
                        skip_rule_sets,
                    } => {
                        // Check skip_rule_sets first (e.g., DDNS domains bypass cache get & write-back).
                        if !skip_rule_sets.is_empty() {
                            let qname = ctx.current_qname_normalized();
                            let mut skipped_by: Option<String> = None;
                            for rs in skip_rule_sets {
                                match self.deps.rules.match_domain(rs, &qname).await {
                                    Ok(true) => {
                                        skipped_by = Some(rs.clone());
                                        break;
                                    }
                                    Ok(false) => {}
                                    Err(err) => {
                                        let duration_us =
                                            ctx.elapsed_us().saturating_sub(span_start_us);
                                        let span = TraceSpan::new(
                                            &node_id,
                                            node_type,
                                            SpanStatus::Error,
                                            span_start_us,
                                            duration_us,
                                        )
                                        .with_label(node_label)
                                        .with_detail(err.to_string());
                                        ctx.record_span(span);
                                        self.run_unwind(&mut unwind_stack, ctx).await;
                                        return Err(err);
                                    }
                                }
                            }

                            if let Some(rs) = skipped_by {
                                let duration_us = ctx.elapsed_us().saturating_sub(span_start_us);
                                ctx.set_tag("cache_status", "skipped");
                                let span = TraceSpan::new(
                                    &node_id,
                                    node_type,
                                    SpanStatus::Skipped,
                                    span_start_us,
                                    duration_us,
                                )
                                .with_label(node_label)
                                .with_branch("miss")
                                .with_detail(format!("cache skipped by rule_set '{rs}'"))
                                .with_meta("cache_id", cache_id.clone())
                                .with_meta("skipped_by", rs);
                                ctx.record_span(span);

                                if let Some(&next) = self.edges[current_idx].get("miss") {
                                    current_idx = next;
                                    continue;
                                } else {
                                    self.run_unwind(&mut unwind_stack, ctx).await;
                                    return Ok(SubBranchOutcome::Failed(
                                        "cache miss unwired".into(),
                                    ));
                                }
                            }
                        }

                        let lookup = self.deps.cache.get(cache_id, &node_id, ctx).await;
                        let duration_us = ctx.elapsed_us().saturating_sub(span_start_us);

                        match lookup {
                            Ok(CacheLookupResult::Fresh {
                                mut response,
                                remaining_ttl,
                                needs_prefetch,
                            }) => {
                                response.metadata.id = ctx.request.metadata.id;
                                ctx.set_response(response);
                                ctx.set_tag("cache_status", "hit");

                                let span = TraceSpan::new(
                                    &node_id,
                                    node_type,
                                    SpanStatus::Hit,
                                    span_start_us,
                                    duration_us,
                                )
                                .with_label(node_label)
                                .with_branch("hit")
                                .with_detail(format!(
                                    "fresh cache hit (remaining_ttl={remaining_ttl}s, needs_prefetch={needs_prefetch})"
                                ))
                                .with_meta("cache_id", cache_id.clone())
                                .with_meta("remaining_ttl", remaining_ttl)
                                .with_meta("needs_prefetch", needs_prefetch);
                                ctx.record_span(span);

                                if let Some(&next) = self.edges[current_idx].get("hit") {
                                    current_idx = next;
                                } else {
                                    self.run_unwind(&mut unwind_stack, ctx).await;
                                    return Ok(SubBranchOutcome::Success);
                                }
                            }
                            Ok(CacheLookupResult::Lazy {
                                mut response,
                                return_ttl,
                            }) => {
                                response.metadata.id = ctx.request.metadata.id;
                                ctx.set_response(response);
                                ctx.set_tag("cache_status", "lazy_hit");

                                let span = TraceSpan::new(
                                    &node_id,
                                    node_type,
                                    SpanStatus::HitLazy,
                                    span_start_us,
                                    duration_us,
                                )
                                .with_label(node_label)
                                .with_branch("hit")
                                .with_detail(format!(
                                    "lazy stale cache hit (return_ttl={return_ttl}s)"
                                ))
                                .with_meta("cache_id", cache_id.clone())
                                .with_meta("return_ttl", return_ttl);
                                ctx.record_span(span);

                                if let Some(&next) = self.edges[current_idx].get("hit") {
                                    current_idx = next;
                                } else {
                                    self.run_unwind(&mut unwind_stack, ctx).await;
                                    return Ok(SubBranchOutcome::Success);
                                }
                            }
                            Ok(CacheLookupResult::Miss) => {
                                ctx.set_tag("cache_status", "miss");
                                if *write_back {
                                    unwind_stack.push(UnwindAction::CacheWriteBack {
                                        cache_id: cache_id.clone(),
                                        node_id: node_id.clone(),
                                    });
                                }

                                let span = TraceSpan::new(
                                    &node_id,
                                    node_type,
                                    SpanStatus::Miss,
                                    span_start_us,
                                    duration_us,
                                )
                                .with_label(node_label)
                                .with_branch("miss")
                                .with_meta("cache_id", cache_id.clone())
                                .with_meta("write_back", *write_back);
                                ctx.record_span(span);

                                if let Some(&next) = self.edges[current_idx].get("miss") {
                                    current_idx = next;
                                } else {
                                    self.run_unwind(&mut unwind_stack, ctx).await;
                                    return Ok(SubBranchOutcome::Failed(
                                        "cache miss unwired".into(),
                                    ));
                                }
                            }
                            Err(err) => {
                                let span = TraceSpan::new(
                                    &node_id,
                                    node_type,
                                    SpanStatus::Error,
                                    span_start_us,
                                    duration_us,
                                )
                                .with_label(node_label)
                                .with_detail(err.to_string());
                                ctx.record_span(span);
                                self.run_unwind(&mut unwind_stack, ctx).await;
                                return Err(err);
                            }
                        }
                    }

                    NodeConfig::RuleRouter {
                        domain_rule_sets,
                        qtypes,
                        client_ip_rule_sets,
                        protocols,
                        match_mode,
                    } => {
                        let eval = self
                            .evaluate_rule_router(
                                ctx,
                                domain_rule_sets,
                                qtypes,
                                client_ip_rule_sets,
                                protocols,
                                *match_mode,
                            )
                            .await;
                        let duration_us = ctx.elapsed_us().saturating_sub(span_start_us);
                        let (matched, matched_reasons) = match eval {
                            Ok(res) => res,
                            Err(err) => {
                                let span = TraceSpan::new(
                                    &node_id,
                                    node_type,
                                    SpanStatus::Error,
                                    span_start_us,
                                    duration_us,
                                )
                                .with_label(node_label)
                                .with_detail(err.to_string());
                                ctx.record_span(span);
                                self.run_unwind(&mut unwind_stack, ctx).await;
                                return Err(err);
                            }
                        };
                        let (status, branch) = if matched {
                            (SpanStatus::Matched, "match")
                        } else {
                            (SpanStatus::Miss, "miss")
                        };

                        let mut span = TraceSpan::new(
                            &node_id,
                            node_type,
                            status,
                            span_start_us,
                            duration_us,
                        )
                        .with_label(node_label)
                        .with_branch(branch);
                        if !matched_reasons.is_empty() {
                            span = span
                                .with_detail(matched_reasons.join(", "))
                                .with_meta("matched_by", json!(matched_reasons));
                        }
                        ctx.record_span(span);

                        if let Some(&next) = self.edges[current_idx].get(branch) {
                            current_idx = next;
                        } else {
                            self.run_unwind(&mut unwind_stack, ctx).await;
                            return Ok(SubBranchOutcome::Failed(format!(
                                "rule_router '{node_id}' handle '{branch}' unwired"
                            )));
                        }
                    }

                    NodeConfig::Reject {
                        action,
                        block_type65_only,
                        ttl,
                    } => {
                        let should_reject = if *block_type65_only {
                            is_svcb_or_https(ctx.qtype)
                        } else {
                            true
                        };
                        let duration_us = ctx.elapsed_us().saturating_sub(span_start_us);

                        if !should_reject {
                            let span = TraceSpan::new(
                                &node_id,
                                node_type,
                                SpanStatus::Skipped,
                                span_start_us,
                                duration_us,
                            )
                            .with_label(node_label)
                            .with_branch("done")
                            .with_detail(format!("not type 64/65 (qtype={})", ctx.qtype));
                            ctx.record_span(span);

                            if let Some(&next) = self.edges[current_idx].get("done") {
                                current_idx = next;
                                continue;
                            } else {
                                self.run_unwind(&mut unwind_stack, ctx).await;
                                return Ok(SubBranchOutcome::Failed(
                                    "block_type65_only reject missing done edge".into(),
                                ));
                            }
                        }

                        ctx.rejected = true;
                        match action {
                            RejectAction::NullIp => {
                                ctx.set_response(build_null_ip(&ctx.request, *ttl));
                            }
                            RejectAction::Nxdomain => {
                                ctx.set_response(build_nxdomain(&ctx.request));
                            }
                            RejectAction::Refused => {
                                ctx.set_response(build_refused(&ctx.request));
                            }
                            RejectAction::Drop => {
                                ctx.dropped = true;
                                ctx.response = None;
                            }
                        }
                        ctx.set_tag("reject_action", format!("{action:?}").to_ascii_lowercase());

                        let mut span = TraceSpan::new(
                            &node_id,
                            node_type,
                            SpanStatus::Rejected,
                            span_start_us,
                            duration_us,
                        )
                        .with_label(node_label)
                        .with_detail(format!("rejected with action={action:?}"))
                        .with_meta("action", format!("{action:?}").to_ascii_lowercase());

                        if !*block_type65_only
                            && let Some(&next) = self.edges[current_idx].get("done")
                        {
                            span = span.with_branch("done");
                            ctx.record_span(span);
                            current_idx = next;
                            continue;
                        }

                        ctx.record_span(span);
                        self.run_unwind(&mut unwind_stack, ctx).await;
                        return Ok(SubBranchOutcome::Rejected);
                    }

                    NodeConfig::UpstreamPool {
                        group_id,
                        verify_resp_ip_in,
                        verify_resp_ip_not_in,
                        require_non_empty,
                    } => {
                        let res = self
                            .deps
                            .upstreams
                            .query(group_id, &ctx.request, ctx)
                            .await;
                        let duration_us = ctx.elapsed_us().saturating_sub(span_start_us);

                        match res {
                            Ok(mut up_resp) => {
                                up_resp.message.metadata.id = ctx.request.metadata.id;
                                let resp_ips = extract_response_ips(&up_resp.message);
                                let validation = match self
                                    .validate_upstream_response(
                                        &up_resp.message,
                                        &resp_ips,
                                        verify_resp_ip_in.as_deref(),
                                        verify_resp_ip_not_in.as_deref(),
                                        *require_non_empty,
                                    )
                                    .await
                                {
                                    Ok(v) => v,
                                    Err(err) => {
                                        let duration_us =
                                            ctx.elapsed_us().saturating_sub(span_start_us);
                                        let span = TraceSpan::new(
                                            &node_id,
                                            node_type,
                                            SpanStatus::Error,
                                            span_start_us,
                                            duration_us,
                                        )
                                        .with_label(node_label)
                                        .with_detail(err.to_string())
                                        .with_meta("group_id", group_id.clone());
                                        ctx.record_span(span);
                                        self.run_unwind(&mut unwind_stack, ctx).await;
                                        return Err(err);
                                    }
                                };

                                if let Some(reason) = validation {
                                    let ip_strs: Vec<String> =
                                        resp_ips.iter().map(ToString::to_string).collect();
                                    let span = TraceSpan::new(
                                        &node_id,
                                        node_type,
                                        SpanStatus::InvalidResponse,
                                        span_start_us,
                                        duration_us,
                                    )
                                    .with_label(node_label)
                                    .with_branch("invalid_resp")
                                    .with_detail(reason)
                                    .with_meta("group_id", group_id.clone())
                                    .with_meta("upstream_id", up_resp.upstream_id)
                                    .with_meta("response_ips", json!(ip_strs));
                                    ctx.record_span(span);

                                    if let Some(&next) = self.edges[current_idx].get("invalid_resp")
                                    {
                                        current_idx = next;
                                    } else if is_subbranch {
                                        self.run_unwind(&mut unwind_stack, ctx).await;
                                        return Ok(SubBranchOutcome::InvalidResponse);
                                    } else {
                                        ctx.set_response(build_servfail(&ctx.request));
                                        self.run_unwind(&mut unwind_stack, ctx).await;
                                        return Ok(SubBranchOutcome::InvalidResponse);
                                    }
                                } else {
                                    let rcode = rcode_mnemonic(up_resp.message.metadata.response_code);
                                    let answer_count = up_resp.message.answers.len();
                                    ctx.set_tag("upstream_group", group_id.clone());
                                    ctx.set_tag("upstream_id", up_resp.upstream_id.clone());
                                    ctx.set_response(up_resp.message);

                                    let mut span = TraceSpan::new(
                                        &node_id,
                                        node_type,
                                        SpanStatus::Ok,
                                        span_start_us,
                                        duration_us,
                                    )
                                    .with_label(node_label)
                                    .with_branch("ok")
                                    .with_detail(format!(
                                        "upstream={} rcode={} answers={}",
                                        up_resp.upstream_id, rcode, answer_count
                                    ))
                                    .with_meta("group_id", group_id.clone())
                                    .with_meta("upstream_id", up_resp.upstream_id)
                                    .with_meta("rtt_us", up_resp.rtt_us)
                                    .with_meta("rcode", rcode)
                                    .with_meta("answer_count", answer_count);
                                    if let Some(addr) = up_resp.server_addr {
                                        span = span.with_meta("server_addr", addr);
                                    }
                                    ctx.record_span(span);

                                    if let Some(&next) = self.edges[current_idx].get("ok") {
                                        current_idx = next;
                                    } else {
                                        self.run_unwind(&mut unwind_stack, ctx).await;
                                        return Ok(SubBranchOutcome::Success);
                                    }
                                }
                            }
                            Err(err) => {
                                let err_msg = err.to_string();
                                let span = TraceSpan::new(
                                    &node_id,
                                    node_type,
                                    SpanStatus::Error,
                                    span_start_us,
                                    duration_us,
                                )
                                .with_label(node_label)
                                .with_branch("error")
                                .with_detail(err_msg.clone())
                                .with_meta("group_id", group_id.clone());
                                ctx.record_span(span);

                                if let Some(&next) = self.edges[current_idx].get("error") {
                                    current_idx = next;
                                } else if is_subbranch {
                                    self.run_unwind(&mut unwind_stack, ctx).await;
                                    return Ok(SubBranchOutcome::Failed(err_msg));
                                } else {
                                    ctx.set_response(build_servfail(&ctx.request));
                                    self.run_unwind(&mut unwind_stack, ctx).await;
                                    return Ok(SubBranchOutcome::Failed(err_msg));
                                }
                            }
                        }
                    }

                    NodeConfig::FallbackRace {
                        threshold_ms,
                        always_standby,
                        secondary_timeout_ms,
                    } => {
                        let primary_idx = self.edges[current_idx].get("primary").copied();
                        let secondary_idx = self.edges[current_idx].get("secondary").copied();
                        let done_idx = self.edges[current_idx].get("done").copied();

                        let (Some(p_idx), Some(s_idx)) = (primary_idx, secondary_idx) else {
                            self.run_unwind(&mut unwind_stack, ctx).await;
                            return Err(PipelineError::Validation(format!(
                                "fallback_race '{node_id}' missing primary or secondary edge"
                            )));
                        };

                        let race_ok = self
                            .execute_fallback_race(
                                &node_id,
                                node_label,
                                span_start_us,
                                p_idx,
                                s_idx,
                                *threshold_ms,
                                *always_standby,
                                *secondary_timeout_ms,
                                ctx,
                            )
                            .await;

                        if !race_ok && ctx.response.is_none() {
                            ctx.set_response(build_servfail(&ctx.request));
                        }

                        if let Some(next) = done_idx {
                            current_idx = next;
                        } else {
                            self.run_unwind(&mut unwind_stack, ctx).await;
                            return Ok(if race_ok {
                                SubBranchOutcome::Success
                            } else {
                                SubBranchOutcome::Failed("both race branches failed".into())
                            });
                        }
                    }

                    NodeConfig::ResponseModifier {
                        ipv6_policy,
                        prefer_ipv4_probe_group_id,
                        ttl_min,
                        ttl_max,
                        ttl_fixed,
                        ddns_rule_set_id,
                        ddns_ttl,
                        cloudflare_opt,
                    } => {
                        let mut stripped_aaaa = 0usize;
                        let mut ttl_changed = 0usize;
                        let mut cf_replaced = false;
                        let mut prefer_ipv4_probed = false;
                        let mut prefer_ipv4_probe_group: Option<String> = None;

                        if let Some(mut resp) = ctx.response.take() {
                            // 1. IPv6 policy
                            match ipv6_policy {
                                Ipv6Policy::Normal => {}
                                Ipv6Policy::StripAaaa => {
                                    stripped_aaaa = strip_aaaa(&mut resp);
                                }
                                Ipv6Policy::PreferIpv4 => {
                                    if has_a_records(&resp) && has_aaaa_records(&resp) {
                                        stripped_aaaa = strip_aaaa(&mut resp);
                                    } else if ctx.qtype == RecordType::AAAA
                                        && has_aaaa_records(&resp)
                                    {
                                        // Prefer the upstream group that actually answered this query
                                        // to prevent DNS leaks and cross-split pollution; fall back
                                        // to the static configured group only if absent.
                                        let target_group = ctx
                                            .tags
                                            .get("upstream_group")
                                            .cloned()
                                            .or_else(|| prefer_ipv4_probe_group_id.clone());
                                        if let Some(probe_group) = target_group {
                                            prefer_ipv4_probed = true;
                                            if self.probe_has_ipv4(&probe_group, ctx).await {
                                                stripped_aaaa = strip_aaaa(&mut resp);
                                            }
                                            prefer_ipv4_probe_group = Some(probe_group);
                                        }
                                    }
                                }
                            }

                            // 2. TTL clamping (DDNS fixed override takes precedence when matched)
                            let qname = ctx.current_qname_normalized();
                            let ddns_matched = if let (Some(rs), Some(_)) =
                                (ddns_rule_set_id, ddns_ttl)
                            {
                                match self.deps.rules.match_domain(rs, &qname).await {
                                    Ok(matched) => matched,
                                    Err(err) => {
                                        ctx.set_response(resp);
                                        let duration_us =
                                            ctx.elapsed_us().saturating_sub(span_start_us);
                                        let span = TraceSpan::new(
                                            &node_id,
                                            node_type,
                                            SpanStatus::Error,
                                            span_start_us,
                                            duration_us,
                                        )
                                        .with_label(node_label)
                                        .with_detail(err.to_string());
                                        ctx.record_span(span);
                                        self.run_unwind(&mut unwind_stack, ctx).await;
                                        return Err(err);
                                    }
                                }
                            } else {
                                false
                            };

                            let ttl_policy = if ddns_matched {
                                TtlClampPolicy::fixed(ddns_ttl.unwrap_or(60))
                            } else {
                                TtlClampPolicy {
                                    min: *ttl_min,
                                    max: *ttl_max,
                                    fixed: *ttl_fixed,
                                }
                            };
                            ttl_changed = clamp_ttl(&mut resp, &ttl_policy);

                            // 3. Cloudflare IP optimization (Fisher-Yates shuffle)
                            if let Some(cf) = cloudflare_opt
                                && cf.enabled
                            {
                                let cidrs: Vec<IpNet> = if cf.cidrs.is_empty() {
                                    default_cloudflare_cidrs()
                                } else {
                                    cf.cidrs
                                        .iter()
                                        .filter_map(|s| IpNet::from_str(s.trim()).ok())
                                        .collect()
                                };
                                cf_replaced = optimize_cloudflare_ips_with_default_rng(
                                    &mut resp,
                                    &cidrs,
                                    &cf.preferred_v4,
                                    &cf.preferred_v6,
                                    cf.max_ips,
                                );
                            }

                            ctx.set_response(resp);
                        }

                        let duration_us = ctx.elapsed_us().saturating_sub(span_start_us);
                        let mut span = TraceSpan::new(
                            &node_id,
                            node_type,
                            SpanStatus::Ok,
                            span_start_us,
                            duration_us,
                        )
                        .with_label(node_label)
                        .with_branch("next")
                        .with_detail(format!(
                            "ipv6={ipv6_policy:?} stripped_aaaa={stripped_aaaa} ttl_changed={ttl_changed} cf_opt={cf_replaced}"
                        ))
                        .with_meta("stripped_aaaa", stripped_aaaa)
                        .with_meta("ttl_changed", ttl_changed)
                        .with_meta("cf_optimized", cf_replaced)
                        .with_meta("prefer_ipv4_probed", prefer_ipv4_probed);
                        if let Some(group) = prefer_ipv4_probe_group {
                            span = span.with_meta("prefer_ipv4_probe_group", group);
                        }
                        ctx.record_span(span);

                        if let Some(&next) = self.edges[current_idx].get("next") {
                            current_idx = next;
                        } else {
                            self.run_unwind(&mut unwind_stack, ctx).await;
                            return Ok(SubBranchOutcome::Success);
                        }
                    }

                    NodeConfig::Accept {} => {
                        // Execute LIFO unwind (redirect CNAME attachment + cache write-back)
                        // before finalizing the `accept` span so it observes the final response.
                        self.run_unwind(&mut unwind_stack, ctx).await;

                        let duration_us = ctx.elapsed_us().saturating_sub(span_start_us);
                        let detail = if ctx.dropped {
                            "dropped".to_string()
                        } else if let Some(resp) = &ctx.response {
                            format!(
                                "rcode={} answers={}",
                                rcode_mnemonic(resp.metadata.response_code),
                                resp.answers.len()
                            )
                        } else {
                            "no response".to_string()
                        };

                        let span = TraceSpan::new(
                            &node_id,
                            node_type,
                            SpanStatus::Ok,
                            span_start_us,
                            duration_us,
                        )
                        .with_label(node_label)
                        .with_detail(detail);
                        ctx.record_span(span);

                        return Ok(SubBranchOutcome::Success);
                    }
                }
            }
        })
    }

    /// Execute accumulated LIFO unwind actions (`redirect` CNAME attachment & `cache` write-back).
    async fn run_unwind(&self, stack: &mut Vec<UnwindAction>, ctx: &mut QueryContext) {
        while let Some(action) = stack.pop() {
            match action {
                UnwindAction::RedirectCname {
                    original_qname,
                    target_qname,
                    cname_ttl,
                } => {
                    ctx.rewrite_qname(original_qname.clone());
                    if !ctx.dropped
                        && let Some(resp) = ctx.response.as_mut()
                    {
                        if ctx.rejected {
                            if let Some(q) = resp.queries.first_mut() {
                                q.set_name(original_qname);
                            }
                        } else {
                            attach_redirect_cname(resp, &original_qname, &target_qname, cname_ttl);
                        }
                    }
                }
                UnwindAction::CacheWriteBack { cache_id, node_id } => {
                    if !ctx.dropped
                        && !ctx.rejected
                        && let Some(resp) = ctx.response.as_ref()
                        && matches!(
                            resp.metadata.response_code,
                            ResponseCode::NoError | ResponseCode::NXDomain
                        )
                        && let Err(err) = self.deps.cache.put(&cache_id, &node_id, ctx, resp).await
                    {
                        tracing::warn!(
                            cache_id = %cache_id,
                            node_id = %node_id,
                            error = %err,
                            "cache write-back failed"
                        );
                    }
                }
            }
        }
    }

    async fn evaluate_rule_router(
        &self,
        ctx: &QueryContext,
        domain_rule_sets: &[String],
        qtypes: &[String],
        client_ip_rule_sets: &[String],
        protocols: &[InboundProtocol],
        match_mode: RuleMatchMode,
    ) -> PipelineResult<(bool, Vec<String>)> {
        let mut evaluated_groups = 0usize;
        let mut matched_groups = 0usize;
        let mut reasons = Vec::new();

        // 1. Domain rule sets
        if !domain_rule_sets.is_empty() {
            evaluated_groups += 1;
            let qname = ctx.current_qname_normalized();
            let mut domain_hit = false;
            for rs in domain_rule_sets {
                if self.deps.rules.match_domain(rs, &qname).await? {
                    domain_hit = true;
                    reasons.push(format!("domain:{rs}"));
                    break;
                }
            }
            if domain_hit {
                matched_groups += 1;
            }
        }

        // 2. QType list
        if !qtypes.is_empty() {
            evaluated_groups += 1;
            let mut qtype_hit = false;
            for qt in qtypes {
                if parse_record_type_str(qt) == Some(ctx.qtype) {
                    qtype_hit = true;
                    reasons.push(format!("qtype:{}", ctx.qtype));
                    break;
                }
            }
            if qtype_hit {
                matched_groups += 1;
            }
        }

        // 3. Client IP rule sets
        if !client_ip_rule_sets.is_empty() {
            evaluated_groups += 1;
            let mut ip_hit = false;
            for rs in client_ip_rule_sets {
                if self.deps.rules.match_ip(rs, ctx.client_ip).await? {
                    ip_hit = true;
                    reasons.push(format!("client_ip:{rs}"));
                    break;
                }
            }
            if ip_hit {
                matched_groups += 1;
            }
        }

        // 4. Inbound protocols
        if !protocols.is_empty() {
            evaluated_groups += 1;
            if protocols.contains(&ctx.protocol) {
                matched_groups += 1;
                reasons.push(format!("protocol:{}", ctx.protocol.as_str()));
            }
        }

        if evaluated_groups == 0 {
            return Ok((false, reasons));
        }

        let matched = match match_mode {
            RuleMatchMode::Any => matched_groups > 0,
            RuleMatchMode::All => matched_groups == evaluated_groups,
        };

        Ok((matched, reasons))
    }

    async fn validate_upstream_response(
        &self,
        msg: &Message,
        resp_ips: &[IpAddr],
        verify_resp_ip_in: Option<&str>,
        verify_resp_ip_not_in: Option<&str>,
        require_non_empty: bool,
    ) -> PipelineResult<Option<String>> {
        if require_non_empty && msg.answers.is_empty() {
            return Ok(Some("response has empty answer section".to_string()));
        }

        if let Some(rs) = verify_resp_ip_in {
            for &ip in resp_ips {
                if !self.deps.rules.match_ip(rs, ip).await? {
                    return Ok(Some(format!(
                        "response IP {ip} failed verify_resp_ip_in '{rs}'"
                    )));
                }
            }
        }

        if let Some(rs) = verify_resp_ip_not_in {
            for &ip in resp_ips {
                if self.deps.rules.match_ip(rs, ip).await? {
                    return Ok(Some(format!(
                        "response IP {ip} matched disallowed rule_set '{rs}'"
                    )));
                }
            }
        }

        Ok(None)
    }

    async fn probe_has_ipv4(&self, group_id: &str, ctx: &QueryContext) -> bool {
        let mut probe_req = Message::new(ctx.request.metadata.id, MessageType::Query, OpCode::Query);
        probe_req.metadata.recursion_desired = true;
        probe_req.add_query(Query::query(ctx.current_qname().clone(), RecordType::A));
        match self.deps.upstreams.query(group_id, &probe_req, ctx).await {
            Ok(resp) => has_a_records(&resp.message),
            Err(_) => false,
        }
    }

    async fn run_subbranch_inner(
        &self,
        start_idx: usize,
        parent_ctx: &QueryContext,
    ) -> SubBranchRun {
        let start_offset_us = parent_ctx.elapsed_us();
        let mut branch_ctx = parent_ctx.fork_for_subbranch();
        let outcome = match self.execute_from(start_idx, &mut branch_ctx, true).await {
            Ok(outcome) => outcome,
            Err(err) => SubBranchOutcome::Failed(err.to_string()),
        };
        let duration_us = parent_ctx.elapsed_us().saturating_sub(start_offset_us);
        SubBranchRun {
            outcome,
            ctx: branch_ctx,
            start_offset_us,
            duration_us,
        }
    }

    async fn run_subbranch_with_timeout(
        &self,
        start_idx: usize,
        parent_ctx: &QueryContext,
        timeout_ms: Option<u64>,
    ) -> SubBranchRun {
        let start_offset_us = parent_ctx.elapsed_us();
        if let Some(ms) = timeout_ms {
            match tokio::time::timeout(
                Duration::from_millis(ms),
                self.run_subbranch_inner(start_idx, parent_ctx),
            )
            .await
            {
                Ok(run) => run,
                Err(_) => SubBranchRun {
                    outcome: SubBranchOutcome::Timeout(ms),
                    ctx: parent_ctx.fork_for_subbranch(),
                    start_offset_us,
                    duration_us: parent_ctx.elapsed_us().saturating_sub(start_offset_us),
                },
            }
        } else {
            self.run_subbranch_inner(start_idx, parent_ctx).await
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_fallback_race(
        &self,
        node_id: &str,
        node_label: Option<String>,
        span_start_us: u64,
        primary_idx: usize,
        secondary_idx: usize,
        threshold_ms: u64,
        always_standby: bool,
        secondary_timeout_ms: Option<u64>,
        ctx: &mut QueryContext,
    ) -> bool {
        let primary_start_us = ctx.elapsed_us();
        let mut winner_name: Option<&'static str> = None;
        let mut winner_run: Option<SubBranchRun> = None;
        let primary_span: TraceSpan;
        let secondary_span: TraceSpan;

        if always_standby {
            let ctx_ref: &QueryContext = ctx;
            let secondary_start_us = ctx_ref.elapsed_us();
            let primary_fut = self.run_subbranch_inner(primary_idx, ctx_ref);
            let secondary_fut =
                self.run_subbranch_with_timeout(secondary_idx, ctx_ref, secondary_timeout_ms);
            let threshold_fut = tokio::time::sleep(Duration::from_millis(threshold_ms));

            tokio::pin!(primary_fut);
            tokio::pin!(secondary_fut);
            tokio::pin!(threshold_fut);

            let mut primary_done: Option<SubBranchRun> = None;
            let mut secondary_done: Option<SubBranchRun> = None;

            // Phase A: Before threshold_ms, primary has priority.
            loop {
                tokio::select! {
                    biased;
                    p = &mut primary_fut, if primary_done.is_none() => {
                        primary_done = Some(p);
                        break;
                    }
                    _ = &mut threshold_fut => {
                        break;
                    }
                    s = &mut secondary_fut, if secondary_done.is_none() => {
                        // Secondary finished early; hold it until primary resolves or threshold elapses.
                        secondary_done = Some(s);
                    }
                }
            }

            if let Some(p_run) = primary_done {
                if p_run.outcome == SubBranchOutcome::Success {
                    // Primary won before threshold -> drop/cancel secondary.
                    winner_name = Some("primary");
                    primary_span = build_branch_span(node_id, "primary", &p_run, true);
                    secondary_span = match secondary_done {
                        Some(s_run) => build_discarded_branch_span(
                            node_id,
                            "secondary",
                            &s_run,
                            "discarded: primary succeeded within threshold",
                        ),
                        None => build_cancelled_branch_span(
                            node_id,
                            "secondary",
                            secondary_start_us,
                            ctx_ref.elapsed_us().saturating_sub(secondary_start_us),
                            "cancelled: primary succeeded within threshold",
                        ),
                    };
                    winner_run = Some(p_run);
                } else {
                    // Primary failed before threshold -> immediately use or await secondary.
                    primary_span = build_branch_span(node_id, "primary", &p_run, false);
                    let s_run = match secondary_done {
                        Some(s) => s,
                        None => secondary_fut.await,
                    };
                    if s_run.outcome == SubBranchOutcome::Success {
                        winner_name = Some("secondary");
                        secondary_span = build_branch_span(node_id, "secondary", &s_run, true);
                        winner_run = Some(s_run);
                    } else {
                        secondary_span = build_branch_span(node_id, "secondary", &s_run, false);
                    }
                }
            } else {
                // Threshold elapsed while primary is still pending.
                if let Some(s_run) = secondary_done {
                    if s_run.outcome == SubBranchOutcome::Success {
                        // Secondary is already ready and succeeded -> cancel primary!
                        winner_name = Some("secondary");
                        primary_span = build_cancelled_branch_span(
                            node_id,
                            "primary",
                            primary_start_us,
                            ctx_ref.elapsed_us().saturating_sub(primary_start_us),
                            "cancelled: secondary won after threshold",
                        );
                        secondary_span = build_branch_span(node_id, "secondary", &s_run, true);
                        winner_run = Some(s_run);
                    } else {
                        // Secondary already failed -> await primary.
                        secondary_span = build_branch_span(node_id, "secondary", &s_run, false);
                        let p_run = primary_fut.await;
                        if p_run.outcome == SubBranchOutcome::Success {
                            winner_name = Some("primary");
                            primary_span = build_branch_span(node_id, "primary", &p_run, true);
                            winner_run = Some(p_run);
                        } else {
                            primary_span = build_branch_span(node_id, "primary", &p_run, false);
                        }
                    }
                } else {
                    // Both still running after threshold -> true first-success race!
                    tokio::select! {
                        p_run = &mut primary_fut => {
                            if p_run.outcome == SubBranchOutcome::Success {
                                winner_name = Some("primary");
                                primary_span = build_branch_span(node_id, "primary", &p_run, true);
                                secondary_span = build_cancelled_branch_span(
                                    node_id,
                                    "secondary",
                                    secondary_start_us,
                                    ctx_ref.elapsed_us().saturating_sub(secondary_start_us),
                                    "cancelled: primary won race",
                                );
                                winner_run = Some(p_run);
                            } else {
                                primary_span = build_branch_span(node_id, "primary", &p_run, false);
                                let s_run = secondary_fut.await;
                                if s_run.outcome == SubBranchOutcome::Success {
                                    winner_name = Some("secondary");
                                    secondary_span = build_branch_span(node_id, "secondary", &s_run, true);
                                    winner_run = Some(s_run);
                                } else {
                                    secondary_span = build_branch_span(node_id, "secondary", &s_run, false);
                                }
                            }
                        }
                        s_run = &mut secondary_fut => {
                            if s_run.outcome == SubBranchOutcome::Success {
                                winner_name = Some("secondary");
                                primary_span = build_cancelled_branch_span(
                                    node_id,
                                    "primary",
                                    primary_start_us,
                                    ctx_ref.elapsed_us().saturating_sub(primary_start_us),
                                    "cancelled: secondary won race",
                                );
                                secondary_span = build_branch_span(node_id, "secondary", &s_run, true);
                                winner_run = Some(s_run);
                            } else {
                                secondary_span = build_branch_span(node_id, "secondary", &s_run, false);
                                let p_run = primary_fut.await;
                                if p_run.outcome == SubBranchOutcome::Success {
                                    winner_name = Some("primary");
                                    primary_span = build_branch_span(node_id, "primary", &p_run, true);
                                    winner_run = Some(p_run);
                                } else {
                                    primary_span = build_branch_span(node_id, "primary", &p_run, false);
                                }
                            }
                        }
                    }
                }
            }
        } else {
            // Lazy secondary start (`always_standby == false`).
            let ctx_ref: &QueryContext = ctx;
            let primary_fut = self.run_subbranch_inner(primary_idx, ctx_ref);
            let threshold_fut = tokio::time::sleep(Duration::from_millis(threshold_ms));
            tokio::pin!(primary_fut);
            tokio::pin!(threshold_fut);

            let mut primary_done: Option<SubBranchRun> = None;
            tokio::select! {
                biased;
                p = &mut primary_fut => {
                    primary_done = Some(p);
                }
                _ = &mut threshold_fut => {}
            }

            if let Some(p_run) = primary_done {
                if p_run.outcome == SubBranchOutcome::Success {
                    winner_name = Some("primary");
                    primary_span = build_branch_span(node_id, "primary", &p_run, true);
                    secondary_span = TraceSpan::new(
                        format!("{node_id}::secondary"),
                        "race_branch",
                        SpanStatus::Skipped,
                        ctx_ref.elapsed_us(),
                        0,
                    )
                    .with_branch("secondary")
                    .with_detail("skipped: primary succeeded before threshold");
                    winner_run = Some(p_run);
                } else {
                    primary_span = build_branch_span(node_id, "primary", &p_run, false);
                    let s_run = self
                        .run_subbranch_with_timeout(secondary_idx, ctx_ref, secondary_timeout_ms)
                        .await;
                    if s_run.outcome == SubBranchOutcome::Success {
                        winner_name = Some("secondary");
                        secondary_span = build_branch_span(node_id, "secondary", &s_run, true);
                        winner_run = Some(s_run);
                    } else {
                        secondary_span = build_branch_span(node_id, "secondary", &s_run, false);
                    }
                }
            } else {
                // Threshold expired; launch secondary now and race both.
                let secondary_start_us = ctx_ref.elapsed_us();
                let secondary_fut =
                    self.run_subbranch_with_timeout(secondary_idx, ctx_ref, secondary_timeout_ms);
                tokio::pin!(secondary_fut);

                tokio::select! {
                    p_run = &mut primary_fut => {
                        if p_run.outcome == SubBranchOutcome::Success {
                            winner_name = Some("primary");
                            primary_span = build_branch_span(node_id, "primary", &p_run, true);
                            secondary_span = build_cancelled_branch_span(
                                node_id,
                                "secondary",
                                secondary_start_us,
                                ctx_ref.elapsed_us().saturating_sub(secondary_start_us),
                                "cancelled: primary won race",
                            );
                            winner_run = Some(p_run);
                        } else {
                            primary_span = build_branch_span(node_id, "primary", &p_run, false);
                            let s_run = secondary_fut.await;
                            if s_run.outcome == SubBranchOutcome::Success {
                                winner_name = Some("secondary");
                                secondary_span = build_branch_span(node_id, "secondary", &s_run, true);
                                winner_run = Some(s_run);
                            } else {
                                secondary_span = build_branch_span(node_id, "secondary", &s_run, false);
                            }
                        }
                    }
                    s_run = &mut secondary_fut => {
                        if s_run.outcome == SubBranchOutcome::Success {
                            winner_name = Some("secondary");
                            primary_span = build_cancelled_branch_span(
                                node_id,
                                "primary",
                                primary_start_us,
                                ctx_ref.elapsed_us().saturating_sub(primary_start_us),
                                "cancelled: secondary won race",
                            );
                            secondary_span = build_branch_span(node_id, "secondary", &s_run, true);
                            winner_run = Some(s_run);
                        } else {
                            secondary_span = build_branch_span(node_id, "secondary", &s_run, false);
                            let p_run = primary_fut.await;
                            if p_run.outcome == SubBranchOutcome::Success {
                                winner_name = Some("primary");
                                primary_span = build_branch_span(node_id, "primary", &p_run, true);
                                winner_run = Some(p_run);
                            } else {
                                primary_span = build_branch_span(node_id, "primary", &p_run, false);
                            }
                        }
                    }
                }
            }
        }

        let succeeded = if let Some(win) = winner_run {
            ctx.response = win.ctx.response;
            ctx.dropped = win.ctx.dropped;
            ctx.rejected = win.ctx.rejected;
            for (k, v) in win.ctx.tags {
                ctx.tags.insert(k, v);
            }
            if let Some(w) = winner_name {
                ctx.set_tag("race_winner", w);
            }
            true
        } else {
            false
        };

        let duration_us = ctx.elapsed_us().saturating_sub(span_start_us);
        let parent_status = if succeeded {
            SpanStatus::Ok
        } else {
            SpanStatus::Error
        };
        let parent_detail = match winner_name {
            Some(w) => format!(
                "winner={w} (threshold_ms={threshold_ms}, always_standby={always_standby})"
            ),
            None => format!(
                "both branches failed (threshold_ms={threshold_ms}, always_standby={always_standby})"
            ),
        };

        let mut parent_span = TraceSpan::new(
            node_id,
            "fallback_race",
            parent_status,
            span_start_us,
            duration_us,
        )
        .with_label(node_label)
        .with_branch("done")
        .with_detail(parent_detail)
        .with_meta("threshold_ms", threshold_ms)
        .with_meta("always_standby", always_standby)
        .with_children(vec![primary_span, secondary_span]);

        if let Some(w) = winner_name {
            parent_span = parent_span.with_meta("winner", w);
        }

        ctx.record_span(parent_span);
        succeeded
    }
}

fn build_branch_span(
    race_node_id: &str,
    branch_name: &str,
    run: &SubBranchRun,
    is_winner: bool,
) -> TraceSpan {
    let status = match &run.outcome {
        SubBranchOutcome::Success => SpanStatus::Ok,
        SubBranchOutcome::InvalidResponse => SpanStatus::InvalidResponse,
        SubBranchOutcome::Rejected => SpanStatus::Rejected,
        SubBranchOutcome::Timeout(_) => SpanStatus::Timeout,
        SubBranchOutcome::Failed(_) => SpanStatus::Error,
    };
    let detail = match &run.outcome {
        SubBranchOutcome::Success if is_winner => format!("{branch_name} won race"),
        SubBranchOutcome::Success => format!("{branch_name} completed"),
        SubBranchOutcome::InvalidResponse => format!("{branch_name} invalid response"),
        SubBranchOutcome::Rejected => format!("{branch_name} rejected"),
        SubBranchOutcome::Timeout(ms) => format!("{branch_name} timed out after {ms}ms"),
        SubBranchOutcome::Failed(reason) => format!("{branch_name} failed: {reason}"),
    };

    TraceSpan::new(
        format!("{race_node_id}::{branch_name}"),
        "race_branch",
        status,
        run.start_offset_us,
        run.duration_us,
    )
    .with_branch(branch_name)
    .with_detail(detail)
    .with_meta("winner", is_winner)
    .with_children(run.ctx.trace.spans.clone())
}

fn build_discarded_branch_span(
    race_node_id: &str,
    branch_name: &str,
    run: &SubBranchRun,
    reason: &str,
) -> TraceSpan {
    TraceSpan::new(
        format!("{race_node_id}::{branch_name}"),
        "race_branch",
        SpanStatus::Cancelled,
        run.start_offset_us,
        run.duration_us,
    )
    .with_branch(branch_name)
    .with_detail(reason)
    .with_meta("winner", false)
    .with_children(run.ctx.trace.spans.clone())
}

fn build_cancelled_branch_span(
    race_node_id: &str,
    branch_name: &str,
    start_offset_us: u64,
    duration_us: u64,
    reason: &str,
) -> TraceSpan {
    TraceSpan::new(
        format!("{race_node_id}::{branch_name}"),
        "race_branch",
        SpanStatus::Cancelled,
        start_offset_us,
        duration_us,
    )
    .with_branch(branch_name)
    .with_detail(reason)
    .with_meta("winner", false)
}

fn parse_record_type_str(s: &str) -> Option<RecordType> {
    let upper = s.trim().to_ascii_uppercase();
    match upper.as_str() {
        "TYPE65" | "HTTPS" => Some(RecordType::HTTPS),
        "TYPE64" | "SVCB" => Some(RecordType::SVCB),
        "ANY" => Some(RecordType::ANY),
        other => RecordType::from_str(other).ok(),
    }
}
