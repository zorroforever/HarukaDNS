use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use haruka_pipeline::{
    HarukaConfig, PipelineExecutor, PipelineRuntimeDeps, ValidationReport, validate_config,
};
use haruka_proto::{
    DnsPacket, InboundProtocol, QueryContext, QueryTrace, build_response, build_servfail,
    rcode_mnemonic, summarize_answers,
};
use hickory_proto::op::{Message, ResponseCode};
use serde::{Deserialize, Serialize};

use crate::error::{ServerError, ServerResult};

/// Structured query log + waterfall trace emitted after each completed DNS query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueryLogRecord {
    pub trace_id: String,
    pub timestamp_unix_ms: u64,
    pub client_ip: IpAddr,
    pub protocol: InboundProtocol,
    pub listener_id: String,
    pub qname: String,
    pub qtype: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rcode: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub answers: Vec<String>,
    pub total_duration_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_status: Option<String>,
    pub dropped: bool,
    pub rejected: bool,
    pub trace: QueryTrace,
}

/// Non-blocking observation hook called once per query for M4 log buffering & WS streaming.
pub trait QueryObserver: Send + Sync {
    fn on_query_completed(&self, record: QueryLogRecord);
}

/// Immutable runtime snapshot swapped atomically via `ArcSwap` on hot reload.
pub struct RuntimeSnapshot {
    pub config: Arc<HarukaConfig>,
    pub deps: PipelineRuntimeDeps,
    pub executors: HashMap<String, Arc<PipelineExecutor>>,
    pub observer: Option<Arc<dyn QueryObserver>>,
}

pub type SharedRuntime = Arc<ArcSwap<RuntimeSnapshot>>;

impl RuntimeSnapshot {
    /// Validate `config`, compile all pipelines into `PipelineExecutor`s, and build a snapshot.
    pub fn compile(
        config: Arc<HarukaConfig>,
        deps: PipelineRuntimeDeps,
        observer: Option<Arc<dyn QueryObserver>>,
    ) -> Result<Self, ValidationReport> {
        let report = validate_config(&config);
        if !report.is_valid() {
            return Err(report);
        }

        let mut executors = HashMap::with_capacity(config.pipelines.len());
        for (name, graph) in &config.pipelines {
            let exec = PipelineExecutor::try_new(name, graph.clone(), deps.clone())?;
            executors.insert(name.clone(), Arc::new(exec));
        }

        Ok(Self {
            config,
            deps,
            executors,
            observer,
        })
    }

    /// Build a snapshot without running full cross-config validation (individual pipelines are still validated).
    pub fn from_config_unchecked(
        config: Arc<HarukaConfig>,
        deps: PipelineRuntimeDeps,
        observer: Option<Arc<dyn QueryObserver>>,
    ) -> ServerResult<Self> {
        let mut executors = HashMap::with_capacity(config.pipelines.len());
        for (name, graph) in &config.pipelines {
            let exec = PipelineExecutor::new_unchecked(graph.clone(), deps.clone())?;
            executors.insert(name.clone(), Arc::new(exec));
        }
        Ok(Self {
            config,
            deps,
            executors,
            observer,
        })
    }

    /// Wrap this snapshot inside a lock-free `SharedRuntime`.
    pub fn into_shared(self) -> SharedRuntime {
        Arc::new(ArcSwap::from_pointee(self))
    }

    /// Borrow a compiled pipeline executor by name.
    pub fn executor(&self, pipeline_name: &str) -> ServerResult<Arc<PipelineExecutor>> {
        self.executors
            .get(pipeline_name)
            .cloned()
            .ok_or_else(|| ServerError::PipelineNotFound(pipeline_name.to_string()))
    }
}

/// Outcome of executing a single inbound DNS wire packet against `SharedRuntime`.
pub struct ExecutedWireQuery {
    /// Encoded DNS response wire bytes, or `None` if a `reject(drop)` node dropped the packet.
    pub response_wire: Option<Vec<u8>>,
    /// Decoded response message if produced.
    pub response_msg: Option<Message>,
    /// Client's advertised EDNS UDP payload limit (minimum 512).
    pub client_udp_payload: usize,
    /// Minimum answer TTL for HTTP `Cache-Control` headers.
    pub min_ttl: u32,
}

/// Decode an inbound DNS wire packet, execute the named pipeline on the current `RuntimeSnapshot`,
/// notify any registered `QueryObserver`, and return the encoded response (or `None` if dropped).
pub async fn execute_wire_query(
    runtime: &SharedRuntime,
    pipeline_name: &str,
    raw_wire: &[u8],
    client_ip: IpAddr,
    client_port: u16,
    protocol: InboundProtocol,
    listener_id: &str,
) -> ServerResult<ExecutedWireQuery> {
    let packet = match DnsPacket::from_bytes(raw_wire) {
        Ok(pkt) => pkt,
        Err(_) => {
            // Malformed wire packet: return a minimal FORMERR if at least a 2-byte header ID exists.
            if raw_wire.len() >= 2 {
                let id = u16::from_be_bytes([raw_wire[0], raw_wire[1]]);
                let mut msg = Message::response(id, hickory_proto::op::OpCode::Query);
                msg.metadata.response_code = ResponseCode::FormErr;
                let wire = DnsPacket::from_message(msg.clone()).to_bytes()?;
                return Ok(ExecutedWireQuery {
                    response_wire: Some(wire),
                    response_msg: Some(msg),
                    client_udp_payload: 512,
                    min_ttl: 0,
                });
            }
            return Err(ServerError::Proto(
                haruka_proto::ProtoWrapperError::Decode("packet shorter than 2 bytes".into()),
            ));
        }
    };

    let req_msg = packet.into_message();
    let client_udp_payload = req_msg
        .edns
        .as_ref()
        .map(|e| usize::from(e.max_payload().max(512)))
        .unwrap_or(512);

    if req_msg.queries.is_empty() {
        let resp = build_response(&req_msg, ResponseCode::FormErr);
        let wire = DnsPacket::from_message(resp.clone()).to_bytes()?;
        return Ok(ExecutedWireQuery {
            response_wire: Some(wire),
            response_msg: Some(resp),
            client_udp_payload,
            min_ttl: 0,
        });
    }

    let snap = runtime.load_full();
    let exec = snap.executor(pipeline_name)?;

    let mut ctx = QueryContext::from_message(req_msg, client_ip, protocol)?
        .with_client_port(client_port)
        .with_listener_id(listener_id);

    if let Err(err) = exec.execute(&mut ctx).await {
        tracing::warn!(
            trace_id = %ctx.trace_id,
            qname = %ctx.original_qname_normalized,
            error = %err,
            "pipeline execution error; returning SERVFAIL"
        );
        if ctx.response.is_none() && !ctx.dropped {
            ctx.set_response(build_servfail(&ctx.request));
        }
        ctx.finalize_trace();
    }

    if let Some(ref observer) = snap.observer {
        let record = build_log_record(&ctx, listener_id);
        observer.on_query_completed(record);
    }

    if ctx.dropped {
        return Ok(ExecutedWireQuery {
            response_wire: None,
            response_msg: None,
            client_udp_payload,
            min_ttl: 0,
        });
    }

    let resp = ctx
        .response
        .unwrap_or_else(|| build_servfail(&ctx.request));
    let min_ttl_val = haruka_proto::min_ttl(&resp).unwrap_or(0);
    let wire = DnsPacket::from_message(resp.clone()).to_bytes()?;

    Ok(ExecutedWireQuery {
        response_wire: Some(wire),
        response_msg: Some(resp),
        client_udp_payload,
        min_ttl: min_ttl_val,
    })
}

fn build_log_record(ctx: &QueryContext, listener_id: &str) -> QueryLogRecord {
    let (rcode, answers) = match &ctx.response {
        Some(resp) => (
            Some(rcode_mnemonic(resp.metadata.response_code)),
            summarize_answers(resp),
        ),
        None => (None, Vec::new()),
    };

    QueryLogRecord {
        trace_id: ctx.trace_id.clone(),
        timestamp_unix_ms: ctx.started_at_unix_ms,
        client_ip: ctx.client_ip,
        protocol: ctx.protocol,
        listener_id: listener_id.to_string(),
        qname: ctx.original_qname_normalized.clone(),
        qtype: ctx.qtype.to_string(),
        rcode,
        answers,
        total_duration_us: ctx.trace.total_duration_us,
        upstream_group: ctx.tags.get("upstream_group").cloned(),
        upstream_id: ctx.tags.get("upstream_id").cloned(),
        cache_status: ctx.tags.get("cache_status").cloned(),
        dropped: ctx.dropped,
        rejected: ctx.rejected,
        trace: ctx.trace.clone(),
    }
}
