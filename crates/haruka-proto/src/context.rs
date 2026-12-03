use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use hickory_proto::op::Message;
use hickory_proto::rr::{DNSClass, Name, RecordType};
use serde::{Deserialize, Serialize};

use crate::edns::{EcsSubnet, extract_ecs};
use crate::error::ProtoWrapperResult;
use crate::packet::{
    DnsPacket, extract_primary_query, normalize_domain_name, rcode_mnemonic, summarize_answers,
};
use crate::trace::{QueryTrace, TraceSpan};

static TRACE_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_trace_id() -> String {
    let seq = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = now_unix_ms();
    format!("tr-{ts:x}-{seq:04x}")
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Inbound protocol over which the DNS query arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundProtocol {
    Udp,
    Tcp,
    Dot,
    Doh,
    Doq,
    InternalTest,
}

impl InboundProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Dot => "dot",
            Self::Doh => "doh",
            Self::Doq => "doq",
            Self::InternalTest => "internal_test",
        }
    }
}

/// Mutable execution context carried through a HarukaDNS pipeline for a single DNS query.
#[derive(Debug, Clone)]
pub struct QueryContext {
    pub trace_id: String,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub protocol: InboundProtocol,
    pub listener_id: Option<String>,
    pub request: Message,
    /// Original QNAME before any `redirect` node rewrites.
    pub original_qname: Name,
    /// Normalized lowercase original QNAME without trailing dot.
    pub original_qname_normalized: String,
    pub qtype: RecordType,
    pub qclass: DNSClass,
    /// Extracted or overridden EDNS Client Subnet context.
    pub ecs: Option<EcsSubnet>,
    /// Current response message produced by the pipeline.
    pub response: Option<Message>,
    /// True if a `reject` node dropped the query silently.
    pub dropped: bool,
    /// True if a `reject` node rejected the query (prevents cache write-back).
    pub rejected: bool,
    pub started_at: Instant,
    pub started_at_unix_ms: u64,
    /// Arbitrary tags recorded during execution (e.g. `cache_status`, `upstream_used`).
    pub tags: BTreeMap<String, String>,
    /// Structured Waterfall trace for observability and `/api/v1/trace/test`.
    pub trace: QueryTrace,
}

impl QueryContext {
    /// Construct a `QueryContext` from a decoded `Message`.
    pub fn from_message(
        request: Message,
        client_ip: IpAddr,
        protocol: InboundProtocol,
    ) -> ProtoWrapperResult<Self> {
        let primary = extract_primary_query(&request)?;
        let ecs = extract_ecs(&request);
        let trace_id = next_trace_id();
        let started_at = Instant::now();
        let started_at_unix_ms = now_unix_ms();

        let trace = QueryTrace::new(
            trace_id.clone(),
            started_at_unix_ms,
            client_ip,
            protocol,
            primary.normalized_name.clone(),
            primary.qtype.to_string(),
        );

        Ok(Self {
            trace_id,
            client_ip,
            client_port: 0,
            protocol,
            listener_id: None,
            request,
            original_qname: primary.name,
            original_qname_normalized: primary.normalized_name,
            qtype: primary.qtype,
            qclass: primary.qclass,
            ecs,
            response: None,
            dropped: false,
            rejected: false,
            started_at,
            started_at_unix_ms,
            tags: BTreeMap::new(),
            trace,
        })
    }

    /// Construct a `QueryContext` directly from raw DNS wire bytes.
    pub fn from_bytes(
        bytes: &[u8],
        client_ip: IpAddr,
        protocol: InboundProtocol,
    ) -> ProtoWrapperResult<Self> {
        let packet = DnsPacket::from_bytes(bytes)?;
        Self::from_message(packet.into_message(), client_ip, protocol)
    }

    /// Set the client port.
    pub fn with_client_port(mut self, port: u16) -> Self {
        self.client_port = port;
        self
    }

    /// Set the originating listener ID.
    pub fn with_listener_id(mut self, listener_id: impl Into<String>) -> Self {
        self.listener_id = Some(listener_id.into());
        self
    }

    /// Create a branched context for concurrent sub-branch execution (such as `fallback_race`),
    /// sharing `started_at` so child span offsets align accurately on the parent Waterfall.
    pub fn fork_for_subbranch(&self) -> Self {
        let mut cloned = self.clone();
        cloned.response = None;
        cloned.dropped = false;
        cloned.rejected = false;
        cloned.trace.spans.clear();
        cloned
    }

    /// Current active QNAME (may differ from `original_qname` after a `redirect` rewrite).
    pub fn current_qname(&self) -> &Name {
        self.request
            .queries
            .first()
            .map(|q| q.name())
            .unwrap_or(&self.original_qname)
    }

    /// Normalized lowercase current active QNAME without trailing dot.
    pub fn current_qname_normalized(&self) -> String {
        normalize_domain_name(self.current_qname())
    }

    /// Rewrite the active request QNAME (preserving `original_qname` untouched).
    pub fn rewrite_qname(&mut self, new_name: Name) {
        if let Some(q) = self.request.queries.first_mut() {
            q.set_name(new_name);
        }
    }

    /// Elapsed duration since query creation in microseconds.
    pub fn elapsed_us(&self) -> u64 {
        self.started_at.elapsed().as_micros() as u64
    }

    /// Elapsed duration since query creation in milliseconds.
    pub fn elapsed_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    /// Attach a response message to the context.
    pub fn set_response(&mut self, response: Message) {
        self.response = Some(response);
    }

    /// Record a tag value on the context.
    pub fn set_tag(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.tags.insert(key.into(), value.into());
    }

    /// Append a completed `TraceSpan` to the query trace.
    pub fn record_span(&mut self, span: TraceSpan) {
        self.trace.push_span(span);
    }

    /// Finalize trace totals and final response summary fields.
    pub fn finalize_trace(&mut self) {
        self.trace.total_duration_us = self.elapsed_us();
        self.trace.dropped = self.dropped;
        if let Some(resp) = &self.response {
            self.trace.final_rcode = Some(rcode_mnemonic(resp.metadata.response_code));
            self.trace.final_answers = summarize_answers(resp);
        } else {
            self.trace.final_rcode = None;
            self.trace.final_answers.clear();
        }
    }
}
