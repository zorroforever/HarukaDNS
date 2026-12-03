use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::context::InboundProtocol;

static SPAN_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generate a monotonically increasing span ID.
pub fn next_span_id() -> String {
    let id = SPAN_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("sp-{id}")
}

/// Execution status of a single pipeline node or sub-branch span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpanStatus {
    Ok,
    Matched,
    Miss,
    Hit,
    HitLazy,
    Skipped,
    Rejected,
    InvalidResponse,
    Timeout,
    Cancelled,
    Error,
}

/// Structured trace span emitted by each DAG node (and nested race sub-branches)
/// for real-time Waterfall visualization in the Web Console.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceSpan {
    pub span_id: String,
    pub node_id: String,
    pub node_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    pub status: SpanStatus,
    /// Offset from query start time in microseconds.
    pub start_offset_us: u64,
    /// Duration of this span in microseconds.
    pub duration_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<TraceSpan>,
}

impl TraceSpan {
    pub fn new(
        node_id: impl Into<String>,
        node_type: impl Into<String>,
        status: SpanStatus,
        start_offset_us: u64,
        duration_us: u64,
    ) -> Self {
        Self {
            span_id: next_span_id(),
            node_id: node_id.into(),
            node_type: node_type.into(),
            label: None,
            branch: None,
            status,
            start_offset_us,
            duration_us,
            detail: None,
            metadata: BTreeMap::new(),
            children: Vec::new(),
        }
    }

    pub fn with_label(mut self, label: Option<String>) -> Self {
        self.label = label;
        self
    }

    pub fn with_branch(mut self, branch: impl Into<String>) -> Self {
        self.branch = Some(branch.into());
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn with_meta(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    pub fn with_children(mut self, children: Vec<TraceSpan>) -> Self {
        self.children = children;
        self
    }
}

/// Complete waterfall trace of a single DNS query moving through a HarukaDNS pipeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueryTrace {
    pub trace_id: String,
    pub started_at_unix_ms: u64,
    pub total_duration_us: u64,
    pub client_ip: IpAddr,
    pub protocol: InboundProtocol,
    pub qname: String,
    pub qtype: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_rcode: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub final_answers: Vec<String>,
    #[serde(default)]
    pub dropped: bool,
    #[serde(default)]
    pub spans: Vec<TraceSpan>,
}

impl QueryTrace {
    pub fn new(
        trace_id: String,
        started_at_unix_ms: u64,
        client_ip: IpAddr,
        protocol: InboundProtocol,
        qname: String,
        qtype: String,
    ) -> Self {
        Self {
            trace_id,
            started_at_unix_ms,
            total_duration_us: 0,
            client_ip,
            protocol,
            qname,
            qtype,
            final_rcode: None,
            final_answers: Vec::new(),
            dropped: false,
            spans: Vec::new(),
        }
    }

    pub fn push_span(&mut self, span: TraceSpan) {
        self.spans.push(span);
    }
}
