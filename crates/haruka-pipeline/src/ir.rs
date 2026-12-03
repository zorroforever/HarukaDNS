use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use haruka_proto::InboundProtocol;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// IPv6 handling policy for `response_modifier` and `PresetProfile`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv6Policy {
    #[default]
    Normal,
    PreferIpv4,
    StripAaaa,
}

/// Matching mode when a `rule_router` combines multiple criteria (domains, qtypes, client IPs).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMatchMode {
    #[default]
    Any,
    All,
}

/// Termination action executed by a `reject` node.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectAction {
    #[default]
    NullIp,
    Nxdomain,
    Refused,
    Drop,
}

/// Cloudflare IP optimization settings inside a `response_modifier` node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudflareModifierConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional custom CIDR strings; when empty, `haruka_proto::default_cloudflare_cidrs()` is used.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preferred_v4: Vec<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preferred_v6: Vec<Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ips: Option<usize>,
}

/// Lossless UI metadata for two-way serialization with `@xyflow/react`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NodeUiMeta {
    pub x: f64,
    pub y: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collapsed: Option<bool>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, Value>,
}

impl NodeUiMeta {
    pub fn at(x: f64, y: f64, label: impl Into<String>) -> Self {
        Self {
            x,
            y,
            label: Some(label.into()),
            collapsed: None,
            extra: BTreeMap::new(),
        }
    }
}

/// Canonical 10 standard HarukaDNS pipeline node types.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NodeConfig {
    /// Unique pipeline entry point. Output handle: `next`.
    Entry {},

    /// Static Hosts lookup. Output handles: `hit`, `miss`.
    Hosts {
        rule_set_id: String,
        #[serde(default = "default_hosts_ttl")]
        ttl: u32,
    },

    /// Rewrite QNAME downstream and attach CNAME on response. Output handles: `rewritten`, `miss`.
    Redirect {
        rule_set_id: String,
        #[serde(default = "default_redirect_ttl")]
        cname_ttl: u32,
    },

    /// Scoped cache lookup (Fresh / Lazy) & write-back on response. Output handles: `hit`, `miss`.
    Cache {
        cache_id: String,
        #[serde(default = "default_true")]
        write_back: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        skip_rule_sets: Vec<String>,
    },

    /// Match QNAME rule sets, QType list, Client IP rule sets, or Inbound Protocols.
    /// Output handles: `match`, `miss`.
    RuleRouter {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        domain_rule_sets: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        qtypes: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        client_ip_rule_sets: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        protocols: Vec<InboundProtocol>,
        #[serde(default)]
        match_mode: RuleMatchMode,
    },

    /// Terminate with `null_ip`, `nxdomain`, `refused`, or `drop`; optionally restrict to Type 64/65.
    /// Output handle: `done` (optional).
    Reject {
        #[serde(default)]
        action: RejectAction,
        #[serde(default)]
        block_type65_only: bool,
        #[serde(default = "default_reject_ttl")]
        ttl: u32,
    },

    /// Query an upstream group and optionally verify response IPs.
    /// Output handles: `ok`, `invalid_resp`, `error`.
    UpstreamPool {
        group_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verify_resp_ip_in: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verify_resp_ip_not_in: Option<String>,
        #[serde(default)]
        require_non_empty: bool,
    },

    /// Race `primary` and `secondary` sub-branches with `threshold_ms` and `always_standby`;
    /// winner flows to `done`. Output handles: `primary`, `secondary`, `done`.
    FallbackRace {
        #[serde(default = "default_threshold_ms")]
        threshold_ms: u64,
        #[serde(default)]
        always_standby: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secondary_timeout_ms: Option<u64>,
    },

    /// Apply IPv6 policy (`normal` / `prefer_ipv4` / `strip_aaaa`), TTL clamp / DDNS override,
    /// and Cloudflare IP optimization. Output handle: `next`.
    ResponseModifier {
        #[serde(default)]
        ipv6_policy: Ipv6Policy,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefer_ipv4_probe_group_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl_min: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl_max: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl_fixed: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ddns_rule_set_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ddns_ttl: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cloudflare_opt: Option<CloudflareModifierConfig>,
    },

    /// Terminal node returning final response and trace. No output handles.
    Accept {},
}

impl NodeConfig {
    /// Wire-format snake_case node type name.
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Entry {} => "entry",
            Self::Hosts { .. } => "hosts",
            Self::Redirect { .. } => "redirect",
            Self::Cache { .. } => "cache",
            Self::RuleRouter { .. } => "rule_router",
            Self::Reject { .. } => "reject",
            Self::UpstreamPool { .. } => "upstream_pool",
            Self::FallbackRace { .. } => "fallback_race",
            Self::ResponseModifier { .. } => "response_modifier",
            Self::Accept {} => "accept",
        }
    }

    /// All legal outgoing handle names for this node type.
    pub fn allowed_handles(&self) -> &'static [&'static str] {
        match self {
            Self::Entry {} => &["next"],
            Self::Hosts { .. } => &["hit", "miss"],
            Self::Redirect { .. } => &["rewritten", "miss"],
            Self::Cache { .. } => &["hit", "miss"],
            Self::RuleRouter { .. } => &["match", "miss"],
            Self::Reject { .. } => &["done"],
            Self::UpstreamPool { .. } => &["ok", "invalid_resp", "error"],
            Self::FallbackRace { .. } => &["primary", "secondary", "done"],
            Self::ResponseModifier { .. } => &["next"],
            Self::Accept {} => &[],
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Accept {} | Self::Reject { .. })
    }
}

/// A single node inside a `PipelineGraph`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PipelineNode {
    pub id: String,
    #[serde(flatten)]
    pub config: NodeConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui: Option<NodeUiMeta>,
}

impl PipelineNode {
    pub fn new(id: impl Into<String>, config: NodeConfig) -> Self {
        Self {
            id: id.into(),
            config,
            ui: None,
        }
    }

    pub fn with_ui(mut self, ui: NodeUiMeta) -> Self {
        self.ui = Some(ui);
        self
    }

    pub fn label(&self) -> Option<String> {
        self.ui.as_ref().and_then(|u| u.label.clone())
    }
}

/// Directed edge connecting a source node output handle to a target node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineEdge {
    pub id: String,
    pub source: String,
    pub source_handle: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_handle: Option<String>,
}

impl PipelineEdge {
    pub fn new(
        source: impl Into<String>,
        source_handle: impl Into<String>,
        target: impl Into<String>,
    ) -> Self {
        let source = source.into();
        let source_handle = source_handle.into();
        let target = target.into();
        let id = format!("e_{source}_{source_handle}__{target}");
        Self {
            id,
            source,
            source_handle,
            target,
            target_handle: Some("in".to_string()),
        }
    }
}

/// Directed Acyclic Graph representing a single named DNS processing pipeline.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PipelineGraph {
    #[serde(default)]
    pub nodes: Vec<PipelineNode>,
    #[serde(default)]
    pub edges: Vec<PipelineEdge>,
}

fn default_true() -> bool {
    true
}

fn default_hosts_ttl() -> u32 {
    300
}

fn default_redirect_ttl() -> u32 {
    300
}

fn default_reject_ttl() -> u32 {
    60
}

fn default_threshold_ms() -> u64 {
    250
}
