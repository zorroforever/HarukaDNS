use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Mutex;

use haruka_proto::{InboundProtocol, SpanStatus, TraceSpan};
use haruka_server::{QueryLogRecord, QueryObserver};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::broadcast;

use crate::auth::now_unix_ms;

pub const DEFAULT_LOG_CAPACITY: usize = 2000;

/// Broadcast events pushed over `GET /api/v1/ws/live`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", content = "data")]
pub enum LiveEvent {
    #[serde(rename = "metrics.tick")]
    MetricsTick(MetricsOverview),
    #[serde(rename = "log.entry")]
    LogEntry(Box<QueryLogSummary>),
    #[serde(rename = "pipeline.edge_stats")]
    PipelineEdgeStats(PipelinePulseStats),
    #[serde(rename = "task.progress")]
    TaskProgress(GeoDataTaskView),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HourlyBucket {
    pub hour_unix_ms: u64,
    pub total: u64,
    pub blocked: u64,
    pub cache_hits: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopItem {
    pub name: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeCounter {
    pub source: String,
    pub source_handle: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelinePulseStats {
    pub node_hits: BTreeMap<String, u64>,
    pub node_errors: BTreeMap<String, u64>,
    pub edges: Vec<EdgeCounter>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsOverview {
    pub uptime_secs: u64,
    pub total_queries: u64,
    pub blocked_queries: u64,
    pub cache_fresh_hits: u64,
    pub cache_lazy_hits: u64,
    pub cache_misses: u64,
    pub cache_hit_rate: f64,
    pub qps_5s: f64,
    pub avg_duration_us: f64,
    pub protocols: BTreeMap<String, u64>,
    pub rcodes: BTreeMap<String, u64>,
    pub hourly_24h: Vec<HourlyBucket>,
    pub top_domains: Vec<TopItem>,
    pub top_clients: Vec<TopItem>,
    pub top_blocked: Vec<TopItem>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueryLogSummary {
    pub trace_id: String,
    pub timestamp_unix_ms: u64,
    pub client_ip: std::net::IpAddr,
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
}

impl From<&QueryLogRecord> for QueryLogSummary {
    fn from(r: &QueryLogRecord) -> Self {
        Self {
            trace_id: r.trace_id.clone(),
            timestamp_unix_ms: r.timestamp_unix_ms,
            client_ip: r.client_ip,
            protocol: r.protocol,
            listener_id: r.listener_id.clone(),
            qname: r.qname.clone(),
            qtype: r.qtype.clone(),
            rcode: r.rcode.clone(),
            answers: r.answers.clone(),
            total_duration_us: r.total_duration_us,
            upstream_group: r.upstream_group.clone(),
            upstream_id: r.upstream_id.clone(),
            cache_status: r.cache_status.clone(),
            dropped: r.dropped,
            rejected: r.rejected,
        }
    }
}

/// Snapshot of an async GeoData update task (shared between `geodata.rs` and WS events).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoDataTaskView {
    pub task_id: String,
    pub status: String,
    pub url: String,
    pub target_path: String,
    pub downloaded_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub started_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_unix_ms: Option<u64>,
}

#[derive(Debug, Default)]
pub struct LogFilterQuery {
    pub keyword: Option<String>,
    pub protocol: Option<String>,
    pub status: Option<String>,
    pub limit: usize,
    pub offset: usize,
}

#[derive(Debug, Serialize)]
pub struct LogsPage {
    pub total: usize,
    pub limit: usize,
    pub offset: usize,
    pub items: Vec<QueryLogSummary>,
}

struct ObserverInner {
    capacity: usize,
    logs: VecDeque<QueryLogRecord>,
    total_queries: u64,
    blocked_queries: u64,
    cache_fresh_hits: u64,
    cache_lazy_hits: u64,
    cache_misses: u64,
    total_duration_us_sum: u128,
    recent_5s_timestamps: VecDeque<u64>,
    hourly_buckets: VecDeque<HourlyBucket>,
    protocols: BTreeMap<String, u64>,
    rcodes: BTreeMap<String, u64>,
    domain_counts: HashMap<String, u64>,
    client_counts: HashMap<String, u64>,
    blocked_counts: HashMap<String, u64>,
    node_hits: BTreeMap<String, u64>,
    node_errors: BTreeMap<String, u64>,
    edge_hits: BTreeMap<(String, String), u64>,
}

impl ObserverInner {
    fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            logs: VecDeque::with_capacity(cap.min(256)),
            total_queries: 0,
            blocked_queries: 0,
            cache_fresh_hits: 0,
            cache_lazy_hits: 0,
            cache_misses: 0,
            total_duration_us_sum: 0,
            recent_5s_timestamps: VecDeque::new(),
            hourly_buckets: VecDeque::with_capacity(24),
            protocols: BTreeMap::new(),
            rcodes: BTreeMap::new(),
            domain_counts: HashMap::new(),
            client_counts: HashMap::new(),
            blocked_counts: HashMap::new(),
            node_hits: BTreeMap::new(),
            node_errors: BTreeMap::new(),
            edge_hits: BTreeMap::new(),
        }
    }

    fn prune_5s(&mut self, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(5_000);
        while let Some(&front) = self.recent_5s_timestamps.front() {
            if front < cutoff {
                self.recent_5s_timestamps.pop_front();
            } else {
                break;
            }
        }
    }

    fn record_spans(&mut self, spans: &[TraceSpan]) {
        for span in spans {
            *self.node_hits.entry(span.node_id.clone()).or_insert(0) += 1;
            if matches!(span.status, SpanStatus::Error | SpanStatus::Timeout) {
                *self.node_errors.entry(span.node_id.clone()).or_insert(0) += 1;
            }
            if let Some(ref branch) = span.branch {
                *self
                    .edge_hits
                    .entry((span.node_id.clone(), branch.clone()))
                    .or_insert(0) += 1;
            }
            if !span.children.is_empty() {
                self.record_spans(&span.children);
            }
        }
    }
}

/// Non-blocking `QueryObserver` collecting metrics, ring-buffered traces, top lists,
/// pipeline pulse stats, and live WebSocket events.
pub struct MetricsObserver {
    started_at_unix_ms: u64,
    inner: Mutex<ObserverInner>,
    live_tx: broadcast::Sender<LiveEvent>,
}

impl Default for MetricsObserver {
    fn default() -> Self {
        Self::new(DEFAULT_LOG_CAPACITY)
    }
}

impl MetricsObserver {
    pub fn new(capacity: usize) -> Self {
        let (live_tx, _) = broadcast::channel(1024);
        Self {
            started_at_unix_ms: now_unix_ms(),
            inner: Mutex::new(ObserverInner::new(capacity)),
            live_tx,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LiveEvent> {
        self.live_tx.subscribe()
    }

    pub fn emit_task_progress(&self, task: GeoDataTaskView) {
        let _ = self.live_tx.send(LiveEvent::TaskProgress(task));
    }

    pub fn overview(&self) -> MetricsOverview {
        let now_ms = now_unix_ms();
        let mut g = self.inner.lock().expect("observer mutex poisoned");
        g.prune_5s(now_ms);
        let qps_5s = g.recent_5s_timestamps.len() as f64 / 5.0;
        let cache_total = g.cache_fresh_hits + g.cache_lazy_hits + g.cache_misses;
        let cache_hit_rate = if cache_total == 0 {
            0.0
        } else {
            (g.cache_fresh_hits + g.cache_lazy_hits) as f64 / cache_total as f64
        };
        let avg_duration_us = if g.total_queries == 0 {
            0.0
        } else {
            g.total_duration_us_sum as f64 / g.total_queries as f64
        };

        MetricsOverview {
            uptime_secs: now_ms.saturating_sub(self.started_at_unix_ms) / 1000,
            total_queries: g.total_queries,
            blocked_queries: g.blocked_queries,
            cache_fresh_hits: g.cache_fresh_hits,
            cache_lazy_hits: g.cache_lazy_hits,
            cache_misses: g.cache_misses,
            cache_hit_rate,
            qps_5s,
            avg_duration_us,
            protocols: g.protocols.clone(),
            rcodes: g.rcodes.clone(),
            hourly_24h: g.hourly_buckets.iter().cloned().collect(),
            top_domains: top_n(&g.domain_counts, 10),
            top_clients: top_n(&g.client_counts, 10),
            top_blocked: top_n(&g.blocked_counts, 10),
        }
    }

    pub fn pipeline_stats(&self) -> PipelinePulseStats {
        let g = self.inner.lock().expect("observer mutex poisoned");
        let edges = g
            .edge_hits
            .iter()
            .map(|((source, source_handle), &count)| EdgeCounter {
                source: source.clone(),
                source_handle: source_handle.clone(),
                count,
            })
            .collect();
        PipelinePulseStats {
            node_hits: g.node_hits.clone(),
            node_errors: g.node_errors.clone(),
            edges,
        }
    }

    pub fn query_logs(&self, filter: &LogFilterQuery) -> LogsPage {
        let g = self.inner.lock().expect("observer mutex poisoned");
        let kw = filter
            .keyword
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let proto = filter
            .protocol
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let status = filter
            .status
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "all");

        let filtered: Vec<QueryLogSummary> = g
            .logs
            .iter()
            .rev()
            .filter(|r| {
                if let Some(ref k) = kw {
                    let qname_match = r.qname.to_ascii_lowercase().contains(k);
                    let ip_match = r.client_ip.to_string().contains(k);
                    if !qname_match && !ip_match {
                        return false;
                    }
                }
                if let Some(ref p) = proto
                    && !r.protocol.as_str().eq_ignore_ascii_case(p)
                {
                    return false;
                }
                if let Some(ref st) = status {
                    let ok = match st.as_str() {
                        "blocked" => r.rejected || r.dropped,
                        "cached" => matches!(
                            r.cache_status.as_deref(),
                            Some("hit") | Some("fresh_hit") | Some("lazy_hit")
                        ),
                        "ok" => !r.rejected && !r.dropped,
                        _ => true,
                    };
                    if !ok {
                        return false;
                    }
                }
                true
            })
            .map(QueryLogSummary::from)
            .collect();

        let total = filtered.len();
        let limit = filter.limit.clamp(1, 500);
        let offset = filter.offset;
        let items = if offset >= total {
            Vec::new()
        } else {
            filtered.into_iter().skip(offset).take(limit).collect()
        };

        LogsPage {
            total,
            limit,
            offset,
            items,
        }
    }

    pub fn get_trace(&self, trace_id: &str) -> Option<QueryLogRecord> {
        let g = self.inner.lock().expect("observer mutex poisoned");
        g.logs.iter().rev().find(|r| r.trace_id == trace_id).cloned()
    }
}

impl QueryObserver for MetricsObserver {
    fn on_query_completed(&self, record: QueryLogRecord) {
        let summary = QueryLogSummary::from(&record);
        let now_ms = record.timestamp_unix_ms.max(now_unix_ms());

        {
            let mut g = self.inner.lock().expect("observer mutex poisoned");
            g.total_queries += 1;
            let is_blocked = record.rejected || record.dropped;
            if is_blocked {
                g.blocked_queries += 1;
                increment_capped(&mut g.blocked_counts, &record.qname, 2000);
            }
            let is_cache_hit = match record.cache_status.as_deref() {
                Some("hit") | Some("fresh_hit") => {
                    g.cache_fresh_hits += 1;
                    true
                }
                Some("lazy_hit") => {
                    g.cache_lazy_hits += 1;
                    true
                }
                Some("miss") => {
                    g.cache_misses += 1;
                    false
                }
                _ => false,
            };

            g.total_duration_us_sum += u128::from(record.total_duration_us);
            g.recent_5s_timestamps.push_back(now_ms);
            g.prune_5s(now_ms);

            let hour_unix_ms = (now_ms / 3_600_000) * 3_600_000;
            if let Some(last) = g.hourly_buckets.back_mut()
                && last.hour_unix_ms == hour_unix_ms
            {
                last.total += 1;
                if is_blocked {
                    last.blocked += 1;
                }
                if is_cache_hit {
                    last.cache_hits += 1;
                }
            } else {
                g.hourly_buckets.push_back(HourlyBucket {
                    hour_unix_ms,
                    total: 1,
                    blocked: u64::from(is_blocked),
                    cache_hits: u64::from(is_cache_hit),
                });
                while g.hourly_buckets.len() > 24 {
                    g.hourly_buckets.pop_front();
                }
            }

            *g.protocols
                .entry(record.protocol.as_str().to_string())
                .or_insert(0) += 1;
            if let Some(ref rc) = record.rcode {
                *g.rcodes.entry(rc.clone()).or_insert(0) += 1;
            } else if record.dropped {
                *g.rcodes.entry("DROP".to_string()).or_insert(0) += 1;
            }

            increment_capped(&mut g.domain_counts, &record.qname, 4000);
            increment_capped(&mut g.client_counts, &record.client_ip.to_string(), 2000);
            g.record_spans(&record.trace.spans);

            if g.logs.len() >= g.capacity {
                g.logs.pop_front();
            }
            g.logs.push_back(record);
        }

        if self.live_tx.receiver_count() > 0 {
            let _ = self.live_tx.send(LiveEvent::LogEntry(Box::new(summary)));
        }
    }
}

fn increment_capped(map: &mut HashMap<String, u64>, key: &str, cap: usize) {
    if let Some(v) = map.get_mut(key) {
        *v += 1;
    } else if map.len() < cap {
        map.insert(key.to_string(), 1);
    }
}

fn top_n(map: &HashMap<String, u64>, n: usize) -> Vec<TopItem> {
    let mut items: Vec<TopItem> = map
        .iter()
        .map(|(k, &v)| TopItem {
            name: k.clone(),
            count: v,
        })
        .collect();
    items.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    items.truncate(n);
    items
}

pub(crate) fn ws_envelope(topic: &str, ev: &LiveEvent) -> Option<String> {
    let mut val = serde_json::to_value(ev).ok()?;
    if let Value::Object(ref mut obj) = val {
        obj.insert("topic".to_string(), Value::String(topic.to_string()));
        obj.insert("timestamp_unix_ms".to_string(), Value::from(now_unix_ms()));
    }
    serde_json::to_string(&val).ok()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use haruka_proto::QueryTrace;

    use super::*;

    fn make_record(trace_id: &str, cache_status: Option<&str>) -> QueryLogRecord {
        let client_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let qname = "example.com.".to_string();
        let qtype = "A".to_string();
        QueryLogRecord {
            trace_id: trace_id.to_string(),
            timestamp_unix_ms: now_unix_ms(),
            client_ip,
            protocol: InboundProtocol::Udp,
            listener_id: "udp-main".to_string(),
            qname: qname.clone(),
            qtype: qtype.clone(),
            rcode: Some("NOERROR".to_string()),
            answers: vec!["93.184.216.34".to_string()],
            total_duration_us: 120,
            upstream_group: None,
            upstream_id: None,
            cache_status: cache_status.map(str::to_string),
            dropped: false,
            rejected: false,
            trace: QueryTrace::new(
                trace_id.to_string(),
                now_unix_ms(),
                client_ip,
                InboundProtocol::Udp,
                qname,
                qtype,
            ),
        }
    }

    #[test]
    fn cache_hit_tag_counts_toward_fresh_hits_rate_hourly_and_cached_filter() {
        let obs = MetricsObserver::new(64);
        obs.on_query_completed(make_record("t-hit", Some("hit")));
        obs.on_query_completed(make_record("t-fresh", Some("fresh_hit")));
        obs.on_query_completed(make_record("t-lazy", Some("lazy_hit")));
        obs.on_query_completed(make_record("t-miss", Some("miss")));

        let ov = obs.overview();
        assert_eq!(ov.total_queries, 4);
        assert_eq!(ov.cache_fresh_hits, 2);
        assert_eq!(ov.cache_lazy_hits, 1);
        assert_eq!(ov.cache_misses, 1);
        assert!((ov.cache_hit_rate - 0.75).abs() < 1e-9);
        assert_eq!(ov.hourly_24h.len(), 1);
        assert_eq!(ov.hourly_24h[0].cache_hits, 3);

        let cached_page = obs.query_logs(&LogFilterQuery {
            status: Some("cached".to_string()),
            limit: 50,
            ..Default::default()
        });
        assert_eq!(cached_page.total, 3);
        let trace_ids: Vec<&str> = cached_page
            .items
            .iter()
            .map(|item| item.trace_id.as_str())
            .collect();
        assert!(trace_ids.contains(&"t-hit"));
        assert!(trace_ids.contains(&"t-fresh"));
        assert!(trace_ids.contains(&"t-lazy"));
        assert!(!trace_ids.contains(&"t-miss"));
    }
}
