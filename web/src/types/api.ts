// Canonical TypeScript contracts matching haruka-api & haruka-pipeline Rust serde schemas.

export type ConfigMode = "preset" | "custom";
export type ListenerProtocol = "udp" | "tcp" | "dot" | "doh" | "doq";
export type ProxyKind = "socks5" | "http";
export type RuleSetKind = "domain" | "ip" | "adblock" | "hosts" | "redirect";
export type UpstreamStrategy = "concurrent" | "fastest" | "sequential";
export type EcsMode = "pass_through" | "strip" | "client_ip" | "static";
export type CacheScopeKey = "client_subnet" | "protocol" | "pipeline_node" | "ecs";
export type PresetScenario = "cn_split" | "pure_ipv4_transparent" | "anti_leak" | "adblock_only";
export type Ipv6Policy = "normal" | "prefer_ipv4" | "strip_aaaa";
export type RuleMatchMode = "any" | "all";
export type RejectAction = "null_ip" | "nxdomain" | "refused" | "drop";
export type InboundProtocol = "udp" | "tcp" | "dot" | "doh" | "doq" | "internal_test";
export type QuickRuleAction = "allow" | "block" | "gray" | "remove";

export interface TlsConfig {
  cert_path: string;
  key_path: string;
}

export interface ListenerConfig {
  id: string;
  protocol: ListenerProtocol;
  listen: string;
  enabled: boolean;
  pipeline: string;
  tls?: TlsConfig;
  doh_path?: string;
}

export interface ProxyConfig {
  kind: ProxyKind;
  addr: string;
  username?: string;
  password?: string;
}

export type RuleSource =
  | { type: "geodata"; file: string; tag: string }
  | { type: "file"; path: string }
  | { type: "inline"; entries: string[] }
  | { type: "subscription"; url: string; refresh_secs: number; cache_path?: string };

export interface RuleSetConfig {
  kind: RuleSetKind;
  source: RuleSource;
}

export interface EcsPolicyConfig {
  mode: EcsMode;
  static_subnet?: string;
  v4_prefix: number;
  v6_prefix: number;
}

export interface UpstreamEndpointConfig {
  id: string;
  url: string;
  bootstrap?: string[];
  timeout_ms?: number;
  insecure_skip_verify?: boolean;
}

export interface UpstreamGroupConfig {
  upstreams: UpstreamEndpointConfig[];
  bootstrap?: string[];
  strategy: UpstreamStrategy;
  proxy_ref?: string;
  ecs?: EcsPolicyConfig;
  timeout_ms: number;
}

export interface CachePersistenceConfig {
  path: string;
  save_interval_secs: number;
  zstd_level: number;
}

export interface CacheConfig {
  size: number;
  lazy_ttl_secs: number;
  lazy_return_ttl_secs: number;
  prefetch: boolean;
  scope_by?: CacheScopeKey[];
  persistence?: CachePersistenceConfig;
}

export interface CloudflarePresetConfig {
  enabled: boolean;
  cidrs?: string[];
  preferred_v4?: string[];
  preferred_v6?: string[];
  max_ips?: number;
}

export interface PresetProfile {
  scenario: PresetScenario;
  dns_leak_guard: boolean;
  apple_optimization: boolean;
  stream_media_split: boolean;
  ipv6_policy: Ipv6Policy;
  block_type65: boolean;
  adblock: boolean;
  enable_hosts: boolean;
  enable_redirect: boolean;
  enable_cache: boolean;
  cloudflare_opt?: CloudflarePresetConfig;
  ecs?: EcsPolicyConfig;
  ttl_min?: number;
  ttl_max?: number;
  fallback_threshold_ms: number;
  fallback_always_standby: boolean;
  cn_upstream_group: string;
  overseas_upstream_group: string;
  cache_id: string;
  hosts_rule_set: string;
  redirect_rule_set: string;
  adblock_rule_set: string;
  cn_domain_rule_set: string;
  gfw_domain_rule_set: string;
  cn_ip_rule_set: string;
  apple_rule_set: string;
  stream_media_rule_set: string;
}

export interface CloudflareModifierConfig {
  enabled: boolean;
  cidrs?: string[];
  preferred_v4?: string[];
  preferred_v6?: string[];
  max_ips?: number;
}

export interface NodeUiMeta {
  x: number;
  y: number;
  label?: string;
  collapsed?: boolean;
  [extra: string]: unknown;
}

export type NodeConfig =
  | { type: "entry" }
  | { type: "hosts"; rule_set_id: string; ttl: number }
  | { type: "redirect"; rule_set_id: string; cname_ttl: number }
  | { type: "cache"; cache_id: string; write_back: boolean; skip_rule_sets?: string[] }
  | {
      type: "rule_router";
      domain_rule_sets?: string[];
      qtypes?: string[];
      client_ip_rule_sets?: string[];
      protocols?: InboundProtocol[];
      match_mode: RuleMatchMode;
    }
  | { type: "reject"; action: RejectAction; block_type65_only: boolean; ttl: number }
  | {
      type: "upstream_pool";
      group_id: string;
      verify_resp_ip_in?: string;
      verify_resp_ip_not_in?: string;
      require_non_empty: boolean;
    }
  | {
      type: "fallback_race";
      threshold_ms: number;
      always_standby: boolean;
      secondary_timeout_ms?: number;
    }
  | {
      type: "response_modifier";
      ipv6_policy: Ipv6Policy;
      prefer_ipv4_probe_group_id?: string;
      ttl_min?: number;
      ttl_max?: number;
      ttl_fixed?: number;
      ddns_rule_set_id?: string;
      ddns_ttl?: number;
      cloudflare_opt?: CloudflareModifierConfig;
    }
  | { type: "accept" };

export type PipelineNode = NodeConfig & {
  id: string;
  ui?: NodeUiMeta;
};

export interface PipelineEdge {
  id: string;
  source: string;
  source_handle: string;
  target: string;
  target_handle?: string;
}

export interface PipelineGraph {
  nodes: PipelineNode[];
  edges: PipelineEdge[];
}

export interface AuthConfigView {
  admin_username: string;
  jwt_ttl_secs: number;
}

export interface HarukaConfig {
  version: number;
  mode: ConfigMode;
  listeners: ListenerConfig[];
  proxies?: Record<string, ProxyConfig>;
  rule_sets: Record<string, RuleSetConfig>;
  upstream_groups: Record<string, UpstreamGroupConfig>;
  caches: Record<string, CacheConfig>;
  preset_profile: PresetProfile;
  pipelines: Record<string, PipelineGraph>;
  auth: AuthConfigView;
}

export interface ValidationIssue {
  code: string;
  pipeline?: string;
  node_ids?: string[];
  cycle_nodes?: string[];
  message: string;
}

export interface ValidationReport {
  valid: boolean;
  errors?: ValidationIssue[];
  warnings?: ValidationIssue[];
}

export interface AuthStatusResponse {
  initialized: boolean;
  username: string;
}

export interface AuthSessionResponse {
  initialized?: boolean;
  username: string;
  token: string;
  expires_at_unix: number;
}

export interface ApiTokenView {
  id: string;
  name: string;
  scopes: string[];
  expires_at_unix?: number;
}

export interface CreateTokenResponse extends ApiTokenView {
  token: string;
}

export interface HourlyBucket {
  hour_unix_ms: number;
  total: number;
  blocked: number;
  cache_hits: number;
}

export interface TopItem {
  name: string;
  count: number;
}

export interface CacheStats {
  cache_id: string;
  entry_count: number;
  max_capacity: number;
  fresh_hits: number;
  lazy_hits: number;
  misses: number;
  prefetch_triggers: number;
  evictions: number;
  hit_rate: number;
}

export interface MetricsOverview {
  uptime_secs: number;
  total_queries: number;
  blocked_queries: number;
  cache_fresh_hits: number;
  cache_lazy_hits: number;
  cache_misses: number;
  cache_hit_rate: number;
  qps_5s: number;
  avg_duration_us: number;
  protocols: Record<string, number>;
  rcodes: Record<string, number>;
  hourly_24h: HourlyBucket[];
  top_domains: TopItem[];
  top_clients: TopItem[];
  top_blocked: TopItem[];
}

export interface StatsOverviewResponse extends MetricsOverview {
  caches: CacheStats[];
}

export type UpstreamHealthStatus = "unknown" | "healthy" | "degraded" | "unhealthy";

export interface UpstreamHealthSnapshot {
  group_id: string;
  endpoint_idx: number;
  endpoint_id: string;
  protocol: string;
  url: string;
  proxy_ref?: string;
  status: UpstreamHealthStatus;
  last_rtt_ms?: number;
  ewma_rtt_ms?: number;
  total_requests: number;
  success_requests: number;
  failure_requests: number;
  success_rate: number;
  approx_qps: number;
  last_error?: string;
  last_checked_unix_ms?: number;
}

export interface EdgeCounter {
  source: string;
  source_handle: string;
  count: number;
}

export interface PipelinePulseStats {
  node_hits: Record<string, number>;
  node_errors: Record<string, number>;
  edges: EdgeCounter[];
}

export type SpanStatus =
  | "ok"
  | "matched"
  | "miss"
  | "hit"
  | "hit_lazy"
  | "skipped"
  | "rejected"
  | "invalid_response"
  | "timeout"
  | "cancelled"
  | "error";

export interface TraceSpan {
  span_id: string;
  node_id: string;
  node_type: string;
  label?: string;
  branch?: string;
  status: SpanStatus;
  start_offset_us: number;
  duration_us: number;
  detail?: string;
  metadata?: Record<string, unknown>;
  children?: TraceSpan[];
}

export interface QueryTrace {
  trace_id: string;
  started_at_unix_ms: number;
  total_duration_us: number;
  client_ip: string;
  protocol: InboundProtocol;
  qname: string;
  qtype: string;
  final_rcode?: string;
  final_answers?: string[];
  dropped?: boolean;
  spans: TraceSpan[];
}

export interface QueryLogSummary {
  trace_id: string;
  timestamp_unix_ms: number;
  client_ip: string;
  protocol: InboundProtocol;
  listener_id: string;
  qname: string;
  qtype: string;
  rcode?: string;
  answers?: string[];
  total_duration_us: number;
  upstream_group?: string;
  upstream_id?: string;
  cache_status?: string;
  dropped: boolean;
  rejected: boolean;
}

export interface LogsPage {
  total: number;
  limit: number;
  offset: number;
  items: QueryLogSummary[];
}

export interface QueryLogRecord extends QueryLogSummary {
  trace: QueryTrace;
}

export interface TraceTestRequest {
  qname: string;
  qtype?: string;
  client_ip?: string;
  protocol?: InboundProtocol;
  pipeline?: string;
  ecs?: string;
  dnssec_ok?: boolean;
}

export interface TraceTestResponse {
  trace_id: string;
  qname: string;
  qtype: string;
  rcode?: string;
  answers: string[];
  min_ttl?: number;
  dropped: boolean;
  rejected: boolean;
  tags: Record<string, string>;
  total_duration_us: number;
  trace: QueryTrace;
}

export interface RuleSetOverview {
  id: string;
  kind: RuleSetKind;
  entry_count: number;
  loaded_at_unix_ms: number;
  source_desc: string;
  last_error?: string;
  source?: RuleSource;
  editable: boolean;
}

export interface RuleContentResponse {
  id: string;
  kind: RuleSetKind;
  editable: boolean;
  content: string;
}

export type GeoDataTaskStatus = "pending" | "running" | "completed" | "failed";

export interface GeoDataTaskView {
  task_id: string;
  status: GeoDataTaskStatus;
  url: string;
  target_path: string;
  downloaded_bytes: number;
  total_bytes?: number;
  sha256?: string;
  error?: string;
  started_at_unix_ms: number;
  finished_at_unix_ms?: number;
}

export type CacheEntryStatus = "fresh" | "lazy" | "prefetch" | "expired";

export interface ScopedCacheKey {
  qname: string;
  qtype: number;
  qclass: number;
  dnssec_flags: number;
  pipeline_node?: string;
  ecs_subnet?: unknown;
  client_cidr?: [string, number];
  protocol?: InboundProtocol;
}

export interface CacheInspectEntry {
  display_key: string;
  key: ScopedCacheKey;
  qname: string;
  qtype: string;
  rcode: string;
  status: CacheEntryStatus;
  original_ttl: number;
  remaining_ttl: number;
  lazy_remaining_secs: number;
  hits: number;
  inserted_at_unix_ms: number;
  upstream_id?: string;
}

export interface CacheInspectResponse {
  cache_id: string;
  stats: CacheStats;
  all_stats: CacheStats[];
  total: number;
  page: number;
  page_size: number;
  entries: CacheInspectEntry[];
}

export type WsEnvelope =
  | { topic: "metrics"; timestamp_unix_ms: number; type: "metrics.tick"; data: MetricsOverview }
  | { topic: "logs"; timestamp_unix_ms: number; type: "log.entry"; data: QueryLogSummary }
  | { topic: "pipeline"; timestamp_unix_ms: number; type: "pipeline.edge_stats"; data: PipelinePulseStats }
  | { topic: "tasks"; timestamp_unix_ms: number; type: "task.progress"; data: GeoDataTaskView };
