use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::error::{PipelineError, PipelineResult};
use crate::ir::{Ipv6Policy, PipelineGraph};

/// Current configuration schema version.
pub const CONFIG_VERSION: u32 = 1;

/// Configuration editing mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigMode {
    #[default]
    Preset,
    Custom,
}

/// Supported inbound DNS listener protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerProtocol {
    Udp,
    Tcp,
    Dot,
    Doh,
    Doq,
}

/// TLS certificate paths for DoT / DoH / DoQ listeners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsConfig {
    pub cert_path: String,
    pub key_path: String,
}

/// Inbound listener configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerConfig {
    pub id: String,
    pub protocol: ListenerProtocol,
    pub listen: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_main_pipeline")]
    pub pipeline: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doh_path: Option<String>,
}

/// Outbound proxy kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyKind {
    Socks5,
    Http,
}

/// Outbound proxy configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub kind: ProxyKind,
    pub addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

/// Rule set semantic kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSetKind {
    Domain,
    Ip,
    Adblock,
    Hosts,
    Redirect,
}

/// Source backend for a rule set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuleSource {
    Geodata {
        file: String,
        tag: String,
    },
    File {
        path: String,
    },
    Inline {
        #[serde(default)]
        entries: Vec<String>,
    },
    Subscription {
        url: String,
        #[serde(default = "default_subscription_refresh_secs")]
        refresh_secs: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cache_path: Option<String>,
    },
}

/// Named rule set configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSetConfig {
    pub kind: RuleSetKind,
    pub source: RuleSource,
}

/// Multi-upstream dispatch strategy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamStrategy {
    #[default]
    Concurrent,
    Fastest,
    Sequential,
}

/// ECS handling mode for upstream queries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EcsMode {
    #[default]
    PassThrough,
    Strip,
    ClientIp,
    Static,
}

/// ECS policy attached to an upstream group or preset profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcsPolicyConfig {
    #[serde(default)]
    pub mode: EcsMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_subnet: Option<String>,
    #[serde(default = "default_ecs_v4_prefix")]
    pub v4_prefix: u8,
    #[serde(default = "default_ecs_v6_prefix")]
    pub v6_prefix: u8,
}

impl Default for EcsPolicyConfig {
    fn default() -> Self {
        Self {
            mode: EcsMode::PassThrough,
            static_subnet: None,
            v4_prefix: default_ecs_v4_prefix(),
            v6_prefix: default_ecs_v6_prefix(),
        }
    }
}

/// Single upstream server endpoint inside an upstream group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamEndpointConfig {
    pub id: String,
    /// URL with scheme: `udp://`, `tcp://`, `tls://`, `https://`, `h3://`, `quic://`, `doq://`.
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub insecure_skip_verify: bool,
}

/// Named group of upstream DNS servers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamGroupConfig {
    #[serde(default)]
    pub upstreams: Vec<UpstreamEndpointConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bootstrap: Vec<String>,
    #[serde(default)]
    pub strategy: UpstreamStrategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecs: Option<EcsPolicyConfig>,
    #[serde(default = "default_upstream_timeout_ms")]
    pub timeout_ms: u64,
}

/// Cache key scoping dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheScopeKey {
    ClientSubnet,
    Protocol,
    PipelineNode,
    Ecs,
}

/// Disk persistence settings for a cache instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachePersistenceConfig {
    pub path: String,
    #[serde(default = "default_cache_save_interval_secs")]
    pub save_interval_secs: u64,
    #[serde(default = "default_zstd_level")]
    pub zstd_level: i32,
}

/// Bounded lazy cache configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheConfig {
    #[serde(default = "default_cache_size")]
    pub size: usize,
    #[serde(default = "default_lazy_ttl_secs")]
    pub lazy_ttl_secs: u64,
    #[serde(default = "default_lazy_return_ttl_secs")]
    pub lazy_return_ttl_secs: u32,
    #[serde(default = "default_true")]
    pub prefetch: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope_by: Vec<CacheScopeKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistence: Option<CachePersistenceConfig>,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            size: default_cache_size(),
            lazy_ttl_secs: default_lazy_ttl_secs(),
            lazy_return_ttl_secs: default_lazy_return_ttl_secs(),
            prefetch: true,
            scope_by: vec![CacheScopeKey::PipelineNode, CacheScopeKey::Ecs],
            persistence: None,
        }
    }
}

/// Built-in Quick Scenario presets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresetScenario {
    #[default]
    CnSplit,
    PureIpv4Transparent,
    AntiLeak,
    AdblockOnly,
}

/// Cloudflare optimization parameters inside `PresetProfile`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudflarePresetConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preferred_v4: Vec<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preferred_v6: Vec<Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ips: Option<usize>,
}

/// Quick scenario preset profile compiled deterministically into a standard DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetProfile {
    #[serde(default)]
    pub scenario: PresetScenario,
    #[serde(default = "default_true")]
    pub dns_leak_guard: bool,
    #[serde(default = "default_true")]
    pub apple_optimization: bool,
    #[serde(default)]
    pub stream_media_split: bool,
    #[serde(default)]
    pub ipv6_policy: Ipv6Policy,
    #[serde(default = "default_true")]
    pub block_type65: bool,
    #[serde(default = "default_true")]
    pub adblock: bool,
    #[serde(default = "default_true")]
    pub enable_hosts: bool,
    #[serde(default = "default_true")]
    pub enable_redirect: bool,
    #[serde(default = "default_true")]
    pub enable_cache: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloudflare_opt: Option<CloudflarePresetConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecs: Option<EcsPolicyConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_min: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_max: Option<u32>,
    #[serde(default = "default_fallback_threshold_ms")]
    pub fallback_threshold_ms: u64,
    #[serde(default)]
    pub fallback_always_standby: bool,

    // Reference IDs wired by the Preset->DAG compiler.
    #[serde(default = "default_cn_upstream")]
    pub cn_upstream_group: String,
    #[serde(default = "default_overseas_upstream")]
    pub overseas_upstream_group: String,
    #[serde(default = "default_cache_id")]
    pub cache_id: String,
    #[serde(default = "default_hosts_rs")]
    pub hosts_rule_set: String,
    #[serde(default = "default_redirect_rs")]
    pub redirect_rule_set: String,
    #[serde(default = "default_adblock_rs")]
    pub adblock_rule_set: String,
    #[serde(default = "default_custom_direct_rs")]
    pub custom_direct_rule_set: String,
    #[serde(default = "default_custom_proxy_rs")]
    pub custom_proxy_rule_set: String,
    #[serde(default = "default_cn_domain_rs")]
    pub cn_domain_rule_set: String,
    #[serde(default = "default_gfw_domain_rs")]
    pub gfw_domain_rule_set: String,
    #[serde(default = "default_cn_ip_rs")]
    pub cn_ip_rule_set: String,
    #[serde(default = "default_apple_rs")]
    pub apple_rule_set: String,
    #[serde(default = "default_stream_rs")]
    pub stream_media_rule_set: String,
}

impl Default for PresetProfile {
    fn default() -> Self {
        Self::for_scenario(PresetScenario::CnSplit)
    }
}

impl PresetProfile {
    /// Construct a sensible default profile tailored to the chosen scenario.
    pub fn for_scenario(scenario: PresetScenario) -> Self {
        let (dns_leak_guard, apple_optimization, stream_media_split, ipv6_policy, adblock) =
            match scenario {
                PresetScenario::CnSplit => (true, true, false, Ipv6Policy::Normal, true),
                PresetScenario::PureIpv4Transparent => {
                    (false, false, false, Ipv6Policy::StripAaaa, true)
                }
                PresetScenario::AntiLeak => (true, false, true, Ipv6Policy::Normal, true),
                PresetScenario::AdblockOnly => (false, false, false, Ipv6Policy::Normal, true),
            };

        Self {
            scenario,
            dns_leak_guard,
            apple_optimization,
            stream_media_split,
            ipv6_policy,
            block_type65: true,
            adblock,
            enable_hosts: true,
            enable_redirect: true,
            enable_cache: true,
            cloudflare_opt: None,
            ecs: None,
            ttl_min: Some(60),
            ttl_max: Some(3600),
            fallback_threshold_ms: default_fallback_threshold_ms(),
            fallback_always_standby: false,
            cn_upstream_group: default_cn_upstream(),
            overseas_upstream_group: default_overseas_upstream(),
            cache_id: default_cache_id(),
            hosts_rule_set: default_hosts_rs(),
            redirect_rule_set: default_redirect_rs(),
            adblock_rule_set: default_adblock_rs(),
            custom_direct_rule_set: default_custom_direct_rs(),
            custom_proxy_rule_set: default_custom_proxy_rs(),
            cn_domain_rule_set: default_cn_domain_rs(),
            gfw_domain_rule_set: default_gfw_domain_rs(),
            cn_ip_rule_set: default_cn_ip_rs(),
            apple_rule_set: default_apple_rs(),
            stream_media_rule_set: default_stream_rs(),
        }
    }
}

/// Scoped static API token entry (stored hashed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiTokenConfig {
    pub id: String,
    pub name: String,
    pub token_hash: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<u64>,
}

/// Web console and REST API authentication configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthConfig {
    #[serde(default = "default_admin_username")]
    pub admin_username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_password_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt_secret: Option<String>,
    #[serde(default = "default_jwt_ttl_secs")]
    pub jwt_ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_tokens: Vec<ApiTokenConfig>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            admin_username: default_admin_username(),
            admin_password_hash: None,
            jwt_secret: None,
            jwt_ttl_secs: default_jwt_ttl_secs(),
            api_tokens: Vec::new(),
        }
    }
}

/// Root HarukaDNS configuration, supporting lossless JSON and YAML serialization.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HarukaConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub mode: ConfigMode,
    #[serde(default)]
    pub listeners: Vec<ListenerConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub proxies: BTreeMap<String, ProxyConfig>,
    #[serde(default)]
    pub rule_sets: BTreeMap<String, RuleSetConfig>,
    #[serde(default)]
    pub upstream_groups: BTreeMap<String, UpstreamGroupConfig>,
    #[serde(default)]
    pub caches: BTreeMap<String, CacheConfig>,
    #[serde(default)]
    pub preset_profile: PresetProfile,
    #[serde(default)]
    pub pipelines: BTreeMap<String, PipelineGraph>,
    #[serde(default)]
    pub auth: AuthConfig,
}

impl Default for HarukaConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            mode: ConfigMode::Preset,
            listeners: vec![
                ListenerConfig {
                    id: "udp_default".to_string(),
                    protocol: ListenerProtocol::Udp,
                    listen: "0.0.0.0:5335".to_string(),
                    enabled: true,
                    pipeline: default_main_pipeline(),
                    tls: None,
                    doh_path: None,
                },
                ListenerConfig {
                    id: "tcp_default".to_string(),
                    protocol: ListenerProtocol::Tcp,
                    listen: "0.0.0.0:5335".to_string(),
                    enabled: true,
                    pipeline: default_main_pipeline(),
                    tls: None,
                    doh_path: None,
                },
            ],
            proxies: BTreeMap::new(),
            rule_sets: BTreeMap::new(),
            upstream_groups: BTreeMap::new(),
            caches: BTreeMap::new(),
            preset_profile: PresetProfile::default(),
            pipelines: BTreeMap::new(),
            auth: AuthConfig::default(),
        }
    }
}

impl HarukaConfig {
    pub fn from_json_str(s: &str) -> PipelineResult<Self> {
        serde_json::from_str(s).map_err(|e| PipelineError::Serde(e.to_string()))
    }

    pub fn to_json_string_pretty(&self) -> PipelineResult<String> {
        serde_json::to_string_pretty(self).map_err(|e| PipelineError::Serde(e.to_string()))
    }

    pub fn from_yaml_str(s: &str) -> PipelineResult<Self> {
        serde_yaml_ng::from_str(s).map_err(|e| PipelineError::Serde(e.to_string()))
    }

    pub fn to_yaml_string(&self) -> PipelineResult<String> {
        serde_yaml_ng::to_string(self).map_err(|e| PipelineError::Serde(e.to_string()))
    }
}

fn default_version() -> u32 {
    CONFIG_VERSION
}

fn default_true() -> bool {
    true
}

fn default_main_pipeline() -> String {
    "main".to_string()
}

fn default_subscription_refresh_secs() -> u64 {
    86_400
}

fn default_ecs_v4_prefix() -> u8 {
    24
}

fn default_ecs_v6_prefix() -> u8 {
    56
}

fn default_upstream_timeout_ms() -> u64 {
    3_000
}

fn default_cache_size() -> usize {
    10_000
}

fn default_lazy_ttl_secs() -> u64 {
    86_400
}

fn default_lazy_return_ttl_secs() -> u32 {
    5
}

fn default_cache_save_interval_secs() -> u64 {
    300
}

fn default_zstd_level() -> i32 {
    3
}

fn default_fallback_threshold_ms() -> u64 {
    250
}

fn default_cn_upstream() -> String {
    "cn".to_string()
}

fn default_overseas_upstream() -> String {
    "overseas".to_string()
}

fn default_cache_id() -> String {
    "default_cache".to_string()
}

fn default_hosts_rs() -> String {
    "hosts".to_string()
}

fn default_redirect_rs() -> String {
    "redirect".to_string()
}

fn default_adblock_rs() -> String {
    "adblock".to_string()
}

fn default_custom_direct_rs() -> String {
    "custom_direct".to_string()
}

fn default_custom_proxy_rs() -> String {
    "custom_proxy".to_string()
}

fn default_cn_domain_rs() -> String {
    "geosite_cn".to_string()
}

fn default_gfw_domain_rs() -> String {
    "geosite_gfw".to_string()
}

fn default_cn_ip_rs() -> String {
    "geoip_cn".to_string()
}

fn default_apple_rs() -> String {
    "geosite_apple".to_string()
}

fn default_stream_rs() -> String {
    "geosite_stream".to_string()
}

fn default_admin_username() -> String {
    "admin".to_string()
}

fn default_jwt_ttl_secs() -> u64 {
    86_400
}
