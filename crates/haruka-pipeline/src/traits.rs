use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use haruka_proto::QueryContext;
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;

use crate::error::PipelineResult;

/// Rule matching & lookup interface decoupled from concrete `haruka-rules` (M2).
#[async_trait]
pub trait RuleProvider: Send + Sync {
    async fn match_domain(&self, rule_set_id: &str, domain: &str) -> PipelineResult<bool>;

    async fn match_ip(&self, rule_set_id: &str, ip: IpAddr) -> PipelineResult<bool>;

    async fn lookup_hosts(
        &self,
        rule_set_id: &str,
        domain: &str,
        qtype: RecordType,
    ) -> PipelineResult<Option<Vec<IpAddr>>>;

    async fn lookup_redirect(
        &self,
        rule_set_id: &str,
        domain: &str,
    ) -> PipelineResult<Option<String>>;
}

/// Result returned by a `CacheProvider::get` lookup.
#[derive(Debug, Clone)]
pub enum CacheLookupResult {
    Miss,
    Fresh {
        response: Message,
        remaining_ttl: u32,
        /// Hint for M2 prefetch scheduler when remaining TTL has crossed the refresh threshold.
        needs_prefetch: bool,
    },
    /// Stale-while-revalidate hit; the cache backend may trigger background refresh.
    Lazy {
        response: Message,
        return_ttl: u32,
    },
}

/// Scoped cache interface decoupled from concrete `haruka-cache` (M2).
#[async_trait]
pub trait CacheProvider: Send + Sync {
    async fn get(
        &self,
        cache_id: &str,
        node_id: &str,
        ctx: &QueryContext,
    ) -> PipelineResult<CacheLookupResult>;

    async fn put(
        &self,
        cache_id: &str,
        node_id: &str,
        ctx: &QueryContext,
        response: &Message,
    ) -> PipelineResult<()>;
}

/// Response returned by an `UpstreamProvider::query` invocation.
#[derive(Debug, Clone)]
pub struct UpstreamResponse {
    pub message: Message,
    pub upstream_id: String,
    pub server_addr: Option<String>,
    pub rtt_us: u64,
}

/// Upstream DNS resolution interface decoupled from concrete `haruka-upstream` (M3).
#[async_trait]
pub trait UpstreamProvider: Send + Sync {
    async fn query(
        &self,
        group_id: &str,
        request: &Message,
        ctx: &QueryContext,
    ) -> PipelineResult<UpstreamResponse>;
}

/// Bundled runtime dependencies injected into `PipelineExecutor`.
#[derive(Clone)]
pub struct PipelineRuntimeDeps {
    pub rules: Arc<dyn RuleProvider>,
    pub cache: Arc<dyn CacheProvider>,
    pub upstreams: Arc<dyn UpstreamProvider>,
}

impl PipelineRuntimeDeps {
    pub fn new(
        rules: Arc<dyn RuleProvider>,
        cache: Arc<dyn CacheProvider>,
        upstreams: Arc<dyn UpstreamProvider>,
    ) -> Self {
        Self {
            rules,
            cache,
            upstreams,
        }
    }
}

/// No-op `RuleProvider` returning `false` / `None` for all queries.
#[derive(Debug, Default)]
pub struct NoopRuleProvider;

#[async_trait]
impl RuleProvider for NoopRuleProvider {
    async fn match_domain(&self, _rule_set_id: &str, _domain: &str) -> PipelineResult<bool> {
        Ok(false)
    }

    async fn match_ip(&self, _rule_set_id: &str, _ip: IpAddr) -> PipelineResult<bool> {
        Ok(false)
    }

    async fn lookup_hosts(
        &self,
        _rule_set_id: &str,
        _domain: &str,
        _qtype: RecordType,
    ) -> PipelineResult<Option<Vec<IpAddr>>> {
        Ok(None)
    }

    async fn lookup_redirect(
        &self,
        _rule_set_id: &str,
        _domain: &str,
    ) -> PipelineResult<Option<String>> {
        Ok(None)
    }
}

/// No-op `CacheProvider` always missing and discarding writes.
#[derive(Debug, Default)]
pub struct NoopCacheProvider;

#[async_trait]
impl CacheProvider for NoopCacheProvider {
    async fn get(
        &self,
        _cache_id: &str,
        _node_id: &str,
        _ctx: &QueryContext,
    ) -> PipelineResult<CacheLookupResult> {
        Ok(CacheLookupResult::Miss)
    }

    async fn put(
        &self,
        _cache_id: &str,
        _node_id: &str,
        _ctx: &QueryContext,
        _response: &Message,
    ) -> PipelineResult<()> {
        Ok(())
    }
}
