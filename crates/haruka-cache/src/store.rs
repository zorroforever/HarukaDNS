use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use haruka_pipeline::{CacheConfig, CacheLookupResult};
use haruka_proto::{DnsPacket, QueryContext, TtlClampPolicy, clamp_ttl, min_ttl, rcode_mnemonic};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;
use moka::future::Cache;
use moka::policy::Expiry;
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::error::{CacheError, CacheResult};
use crate::key::ScopedCacheKey;
use crate::singleflight::SingleflightGroup;

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// RCODE-specific TTL ceilings preventing negative/error responses from poisoning cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RcodeTtlCaps {
    /// Maximum TTL for `NXDOMAIN` responses (default 30s).
    pub nxdomain_max_ttl: u32,
    /// Maximum TTL for `SERVFAIL` responses (default 5s; never kept as lazy).
    pub servfail_max_ttl: u32,
    /// Fallback TTL for negative responses lacking SOA/authority TTL (default 30s).
    pub default_negative_ttl: u32,
}

impl Default for RcodeTtlCaps {
    fn default() -> Self {
        Self {
            nxdomain_max_ttl: 30,
            servfail_max_ttl: 5,
            default_negative_ttl: 30,
        }
    }
}

/// Active prefetch tuning parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchPolicy {
    /// Trigger prefetch when `0 < remaining_ttl <= before_expire_secs`.
    pub before_expire_secs: u32,
    /// Minimum hit count required before an entry qualifies as hot for prefetching.
    pub min_hits: u64,
    /// Background prefetch scan period.
    pub scan_interval_secs: u64,
}

impl Default for PrefetchPolicy {
    fn default() -> Self {
        Self {
            before_expire_secs: 10,
            min_hits: 2,
            scan_interval_secs: 5,
        }
    }
}

/// Callback invoked by prefetch / lazy background refresh / manual `refresh_entry`
/// to re-resolve a cache key from upstream.
#[async_trait]
pub trait CacheRefreshCallback: Send + Sync {
    /// Resolve `key` fresh from upstream. Returning `Ok(Some((msg, upstream_id)))` updates
    /// the cache; `Ok(None)` skips updating without error.
    async fn refresh(&self, key: &ScopedCacheKey) -> CacheResult<Option<(Message, Option<String>)>>;
}

/// Lifecycle state of an entry in the cache inspector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheEntryStatus {
    Fresh,
    Lazy,
    Prefetch,
    Expired,
}

/// Filter status for `GET /api/v1/cache`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheStatusFilter {
    #[default]
    All,
    Fresh,
    Lazy,
    Prefetch,
}

/// Query parameters for paginated cache inspection (`GET /api/v1/cache`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheInspectQuery {
    #[serde(default)]
    pub keyword: Option<String>,
    #[serde(default)]
    pub qtype: Option<String>,
    #[serde(default)]
    pub status: CacheStatusFilter,
    #[serde(default = "default_page")]
    pub page: usize,
    #[serde(default = "default_page_size")]
    pub page_size: usize,
}

fn default_page() -> usize {
    1
}

fn default_page_size() -> usize {
    50
}

/// Single entry view returned to the Web Console Cache Inspector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheInspectEntry {
    pub display_key: String,
    pub key: ScopedCacheKey,
    pub qname: String,
    pub qtype: String,
    pub rcode: String,
    pub status: CacheEntryStatus,
    pub original_ttl: u32,
    pub remaining_ttl: u32,
    pub lazy_remaining_secs: u64,
    pub hits: u64,
    pub inserted_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_id: Option<String>,
}

/// Paginated response for `GET /api/v1/cache`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheInspectPage {
    pub total: usize,
    pub page: usize,
    pub page_size: usize,
    pub entries: Vec<CacheInspectEntry>,
}

/// Summary statistics for a `ScopedCache` instance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CacheStats {
    pub cache_id: String,
    pub entry_count: u64,
    pub max_capacity: u64,
    pub fresh_hits: u64,
    pub lazy_hits: u64,
    pub misses: u64,
    pub prefetch_triggers: u64,
    pub evictions: u64,
    pub hit_rate: f64,
}

/// Internal entry stored in `moka::future::Cache`.
#[derive(Debug, Clone)]
pub(crate) struct CacheEntryRecord {
    pub wire_message: Vec<u8>,
    pub inserted_at_unix_ms: u64,
    pub inserted_at: Instant,
    pub original_ttl: u32,
    pub lazy_ttl_secs: u64,
    pub rcode: u16,
    pub upstream_id: Option<String>,
    pub hits: Arc<AtomicU64>,
    pub prefetched: Arc<AtomicBool>,
}

impl CacheEntryRecord {
    pub fn elapsed_secs(&self) -> u64 {
        self.inserted_at.elapsed().as_secs()
    }

    pub fn remaining_ttl(&self) -> u32 {
        let elapsed = self.elapsed_secs();
        u64::from(self.original_ttl).saturating_sub(elapsed) as u32
    }

    pub fn retention_secs(&self) -> u64 {
        u64::from(self.original_ttl).max(self.lazy_ttl_secs)
    }

    pub fn lazy_remaining_secs(&self) -> u64 {
        self.retention_secs().saturating_sub(self.elapsed_secs())
    }

    pub fn is_fresh(&self) -> bool {
        self.elapsed_secs() < u64::from(self.original_ttl)
    }

    pub fn is_lazy(&self) -> bool {
        let elapsed = self.elapsed_secs();
        elapsed >= u64::from(self.original_ttl) && elapsed < self.retention_secs()
    }

    pub fn is_prefetch_eligible(&self, prefetch_enabled: bool, policy: &PrefetchPolicy) -> bool {
        if !prefetch_enabled {
            return false;
        }
        let rem = self.remaining_ttl();
        rem > 0
            && rem <= policy.before_expire_secs
            && self.hits.load(Ordering::Relaxed) >= policy.min_hits
    }

    pub fn status(&self, prefetch_enabled: bool, policy: &PrefetchPolicy) -> CacheEntryStatus {
        if self.is_fresh() {
            if self.is_prefetch_eligible(prefetch_enabled, policy) {
                CacheEntryStatus::Prefetch
            } else {
                CacheEntryStatus::Fresh
            }
        } else if self.is_lazy() {
            CacheEntryStatus::Lazy
        } else {
            CacheEntryStatus::Expired
        }
    }
}

/// Custom moka `Expiry` keeping entries for `max(original_ttl, lazy_ttl_secs)`.
struct LazyCacheExpiry;

impl Expiry<ScopedCacheKey, CacheEntryRecord> for LazyCacheExpiry {
    fn expire_after_create(
        &self,
        _key: &ScopedCacheKey,
        value: &CacheEntryRecord,
        _created_at: std::time::Instant,
    ) -> Option<Duration> {
        Some(Duration::from_secs(value.retention_secs().max(1)))
    }

    fn expire_after_update(
        &self,
        _key: &ScopedCacheKey,
        value: &CacheEntryRecord,
        _updated_at: std::time::Instant,
        _duration_until_expiry: Option<Duration>,
    ) -> Option<Duration> {
        Some(Duration::from_secs(value.retention_secs().max(1)))
    }
}

/// Handle stopping the background prefetch loop on drop.
pub struct PrefetchSchedulerHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl Drop for PrefetchSchedulerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Policy-scoped bounded lazy DNS cache backed by `moka::future::Cache` and `SingleflightGroup`.
pub struct ScopedCache {
    pub(crate) id: String,
    pub(crate) config: CacheConfig,
    pub(crate) rcode_caps: RcodeTtlCaps,
    pub(crate) prefetch_policy: PrefetchPolicy,
    pub(crate) inner: Cache<ScopedCacheKey, CacheEntryRecord>,
    pub(crate) singleflight: SingleflightGroup<ScopedCacheKey, ()>,
    pub(crate) refresh_callback: tokio::sync::RwLock<Option<Arc<dyn CacheRefreshCallback>>>,
    fresh_hits: AtomicU64,
    lazy_hits: AtomicU64,
    misses: AtomicU64,
    prefetch_triggers: AtomicU64,
    evictions: AtomicU64,
}

impl ScopedCache {
    /// Construct a new `ScopedCache` with default `RcodeTtlCaps` and `PrefetchPolicy`.
    pub fn new(id: impl Into<String>, config: CacheConfig) -> Self {
        Self::with_policies(id, config, RcodeTtlCaps::default(), PrefetchPolicy::default())
    }

    /// Construct a `ScopedCache` with explicit RCODE TTL caps and prefetch tuning.
    pub fn with_policies(
        id: impl Into<String>,
        config: CacheConfig,
        rcode_caps: RcodeTtlCaps,
        prefetch_policy: PrefetchPolicy,
    ) -> Self {
        let cap = (config.size as u64).max(1);
        let inner = Cache::builder()
            .max_capacity(cap)
            .expire_after(LazyCacheExpiry)
            .build();

        Self {
            id: id.into(),
            config,
            rcode_caps,
            prefetch_policy,
            inner,
            singleflight: SingleflightGroup::new(),
            refresh_callback: tokio::sync::RwLock::new(None),
            fresh_hits: AtomicU64::new(0),
            lazy_hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            prefetch_triggers: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn config(&self) -> &CacheConfig {
        &self.config
    }

    /// Attach a refresh callback used by lazy background refresh, prefetch, and manual `refresh_entry`.
    pub async fn set_refresh_callback(&self, cb: Arc<dyn CacheRefreshCallback>) {
        let mut guard = self.refresh_callback.write().await;
        *guard = Some(cb);
    }

    /// Compute the policy-isolated `ScopedCacheKey` for this cache's `scope_by` config.
    pub fn build_key(&self, node_id: &str, ctx: &QueryContext) -> ScopedCacheKey {
        ScopedCacheKey::from_context(ctx, node_id, &self.config.scope_by)
    }

    /// Look up an entry for `(node_id, ctx)`, returning `Fresh`, `Lazy`, or `Miss`.
    pub async fn get(&self, node_id: &str, ctx: &QueryContext) -> CacheResult<CacheLookupResult> {
        let key = self.build_key(node_id, ctx);
        self.get_by_key(&key).await
    }

    /// Look up directly by `ScopedCacheKey`.
    pub async fn get_by_key(&self, key: &ScopedCacheKey) -> CacheResult<CacheLookupResult> {
        let Some(entry) = self.inner.get(key).await else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return Ok(CacheLookupResult::Miss);
        };

        let elapsed = entry.elapsed_secs();
        if elapsed < u64::from(entry.original_ttl) {
            let hits = entry.hits.fetch_add(1, Ordering::Relaxed) + 1;
            self.fresh_hits.fetch_add(1, Ordering::Relaxed);

            let mut msg = DnsPacket::from_bytes(&entry.wire_message)?.into_message();
            let remaining_ttl = (u64::from(entry.original_ttl) - elapsed) as u32;
            decrement_message_ttls(&mut msg, elapsed as u32);

            let needs_prefetch = self.config.prefetch
                && remaining_ttl > 0
                && remaining_ttl <= self.prefetch_policy.before_expire_secs
                && hits >= self.prefetch_policy.min_hits;

            return Ok(CacheLookupResult::Fresh {
                response: msg,
                remaining_ttl,
                needs_prefetch,
            });
        }

        if elapsed < entry.retention_secs() {
            entry.hits.fetch_add(1, Ordering::Relaxed);
            self.lazy_hits.fetch_add(1, Ordering::Relaxed);

            let mut msg = DnsPacket::from_bytes(&entry.wire_message)?.into_message();
            let return_ttl = self.config.lazy_return_ttl_secs;
            clamp_ttl(&mut msg, &TtlClampPolicy::fixed(return_ttl));

            return Ok(CacheLookupResult::Lazy {
                response: msg,
                return_ttl,
            });
        }

        // Expired beyond lazy window.
        self.inner.invalidate(key).await;
        self.misses.fetch_add(1, Ordering::Relaxed);
        Ok(CacheLookupResult::Miss)
    }

    /// Look up by `(node_id, ctx)` and, on a `Lazy` hit, automatically spawn a non-blocking
    /// Singleflight background refresh if a `CacheRefreshCallback` is registered.
    pub async fn get_with_background_refresh(
        self: &Arc<Self>,
        node_id: &str,
        ctx: &QueryContext,
    ) -> CacheResult<CacheLookupResult> {
        let key = self.build_key(node_id, ctx);
        let result = self.get_by_key(&key).await?;
        if matches!(result, CacheLookupResult::Lazy { .. }) {
            let maybe_cb = self.refresh_callback.read().await.clone();
            if let Some(cb) = maybe_cb {
                let cache = Arc::clone(self);
                tokio::spawn(async move {
                    let _ = cache.refresh_with_callback(&key, cb).await;
                });
            }
        }
        Ok(result)
    }

    /// Store a DNS response under `(node_id, ctx)` applying RCODE TTL ceilings.
    pub async fn put(
        &self,
        node_id: &str,
        ctx: &QueryContext,
        response: &Message,
    ) -> CacheResult<()> {
        let key = self.build_key(node_id, ctx);
        let upstream_id = ctx.tags.get("upstream_id").cloned();
        self.put_by_key(key, response, upstream_id).await
    }

    /// Store a DNS response directly under `ScopedCacheKey`.
    pub async fn put_by_key(
        &self,
        key: ScopedCacheKey,
        response: &Message,
        upstream_id: Option<String>,
    ) -> CacheResult<()> {
        let (original_ttl, lazy_ttl_secs) =
            compute_effective_ttls(response, self.config.lazy_ttl_secs, &self.rcode_caps);

        let mut storable = response.clone();
        // Clamp stored RRs down to the RCODE-capped TTL if needed.
        if original_ttl > 0 {
            clamp_ttl(&mut storable, &TtlClampPolicy::range(None, Some(original_ttl)));
        }
        let wire_message = DnsPacket::from_message(storable).to_bytes()?;

        let record = CacheEntryRecord {
            wire_message,
            inserted_at_unix_ms: now_unix_ms(),
            inserted_at: Instant::now(),
            original_ttl,
            lazy_ttl_secs,
            rcode: u16::from(response.metadata.response_code),
            upstream_id,
            hits: Arc::new(AtomicU64::new(0)),
            prefetched: Arc::new(AtomicBool::new(false)),
        };

        self.inner.insert(key, record).await;
        Ok(())
    }

    /// Collect all keys currently eligible for active prefetching.
    pub async fn scan_prefetch_candidates(&self) -> Vec<ScopedCacheKey> {
        if !self.config.prefetch {
            return Vec::new();
        }
        self.inner.run_pending_tasks().await;
        let mut candidates = Vec::new();
        for (key, entry) in self.inner.iter() {
            if entry.is_prefetch_eligible(true, &self.prefetch_policy)
                && !entry.prefetched.load(Ordering::Relaxed)
            {
                candidates.push((*key).clone());
            }
        }
        candidates
    }

    /// Execute one prefetch sweep across all hot near-expiry entries via Singleflight.
    /// Returns the number of entries successfully refreshed.
    pub async fn run_prefetch_once(&self, cb: Arc<dyn CacheRefreshCallback>) -> usize {
        let candidates = self.scan_prefetch_candidates().await;
        let mut refreshed = 0usize;
        for key in candidates {
            if let Some(entry) = self.inner.get(&key).await
                && entry
                    .prefetched
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
            {
                continue;
            }
            self.prefetch_triggers.fetch_add(1, Ordering::Relaxed);
            match self.refresh_with_callback(&key, Arc::clone(&cb)).await {
                Ok(true) => refreshed += 1,
                Ok(false) => {}
                Err(err) => {
                    tracing::debug!(
                        cache_id = %self.id,
                        key = %key.display_key(),
                        error = %err,
                        "prefetch refresh failed"
                    );
                }
            }
        }
        refreshed
    }

    /// Spawn a background Tokio task periodically executing `run_prefetch_once`.
    /// Dropping the returned handle stops the scheduler.
    pub fn spawn_prefetch_loop(
        self: &Arc<Self>,
        cb: Arc<dyn CacheRefreshCallback>,
    ) -> PrefetchSchedulerHandle {
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let cache = Arc::clone(self);
        let interval = Duration::from_secs(self.prefetch_policy.scan_interval_secs.max(1));

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    _ = ticker.tick() => {
                        let count = cache.run_prefetch_once(Arc::clone(&cb)).await;
                        if count > 0 {
                            tracing::debug!(cache_id = %cache.id, refreshed = count, "prefetch sweep updated hot entries");
                        }
                    }
                }
            }
        });

        PrefetchSchedulerHandle {
            shutdown_tx: Some(shutdown_tx),
        }
    }

    /// Manually refresh a single key through Singleflight (used by `POST /api/v1/cache/refresh`).
    pub async fn refresh_entry(&self, key: &ScopedCacheKey) -> CacheResult<bool> {
        let cb = self
            .refresh_callback
            .read()
            .await
            .clone()
            .ok_or_else(|| CacheError::Refresh("no refresh callback configured".to_string()))?;
        self.refresh_with_callback(key, cb).await
    }

    /// Refresh a single key using the provided callback, deduplicated via `SingleflightGroup`.
    pub async fn refresh_with_callback(
        &self,
        key: &ScopedCacheKey,
        cb: Arc<dyn CacheRefreshCallback>,
    ) -> CacheResult<bool> {
        let updated = Arc::new(AtomicBool::new(false));
        let updated_clone = Arc::clone(&updated);
        let key_clone = key.clone();

        self.singleflight
            .do_work(key.clone(), || async move {
                if let Some((msg, upstream_id)) = cb.refresh(&key_clone).await? {
                    self.put_by_key(key_clone, &msg, upstream_id).await?;
                    updated_clone.store(true, Ordering::SeqCst);
                }
                Ok(())
            })
            .await?;

        Ok(updated.load(Ordering::SeqCst))
    }

    /// Evict a single entry by exact `ScopedCacheKey`. Returns `true` if the entry existed.
    pub async fn evict(&self, key: &ScopedCacheKey) -> bool {
        let existed = self.inner.remove(key).await.is_some();
        if existed {
            self.evictions.fetch_add(1, Ordering::Relaxed);
        }
        existed
    }

    /// Evict a single entry matching its canonical `display_key` (used by `DELETE /api/v1/cache/entry`).
    pub async fn evict_by_display_key(&self, display_key: &str) -> bool {
        self.inner.run_pending_tasks().await;
        let found = self
            .inner
            .iter()
            .find(|(k, _)| k.display_key() == display_key)
            .map(|(k, _)| (*k).clone());
        if let Some(key) = found {
            self.evict(&key).await
        } else {
            false
        }
    }

    /// Evict all cached entries whose normalized `qname` matches `domain`, across all QTypes and scopes.
    pub async fn evict_domain(&self, domain: &str) -> usize {
        let target = normalize_evict_domain(domain);
        if target.is_empty() {
            return 0;
        }
        self.inner.run_pending_tasks().await;
        let keys: Vec<ScopedCacheKey> = self
            .inner
            .iter()
            .filter(|(k, _)| k.qname == target)
            .map(|(k, _)| (*k).clone())
            .collect();
        let mut evicted = 0usize;
        for key in keys {
            if self.evict(&key).await {
                evicted += 1;
            }
        }
        self.inner.run_pending_tasks().await;
        evicted
    }

    /// Flush all entries from this cache (`POST /api/v1/cache/flush`).
    pub async fn flush(&self) {
        self.inner.invalidate_all();
        self.inner.run_pending_tasks().await;
    }

    /// Return current statistics for this cache (`GET /api/v1/stats/overview` & cache inspector).
    pub async fn stats(&self) -> CacheStats {
        self.inner.run_pending_tasks().await;
        let fresh_hits = self.fresh_hits.load(Ordering::Relaxed);
        let lazy_hits = self.lazy_hits.load(Ordering::Relaxed);
        let misses = self.misses.load(Ordering::Relaxed);
        let total_lookups = fresh_hits + lazy_hits + misses;
        let hit_rate = if total_lookups == 0 {
            0.0
        } else {
            (fresh_hits + lazy_hits) as f64 / total_lookups as f64
        };

        CacheStats {
            cache_id: self.id.clone(),
            entry_count: self.inner.entry_count(),
            max_capacity: (self.config.size as u64).max(1),
            fresh_hits,
            lazy_hits,
            misses,
            prefetch_triggers: self.prefetch_triggers.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            hit_rate,
        }
    }

    /// Paginated search & filter API for the Web Console Scoped Cache Inspector (`GET /api/v1/cache`).
    pub async fn query_entries(&self, query: &CacheInspectQuery) -> CacheInspectPage {
        self.inner.run_pending_tasks().await;

        let kw = query
            .keyword
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let qtype_filter = query
            .qtype
            .as_deref()
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty());

        let mut matched: Vec<CacheInspectEntry> = Vec::new();
        for (key, entry) in self.inner.iter() {
            let status = entry.status(self.config.prefetch, &self.prefetch_policy);
            if status == CacheEntryStatus::Expired {
                continue;
            }

            let status_ok = match query.status {
                CacheStatusFilter::All => true,
                CacheStatusFilter::Fresh => {
                    matches!(status, CacheEntryStatus::Fresh | CacheEntryStatus::Prefetch)
                }
                CacheStatusFilter::Lazy => status == CacheEntryStatus::Lazy,
                CacheStatusFilter::Prefetch => status == CacheEntryStatus::Prefetch,
            };
            if !status_ok {
                continue;
            }

            if let Some(ref k) = kw
                && !key.qname.contains(k.as_str())
            {
                continue;
            }

            let qtype_str = key.record_type().to_string();
            if let Some(ref qt) = qtype_filter
                && !qtype_str.eq_ignore_ascii_case(qt)
            {
                continue;
            }

            matched.push(CacheInspectEntry {
                display_key: key.display_key(),
                key: (*key).clone(),
                qname: key.qname.clone(),
                qtype: qtype_str,
                rcode: rcode_mnemonic(entry.rcode.into()),
                status,
                original_ttl: entry.original_ttl,
                remaining_ttl: entry.remaining_ttl(),
                lazy_remaining_secs: entry.lazy_remaining_secs(),
                hits: entry.hits.load(Ordering::Relaxed),
                inserted_at_unix_ms: entry.inserted_at_unix_ms,
                upstream_id: entry.upstream_id.clone(),
            });
        }

        // Deterministic sort: highest hits first, then lowest remaining TTL, then qname.
        matched.sort_by(|a, b| {
            b.hits
                .cmp(&a.hits)
                .then_with(|| a.remaining_ttl.cmp(&b.remaining_ttl))
                .then_with(|| a.display_key.cmp(&b.display_key))
        });

        let total = matched.len();
        let page = query.page.max(1);
        let page_size = query.page_size.clamp(1, 500);
        let start = (page - 1).saturating_mul(page_size);
        let entries = if start >= total {
            Vec::new()
        } else {
            matched.into_iter().skip(start).take(page_size).collect()
        };

        CacheInspectPage {
            total,
            page,
            page_size,
            entries,
        }
    }
}

fn compute_effective_ttls(
    resp: &Message,
    configured_lazy_ttl: u64,
    caps: &RcodeTtlCaps,
) -> (u32, u64) {
    match resp.metadata.response_code {
        ResponseCode::NoError => {
            let ttl = min_ttl(resp)
                .or_else(|| resp.authorities.iter().map(|r| r.ttl).min())
                .unwrap_or(caps.default_negative_ttl);
            (ttl, configured_lazy_ttl)
        }
        ResponseCode::NXDomain => {
            let raw = resp
                .authorities
                .iter()
                .map(|r| r.ttl)
                .min()
                .unwrap_or(caps.default_negative_ttl);
            let capped = raw.min(caps.nxdomain_max_ttl);
            // Keep negative cache lazy window bounded to nxdomain_max_ttl as well.
            (capped, u64::from(capped))
        }
        ResponseCode::ServFail => {
            let capped = caps.servfail_max_ttl;
            (capped, 0)
        }
        _ => {
            let capped = caps.servfail_max_ttl;
            (capped, 0)
        }
    }
}

fn decrement_message_ttls(msg: &mut Message, elapsed_secs: u32) {
    if elapsed_secs == 0 {
        return;
    }
    for rec in msg
        .answers
        .iter_mut()
        .chain(msg.authorities.iter_mut())
        .chain(msg.additionals.iter_mut())
    {
        if rec.record_type() == RecordType::OPT {
            continue;
        }
        rec.ttl = rec.ttl.saturating_sub(elapsed_secs).max(1);
    }
}

fn normalize_evict_domain(domain: &str) -> String {
    let trimmed = domain.trim();
    if trimmed == "." {
        return ".".to_string();
    }
    trimmed
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}
