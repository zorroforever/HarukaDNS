use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use haruka_pipeline::{CacheConfig, CacheLookupResult, CacheProvider, PipelineError, PipelineResult};
use haruka_proto::QueryContext;
use hickory_proto::op::Message;

use crate::error::CacheResult;
use crate::persistence::LoadDumpOutcome;
use crate::store::{CacheStats, PrefetchPolicy, RcodeTtlCaps, ScopedCache};

/// Manages all named `ScopedCache` instances configured in `HarukaConfig.caches`
/// and implements `haruka_pipeline::CacheProvider`.
pub struct CacheManager {
    base_dir: PathBuf,
    caches: HashMap<String, Arc<ScopedCache>>,
}

impl CacheManager {
    /// Build a `CacheManager` from a map of named `CacheConfig` definitions.
    pub fn from_configs(
        base_dir: impl Into<PathBuf>,
        configs: &BTreeMap<String, CacheConfig>,
    ) -> Self {
        Self::from_configs_with_policies(
            base_dir,
            configs,
            RcodeTtlCaps::default(),
            PrefetchPolicy::default(),
        )
    }

    /// Build a `CacheManager` with custom RCODE TTL ceilings and prefetch tuning.
    pub fn from_configs_with_policies(
        base_dir: impl Into<PathBuf>,
        configs: &BTreeMap<String, CacheConfig>,
        rcode_caps: RcodeTtlCaps,
        prefetch_policy: PrefetchPolicy,
    ) -> Self {
        let mut caches = HashMap::with_capacity(configs.len());
        for (id, cfg) in configs {
            caches.insert(
                id.clone(),
                Arc::new(ScopedCache::with_policies(
                    id.clone(),
                    cfg.clone(),
                    rcode_caps,
                    prefetch_policy,
                )),
            );
        }
        Self {
            base_dir: base_dir.into(),
            caches,
        }
    }

    /// Insert or replace a named `ScopedCache` instance.
    pub fn insert(&mut self, cache: Arc<ScopedCache>) {
        self.caches.insert(cache.id().to_string(), cache);
    }

    /// Look up a named `ScopedCache` instance.
    pub fn get_cache(&self, cache_id: &str) -> Option<Arc<ScopedCache>> {
        self.caches.get(cache_id).cloned()
    }

    /// Return all cache IDs registered in this manager.
    pub fn cache_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.caches.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Aggregate statistics across all managed caches.
    pub async fn all_stats(&self) -> Vec<CacheStats> {
        let mut out = Vec::with_capacity(self.caches.len());
        for id in self.cache_ids() {
            if let Some(cache) = self.caches.get(&id) {
                out.push(cache.stats().await);
            }
        }
        out
    }

    /// Load persistence dumps for all caches that have `persistence` configured.
    pub async fn load_all(&self) -> CacheResult<BTreeMap<String, LoadDumpOutcome>> {
        let mut outcomes = BTreeMap::new();
        for (id, cache) in &self.caches {
            if let Some(persist) = &cache.config().persistence {
                let path = resolve_path(&self.base_dir, &persist.path);
                let outcome = cache.load_from_file(&path).await?;
                outcomes.insert(id.clone(), outcome);
            }
        }
        Ok(outcomes)
    }

    /// Persist all caches that have `persistence` configured.
    pub async fn save_all(&self) -> CacheResult<BTreeMap<String, usize>> {
        let mut counts = BTreeMap::new();
        for (id, cache) in &self.caches {
            if let Some(persist) = &cache.config().persistence {
                let path = resolve_path(&self.base_dir, &persist.path);
                let saved = cache.save_to_file(&path).await?;
                counts.insert(id.clone(), saved);
            }
        }
        Ok(counts)
    }

    /// Evict all cached entries matching `domain` across every managed cache, QType, and scope.
    pub async fn evict_domain(&self, domain: &str) -> usize {
        let mut total = 0usize;
        for cache in self.caches.values() {
            total += cache.evict_domain(domain).await;
        }
        total
    }

    /// Flush all managed caches.
    pub async fn flush_all(&self) {
        for cache in self.caches.values() {
            cache.flush().await;
        }
    }
}

#[async_trait]
impl CacheProvider for CacheManager {
    async fn get(
        &self,
        cache_id: &str,
        node_id: &str,
        ctx: &QueryContext,
    ) -> PipelineResult<CacheLookupResult> {
        let cache = self
            .caches
            .get(cache_id)
            .ok_or_else(|| PipelineError::CacheProvider {
                cache_id: cache_id.to_string(),
                message: "cache not found in CacheManager".to_string(),
            })?;

        cache
            .get_with_background_refresh(node_id, ctx)
            .await
            .map_err(|err| PipelineError::CacheProvider {
                cache_id: cache_id.to_string(),
                message: err.to_string(),
            })
    }

    async fn put(
        &self,
        cache_id: &str,
        node_id: &str,
        ctx: &QueryContext,
        response: &Message,
    ) -> PipelineResult<()> {
        let cache = self
            .caches
            .get(cache_id)
            .ok_or_else(|| PipelineError::CacheProvider {
                cache_id: cache_id.to_string(),
                message: "cache not found in CacheManager".to_string(),
            })?;

        cache
            .put(node_id, ctx, response)
            .await
            .map_err(|err| PipelineError::CacheProvider {
                cache_id: cache_id.to_string(),
                message: err.to_string(),
            })
    }
}

fn resolve_path(base_dir: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}
