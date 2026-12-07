use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use dashmap::DashMap;
use haruka_cache::{
    CacheError, CacheManager, CacheRefreshCallback, CacheResult, PrefetchSchedulerHandle,
    ScopedCacheKey,
};
use haruka_pipeline::{
    CacheLookupResult, CacheProvider, ConfigMode, HarukaConfig, PipelineExecutor, PipelineResult,
    PipelineRuntimeDeps, RuleSetConfig, RuleSource, compile_preset, validate_config,
};
use haruka_proto::{DnsPacket, InboundProtocol, QueryContext};
use haruka_rules::{
    AdBlockMatcher, DomainMatcher, HostsMatcher, IpPrefixSet, RedirectMatcher, RuleRegistry,
    RuleWatcherHandle, write_file_atomic,
};
use haruka_pipeline::RuleSetKind;
use haruka_server::{RuntimeSnapshot, SharedRuntime};
use haruka_upstream::UpstreamPoolManager;
use hickory_proto::op::Message;
use tokio::sync::{Mutex, RwLock};

use crate::auth::{AuthManager, redact_config};
use crate::error::{ApiError, ApiResult};
use crate::geodata::{GeoDataManager, resolve_within_data_dir};
use crate::observer::MetricsObserver;

/// Runtime handles swapped atomically alongside `SharedRuntime` on `/api/v1/config/apply`.
pub struct RuntimeSubsystems {
    pub rules: Arc<RuleRegistry>,
    pub cache: Arc<CacheManager>,
    pub upstreams: Arc<UpstreamPoolManager>,
    pub watcher: Option<RuleWatcherHandle>,
    pub prefetch_handles: Vec<PrefetchSchedulerHandle>,
}

/// Shared application state injected into all Axum REST & WebSocket handlers.
pub struct ApiState {
    pub data_dir: PathBuf,
    pub config_path: Option<PathBuf>,
    pub enable_watchers: bool,
    pub runtime: SharedRuntime,
    pub auth: Arc<AuthManager>,
    pub observer: Arc<MetricsObserver>,
    pub geodata: Arc<GeoDataManager>,
    pub subsystems: RwLock<RuntimeSubsystems>,
    pub file_locks: DashMap<PathBuf, Arc<Mutex<()>>>,
    pub apply_lock: Mutex<()>,
}

/// Directory and watcher options passed to `ApiState::new`.
#[derive(Debug, Clone)]
pub struct ApiInitOptions {
    pub data_dir: PathBuf,
    pub config_path: Option<PathBuf>,
    pub enable_watchers: bool,
}

impl ApiState {
    pub async fn new(
        opts: ApiInitOptions,
        runtime: SharedRuntime,
        auth: Arc<AuthManager>,
        observer: Arc<MetricsObserver>,
        rules: Arc<RuleRegistry>,
        cache: Arc<CacheManager>,
        upstreams: Arc<UpstreamPoolManager>,
    ) -> Arc<Self> {
        let geodata = Arc::new(GeoDataManager::new(
            opts.data_dir.clone(),
            Arc::clone(&observer),
        ));
        let (watcher, prefetch_handles) = start_background_handles(
            opts.enable_watchers,
            &rules,
            &cache,
            &runtime,
        )
        .await;

        Arc::new(Self {
            data_dir: opts.data_dir,
            config_path: opts.config_path,
            enable_watchers: opts.enable_watchers,
            runtime,
            auth,
            observer,
            geodata,
            subsystems: RwLock::new(RuntimeSubsystems {
                rules,
                cache,
                upstreams,
                watcher,
                prefetch_handles,
            }),
            file_locks: DashMap::new(),
            apply_lock: Mutex::new(()),
        })
    }

    pub fn current_config(&self) -> Arc<HarukaConfig> {
        Arc::clone(&self.runtime.load().config)
    }

    pub async fn rules_registry(&self) -> Arc<RuleRegistry> {
        Arc::clone(&self.subsystems.read().await.rules)
    }

    pub async fn cache_manager(&self) -> Arc<CacheManager> {
        Arc::clone(&self.subsystems.read().await.cache)
    }

    pub async fn upstream_pool(&self) -> Arc<UpstreamPoolManager> {
        Arc::clone(&self.subsystems.read().await.upstreams)
    }

    pub fn path_mutex(&self, path: &Path) -> Arc<Mutex<()>> {
        self.file_locks
            .entry(path.to_path_buf())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// Parse candidate config text (JSON or YAML), optionally recompile Preset, and validate.
    pub fn prepare_candidate_config(&self, mut cfg: HarukaConfig) -> ApiResult<HarukaConfig> {
        if cfg.mode == ConfigMode::Preset {
            cfg.pipelines
                .insert("main".to_string(), compile_preset(&cfg.preset_profile));
        }

        let report = validate_config(&cfg);
        if !report.is_valid() {
            return Err(ApiError::Validation(Box::new(report)));
        }

        Ok(cfg)
    }

    /// Zero-downtime hot reload: validate -> recompile Preset -> construct RuleRegistry,
    /// CacheManager, UpstreamPoolManager, PipelineExecutors -> `ArcSwap::store` -> persist config file.
    /// Any failure aborts before touching the active snapshot or subsystems.
    pub async fn apply_config(&self, candidate: HarukaConfig) -> ApiResult<HarukaConfig> {
        let _apply_guard = self.apply_lock.lock().await;

        let mut cfg = self.prepare_candidate_config(candidate)?;
        // Never allow redacted/submitted config payload to wipe live auth secrets.
        cfg.auth = self.auth.snapshot().await;

        let new_upstreams = Arc::new(
            UpstreamPoolManager::from_configs(&cfg.upstream_groups, &cfg.proxies)
                .map_err(|e| ApiError::BadRequest(format!("upstream init failed: {e}")))?,
        );

        let new_rules = Arc::new(RuleRegistry::new(&self.data_dir, cfg.rule_sets.clone()));
        let new_cache = Arc::new(CacheManager::from_configs(&self.data_dir, &cfg.caches));
        if let Err(err) = new_cache.load_all().await {
            tracing::warn!(error = %err, "cache dump load warning during config apply");
        }

        let deps = PipelineRuntimeDeps::new(
            Arc::clone(&new_rules) as Arc<dyn haruka_pipeline::RuleProvider>,
            Arc::clone(&new_cache) as Arc<dyn haruka_pipeline::CacheProvider>,
            Arc::clone(&new_upstreams) as Arc<dyn haruka_pipeline::UpstreamProvider>,
        );

        let cfg_arc = Arc::new(cfg.clone());
        let new_snap = RuntimeSnapshot::compile(
            Arc::clone(&cfg_arc),
            deps,
            Some(Arc::clone(&self.observer) as Arc<dyn haruka_server::QueryObserver>),
        )
        .map_err(|report| ApiError::Validation(Box::new(report)))?;

        // Persist config file atomically (with auth secrets redacted) before committing snapshot,
        // so write errors never leave live memory out of sync with disk.
        if let Some(ref cfg_path) = self.config_path {
            let safe_cfg = redact_config(&cfg);
            let serialized = if cfg_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json"))
            {
                safe_cfg
                    .to_json_string_pretty()
                    .map_err(|e| ApiError::Internal(format!("config json encode failed: {e}")))?
            } else {
                safe_cfg
                    .to_yaml_string()
                    .map_err(|e| ApiError::Internal(format!("config yaml encode failed: {e}")))?
            };
            write_file_atomic(cfg_path, &serialized).map_err(|e| {
                ApiError::Internal(format!("failed writing {}: {e}", cfg_path.display()))
            })?;
        }

        // Atomic swap!
        self.runtime.store(Arc::new(new_snap));

        let (watcher, prefetch_handles) = start_background_handles(
            self.enable_watchers,
            &new_rules,
            &new_cache,
            &self.runtime,
        )
        .await;

        {
            let mut sub = self.subsystems.write().await;
            sub.rules = new_rules;
            sub.cache = new_cache;
            sub.upstreams = new_upstreams;
            // Dropping previous handles stops old watcher/prefetch loops cleanly.
            sub.watcher = watcher;
            sub.prefetch_handles = prefetch_handles;
        }

        Ok(redact_config(&cfg))
    }

    pub fn validate_rule_text(kind: RuleSetKind, text: &str) -> ApiResult<()> {
        let res = match kind {
            RuleSetKind::Domain => DomainMatcher::from_text(text).map(|_| ()),
            RuleSetKind::Ip => IpPrefixSet::from_text(text).map(|_| ()),
            RuleSetKind::Adblock => AdBlockMatcher::from_text(text).map(|_| ()),
            RuleSetKind::Hosts => HostsMatcher::from_text(text).map(|_| ()),
            RuleSetKind::Redirect => RedirectMatcher::from_text(text).map(|_| ()),
        };
        res.map_err(|e| ApiError::BadRequest(format!("invalid rule syntax: {e}")))
    }

    pub fn resolve_rule_file_path(
        &self,
        rule_set_id: &str,
        cfg: &RuleSetConfig,
    ) -> ApiResult<PathBuf> {
        let rel = match &cfg.source {
            RuleSource::File { path } => path,
            RuleSource::Subscription {
                cache_path: Some(path),
                ..
            } => path,
            RuleSource::Geodata { .. } => {
                return Err(ApiError::BadRequest(format!(
                    "rule set '{rule_set_id}' is binary geodata and cannot be edited as text"
                )));
            }
            RuleSource::Inline { .. } => {
                return Err(ApiError::BadRequest(format!(
                    "rule set '{rule_set_id}' uses inline entries rather than a file"
                )));
            }
            RuleSource::Subscription {
                cache_path: None, ..
            } => {
                return Err(ApiError::BadRequest(format!(
                    "rule set '{rule_set_id}' has no local cache_path"
                )));
            }
        };
        resolve_within_data_dir(&self.data_dir, rel)
    }

    /// Update inline rule set entries inside live config & registry without touching unrelated state.
    pub async fn update_inline_rule_entries(
        &self,
        rule_set_id: &str,
        kind: RuleSetKind,
        entries: Vec<String>,
    ) -> ApiResult<()> {
        let text = entries.join("\n");
        Self::validate_rule_text(kind, &text)?;

        let mut cfg = (*self.current_config()).clone();
        let Some(rs) = cfg.rule_sets.get_mut(rule_set_id) else {
            return Err(ApiError::NotFound(format!("rule set '{rule_set_id}' not found")));
        };
        rs.source = RuleSource::Inline { entries };
        self.apply_config(cfg).await?;
        Ok(())
    }

    pub fn list_rule_sources(cfg: &HarukaConfig) -> BTreeMap<String, RuleSource> {
        cfg.rule_sets
            .iter()
            .map(|(k, v)| (k.clone(), v.source.clone()))
            .collect()
    }
}

/// Callback used by `haruka-cache` background prefetch / lazy refresh / manual `refresh_entry`.
pub struct RuntimeCacheRefresher {
    runtime: Arc<ArcSwap<RuntimeSnapshot>>,
}

impl RuntimeCacheRefresher {
    pub fn new(runtime: SharedRuntime) -> Self {
        Self { runtime }
    }
}

/// No-op cache provider used during background/manual cache refreshes so re-running
/// the real routing pipeline obeys all split-DNS rules (`custom_direct`, `custom_proxy`,
/// `geosite_cn`, `fallback`, `response_modifier`) without recursing back into the cache.
struct BypassCacheProvider;

#[async_trait]
impl CacheProvider for BypassCacheProvider {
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

#[async_trait]
impl CacheRefreshCallback for RuntimeCacheRefresher {
    async fn refresh(&self, key: &ScopedCacheKey) -> CacheResult<Option<(Message, Option<String>)>> {
        let snap = self.runtime.load_full();
        let Some(executor) = snap
            .executors
            .get("main")
            .or_else(|| snap.executors.values().next())
        else {
            return Ok(None);
        };

        let req = DnsPacket::new_query(0x5A5A, &key.qname, key.record_type())
            .map_err(|e| CacheError::Refresh(e.to_string()))?
            .into_message();
        let client_ip = key
            .client_cidr
            .map(|(ip, _)| ip)
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let mut ctx = QueryContext::from_message(
            req,
            client_ip,
            key.protocol.unwrap_or(InboundProtocol::InternalTest),
        )
        .map_err(|e| CacheError::Refresh(e.to_string()))?;
        ctx.ecs = key.ecs_subnet;

        let bypass_deps = PipelineRuntimeDeps::new(
            Arc::clone(&snap.deps.rules),
            Arc::new(BypassCacheProvider),
            Arc::clone(&snap.deps.upstreams),
        );
        let refresh_executor =
            PipelineExecutor::new_unchecked(executor.graph().clone(), bypass_deps)
                .map_err(|e| CacheError::Refresh(e.to_string()))?;

        refresh_executor
            .execute(&mut ctx)
            .await
            .map_err(|e| CacheError::Refresh(e.to_string()))?;

        if ctx.dropped {
            return Ok(None);
        }

        let upstream_id = ctx.tags.get("upstream_id").cloned();
        Ok(ctx.response.map(|msg| (msg, upstream_id)))
    }
}

pub async fn start_background_handles(
    enable_watchers: bool,
    rules: &Arc<RuleRegistry>,
    cache: &Arc<CacheManager>,
    runtime: &SharedRuntime,
) -> (Option<RuleWatcherHandle>, Vec<PrefetchSchedulerHandle>) {
    let refresher: Arc<dyn CacheRefreshCallback> =
        Arc::new(RuntimeCacheRefresher::new(Arc::clone(runtime)));
    let mut prefetch_handles = Vec::new();
    for id in cache.cache_ids() {
        if let Some(sc) = cache.get_cache(&id) {
            sc.set_refresh_callback(Arc::clone(&refresher)).await;
            if enable_watchers && sc.config().prefetch {
                prefetch_handles.push(sc.spawn_prefetch_loop(Arc::clone(&refresher)));
            }
        }
    }

    let watcher = if enable_watchers {
        match rules.start_watcher(Duration::from_millis(250)).await {
            Ok(h) => Some(h),
            Err(err) => {
                tracing::warn!(error = %err, "failed to start rule file watcher");
                None
            }
        }
    } else {
        None
    };

    (watcher, prefetch_handles)
}
