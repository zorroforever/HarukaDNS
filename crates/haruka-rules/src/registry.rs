use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use haruka_pipeline::{
    PipelineError, PipelineResult, RuleProvider, RuleSetConfig, RuleSetKind, RuleSource,
};
use hickory_proto::rr::RecordType;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};

use crate::adblock::AdBlockMatcher;
use crate::domain_matcher::{DomainMatcher, normalize_rule_domain};
use crate::error::{RulesError, RulesResult};
use crate::geodata::{load_geoip_file, load_geosite_file};
use crate::hosts::HostsMatcher;
use crate::ip_trie::IpPrefixSet;
use crate::redirect::RedirectMatcher;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Compiled in-memory matcher for a single rule set.
#[derive(Debug, Clone)]
pub enum CompiledRuleSet {
    Domain(DomainMatcher),
    Ip(IpPrefixSet),
    Adblock(AdBlockMatcher),
    Hosts(HostsMatcher),
    Redirect(RedirectMatcher),
}

impl CompiledRuleSet {
    pub fn len(&self) -> usize {
        match self {
            Self::Domain(m) => m.len(),
            Self::Ip(m) => m.len(),
            Self::Adblock(m) => m.len(),
            Self::Hosts(m) => m.len(),
            Self::Redirect(m) => m.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Metadata exposed to M4 REST API (`GET /api/v1/rules`) for observability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSetMeta {
    pub id: String,
    pub kind: RuleSetKind,
    pub entry_count: usize,
    pub loaded_at_unix_ms: u64,
    pub source_desc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Immutable snapshot swapped atomically via `ArcSwap`.
#[derive(Debug, Default, Clone)]
pub struct RuleRegistrySnapshot {
    pub sets: HashMap<String, CompiledRuleSet>,
    pub metas: BTreeMap<String, RuleSetMeta>,
    pub version: u64,
}

/// Summary returned by a registry reload operation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReloadReport {
    pub version: u64,
    pub loaded: usize,
    /// `(rule_set_id, error_message)` pairs for sets that failed and kept their previous snapshot.
    pub failed: Vec<(String, String)>,
}

impl ReloadReport {
    pub fn has_errors(&self) -> bool {
        !self.failed.is_empty()
    }
}

/// Handle keeping a `notify` file watcher and its debounced reload task alive.
/// Dropping the handle stops watching and cancels the background task.
pub struct RuleWatcherHandle {
    _watcher: RecommendedWatcher,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl Drop for RuleWatcherHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Quick rule action used by Web Console / REST API (`POST /api/v1/rules/quick-action`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuickRuleAction {
    /// Add AdBlock whitelist exception `@@||domain^`.
    Allow,
    /// Add AdBlock block rule `||domain^`.
    Block,
    /// Add plain domain entry `domain`.
    Gray,
    /// Remove existing entries targeting `domain`.
    Remove,
}

/// Lock-free hot-reloadable registry implementing `haruka_pipeline::RuleProvider`.
pub struct RuleRegistry {
    base_dir: PathBuf,
    configs: RwLock<BTreeMap<String, RuleSetConfig>>,
    reload_lock: Mutex<()>,
    snapshot: Arc<ArcSwap<RuleRegistrySnapshot>>,
    version_seq: AtomicU64,
}

impl RuleRegistry {
    /// Build a new `RuleRegistry` and perform initial compilation of all configured rule sets.
    /// Individual rule set load failures are recorded in metadata rather than panicking.
    pub fn new(base_dir: impl Into<PathBuf>, configs: BTreeMap<String, RuleSetConfig>) -> Self {
        let base_dir = base_dir.into();
        let initial_empty = RuleRegistrySnapshot::default();
        let (initial_snap, _) = compile_snapshot(&base_dir, &configs, &initial_empty, 1);

        Self {
            base_dir,
            configs: RwLock::new(configs),
            reload_lock: Mutex::new(()),
            snapshot: Arc::new(ArcSwap::from_pointee(initial_snap)),
            version_seq: AtomicU64::new(1),
        }
    }

    /// Return the current immutable snapshot (lock-free atomic load).
    pub fn snapshot(&self) -> Arc<RuleRegistrySnapshot> {
        self.snapshot.load_full()
    }

    /// List metadata for all configured rule sets.
    pub fn list_meta(&self) -> Vec<RuleSetMeta> {
        self.snapshot.load().metas.values().cloned().collect()
    }

    /// Reload all rule sets from disk / inline configs and atomically swap the snapshot.
    /// Any rule set that fails to parse retains its previous compiled matcher while recording
    /// `last_error` in its `RuleSetMeta`.
    pub async fn reload(&self) -> ReloadReport {
        let _reload_guard = self.reload_lock.lock().await;
        self.reload_locked().await
    }

    /// Replace the rule set configuration map and immediately reload atomically.
    pub async fn update_configs(&self, new_configs: BTreeMap<String, RuleSetConfig>) -> ReloadReport {
        let _reload_guard = self.reload_lock.lock().await;
        {
            let mut guard = self.configs.write().await;
            *guard = new_configs;
        }
        self.reload_locked().await
    }

    async fn reload_locked(&self) -> ReloadReport {
        let configs = self.configs.read().await.clone();
        let prev = self.snapshot.load_full();
        let next_version = self.version_seq.fetch_add(1, Ordering::SeqCst) + 1;

        let base_dir = self.base_dir.clone();
        let prev_for_blocking = Arc::clone(&prev);
        let (next_snap, report) = tokio::task::spawn_blocking(move || {
            compile_snapshot(&base_dir, &configs, &prev_for_blocking, next_version)
        })
        .await
        .unwrap_or_else(|err| {
            let mut fallback = (*prev).clone();
            fallback.version = next_version;
            (
                fallback,
                ReloadReport {
                    version: next_version,
                    loaded: 0,
                    failed: vec![("__panic__".to_string(), err.to_string())],
                },
            )
        });

        self.snapshot.store(Arc::new(next_snap));
        report
    }

    /// Start a cross-platform `notify` watcher on all file-backed rule set directories,
    /// debouncing filesystem events before triggering an atomic `reload()`.
    pub async fn start_watcher(
        self: &Arc<Self>,
        debounce: Duration,
    ) -> RulesResult<RuleWatcherHandle> {
        let configs = self.configs.read().await.clone();
        let watch_dirs = collect_watch_directories(&self.base_dir, &configs);

        let (tx, mut rx) = mpsc::unbounded_channel::<()>();
        let mut watcher =
            notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
                if let Ok(event) = res
                    && (event.kind.is_modify() || event.kind.is_create() || event.kind.is_remove())
                {
                    let _ = tx.send(());
                }
            })
            .map_err(|err| RulesError::Watcher(err.to_string()))?;

        for dir in &watch_dirs {
            if dir.exists() {
                watcher
                    .watch(dir, RecursiveMode::NonRecursive)
                    .map_err(|err| RulesError::Watcher(format!("{}: {err}", dir.display())))?;
            }
        }

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let registry = Arc::clone(self);
        let debounce = debounce.max(Duration::from_millis(20));

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    maybe_evt = rx.recv() => {
                        if maybe_evt.is_none() {
                            break;
                        }
                        // Coalesce burst of filesystem events over the debounce window.
                        loop {
                            tokio::select! {
                                _ = &mut shutdown_rx => return,
                                _ = tokio::time::sleep(debounce) => break,
                                more = rx.recv() => {
                                    if more.is_none() {
                                        return;
                                    }
                                }
                            }
                        }
                        let report = registry.reload().await;
                        if report.has_errors() {
                            tracing::warn!(
                                version = report.version,
                                failed = ?report.failed,
                                "hot reload completed with rule set errors; previous matchers retained"
                            );
                        } else {
                            tracing::info!(
                                version = report.version,
                                loaded = report.loaded,
                                "hot reloaded rule sets"
                            );
                        }
                    }
                }
            }
        });

        Ok(RuleWatcherHandle {
            _watcher: watcher,
            shutdown_tx: Some(shutdown_tx),
        })
    }
}

#[async_trait]
impl RuleProvider for RuleRegistry {
    async fn match_domain(&self, rule_set_id: &str, domain: &str) -> PipelineResult<bool> {
        let snap = self.snapshot.load();
        match snap.sets.get(rule_set_id) {
            Some(CompiledRuleSet::Domain(m)) => Ok(m.matches(domain)),
            Some(CompiledRuleSet::Adblock(m)) => Ok(m.is_blocked(domain)),
            Some(_) => Err(PipelineError::RuleProvider {
                rule_set_id: rule_set_id.to_string(),
                message: "rule set is not a domain or adblock rule set".to_string(),
            }),
            None => Err(PipelineError::RuleProvider {
                rule_set_id: rule_set_id.to_string(),
                message: "rule set not found in registry".to_string(),
            }),
        }
    }

    async fn match_ip(&self, rule_set_id: &str, ip: IpAddr) -> PipelineResult<bool> {
        let snap = self.snapshot.load();
        match snap.sets.get(rule_set_id) {
            Some(CompiledRuleSet::Ip(m)) => Ok(m.contains(ip)),
            Some(_) => Err(PipelineError::RuleProvider {
                rule_set_id: rule_set_id.to_string(),
                message: "rule set is not an IP rule set".to_string(),
            }),
            None => Err(PipelineError::RuleProvider {
                rule_set_id: rule_set_id.to_string(),
                message: "rule set not found in registry".to_string(),
            }),
        }
    }

    async fn lookup_hosts(
        &self,
        rule_set_id: &str,
        domain: &str,
        qtype: RecordType,
    ) -> PipelineResult<Option<Vec<IpAddr>>> {
        let snap = self.snapshot.load();
        match snap.sets.get(rule_set_id) {
            Some(CompiledRuleSet::Hosts(m)) => Ok(m.lookup(domain, qtype)),
            Some(_) => Err(PipelineError::RuleProvider {
                rule_set_id: rule_set_id.to_string(),
                message: "rule set is not a hosts rule set".to_string(),
            }),
            None => Err(PipelineError::RuleProvider {
                rule_set_id: rule_set_id.to_string(),
                message: "rule set not found in registry".to_string(),
            }),
        }
    }

    async fn lookup_redirect(
        &self,
        rule_set_id: &str,
        domain: &str,
    ) -> PipelineResult<Option<String>> {
        let snap = self.snapshot.load();
        match snap.sets.get(rule_set_id) {
            Some(CompiledRuleSet::Redirect(m)) => Ok(m.lookup(domain)),
            Some(_) => Err(PipelineError::RuleProvider {
                rule_set_id: rule_set_id.to_string(),
                message: "rule set is not a redirect rule set".to_string(),
            }),
            None => Err(PipelineError::RuleProvider {
                rule_set_id: rule_set_id.to_string(),
                message: "rule set not found in registry".to_string(),
            }),
        }
    }
}

/// Atomically write text content to `path` via sibling temp file + flush + rename.
pub fn write_file_atomic(path: &Path, content: &str) -> RulesResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|source| RulesError::Io {
            path: parent.display().to_string(),
            source,
        })?;
    }

    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("rules");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{pid}.{seq}"));

    {
        let mut file = std::fs::File::create(&tmp_path).map_err(|source| RulesError::Io {
            path: tmp_path.display().to_string(),
            source,
        })?;
        file.write_all(content.as_bytes())
            .map_err(|source| RulesError::Io {
                path: tmp_path.display().to_string(),
                source,
            })?;
        file.sync_all().map_err(|source| RulesError::Io {
            path: tmp_path.display().to_string(),
            source,
        })?;
    }

    std::fs::rename(&tmp_path, path).map_err(|source| {
        let _ = std::fs::remove_file(&tmp_path);
        RulesError::Io {
            path: path.display().to_string(),
            source,
        }
    })?;

    Ok(())
}

/// Apply a deduplicated quick rule action (Allow / Block / Gray / Remove) to a rule file
/// and persist atomically via temp file + rename. Returns `true` if file content changed.
pub fn apply_quick_rule_action(
    path: &Path,
    action: QuickRuleAction,
    domain: &str,
) -> RulesResult<bool> {
    let norm = normalize_rule_domain(domain);
    if norm.is_empty() {
        return Err(RulesError::InvalidRuleSet {
            rule_set_id: path.display().to_string(),
            reason: "domain cannot be empty".to_string(),
        });
    }

    let existing = if path.exists() {
        std::fs::read_to_string(path).map_err(|source| RulesError::Io {
            path: path.display().to_string(),
            source,
        })?
    } else {
        String::new()
    };

    let allow_rule = format!("@@||{norm}^");
    let block_rule = format!("||{norm}^");
    let gray_rule = norm.clone();

    let mut lines: Vec<String> = existing.lines().map(ToString::to_string).collect();
    let original_lines = lines.clone();

    // Remove conflicting or duplicate variants for this domain first.
    lines.retain(|line| {
        let trimmed = line.trim();
        !trimmed.eq_ignore_ascii_case(&allow_rule)
            && !trimmed.eq_ignore_ascii_case(&block_rule)
            && !trimmed.eq_ignore_ascii_case(&gray_rule)
    });

    match action {
        QuickRuleAction::Allow => lines.push(allow_rule),
        QuickRuleAction::Block => lines.push(block_rule),
        QuickRuleAction::Gray => lines.push(gray_rule),
        QuickRuleAction::Remove => {}
    }

    if lines == original_lines {
        return Ok(false);
    }

    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    write_file_atomic(path, &out)?;
    Ok(true)
}

fn compile_snapshot(
    base_dir: &Path,
    configs: &BTreeMap<String, RuleSetConfig>,
    prev: &RuleRegistrySnapshot,
    version: u64,
) -> (RuleRegistrySnapshot, ReloadReport) {
    let mut sets = HashMap::with_capacity(configs.len());
    let mut metas = BTreeMap::new();
    let mut report = ReloadReport {
        version,
        loaded: 0,
        failed: Vec::new(),
    };
    let now = now_unix_ms();

    for (id, cfg) in configs {
        let source_desc = describe_source(&cfg.source);
        match compile_single_rule_set(base_dir, id, cfg) {
            Ok(compiled) => {
                let entry_count = compiled.len();
                sets.insert(id.clone(), compiled);
                metas.insert(
                    id.clone(),
                    RuleSetMeta {
                        id: id.clone(),
                        kind: cfg.kind,
                        entry_count,
                        loaded_at_unix_ms: now,
                        source_desc,
                        last_error: None,
                    },
                );
                report.loaded += 1;
            }
            Err(err) => {
                let err_msg = err.to_string();
                report.failed.push((id.clone(), err_msg.clone()));

                // Fail-safe: retain the previous compiled matcher if available.
                if let Some(old_set) = prev.sets.get(id) {
                    sets.insert(id.clone(), old_set.clone());
                }
                let prev_meta = prev.metas.get(id);
                metas.insert(
                    id.clone(),
                    RuleSetMeta {
                        id: id.clone(),
                        kind: cfg.kind,
                        entry_count: prev_meta.map(|m| m.entry_count).unwrap_or(0),
                        loaded_at_unix_ms: prev_meta.map(|m| m.loaded_at_unix_ms).unwrap_or(0),
                        source_desc,
                        last_error: Some(err_msg),
                    },
                );
            }
        }
    }

    (
        RuleRegistrySnapshot {
            sets,
            metas,
            version,
        },
        report,
    )
}

fn compile_single_rule_set(
    base_dir: &Path,
    id: &str,
    cfg: &RuleSetConfig,
) -> RulesResult<CompiledRuleSet> {
    match &cfg.source {
        RuleSource::Geodata { file, tag } => {
            let path = resolve_path(base_dir, file);
            match cfg.kind {
                RuleSetKind::Domain => {
                    let domains = load_geosite_file(&path, tag)?;
                    Ok(CompiledRuleSet::Domain(DomainMatcher::from_geo_domains(
                        &domains,
                    )?))
                }
                RuleSetKind::Ip => {
                    let loaded = load_geoip_file(&path, tag)?;
                    Ok(CompiledRuleSet::Ip(IpPrefixSet::from_nets(
                        &loaded.cidrs,
                        loaded.reverse_match,
                    )))
                }
                other => Err(RulesError::InvalidRuleSet {
                    rule_set_id: id.to_string(),
                    reason: format!("geodata source is unsupported for kind {other:?}"),
                }),
            }
        }
        RuleSource::File { path } => {
            let full_path = resolve_path(base_dir, path);
            let text = std::fs::read_to_string(&full_path).map_err(|source| RulesError::Io {
                path: full_path.display().to_string(),
                source,
            })?;
            compile_text_rule_set(cfg.kind, &text)
        }
        RuleSource::Inline { entries } => {
            let text = entries.join("\n");
            compile_text_rule_set(cfg.kind, &text)
        }
        RuleSource::Subscription {
            cache_path, url, ..
        } => {
            if let Some(cache) = cache_path {
                let full_path = resolve_path(base_dir, cache);
                if full_path.exists() {
                    let text =
                        std::fs::read_to_string(&full_path).map_err(|source| RulesError::Io {
                            path: full_path.display().to_string(),
                            source,
                        })?;
                    return compile_text_rule_set(cfg.kind, &text);
                }
            }
            // Subscription not yet downloaded locally: initialize empty matcher cleanly until M4 updater fetches it.
            tracing::debug!(rule_set_id = %id, url = %url, "subscription cache not present yet; initializing empty rule set");
            compile_text_rule_set(cfg.kind, "")
        }
    }
}

fn compile_text_rule_set(kind: RuleSetKind, text: &str) -> RulesResult<CompiledRuleSet> {
    match kind {
        RuleSetKind::Domain => Ok(CompiledRuleSet::Domain(DomainMatcher::from_text(text)?)),
        RuleSetKind::Ip => Ok(CompiledRuleSet::Ip(IpPrefixSet::from_text(text)?)),
        RuleSetKind::Adblock => Ok(CompiledRuleSet::Adblock(AdBlockMatcher::from_text(text)?)),
        RuleSetKind::Hosts => Ok(CompiledRuleSet::Hosts(HostsMatcher::from_text(text)?)),
        RuleSetKind::Redirect => Ok(CompiledRuleSet::Redirect(RedirectMatcher::from_text(text)?)),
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

fn collect_watch_directories(
    base_dir: &Path,
    configs: &BTreeMap<String, RuleSetConfig>,
) -> HashSet<PathBuf> {
    let mut dirs = HashSet::new();
    for cfg in configs.values() {
        let maybe_file = match &cfg.source {
            RuleSource::File { path } => Some(resolve_path(base_dir, path)),
            RuleSource::Geodata { file, .. } => Some(resolve_path(base_dir, file)),
            RuleSource::Subscription {
                cache_path: Some(cache),
                ..
            } => Some(resolve_path(base_dir, cache)),
            _ => None,
        };
        if let Some(file_path) = maybe_file
            && let Some(parent) = file_path.parent()
            && !parent.as_os_str().is_empty()
        {
            dirs.insert(parent.to_path_buf());
        }
    }
    dirs
}

fn describe_source(source: &RuleSource) -> String {
    match source {
        RuleSource::Geodata { file, tag } => format!("geodata:{file}#{tag}"),
        RuleSource::File { path } => format!("file:{path}"),
        RuleSource::Inline { entries } => format!("inline:{} entries", entries.len()),
        RuleSource::Subscription { url, .. } => format!("subscription:{url}"),
    }
}
