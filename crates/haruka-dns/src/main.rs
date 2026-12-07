use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use haruka_api::{
    ApiInitOptions, ApiState, AuthManager, MetricsObserver, build_api_router, redact_config,
};
use haruka_cache::CacheManager;
use haruka_pipeline::{
    CachePersistenceConfig, ConfigMode, HarukaConfig, PipelineRuntimeDeps, PresetProfile,
    RuleSetConfig, RuleSetKind, RuleSource, compile_preset_for_config, compile_preset_to_config,
    validate_config,
};
use haruka_rules::{
    GeoIp, GeoIpList, GeoSite, GeoSiteList, RuleRegistry, encode_geoip_list, encode_geosite_list,
    write_file_atomic,
};
use haruka_server::{RuntimeSnapshot, ServerManager};
use haruka_upstream::{UpstreamPoolManager, install_crypto_provider};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "haruka-dns", version, about = "HarukaDNS standalone DNS engine")]
struct Cli {
    /// Persistent workspace directory for config.yaml, auth.json, rules, geodata, and cache.dump.
    #[arg(long, env = "HARUKA_DATA_DIR", default_value = "./data")]
    data_dir: PathBuf,

    /// Explicit configuration file path (defaults to <data-dir>/config.yaml).
    #[arg(long, env = "HARUKA_CONFIG")]
    config: Option<PathBuf>,

    /// Web Console & Control Plane REST/WS bind address.
    #[arg(long, env = "HARUKA_API_LISTEN", default_value = "0.0.0.0:9090")]
    api_listen: SocketAddr,

    /// Log filter level (overridden by RUST_LOG when set).
    #[arg(long, env = "HARUKA_LOG_LEVEL", default_value = "info")]
    log_level: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    init_tracing(&cli.log_level);

    install_crypto_provider();

    let data_dir = cli.data_dir;
    let config_path = cli.config.unwrap_or_else(|| data_dir.join("config.yaml"));
    let cfg = bootstrap_data_dir(&data_dir, &config_path)?;

    let auth_path = data_dir.join("auth.json");
    let auth = Arc::new(AuthManager::load_or_init(Some(auth_path.clone()), cfg.auth.clone())?);
    if !auth_path.exists() {
        let initial_json = serde_json::to_string_pretty(&auth.snapshot().await)?;
        write_file_atomic(&auth_path, &initial_json)?;
    }

    let observer = Arc::new(MetricsObserver::default());
    let rules = Arc::new(RuleRegistry::new(&data_dir, cfg.rule_sets.clone()));
    let cache = Arc::new(CacheManager::from_configs(&data_dir, &cfg.caches));
    match cache.load_all().await {
        Ok(outcomes) => tracing::info!(outcomes = ?outcomes, "cache persistence startup complete"),
        Err(err) => tracing::warn!(error = %err, "failed to load cache dump; starting fresh"),
    }

    let upstreams = Arc::new(UpstreamPoolManager::from_configs(
        &cfg.upstream_groups,
        &cfg.proxies,
    )?);

    let deps = PipelineRuntimeDeps::new(
        Arc::clone(&rules) as Arc<dyn haruka_pipeline::RuleProvider>,
        Arc::clone(&cache) as Arc<dyn haruka_pipeline::CacheProvider>,
        Arc::clone(&upstreams) as Arc<dyn haruka_pipeline::UpstreamProvider>,
    );

    let cfg_arc = Arc::new(cfg);
    let snapshot = RuntimeSnapshot::compile(
        Arc::clone(&cfg_arc),
        deps,
        Some(Arc::clone(&observer) as Arc<dyn haruka_server::QueryObserver>),
    )
    .map_err(|report| format!("configuration validation failed: {report:?}"))?;
    let shared_runtime = snapshot.into_shared();

    let api_state = ApiState::new(
        ApiInitOptions {
            data_dir: data_dir.clone(),
            config_path: Some(config_path.clone()),
            enable_watchers: true,
        },
        shared_runtime.clone(),
        auth,
        observer,
        rules,
        cache,
        upstreams,
    )
    .await;

    let shutdown = CancellationToken::new();

    // Periodic cache dump saver.
    let save_interval_secs = cfg_arc
        .caches
        .values()
        .filter_map(|c| c.persistence.as_ref().map(|p| p.save_interval_secs))
        .filter(|&s| s > 0)
        .min()
        .unwrap_or(300);
    let persist_handle = spawn_periodic_cache_saver(
        Arc::clone(&api_state),
        Duration::from_secs(save_interval_secs),
        shutdown.child_token(),
    );

    // Start all configured inbound DNS listeners (Do53/DoT/DoH/DoQ).
    let listeners_cfg = shared_runtime.load().config.listeners.clone();
    let dns_servers = ServerManager::start(&listeners_cfg, shared_runtime.clone()).await?;
    tracing::info!(bound = ?dns_servers.bound_addrs(), "inbound DNS servers ready");

    // Start Control Plane HTTP/WebSocket server + embedded SPA.
    let api_listener = TcpListener::bind(cli.api_listen).await?;
    tracing::info!(addr = %api_listener.local_addr()?, "control plane API listening");
    let app = build_api_router(Arc::clone(&api_state));
    let api_shutdown = shutdown.child_token();
    let api_task = tokio::spawn(async move {
        if let Err(err) = axum::serve(api_listener, app)
            .with_graceful_shutdown(async move {
                api_shutdown.cancelled().await;
            })
            .await
        {
            tracing::error!(error = %err, "control plane HTTP server exited with error");
        }
    });

    wait_for_shutdown_signal().await;
    tracing::info!("shutdown signal received; draining listeners and persisting cache");
    shutdown.cancel();

    let _ = api_task.await;
    let _ = persist_handle.await;
    dns_servers.shutdown().await;

    match api_state.cache_manager().await.save_all().await {
        Ok(counts) => tracing::info!(saved = ?counts, "persisted cache dumps before exit"),
        Err(err) => tracing::warn!(error = %err, "failed saving cache dump on shutdown"),
    }

    Ok(())
}

fn init_tracing(default_level: &str) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(default_level));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

/// Build an out-of-the-box starter `HarukaConfig` whose rule, geodata, and cache paths
/// resolve cleanly inside `data_dir`.
pub fn build_starter_config() -> HarukaConfig {
    let profile = PresetProfile::default();
    let mut cfg = compile_preset_to_config(&profile);

    cfg.rule_sets.insert(
        profile.hosts_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Hosts,
            source: RuleSource::File {
                path: "rules/hosts.txt".to_string(),
            },
        },
    );
    cfg.rule_sets.insert(
        profile.redirect_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Redirect,
            source: RuleSource::File {
                path: "rules/redirect.txt".to_string(),
            },
        },
    );
    cfg.rule_sets.insert(
        profile.adblock_rule_set.clone(),
        RuleSetConfig {
            kind: RuleSetKind::Adblock,
            source: RuleSource::File {
                path: "rules/adblock.txt".to_string(),
            },
        },
    );
    if !profile.custom_direct_rule_set.trim().is_empty() {
        cfg.rule_sets.insert(
            profile.custom_direct_rule_set.clone(),
            RuleSetConfig {
                kind: RuleSetKind::Domain,
                source: RuleSource::File {
                    path: "rules/direct.txt".to_string(),
                },
            },
        );
    }
    if !profile.custom_proxy_rule_set.trim().is_empty() {
        cfg.rule_sets.insert(
            profile.custom_proxy_rule_set.clone(),
            RuleSetConfig {
                kind: RuleSetKind::Domain,
                source: RuleSource::File {
                    path: "rules/proxy.txt".to_string(),
                },
            },
        );
    }

    for rs in cfg.rule_sets.values_mut() {
        if let RuleSource::Geodata { file, .. } = &mut rs.source {
            if file.ends_with("geosite.dat") {
                *file = "geosite.dat".to_string();
            } else if file.ends_with("geoip.dat") {
                *file = "geoip.dat".to_string();
            }
        }
    }

    if let Some(cache_cfg) = cfg.caches.get_mut(&profile.cache_id) {
        cache_cfg.persistence = Some(CachePersistenceConfig {
            path: "cache.dump".to_string(),
            save_interval_secs: 300,
            zstd_level: 3,
        });
    }

    redact_config(&cfg)
}

/// Initialize `data_dir` (starter `config.yaml`, `rules/*.txt`, minimal `.dat` placeholders if missing)
/// and load/validate the resulting `HarukaConfig`.
pub fn bootstrap_data_dir(
    data_dir: &Path,
    config_path: &Path,
) -> Result<HarukaConfig, Box<dyn std::error::Error>> {
    std::fs::create_dir_all(data_dir)?;
    std::fs::create_dir_all(data_dir.join("rules"))?;

    ensure_starter_rule_files(data_dir)?;

    if !config_path.exists() {
        let starter = build_starter_config();
        let text = if config_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            starter.to_json_string_pretty()?
        } else {
            starter.to_yaml_string()?
        };
        write_file_atomic(config_path, &text)?;
        tracing::info!(path = %config_path.display(), "initialized default HarukaDNS config");
    }

    let raw = std::fs::read_to_string(config_path)?;
    let mut cfg = if config_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
    {
        HarukaConfig::from_json_str(&raw)?
    } else {
        HarukaConfig::from_yaml_str(&raw)?
    };

    // Backfill custom_direct / custom_proxy on legacy configs without overwriting user listeners/upstreams.
    let direct_id = cfg.preset_profile.custom_direct_rule_set.trim().to_string();
    if !direct_id.is_empty() && !cfg.rule_sets.contains_key(&direct_id) {
        cfg.rule_sets.insert(
            direct_id,
            RuleSetConfig {
                kind: RuleSetKind::Domain,
                source: RuleSource::File {
                    path: "rules/direct.txt".to_string(),
                },
            },
        );
    }
    let proxy_id = cfg.preset_profile.custom_proxy_rule_set.trim().to_string();
    if !proxy_id.is_empty() && !cfg.rule_sets.contains_key(&proxy_id) {
        cfg.rule_sets.insert(
            proxy_id,
            RuleSetConfig {
                kind: RuleSetKind::Domain,
                source: RuleSource::File {
                    path: "rules/proxy.txt".to_string(),
                },
            },
        );
    }

    if cfg.mode == ConfigMode::Preset {
        cfg.pipelines
            .insert("main".to_string(), compile_preset_for_config(&cfg));
    }

    let report = validate_config(&cfg);
    if !report.is_valid() {
        return Err(format!("invalid config at {}: {report:?}", config_path.display()).into());
    }

    Ok(cfg)
}

fn ensure_starter_rule_files(data_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let hosts_path = data_dir.join("rules/hosts.txt");
    if !hosts_path.exists() {
        write_file_atomic(&hosts_path, "# HarukaDNS static hosts\n")?;
    }
    let redirect_path = data_dir.join("rules/redirect.txt");
    if !redirect_path.exists() {
        write_file_atomic(&redirect_path, "# HarukaDNS domain CNAME redirects\n")?;
    }
    let adblock_path = data_dir.join("rules/adblock.txt");
    if !adblock_path.exists() {
        write_file_atomic(&adblock_path, "! HarukaDNS AdBlock rules\n")?;
    }
    let direct_path = data_dir.join("rules/direct.txt");
    if !direct_path.exists() {
        write_file_atomic(&direct_path, "# HarukaDNS custom direct domain rules\n")?;
    }
    let proxy_path = data_dir.join("rules/proxy.txt");
    if !proxy_path.exists() {
        write_file_atomic(&proxy_path, "# HarukaDNS custom proxy domain rules\n")?;
    }

    let geosite_path = data_dir.join("geosite.dat");
    if !geosite_path.exists() {
        let minimal = GeoSiteList {
            entry: vec![
                GeoSite {
                    country_code: "CN".to_string(),
                    domain: Vec::new(),
                },
                GeoSite {
                    country_code: "GEOLOCATION-!CN".to_string(),
                    domain: Vec::new(),
                },
                GeoSite {
                    country_code: "APPLE-CN".to_string(),
                    domain: Vec::new(),
                },
                GeoSite {
                    country_code: "CATEGORY-ENTERTAINMENT".to_string(),
                    domain: Vec::new(),
                },
            ],
        };
        std::fs::write(&geosite_path, encode_geosite_list(&minimal))?;
    }

    let geoip_path = data_dir.join("geoip.dat");
    if !geoip_path.exists() {
        let minimal = GeoIpList {
            entry: vec![GeoIp {
                country_code: "CN".to_string(),
                cidr: Vec::new(),
                reverse_match: false,
            }],
        };
        std::fs::write(&geoip_path, encode_geoip_list(&minimal))?;
    }

    Ok(())
}

fn spawn_periodic_cache_saver(
    api_state: Arc<ApiState>,
    interval: Duration,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval.max(Duration::from_secs(10)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate first tick so initial boot does not redundantly re-dump.
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = ticker.tick() => {
                    if let Err(err) = api_state.cache_manager().await.save_all().await {
                        tracing::warn!(error = %err, "periodic cache persistence failed");
                    }
                }
            }
        }
    })
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_creates_starter_config_rules_and_valid_geodata() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.yaml");
        let cfg = bootstrap_data_dir(dir.path(), &cfg_path).unwrap();

        assert!(cfg_path.exists());
        assert!(dir.path().join("rules/hosts.txt").exists());
        assert!(dir.path().join("rules/redirect.txt").exists());
        assert!(dir.path().join("rules/adblock.txt").exists());
        assert!(dir.path().join("rules/direct.txt").exists());
        assert!(dir.path().join("rules/proxy.txt").exists());
        assert!(dir.path().join("geosite.dat").exists());
        assert!(dir.path().join("geoip.dat").exists());
        assert!(cfg.rule_sets.contains_key("custom_direct"));
        assert!(cfg.rule_sets.contains_key("custom_proxy"));

        let registry = RuleRegistry::new(dir.path(), cfg.rule_sets.clone());
        let report = futures_check_reload(&registry);
        assert!(!report.has_errors(), "starter rule sets should load cleanly: {report:?}");
    }

    #[test]
    fn bootstrap_backfills_custom_direct_and_proxy_on_legacy_config_without_overwriting_user_settings() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.yaml");

        // Legacy preset config lacking custom_direct / custom_proxy fields & rule_sets.
        let legacy_yaml = r#"version: 1
mode: preset
listeners:
  - id: custom_udp
    protocol: udp
    listen: 127.0.0.1:15353
    enabled: true
    pipeline: main
rule_sets:
  hosts:
    kind: hosts
    source:
      type: file
      path: rules/hosts.txt
  redirect:
    kind: redirect
    source:
      type: file
      path: rules/redirect.txt
  adblock:
    kind: adblock
    source:
      type: file
      path: rules/adblock.txt
  geosite_cn:
    kind: domain
    source:
      type: geodata
      file: geosite.dat
      tag: cn
  geosite_gfw:
    kind: domain
    source:
      type: geodata
      file: geosite.dat
      tag: geolocation-!cn
  geoip_cn:
    kind: ip
    source:
      type: geodata
      file: geoip.dat
      tag: cn
  geosite_apple:
    kind: domain
    source:
      type: geodata
      file: geosite.dat
      tag: apple-cn
  geosite_stream:
    kind: domain
    source:
      type: geodata
      file: geosite.dat
      tag: category-entertainment
upstream_groups:
  cn:
    upstreams:
      - id: corp_dns
        url: udp://10.0.0.53:53
    strategy: concurrent
    timeout_ms: 2500
  overseas:
    upstreams:
      - id: cf
        url: https://1.1.1.1/dns-query
    strategy: concurrent
    timeout_ms: 3500
caches:
  default_cache:
    size: 1000
preset_profile:
  scenario: cn_split
"#;
        std::fs::write(&cfg_path, legacy_yaml).unwrap();

        let cfg = bootstrap_data_dir(dir.path(), &cfg_path).unwrap();
        assert!(dir.path().join("rules/direct.txt").exists());
        assert!(dir.path().join("rules/proxy.txt").exists());

        // Custom user listener and corporate upstream are untouched.
        assert_eq!(cfg.listeners[0].listen, "127.0.0.1:15353");
        assert_eq!(cfg.upstream_groups["cn"].upstreams[0].id, "corp_dns");

        // Missing custom_direct and custom_proxy rule sets are backfilled and wired into DAG.
        assert_eq!(cfg.preset_profile.custom_direct_rule_set, "custom_direct");
        assert_eq!(cfg.preset_profile.custom_proxy_rule_set, "custom_proxy");
        assert_eq!(
            cfg.rule_sets.get("custom_direct").unwrap().kind,
            RuleSetKind::Domain
        );
        assert_eq!(
            cfg.rule_sets.get("custom_proxy").unwrap().kind,
            RuleSetKind::Domain
        );
        let main_pipe = cfg.pipelines.get("main").unwrap();
        assert!(main_pipe.nodes.iter().any(|n| n.id == "route_custom_direct"));
        assert!(main_pipe.nodes.iter().any(|n| n.id == "route_custom_proxy"));
    }

    fn futures_check_reload(reg: &RuleRegistry) -> haruka_rules::ReloadReport {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(reg.reload())
    }
}
