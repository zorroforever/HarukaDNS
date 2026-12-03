use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use haruka_cache::{
    CACHE_DUMP_MAGIC, CacheEntryStatus, CacheError, CacheInspectQuery, CacheManager,
    CacheRefreshCallback, CacheResult, CacheStatusFilter, LoadDumpOutcome, PrefetchPolicy,
    RcodeTtlCaps, ScopedCache, ScopedCacheKey, SingleflightGroup,
};
use haruka_pipeline::{
    CacheConfig, CacheLookupResult, CacheScopeKey, PipelineExecutor, PipelineResult,
    PipelineRuntimeDeps, PresetProfile, PresetScenario, RuleSetConfig, RuleSetKind, RuleSource,
    UpstreamProvider, UpstreamResponse, compile_preset_to_config,
};
use haruka_proto::{
    DnsPacket, EcsSubnet, InboundProtocol, QueryContext, build_ip_response, extract_response_ips,
    inject_ecs,
};
use haruka_rules::{
    GeoDomain, GeoDomainType, GeoIp, GeoIpList, GeoSite, GeoSiteList, RuleRegistry,
    encode_geoip_list, encode_geosite_list, geo_cidr_from_ip, write_file_atomic,
};
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use tempfile::tempdir;
use tokio::sync::Barrier;

fn make_ctx(domain: &str, qtype: RecordType, client_ip: IpAddr) -> QueryContext {
    let req = DnsPacket::new_query(0x2222, domain, qtype)
        .unwrap()
        .into_message();
    QueryContext::from_message(req, client_ip, InboundProtocol::Udp).unwrap()
}

fn make_a_resp(domain: &str, ip: Ipv4Addr, ttl: u32) -> Message {
    let req = DnsPacket::new_query(0x2222, domain, RecordType::A)
        .unwrap()
        .into_message();
    build_ip_response(&req, &[IpAddr::V4(ip)], ttl)
}

#[tokio::test]
async fn singleflight_100_concurrent_stampede_and_leader_timeout_no_deadlock() {
    let sf: Arc<SingleflightGroup<String, Vec<u8>>> = Arc::new(SingleflightGroup::new());
    let upstream_calls = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(100));

    let expected_payload = vec![0xCA, 0xFE, 0xBA, 0xBE];
    let mut handles = Vec::with_capacity(100);

    for _ in 0..100 {
        let sf = Arc::clone(&sf);
        let calls = Arc::clone(&upstream_calls);
        let barrier = Arc::clone(&barrier);
        let payload = expected_payload.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            sf.do_work("stampede.example.com:A".to_string(), || async move {
                calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(35)).await;
                Ok(payload)
            })
            .await
        }));
    }

    let mut leader_count = 0usize;
    let mut shared_count = 0usize;
    for h in handles {
        let res = h.await.unwrap().unwrap();
        assert_eq!(res.value, expected_payload);
        if res.shared {
            shared_count += 1;
        } else {
            leader_count += 1;
        }
    }
    assert_eq!(upstream_calls.load(Ordering::SeqCst), 1);
    assert_eq!(leader_count, 1);
    assert_eq!(shared_count, 99);
    assert_eq!(sf.in_flight_count(), 0);

    // Leader cancelled via tokio::time::timeout must NOT deadlock subsequent callers.
    let sf_timeout = Arc::clone(&sf);
    let timed_out_leader = tokio::spawn(async move {
        tokio::time::timeout(
            Duration::from_millis(15),
            sf_timeout.do_work("timeout-key".to_string(), || async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(vec![1])
            }),
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(5)).await;
    let follower_res = sf
        .do_work("timeout-key".to_string(), || async { Ok(vec![2]) })
        .await;
    let timeout_err = timed_out_leader.await.unwrap();
    assert!(timeout_err.is_err(), "leader must time out");
    assert!(matches!(follower_res, Err(CacheError::Singleflight(_))));
    assert_eq!(sf.in_flight_count(), 0);

    // Follow-up request succeeds immediately after leader cancellation.
    let recovered = tokio::time::timeout(
        Duration::from_millis(200),
        sf.do_work("timeout-key".to_string(), || async { Ok(vec![3, 4]) }),
    )
    .await
    .expect("must not deadlock after leader timeout")
    .unwrap();
    assert_eq!(recovered.value, vec![3, 4]);
    assert!(!recovered.shared);
}

struct MockPrefetcher {
    calls: AtomicUsize,
}

#[async_trait]
impl CacheRefreshCallback for MockPrefetcher {
    async fn refresh(&self, key: &ScopedCacheKey) -> CacheResult<Option<(Message, Option<String>)>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Some((
            make_a_resp(&key.qname, Ipv4Addr::new(9, 9, 9, 9), 180),
            Some("upstream_prefetch".to_string()),
        )))
    }
}

#[tokio::test(start_paused = true)]
async fn lazy_cache_scope_isolation_prefetch_and_inspector_filters() {
    let cfg = CacheConfig {
        size: 100,
        lazy_ttl_secs: 60,
        lazy_return_ttl_secs: 5,
        prefetch: true,
        scope_by: vec![CacheScopeKey::PipelineNode, CacheScopeKey::Ecs],
        persistence: None,
    };
    let cache = Arc::new(ScopedCache::with_policies(
        "main",
        cfg,
        RcodeTtlCaps::default(),
        PrefetchPolicy {
            before_expire_secs: 10,
            min_hits: 2,
            scan_interval_secs: 5,
        },
    ));

    // Scope isolation across ecs_subnet and pipeline_node.
    let mut req_ecs_a = DnsPacket::new_query(1, "cdn.scope.test", RecordType::A)
        .unwrap()
        .into_message();
    inject_ecs(&mut req_ecs_a, EcsSubnet::from_cidr("114.114.114.0/24").unwrap());
    let ctx_ecs_a =
        QueryContext::from_message(req_ecs_a, IpAddr::V4(Ipv4Addr::LOCALHOST), InboundProtocol::Udp)
            .unwrap();

    let mut req_ecs_b = DnsPacket::new_query(2, "cdn.scope.test", RecordType::A)
        .unwrap()
        .into_message();
    inject_ecs(&mut req_ecs_b, EcsSubnet::from_cidr("202.96.128.0/24").unwrap());
    let ctx_ecs_b =
        QueryContext::from_message(req_ecs_b, IpAddr::V4(Ipv4Addr::LOCALHOST), InboundProtocol::Udp)
            .unwrap();

    cache
        .put("node_1", &ctx_ecs_a, &make_a_resp("cdn.scope.test", Ipv4Addr::new(1, 1, 1, 1), 120))
        .await
        .unwrap();
    cache
        .put("node_2", &ctx_ecs_a, &make_a_resp("cdn.scope.test", Ipv4Addr::new(2, 2, 2, 2), 120))
        .await
        .unwrap();
    cache
        .put("node_1", &ctx_ecs_b, &make_a_resp("cdn.scope.test", Ipv4Addr::new(3, 3, 3, 3), 120))
        .await
        .unwrap();

    let CacheLookupResult::Fresh { response: r_n1_a, .. } =
        cache.get("node_1", &ctx_ecs_a).await.unwrap()
    else {
        panic!("expected Fresh for node_1 + ecs_a");
    };
    assert_eq!(extract_response_ips(&r_n1_a), vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);

    let CacheLookupResult::Fresh { response: r_n2_a, .. } =
        cache.get("node_2", &ctx_ecs_a).await.unwrap()
    else {
        panic!("expected Fresh for node_2 + ecs_a");
    };
    assert_eq!(extract_response_ips(&r_n2_a), vec![IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2))]);

    let CacheLookupResult::Fresh { response: r_n1_b, .. } =
        cache.get("node_1", &ctx_ecs_b).await.unwrap()
    else {
        panic!("expected Fresh for node_1 + ecs_b");
    };
    assert_eq!(extract_response_ips(&r_n1_b), vec![IpAddr::V4(Ipv4Addr::new(3, 3, 3, 3))]);

    // Insert 3 distinct entries to observe Fresh, Prefetch, and Lazy states in inspector.
    let ctx_fresh = make_ctx("fresh.test", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
    let ctx_prefetch = make_ctx("prefetch.test", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
    let ctx_lazy = make_ctx("lazy.test", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));

    cache
        .put("n", &ctx_fresh, &make_a_resp("fresh.test", Ipv4Addr::new(10, 0, 0, 1), 100))
        .await
        .unwrap();
    cache
        .put("n", &ctx_prefetch, &make_a_resp("prefetch.test", Ipv4Addr::new(10, 0, 0, 2), 18))
        .await
        .unwrap();
    cache
        .put("n", &ctx_lazy, &make_a_resp("lazy.test", Ipv4Addr::new(10, 0, 0, 3), 5))
        .await
        .unwrap();

    // Hit prefetch entry twice so it qualifies for prefetch (`hits >= 2`).
    let _ = cache.get("n", &ctx_prefetch).await.unwrap();
    let _ = cache.get("n", &ctx_prefetch).await.unwrap();

    // Advance 10s: lazy.test expired (TTL 5 -> Lazy), prefetch.test has 8s left (<= 10s -> Prefetch), fresh.test has 90s left (Fresh).
    tokio::time::advance(Duration::from_secs(10)).await;

    match cache.get("n", &ctx_lazy).await.unwrap() {
        CacheLookupResult::Lazy { response, return_ttl } => {
            assert_eq!(return_ttl, 5);
            assert_eq!(response.answers[0].ttl, 5);
        }
        other => panic!("expected Lazy for lazy.test, got {other:?}"),
    }

    let fresh_page = cache
        .query_entries(&CacheInspectQuery {
            keyword: Some("fresh.test".into()),
            qtype: None,
            status: CacheStatusFilter::Fresh,
            page: 1,
            page_size: 10,
        })
        .await;
    assert_eq!(fresh_page.total, 1);
    assert_eq!(fresh_page.entries[0].status, CacheEntryStatus::Fresh);

    let lazy_page = cache
        .query_entries(&CacheInspectQuery {
            keyword: None,
            qtype: None,
            status: CacheStatusFilter::Lazy,
            page: 1,
            page_size: 10,
        })
        .await;
    assert_eq!(lazy_page.total, 1);
    assert_eq!(lazy_page.entries[0].qname, "lazy.test");

    let prefetch_page = cache
        .query_entries(&CacheInspectQuery {
            keyword: None,
            qtype: None,
            status: CacheStatusFilter::Prefetch,
            page: 1,
            page_size: 10,
        })
        .await;
    assert_eq!(prefetch_page.total, 1);
    assert_eq!(prefetch_page.entries[0].qname, "prefetch.test");

    // Trigger Prefetch renewal on hot entry.
    let prefetcher = Arc::new(MockPrefetcher {
        calls: AtomicUsize::new(0),
    });
    let refreshed = cache.run_prefetch_once(prefetcher.clone()).await;
    assert_eq!(refreshed, 1);
    assert_eq!(prefetcher.calls.load(Ordering::SeqCst), 1);

    let CacheLookupResult::Fresh {
        response: renewed,
        remaining_ttl,
        ..
    } = cache.get("n", &ctx_prefetch).await.unwrap()
    else {
        panic!("expected Fresh after prefetch");
    };
    assert_eq!(remaining_ttl, 180);
    assert_eq!(extract_response_ips(&renewed), vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]);

    // Single evict & flush.
    assert!(cache.evict_by_display_key(&fresh_page.entries[0].display_key).await);
    assert!(!cache.evict_by_display_key(&fresh_page.entries[0].display_key).await);
    cache.flush().await;
    assert_eq!(cache.stats().await.entry_count, 0);
}

#[tokio::test]
async fn persistence_recovery_drops_expired_keeps_remaining_ttl_and_tolerates_corrupt_dumps() {
    let dir = tempdir().unwrap();
    let dump_path = dir.path().join("cache.dump");

    let cfg = CacheConfig {
        size: 100,
        lazy_ttl_secs: 0, // disable lazy so expired entries are completely dead
        lazy_return_ttl_secs: 5,
        prefetch: false,
        scope_by: vec![CacheScopeKey::PipelineNode],
        persistence: None,
    };

    let cache1 = ScopedCache::new("main", cfg.clone());
    let ctx_short = make_ctx("expired.test", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
    let ctx_long = make_ctx("alive.test", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));

    cache1
        .put("n1", &ctx_short, &make_a_resp("expired.test", Ipv4Addr::new(1, 1, 1, 1), 1))
        .await
        .unwrap();
    cache1
        .put("n1", &ctx_long, &make_a_resp("alive.test", Ipv4Addr::new(8, 8, 8, 8), 200))
        .await
        .unwrap();

    // Save both entries while both are still fresh.
    let saved = cache1.save_to_file(&dump_path).await.unwrap();
    assert_eq!(saved, 2);

    let raw = std::fs::read(&dump_path).unwrap();
    assert_eq!(&raw[..4], CACHE_DUMP_MAGIC);

    // Wait >1s in real wall-clock time so `expired.test` (TTL=1s) expires in the dump
    // while `alive.test` (TTL=200s) retains ~198s remaining TTL.
    tokio::time::sleep(Duration::from_millis(1250)).await;

    // Load into a brand-new ScopedCache instance.
    let cache2 = ScopedCache::new("main", cfg);
    let outcome = cache2.load_from_file(&dump_path).await.unwrap();
    assert_eq!(
        outcome,
        LoadDumpOutcome::Loaded {
            restored: 1,
            skipped_expired: 1
        }
    );
    assert!(matches!(
        cache2.get("n1", &ctx_short).await.unwrap(),
        CacheLookupResult::Miss
    ));
    match cache2.get("n1", &ctx_long).await.unwrap() {
        CacheLookupResult::Fresh {
            response,
            remaining_ttl,
            ..
        } => {
            assert!(
                (195..=199).contains(&remaining_ttl),
                "expected ~198s remaining TTL (< 200), got {remaining_ttl}"
            );
            assert_eq!(extract_response_ips(&response), vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]);
        }
        other => panic!("expected restored Fresh entry, got {other:?}"),
    }

    // Truncated, bad-magic, and random-byte corrupted dumps degrade gracefully with zero panic.
    let truncated = raw[..raw.len() / 2].to_vec();
    let bad_magic = b"NOPE\x01\x00\x00\x00payload".to_vec();
    let random_garbage: Vec<u8> = (0..128).map(|i| ((i * 73 + 19) % 256) as u8).collect();

    for (idx, bad) in [truncated, bad_magic, random_garbage].into_iter().enumerate() {
        let p = dir.path().join(format!("corrupt_{idx}.dump"));
        std::fs::write(&p, bad).unwrap();
        let res = cache2.load_from_file(&p).await.unwrap();
        assert!(
            matches!(res, LoadDumpOutcome::CorruptedFallback { .. }),
            "corrupt dump #{idx} must degrade to CorruptedFallback, got {res:?}"
        );
    }
}

struct LoopUpstream {
    calls: AtomicUsize,
}

#[async_trait]
impl UpstreamProvider for LoopUpstream {
    async fn query(
        &self,
        group_id: &str,
        request: &Message,
        _ctx: &QueryContext,
    ) -> PipelineResult<UpstreamResponse> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let ip = if group_id == "cn" {
            Ipv4Addr::new(114, 114, 114, 114)
        } else {
            Ipv4Addr::new(142, 250, 190, 78)
        };
        Ok(UpstreamResponse {
            message: build_ip_response(request, &[IpAddr::V4(ip)], 300),
            upstream_id: format!("{group_id}_up"),
            server_addr: Some("127.0.0.1:5353".to_string()),
            rtt_us: 100,
        })
    }
}

#[tokio::test]
async fn m1_plus_m2_closed_loop_cn_split_cache_and_hot_reload_to_block() {
    let dir = tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("data")).unwrap();

    let geosite = encode_geosite_list(&GeoSiteList {
        entry: vec![
            GeoSite {
                country_code: "cn".into(),
                domain: vec![GeoDomain {
                    r#type: GeoDomainType::Domain as i32,
                    value: "cn.test".into(),
                    attribute: vec![],
                }],
            },
            GeoSite {
                country_code: "geolocation-!cn".into(),
                domain: vec![],
            },
            GeoSite {
                country_code: "apple-cn".into(),
                domain: vec![],
            },
            GeoSite {
                country_code: "category-entertainment".into(),
                domain: vec![],
            },
        ],
    });
    let geoip = encode_geoip_list(&GeoIpList {
        entry: vec![GeoIp {
            country_code: "cn".into(),
            cidr: vec![geo_cidr_from_ip(
                IpAddr::V4(Ipv4Addr::new(114, 114, 114, 0)),
                24,
            )],
            reverse_match: false,
        }],
    });
    std::fs::write(dir.path().join("data/geosite.dat"), geosite).unwrap();
    std::fs::write(dir.path().join("data/geoip.dat"), geoip).unwrap();
    write_file_atomic(&dir.path().join("hosts.txt"), "192.168.1.2 nas.local\n").unwrap();
    write_file_atomic(&dir.path().join("redirect.txt"), "").unwrap();
    write_file_atomic(&dir.path().join("adblock.txt"), "||blocked.test^\n").unwrap();

    let profile = PresetProfile::for_scenario(PresetScenario::CnSplit);
    let mut cfg = compile_preset_to_config(&profile);
    cfg.rule_sets.insert(
        "hosts".into(),
        RuleSetConfig {
            kind: RuleSetKind::Hosts,
            source: RuleSource::File {
                path: "hosts.txt".into(),
            },
        },
    );
    cfg.rule_sets.insert(
        "redirect".into(),
        RuleSetConfig {
            kind: RuleSetKind::Redirect,
            source: RuleSource::File {
                path: "redirect.txt".into(),
            },
        },
    );
    cfg.rule_sets.insert(
        "adblock".into(),
        RuleSetConfig {
            kind: RuleSetKind::Adblock,
            source: RuleSource::File {
                path: "adblock.txt".into(),
            },
        },
    );

    let rules = Arc::new(RuleRegistry::new(dir.path(), cfg.rule_sets.clone()));
    let caches = Arc::new(CacheManager::from_configs(dir.path(), &cfg.caches));
    let upstream = Arc::new(LoopUpstream {
        calls: AtomicUsize::new(0),
    });

    let deps = PipelineRuntimeDeps::new(rules.clone(), caches.clone(), upstream.clone());
    let exec = PipelineExecutor::try_new("main", cfg.pipelines["main"].clone(), deps).unwrap();

    // 1. First query for `shop.cn.test`: Cache Miss -> CN upstream -> Cache write-back.
    let mut ctx1 = make_ctx("shop.cn.test", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
    exec.execute(&mut ctx1).await.unwrap();
    assert!(!ctx1.rejected);
    assert_eq!(upstream.calls.load(Ordering::SeqCst), 1);
    assert_eq!(ctx1.tags.get("cache_status").map(String::as_str), Some("miss"));
    assert_eq!(
        extract_response_ips(ctx1.response.as_ref().unwrap()),
        vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]
    );

    // 2. Second query for `shop.cn.test`: Cache Hit -> upstream NOT called.
    let mut ctx2 = make_ctx("shop.cn.test", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
    exec.execute(&mut ctx2).await.unwrap();
    assert_eq!(upstream.calls.load(Ordering::SeqCst), 1);
    assert_eq!(ctx2.tags.get("cache_status").map(String::as_str), Some("hit"));

    // 3. Hot-reload `adblock.txt` to block `shop.cn.test` -> takes effect immediately on next query!
    write_file_atomic(
        &dir.path().join("adblock.txt"),
        "||blocked.test^\n||shop.cn.test^\n",
    )
    .unwrap();
    let reload_report = rules.reload().await;
    assert!(!reload_report.has_errors());

    let mut ctx3 = make_ctx("shop.cn.test", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST));
    exec.execute(&mut ctx3).await.unwrap();
    assert!(ctx3.rejected, "hot-reloaded adblock rule must block before cache");
    assert_eq!(
        extract_response_ips(ctx3.response.as_ref().unwrap()),
        vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]
    );
    assert_eq!(upstream.calls.load(Ordering::SeqCst), 1);
}
