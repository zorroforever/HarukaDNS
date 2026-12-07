use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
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
    CacheConfig, CacheLookupResult, CacheProvider, CacheScopeKey, PipelineExecutor, PipelineResult,
    PipelineRuntimeDeps, PresetProfile, PresetScenario, RuleSetConfig, RuleSetKind, RuleSource,
    UpstreamProvider, UpstreamResponse, compile_preset_to_config,
};
use haruka_proto::{
    DnsPacket, EcsSubnet, InboundProtocol, QueryContext, SpanStatus, build_ip_response,
    build_nxdomain, build_servfail, extract_response_ips, inject_ecs, parse_fqdn,
};
use haruka_rules::{
    GeoDomain, GeoDomainType, GeoIp, GeoIpList, GeoSite, GeoSiteList, RuleRegistry,
    encode_geoip_list, encode_geosite_list, geo_cidr_from_ip, write_file_atomic,
};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;
use tempfile::tempdir;
use tokio::sync::RwLock;

fn make_ctx(
    domain: &str,
    qtype: RecordType,
    client_ip: IpAddr,
    protocol: InboundProtocol,
) -> QueryContext {
    let req = DnsPacket::new_query(0x1111, domain, qtype)
        .unwrap()
        .into_message();
    QueryContext::from_message(req, client_ip, protocol).unwrap()
}

fn make_a_response(domain: &str, ip: Ipv4Addr, ttl: u32) -> Message {
    let req = DnsPacket::new_query(0x1111, domain, RecordType::A)
        .unwrap()
        .into_message();
    build_ip_response(&req, &[IpAddr::V4(ip)], ttl)
}

#[tokio::test]
async fn scoped_cache_key_prevents_cross_ecs_node_client_protocol_dnssec_pollution() {
    let cfg = CacheConfig {
        size: 1000,
        lazy_ttl_secs: 600,
        lazy_return_ttl_secs: 5,
        prefetch: true,
        scope_by: vec![
            CacheScopeKey::PipelineNode,
            CacheScopeKey::Ecs,
            CacheScopeKey::ClientSubnet,
            CacheScopeKey::Protocol,
        ],
        persistence: None,
    };
    let cache = ScopedCache::new("main", cfg);

    // Base context: node_a, ECS 114.114.114.0/24, client 10.0.1.5, UDP, DO=false
    let mut req1 = DnsPacket::new_query(1, "cdn.example.com", RecordType::A)
        .unwrap()
        .into_message();
    inject_ecs(&mut req1, EcsSubnet::from_cidr("114.114.114.0/24").unwrap());
    let ctx1 = QueryContext::from_message(
        req1,
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)),
        InboundProtocol::Udp,
    )
    .unwrap();

    // Same query but different ECS subnet 202.96.128.0/24
    let mut req2 = DnsPacket::new_query(2, "cdn.example.com", RecordType::A)
        .unwrap()
        .into_message();
    inject_ecs(&mut req2, EcsSubnet::from_cidr("202.96.128.0/24").unwrap());
    let ctx2 = QueryContext::from_message(
        req2,
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)),
        InboundProtocol::Udp,
    )
    .unwrap();

    // Same ECS/client/protocol, but DNSSEC DO=true
    let mut req3 = DnsPacket::new_query(3, "cdn.example.com", RecordType::A)
        .unwrap()
        .into_message();
    inject_ecs(&mut req3, EcsSubnet::from_cidr("114.114.114.0/24").unwrap());
    let mut edns = req3.edns.take().unwrap_or_default();
    edns.flags_mut().dnssec_ok = true;
    req3.set_edns(edns);
    let ctx3 = QueryContext::from_message(
        req3,
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)),
        InboundProtocol::Udp,
    )
    .unwrap();

    // Same ECS, different client /24 subnet (10.0.2.5)
    let mut req4 = DnsPacket::new_query(4, "cdn.example.com", RecordType::A)
        .unwrap()
        .into_message();
    inject_ecs(&mut req4, EcsSubnet::from_cidr("114.114.114.0/24").unwrap());
    let ctx4 = QueryContext::from_message(
        req4,
        IpAddr::V4(Ipv4Addr::new(10, 0, 2, 5)),
        InboundProtocol::Udp,
    )
    .unwrap();

    // Same ECS/client, different protocol (DoH)
    let mut req5 = DnsPacket::new_query(5, "cdn.example.com", RecordType::A)
        .unwrap()
        .into_message();
    inject_ecs(&mut req5, EcsSubnet::from_cidr("114.114.114.0/24").unwrap());
    let ctx5 = QueryContext::from_message(
        req5,
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)),
        InboundProtocol::Doh,
    )
    .unwrap();

    cache
        .put("node_a", &ctx1, &make_a_response("cdn.example.com", Ipv4Addr::new(1, 1, 1, 1), 120))
        .await
        .unwrap();
    cache
        .put("node_b", &ctx1, &make_a_response("cdn.example.com", Ipv4Addr::new(2, 2, 2, 2), 120))
        .await
        .unwrap();
    cache
        .put("node_a", &ctx2, &make_a_response("cdn.example.com", Ipv4Addr::new(3, 3, 3, 3), 120))
        .await
        .unwrap();

    // node_a + ctx1 -> 1.1.1.1
    let CacheLookupResult::Fresh { response: r1, .. } = cache.get("node_a", &ctx1).await.unwrap()
    else {
        panic!("expected fresh hit for node_a + ctx1");
    };
    assert_eq!(extract_response_ips(&r1), vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);

    // node_b + ctx1 -> 2.2.2.2 (isolated by PipelineNode)
    let CacheLookupResult::Fresh { response: r2, .. } = cache.get("node_b", &ctx1).await.unwrap()
    else {
        panic!("expected fresh hit for node_b + ctx1");
    };
    assert_eq!(extract_response_ips(&r2), vec![IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2))]);

    // node_a + ctx2 -> 3.3.3.3 (isolated by ECS)
    let CacheLookupResult::Fresh { response: r3, .. } = cache.get("node_a", &ctx2).await.unwrap()
    else {
        panic!("expected fresh hit for node_a + ctx2");
    };
    assert_eq!(extract_response_ips(&r3), vec![IpAddr::V4(Ipv4Addr::new(3, 3, 3, 3))]);

    // Different DNSSEC flag, client /24 subnet, or protocol all miss cleanly!
    assert!(matches!(cache.get("node_a", &ctx3).await.unwrap(), CacheLookupResult::Miss));
    assert!(matches!(cache.get("node_a", &ctx4).await.unwrap(), CacheLookupResult::Miss));
    assert!(matches!(cache.get("node_a", &ctx5).await.unwrap(), CacheLookupResult::Miss));
}

#[tokio::test(start_paused = true)]
async fn lazy_cache_fresh_ttl_decrement_lazy_window_and_rcode_caps() {
    let cfg = CacheConfig {
        size: 100,
        lazy_ttl_secs: 60,
        lazy_return_ttl_secs: 5,
        prefetch: true,
        scope_by: vec![CacheScopeKey::PipelineNode],
        persistence: None,
    };
    let prefetch_policy = PrefetchPolicy {
        before_expire_secs: 10,
        min_hits: 2,
        scan_interval_secs: 5,
    };
    let cache = ScopedCache::with_policies("main", cfg, RcodeTtlCaps::default(), prefetch_policy);

    let ctx = make_ctx(
        "ttl.example.com",
        RecordType::A,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundProtocol::Udp,
    );
    cache
        .put(
            "c1",
            &ctx,
            &make_a_response("ttl.example.com", Ipv4Addr::new(93, 184, 216, 34), 20),
        )
        .await
        .unwrap();

    // t = 5s: Fresh, remaining_ttl = 15s, answer TTL decremented to 15s, hits = 1 (< min_hits).
    tokio::time::advance(Duration::from_secs(5)).await;
    match cache.get("c1", &ctx).await.unwrap() {
        CacheLookupResult::Fresh {
            response,
            remaining_ttl,
            needs_prefetch,
        } => {
            assert_eq!(remaining_ttl, 15);
            assert_eq!(response.answers[0].ttl, 15);
            assert!(!needs_prefetch);
        }
        other => panic!("expected Fresh at t=5s, got {other:?}"),
    }

    // t = 12s: Fresh, remaining_ttl = 8s <= 10s, hits = 2 >= min_hits -> needs_prefetch = true!
    tokio::time::advance(Duration::from_secs(7)).await;
    match cache.get("c1", &ctx).await.unwrap() {
        CacheLookupResult::Fresh {
            response,
            remaining_ttl,
            needs_prefetch,
        } => {
            assert_eq!(remaining_ttl, 8);
            assert_eq!(response.answers[0].ttl, 8);
            assert!(needs_prefetch);
        }
        other => panic!("expected Fresh+prefetch at t=12s, got {other:?}"),
    }

    // t = 25s (past 20s TTL, inside 60s lazy_ttl): Lazy hit with short return_ttl = 5s!
    tokio::time::advance(Duration::from_secs(13)).await;
    match cache.get("c1", &ctx).await.unwrap() {
        CacheLookupResult::Lazy {
            response,
            return_ttl,
        } => {
            assert_eq!(return_ttl, 5);
            assert_eq!(response.answers[0].ttl, 5);
        }
        other => panic!("expected Lazy at t=25s, got {other:?}"),
    }

    // t = 65s (past 60s lazy_ttl): Miss!
    tokio::time::advance(Duration::from_secs(40)).await;
    assert!(matches!(
        cache.get("c1", &ctx).await.unwrap(),
        CacheLookupResult::Miss
    ));

    // Special RCODE caps: NXDOMAIN <= 30s, SERVFAIL <= 5s with no long lazy window.
    let nx_ctx = make_ctx(
        "missing.example.com",
        RecordType::A,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundProtocol::Udp,
    );
    let nx_resp = build_nxdomain(&nx_ctx.request);
    cache.put("c1", &nx_ctx, &nx_resp).await.unwrap();
    match cache.get("c1", &nx_ctx).await.unwrap() {
        CacheLookupResult::Fresh { remaining_ttl, .. } => assert!(remaining_ttl <= 30),
        other => panic!("expected Fresh NXDOMAIN, got {other:?}"),
    }

    let sf_ctx = make_ctx(
        "broken.example.com",
        RecordType::A,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundProtocol::Udp,
    );
    let sf_resp = build_servfail(&sf_ctx.request);
    cache.put("c1", &sf_ctx, &sf_resp).await.unwrap();
    match cache.get("c1", &sf_ctx).await.unwrap() {
        CacheLookupResult::Fresh { remaining_ttl, .. } => assert!(remaining_ttl <= 5),
        other => panic!("expected Fresh SERVFAIL, got {other:?}"),
    }
    tokio::time::advance(Duration::from_secs(6)).await;
    assert!(matches!(
        cache.get("c1", &sf_ctx).await.unwrap(),
        CacheLookupResult::Miss
    ));
}

#[tokio::test]
async fn singleflight_deduplication_and_cancellation_panic_safety() {
    let sf: Arc<SingleflightGroup<String, u32>> = Arc::new(SingleflightGroup::new());
    let calls = Arc::new(AtomicUsize::new(0));

    // 1. 20 concurrent callers share 1 single upstream invocation.
    let mut handles = Vec::new();
    for _ in 0..20 {
        let sf = Arc::clone(&sf);
        let calls = Arc::clone(&calls);
        handles.push(tokio::spawn(async move {
            sf.do_work("hot.example.com".to_string(), || async move {
                calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(40)).await;
                Ok(42)
            })
            .await
        }));
    }

    let mut shared_count = 0usize;
    for h in handles {
        let out = h.await.unwrap().unwrap();
        assert_eq!(out.value, 42);
        if out.shared {
            shared_count += 1;
        }
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(shared_count, 19);
    assert_eq!(sf.in_flight_count(), 0);

    // 2. Leader cancellation via timeout cleanly frees slot & wakes follower without deadlock.
    let sf_leader = Arc::clone(&sf);
    let leader_task = tokio::spawn(async move {
        let _ = tokio::time::timeout(
            Duration::from_millis(20),
            sf_leader.do_work("cancel.test".to_string(), || async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                Ok(1)
            }),
        )
        .await;
    });

    // Wait briefly so leader registers its slot, then join as follower.
    tokio::time::sleep(Duration::from_millis(5)).await;
    let follower_res = sf
        .do_work("cancel.test".to_string(), || async { Ok(99) })
        .await;
    leader_task.await.unwrap();
    assert!(matches!(follower_res, Err(CacheError::Singleflight(_))));
    assert_eq!(sf.in_flight_count(), 0);

    // Subsequent call on same key succeeds normally.
    let after_cancel = sf
        .do_work("cancel.test".to_string(), || async { Ok(100) })
        .await
        .unwrap();
    assert_eq!(after_cancel.value, 100);
    assert!(!after_cancel.shared);

    // 3. Leader panic releases slot via RAII Drop and wakes follower without deadlock.
    let sf_panic = Arc::clone(&sf);
    let panic_task = tokio::spawn(async move {
        let _ = sf_panic
            .do_work("panic.test".to_string(), || async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                panic!("simulated leader panic");
            })
            .await;
    });
    tokio::time::sleep(Duration::from_millis(5)).await;
    let follower_after_panic = sf
        .do_work("panic.test".to_string(), || async { Ok(7) })
        .await;
    let _ = panic_task.await;
    assert!(matches!(
        follower_after_panic,
        Err(CacheError::Singleflight(_))
    ));
    assert_eq!(sf.in_flight_count(), 0);
}

struct MockRefresher {
    calls: AtomicUsize,
    next_ip: Ipv4Addr,
    next_ttl: u32,
}

#[async_trait]
impl CacheRefreshCallback for MockRefresher {
    async fn refresh(&self, key: &ScopedCacheKey) -> CacheResult<Option<(Message, Option<String>)>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Some((
            make_a_response(&key.qname, self.next_ip, self.next_ttl),
            Some("refreshed_up".to_string()),
        )))
    }
}

#[tokio::test(start_paused = true)]
async fn active_prefetch_refreshes_only_hot_near_expiry_entries() {
    let cfg = CacheConfig {
        size: 100,
        lazy_ttl_secs: 300,
        lazy_return_ttl_secs: 5,
        prefetch: true,
        scope_by: vec![CacheScopeKey::PipelineNode],
        persistence: None,
    };
    let policy = PrefetchPolicy {
        before_expire_secs: 10,
        min_hits: 2,
        scan_interval_secs: 5,
    };
    let cache = Arc::new(ScopedCache::with_policies(
        "main",
        cfg,
        RcodeTtlCaps::default(),
        policy,
    ));

    let hot_ctx = make_ctx(
        "hot.example.com",
        RecordType::A,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundProtocol::Udp,
    );
    let cold_ctx = make_ctx(
        "cold.example.com",
        RecordType::A,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundProtocol::Udp,
    );

    cache
        .put(
            "c1",
            &hot_ctx,
            &make_a_response("hot.example.com", Ipv4Addr::new(1, 1, 1, 1), 20),
        )
        .await
        .unwrap();
    cache
        .put(
            "c1",
            &cold_ctx,
            &make_a_response("cold.example.com", Ipv4Addr::new(2, 2, 2, 2), 20),
        )
        .await
        .unwrap();

    // Hit hot twice, cold once.
    let _ = cache.get("c1", &hot_ctx).await.unwrap();
    let _ = cache.get("c1", &hot_ctx).await.unwrap();
    let _ = cache.get("c1", &cold_ctx).await.unwrap();

    // Advance to t=14s (remaining_ttl = 6s <= 10s).
    tokio::time::advance(Duration::from_secs(14)).await;

    let refresher = Arc::new(MockRefresher {
        calls: AtomicUsize::new(0),
        next_ip: Ipv4Addr::new(9, 9, 9, 9),
        next_ttl: 300,
    });
    let refreshed = cache.run_prefetch_once(refresher.clone()).await;
    assert_eq!(refreshed, 1);
    assert_eq!(refresher.calls.load(Ordering::SeqCst), 1);

    // Hot entry now has refreshed IP 9.9.9.9 and fresh TTL 300.
    match cache.get("c1", &hot_ctx).await.unwrap() {
        CacheLookupResult::Fresh {
            response,
            remaining_ttl,
            ..
        } => {
            assert_eq!(remaining_ttl, 300);
            assert_eq!(
                extract_response_ips(&response),
                vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]
            );
        }
        other => panic!("expected refreshed Fresh entry, got {other:?}"),
    }

    // Cold entry was NOT prefetched.
    match cache.get("c1", &cold_ctx).await.unwrap() {
        CacheLookupResult::Fresh {
            response,
            remaining_ttl,
            ..
        } => {
            assert_eq!(remaining_ttl, 6);
            assert_eq!(
                extract_response_ips(&response),
                vec![IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2))]
            );
        }
        other => panic!("expected untouched cold entry, got {other:?}"),
    }
}

#[tokio::test]
async fn persistence_atomic_save_load_and_corrupted_graceful_fallback() {
    let dir = tempdir().unwrap();
    let dump_path = dir.path().join("cache.dump");

    let cfg = CacheConfig::default();
    let cache1 = ScopedCache::new("main", cfg.clone());

    let ctx = make_ctx(
        "persist.example.com",
        RecordType::A,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundProtocol::Udp,
    );
    cache1
        .put(
            "cache_main",
            &ctx,
            &make_a_response("persist.example.com", Ipv4Addr::new(1, 2, 3, 4), 300),
        )
        .await
        .unwrap();

    let saved = cache1.save_to_file(&dump_path).await.unwrap();
    assert_eq!(saved, 1);

    // Verify magic header `HKC1`.
    let raw = std::fs::read(&dump_path).unwrap();
    assert_eq!(&raw[..4], CACHE_DUMP_MAGIC);

    // Load into a fresh cache instance.
    let cache2 = ScopedCache::new("main", cfg.clone());
    let outcome = cache2.load_from_file(&dump_path).await.unwrap();
    assert_eq!(
        outcome,
        LoadDumpOutcome::Loaded {
            restored: 1,
            skipped_expired: 0
        }
    );
    match cache2.get("cache_main", &ctx).await.unwrap() {
        CacheLookupResult::Fresh { response, .. } => {
            assert_eq!(
                extract_response_ips(&response),
                vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]
            );
        }
        other => panic!("expected restored Fresh entry, got {other:?}"),
    }

    // Missing file returns NotFound.
    let missing = cache2
        .load_from_file(&dir.path().join("nonexistent.dump"))
        .await
        .unwrap();
    assert_eq!(missing, LoadDumpOutcome::NotFound);

    // Corrupted / invalid magic / wrong version degrade gracefully without erroring or panicking.
    for bad in [
        b"bad".to_vec(),
        b"XXXX\x01\x00\x00\x00garbage".to_vec(),
        b"HKC1\x99\x00\x00\x00garbage".to_vec(),
        b"HKC1\x01\x00\x00\x00not_valid_gzip".to_vec(),
    ] {
        let bad_path = dir.path().join("corrupt.dump");
        std::fs::write(&bad_path, bad).unwrap();
        let res = cache2.load_from_file(&bad_path).await.unwrap();
        assert!(matches!(res, LoadDumpOutcome::CorruptedFallback { .. }));
    }
}

#[tokio::test(start_paused = true)]
async fn inspector_stats_pagination_filter_evict_refresh_flush() {
    let cfg = CacheConfig {
        size: 100,
        lazy_ttl_secs: 120,
        lazy_return_ttl_secs: 5,
        prefetch: true,
        scope_by: vec![CacheScopeKey::PipelineNode],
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

    let c1 = make_ctx("alpha.example.com", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST), InboundProtocol::Udp);
    let c2 = make_ctx("beta.example.com", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST), InboundProtocol::Udp);
    let c3 = make_ctx("gamma.other.org", RecordType::AAAA, IpAddr::V4(Ipv4Addr::LOCALHOST), InboundProtocol::Udp);

    cache.put("n1", &c1, &make_a_response("alpha.example.com", Ipv4Addr::new(1, 1, 1, 1), 15)).await.unwrap();
    cache.put("n1", &c2, &make_a_response("beta.example.com", Ipv4Addr::new(2, 2, 2, 2), 100)).await.unwrap();
    let v6_resp = build_ip_response(&c3.request, &[IpAddr::V6(Ipv6Addr::LOCALHOST)], 5);
    cache.put("n1", &c3, &v6_resp).await.unwrap();

    // Hit alpha twice so it enters Prefetch state at t=8s; gamma enters Lazy state at t=8s.
    let _ = cache.get("n1", &c1).await.unwrap();
    let _ = cache.get("n1", &c1).await.unwrap();
    tokio::time::advance(Duration::from_secs(8)).await;

    let stats = cache.stats().await;
    assert_eq!(stats.entry_count, 3);
    assert_eq!(stats.fresh_hits, 2);

    // Filter by keyword "example.com" + pagination
    let page1 = cache
        .query_entries(&CacheInspectQuery {
            keyword: Some("example.com".into()),
            qtype: None,
            status: CacheStatusFilter::All,
            page: 1,
            page_size: 1,
        })
        .await;
    assert_eq!(page1.total, 2);
    assert_eq!(page1.entries.len(), 1);
    assert_eq!(page1.entries[0].qname, "alpha.example.com");
    assert_eq!(page1.entries[0].status, CacheEntryStatus::Prefetch);

    // Filter by Lazy status -> finds gamma (AAAA)
    let lazy_page = cache
        .query_entries(&CacheInspectQuery {
            keyword: None,
            qtype: Some("AAAA".into()),
            status: CacheStatusFilter::Lazy,
            page: 1,
            page_size: 10,
        })
        .await;
    assert_eq!(lazy_page.total, 1);
    assert_eq!(lazy_page.entries[0].qname, "gamma.other.org");

    // Manual refresh via callback updates alpha.
    let refresher = Arc::new(MockRefresher {
        calls: AtomicUsize::new(0),
        next_ip: Ipv4Addr::new(8, 8, 8, 8),
        next_ttl: 500,
    });
    cache.set_refresh_callback(refresher).await;
    let alpha_key = page1.entries[0].key.clone();
    assert!(cache.refresh_entry(&alpha_key).await.unwrap());

    // Evict by display_key
    assert!(cache.evict_by_display_key(&page1.entries[0].display_key).await);
    assert!(!cache.evict_by_display_key(&page1.entries[0].display_key).await);
    assert_eq!(cache.stats().await.entry_count, 2);

    // Flush clears remaining entries
    cache.flush().await;
    assert_eq!(cache.stats().await.entry_count, 0);
}

// ============================================================================
// End-to-End Integration: Real Pipeline + Real RuleRegistry + Real CacheManager
// ============================================================================

struct E2eMockUpstream {
    calls: RwLock<Vec<(String, String)>>,
}

impl E2eMockUpstream {
    fn new() -> Self {
        Self {
            calls: RwLock::new(Vec::new()),
        }
    }

    async fn call_count(&self) -> usize {
        self.calls.read().await.len()
    }
}

#[async_trait]
impl UpstreamProvider for E2eMockUpstream {
    async fn query(
        &self,
        group_id: &str,
        request: &Message,
        ctx: &QueryContext,
    ) -> PipelineResult<UpstreamResponse> {
        let qname = haruka_proto::normalize_domain_name(request.queries[0].name());
        self.calls
            .write()
            .await
            .push((group_id.to_string(), qname.clone()));

        let ip = match (group_id, qname.as_str()) {
            // CN upstream returns ECS-aware IP for real.cn.example!
            ("cn", "real.cn.example") => match ctx.ecs {
                Some(ecs) if ecs.addr == IpAddr::V4(Ipv4Addr::new(202, 96, 128, 0)) => {
                    Ipv4Addr::new(114, 114, 114, 2)
                }
                _ => Ipv4Addr::new(114, 114, 114, 1),
            },
            // CN upstream returns a poisoned non-CN IP for unknown.foreign.org
            ("cn", "unknown.foreign.org") => Ipv4Addr::new(198, 51, 100, 99),
            ("cn", _) => Ipv4Addr::new(114, 114, 114, 114),
            ("overseas", _) => Ipv4Addr::new(142, 250, 190, 78),
            _ => Ipv4Addr::new(1, 1, 1, 1),
        };

        let msg = build_ip_response(request, &[IpAddr::V4(ip)], 300);
        Ok(UpstreamResponse {
            message: msg,
            upstream_id: format!("{group_id}_mock"),
            server_addr: Some("127.0.0.1:5353".to_string()),
            rtt_us: 500,
        })
    }
}

#[tokio::test]
async fn e2e_pipeline_with_real_rules_and_real_cache_and_mock_upstream() {
    let dir = tempdir().unwrap();

    // 1. Write real V2Ray geosite.dat & geoip.dat + text rule files to temp dir.
    let geosite_bytes = encode_geosite_list(&GeoSiteList {
        entry: vec![
            GeoSite {
                country_code: "cn".into(),
                domain: vec![GeoDomain {
                    r#type: GeoDomainType::Domain as i32,
                    value: "cn.example".into(),
                    attribute: vec![],
                }],
            },
            GeoSite {
                country_code: "geolocation-!cn".into(),
                domain: vec![GeoDomain {
                    r#type: GeoDomainType::Domain as i32,
                    value: "github.com".into(),
                    attribute: vec![],
                }],
            },
            GeoSite {
                country_code: "apple-cn".into(),
                domain: vec![GeoDomain {
                    r#type: GeoDomainType::Domain as i32,
                    value: "apple.com".into(),
                    attribute: vec![],
                }],
            },
            GeoSite {
                country_code: "category-entertainment".into(),
                domain: vec![],
            },
        ],
    });
    let geoip_bytes = encode_geoip_list(&GeoIpList {
        entry: vec![GeoIp {
            country_code: "cn".into(),
            cidr: vec![geo_cidr_from_ip(
                IpAddr::V4(Ipv4Addr::new(114, 114, 114, 0)),
                24,
            )],
            reverse_match: false,
        }],
    });
    std::fs::create_dir_all(dir.path().join("data")).unwrap();
    std::fs::write(dir.path().join("data/geosite.dat"), geosite_bytes).unwrap();
    std::fs::write(dir.path().join("data/geoip.dat"), geoip_bytes).unwrap();
    write_file_atomic(&dir.path().join("hosts.txt"), "192.168.1.50 nas.lan\n").unwrap();
    write_file_atomic(
        &dir.path().join("redirect.txt"),
        "alias.cn.example real.cn.example\n",
    )
    .unwrap();
    write_file_atomic(
        &dir.path().join("adblock.txt"),
        "||ads.bad.com^\n@@||ok.ads.bad.com^\n",
    )
    .unwrap();

    // 2. Compile full CnSplit preset config and wire file sources.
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

    // 3. Instantiate REAL RuleRegistry + REAL CacheManager + Mock Upstream + REAL PipelineExecutor.
    let rules = Arc::new(RuleRegistry::new(dir.path(), cfg.rule_sets.clone()));
    let caches = Arc::new(CacheManager::from_configs(dir.path(), &cfg.caches));
    let upstreams = Arc::new(E2eMockUpstream::new());

    let deps = PipelineRuntimeDeps::new(rules.clone(), caches.clone(), upstreams.clone());
    let exec = PipelineExecutor::try_new("main", cfg.pipelines["main"].clone(), deps)
        .expect("compiled CnSplit graph is valid");

    // Case 1: Static Hosts hit (`nas.lan`) without calling upstream.
    let mut ctx_hosts = make_ctx("nas.lan", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST), InboundProtocol::Udp);
    exec.execute(&mut ctx_hosts).await.unwrap();
    assert_eq!(
        extract_response_ips(ctx_hosts.response.as_ref().unwrap()),
        vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))]
    );
    assert_eq!(upstreams.call_count().await, 0);

    // Case 2: AdBlock block (`ads.bad.com` -> 0.0.0.0) & whitelist (`ok.ads.bad.com` -> resolves).
    let mut ctx_ad = make_ctx("ads.bad.com", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST), InboundProtocol::Udp);
    exec.execute(&mut ctx_ad).await.unwrap();
    assert!(ctx_ad.rejected);
    assert_eq!(
        extract_response_ips(ctx_ad.response.as_ref().unwrap()),
        vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]
    );

    let mut ctx_allow = make_ctx("ok.ads.bad.com", RecordType::A, IpAddr::V4(Ipv4Addr::LOCALHOST), InboundProtocol::Udp);
    exec.execute(&mut ctx_allow).await.unwrap();
    assert!(!ctx_allow.rejected);
    assert_eq!(
        extract_response_ips(ctx_allow.response.as_ref().unwrap()),
        vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]
    );

    // Case 3: Redirect (`alias.cn.example` -> `real.cn.example`) + Real Cache write-back + Cache Hit + ECS Isolation!
    let calls_before_redir = upstreams.call_count().await;
    let mut req_ecs1 = DnsPacket::new_query(10, "alias.cn.example", RecordType::A)
        .unwrap()
        .into_message();
    inject_ecs(&mut req_ecs1, EcsSubnet::from_cidr("114.114.114.0/24").unwrap());
    let mut ctx_ecs1 = QueryContext::from_message(req_ecs1.clone(), IpAddr::V4(Ipv4Addr::LOCALHOST), InboundProtocol::Udp).unwrap();
    exec.execute(&mut ctx_ecs1).await.unwrap();

    let resp_ecs1 = ctx_ecs1.response.as_ref().unwrap();
    assert_eq!(resp_ecs1.queries[0].name(), &parse_fqdn("alias.cn.example").unwrap());
    assert_eq!(resp_ecs1.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(extract_response_ips(resp_ecs1), vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 1))]);
    assert_eq!(upstreams.call_count().await, calls_before_redir + 1);

    // Repeat with same ECS -> hits real CacheManager (upstream NOT called again)!
    let mut ctx_ecs1_hit = QueryContext::from_message(req_ecs1, IpAddr::V4(Ipv4Addr::LOCALHOST), InboundProtocol::Udp).unwrap();
    exec.execute(&mut ctx_ecs1_hit).await.unwrap();
    assert_eq!(upstreams.call_count().await, calls_before_redir + 1);
    assert_eq!(ctx_ecs1_hit.tags.get("cache_status").map(String::as_str), Some("hit"));
    assert_eq!(
        extract_response_ips(ctx_ecs1_hit.response.as_ref().unwrap()),
        vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 1))]
    );

    // Different ECS subnet -> cache miss (isolated by Ecs), returns 114.114.114.2!
    let mut req_ecs2 = DnsPacket::new_query(11, "alias.cn.example", RecordType::A)
        .unwrap()
        .into_message();
    inject_ecs(&mut req_ecs2, EcsSubnet::from_cidr("202.96.128.0/24").unwrap());
    let mut ctx_ecs2 = QueryContext::from_message(req_ecs2, IpAddr::V4(Ipv4Addr::LOCALHOST), InboundProtocol::Udp).unwrap();
    exec.execute(&mut ctx_ecs2).await.unwrap();
    assert_eq!(upstreams.call_count().await, calls_before_redir + 2);
    assert_eq!(
        extract_response_ips(ctx_ecs2.response.as_ref().unwrap()),
        vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 2))]
    );

    // Case 4: Unmatched foreign domain -> CN returns poisoned non-CN IP -> real GeoIP rejects it -> FallbackRace picks Overseas!
    let mut ctx_foreign = make_ctx(
        "unknown.foreign.org",
        RecordType::A,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundProtocol::Udp,
    );
    exec.execute(&mut ctx_foreign).await.unwrap();
    assert_eq!(
        extract_response_ips(ctx_foreign.response.as_ref().unwrap()),
        vec![IpAddr::V4(Ipv4Addr::new(142, 250, 190, 78))]
    );
    assert_eq!(
        ctx_foreign.tags.get("race_winner").map(String::as_str),
        Some("secondary")
    );
    let race_span = ctx_foreign
        .trace
        .spans
        .iter()
        .find(|s| s.node_type == "fallback_race")
        .expect("fallback_race span expected");
    assert_eq!(race_span.children[0].status, SpanStatus::InvalidResponse);
    assert_eq!(race_span.children[1].status, SpanStatus::Ok);

    // Confirm CacheManager stats recorded both hits and misses cleanly.
    let stats = caches.all_stats().await;
    assert_eq!(stats.len(), 1);
    assert!(stats[0].fresh_hits >= 1);
    assert!(stats[0].entry_count >= 3);
    assert!(CacheProvider::get(caches.as_ref(), "default_cache", "cache_main", &ctx_foreign).await.is_ok());
}

#[tokio::test]
async fn inspector_preserves_extended_rcode_above_15_without_truncation() {
    let cache = ScopedCache::new("main", CacheConfig::default());
    let ctx = make_ctx(
        "badcookie.example.com",
        RecordType::A,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundProtocol::Udp,
    );

    let mut msg = make_a_response("badcookie.example.com", Ipv4Addr::new(1, 2, 3, 4), 60);
    msg.metadata.response_code = ResponseCode::BADCOOKIE; // 23 (> 4-bit low mask; low 4 bits = 7 = YXRRSET)
    cache.put("n1", &ctx, &msg).await.unwrap();

    let page = cache
        .query_entries(&CacheInspectQuery {
            keyword: Some("badcookie".into()),
            qtype: None,
            status: CacheStatusFilter::All,
            page: 1,
            page_size: 10,
        })
        .await;
    assert_eq!(page.total, 1);
    assert_eq!(page.entries[0].rcode, "BADCOOKIE");
}

#[tokio::test]
async fn evict_domain_removes_all_qtypes_and_scopes_for_target_domain_only() {
    let dir = tempdir().unwrap();
    let mut cfgs = std::collections::BTreeMap::new();
    cfgs.insert(
        "c1".to_string(),
        CacheConfig {
            size: 1000,
            lazy_ttl_secs: 600,
            lazy_return_ttl_secs: 5,
            prefetch: true,
            scope_by: vec![
                CacheScopeKey::PipelineNode,
                CacheScopeKey::ClientSubnet,
                CacheScopeKey::Protocol,
            ],
            persistence: None,
        },
    );
    cfgs.insert("c2".to_string(), CacheConfig::default());

    let mgr = CacheManager::from_configs(dir.path(), &cfgs);
    let c1 = mgr.get_cache("c1").unwrap();
    let c2 = mgr.get_cache("c2").unwrap();

    let ctx_a1 = make_ctx(
        "git.corp.local",
        RecordType::A,
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)),
        InboundProtocol::Udp,
    );
    let ctx_a2 = make_ctx(
        "git.corp.local",
        RecordType::A,
        IpAddr::V4(Ipv4Addr::new(10, 0, 2, 5)),
        InboundProtocol::Doh,
    );
    let ctx_aaaa = make_ctx(
        "git.corp.local",
        RecordType::AAAA,
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)),
        InboundProtocol::Udp,
    );
    let ctx_other = make_ctx(
        "keep.example.com",
        RecordType::A,
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)),
        InboundProtocol::Udp,
    );

    let nx_msg = build_nxdomain(&ctx_a1.request);
    let ok_msg = make_a_response("keep.example.com", Ipv4Addr::new(93, 184, 216, 34), 120);

    c1.put("node_a", &ctx_a1, &nx_msg).await.unwrap();
    c1.put("node_b", &ctx_a2, &nx_msg).await.unwrap();
    c1.put("node_a", &ctx_aaaa, &nx_msg).await.unwrap();
    c1.put("node_a", &ctx_other, &ok_msg).await.unwrap();
    c2.put("node_c", &ctx_a1, &nx_msg).await.unwrap();

    // Case-insensitive + trailing dot normalization removes all 4 entries for `git.corp.local`.
    let removed = mgr.evict_domain("  Git.Corp.LOCAL. ").await;
    assert_eq!(removed, 4);

    assert!(matches!(
        c1.get_with_background_refresh("node_a", &ctx_a1).await.unwrap(),
        CacheLookupResult::Miss
    ));
    assert!(matches!(
        c1.get_with_background_refresh("node_b", &ctx_a2).await.unwrap(),
        CacheLookupResult::Miss
    ));
    assert!(matches!(
        c1.get_with_background_refresh("node_a", &ctx_aaaa).await.unwrap(),
        CacheLookupResult::Miss
    ));
    assert!(matches!(
        c2.get_with_background_refresh("node_c", &ctx_a1).await.unwrap(),
        CacheLookupResult::Miss
    ));
    // Unrelated domain remains fresh.
    assert!(matches!(
        c1.get_with_background_refresh("node_a", &ctx_other).await.unwrap(),
        CacheLookupResult::Fresh { .. }
    ));
}
