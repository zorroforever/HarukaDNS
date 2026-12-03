use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use haruka_pipeline::{RuleProvider, RuleSetConfig, RuleSetKind, RuleSource};
use haruka_rules::{
    AdBlockDecision, AdBlockMatcher, DomainMatcher, GeoDomain, GeoDomainAttribute, GeoDomainType,
    GeoIp, GeoIpList, GeoSite, GeoSiteList, HostsMatcher, IpPrefixSet, QuickRuleAction,
    RedirectMatcher, RuleRegistry, apply_quick_rule_action, encode_geoip_list,
    encode_geosite_list, geo_cidr_from_ip, load_geoip_bytes, load_geosite_bytes,
    write_file_atomic,
};
use hickory_proto::rr::RecordType;
use ipnet::IpNet;
use tempfile::tempdir;

#[test]
fn geodata_geosite_and_geoip_pure_rust_prost_decode_and_attr_filter() {
    let geosite_list = GeoSiteList {
        entry: vec![
            GeoSite {
                country_code: "CN".to_string(),
                domain: vec![
                    GeoDomain {
                        r#type: GeoDomainType::Domain as i32,
                        value: "baidu.com".to_string(),
                        attribute: vec![],
                    },
                    GeoDomain {
                        r#type: GeoDomainType::Full as i32,
                        value: "exact.cn.org".to_string(),
                        attribute: vec![],
                    },
                    GeoDomain {
                        r#type: GeoDomainType::Plain as i32,
                        value: "taobao".to_string(),
                        attribute: vec![],
                    },
                    GeoDomain {
                        r#type: GeoDomainType::Regex as i32,
                        value: r"^cdn\d+\.bilibili\.com$".to_string(),
                        attribute: vec![],
                    },
                ],
            },
            GeoSite {
                country_code: "APPLE".to_string(),
                domain: vec![
                    GeoDomain {
                        r#type: GeoDomainType::Domain as i32,
                        value: "icloud.com.cn".to_string(),
                        attribute: vec![GeoDomainAttribute {
                            key: "cn".to_string(),
                            typed_value: None,
                        }],
                    },
                    GeoDomain {
                        r#type: GeoDomainType::Domain as i32,
                        value: "apple-global.example".to_string(),
                        attribute: vec![],
                    },
                ],
            },
        ],
    };

    let site_bytes = encode_geosite_list(&geosite_list);
    // Case-insensitive tag lookup
    let cn_domains = load_geosite_bytes(&site_bytes, "cn", "mem").expect("load cn");
    let cn_matcher = DomainMatcher::from_geo_domains(&cn_domains).unwrap();
    assert!(cn_matcher.matches("baidu.com"));
    assert!(cn_matcher.matches("map.baidu.com"));
    assert!(!cn_matcher.matches("notbaidu.com"));
    assert!(cn_matcher.matches("exact.cn.org"));
    assert!(!cn_matcher.matches("sub.exact.cn.org"));
    assert!(cn_matcher.matches("shop.taobao.net"));
    assert!(cn_matcher.matches("cdn42.bilibili.com"));
    assert!(!cn_matcher.matches("cdna.bilibili.com"));

    // Attribute filtering (`apple@cn`)
    let apple_cn = load_geosite_bytes(&site_bytes, "apple@cn", "mem").expect("load apple@cn");
    let apple_matcher = DomainMatcher::from_geo_domains(&apple_cn).unwrap();
    assert!(apple_matcher.matches("p01.icloud.com.cn"));
    assert!(!apple_matcher.matches("apple-global.example"));

    // GeoIP v4 + v6 + reverse_match
    let geoip_list = GeoIpList {
        entry: vec![
            GeoIp {
                country_code: "CN".to_string(),
                cidr: vec![
                    geo_cidr_from_ip(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 0)), 24),
                    geo_cidr_from_ip(
                        IpAddr::V6(Ipv6Addr::from_str("240e::").unwrap()),
                        20,
                    ),
                ],
                reverse_match: false,
            },
            GeoIp {
                country_code: "NON_PRIVATE".to_string(),
                cidr: vec![geo_cidr_from_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8)],
                reverse_match: true,
            },
        ],
    };
    let ip_bytes = encode_geoip_list(&geoip_list);
    let cn_ip = load_geoip_bytes(&ip_bytes, "cn", "mem").expect("load geoip cn");
    let cn_set = IpPrefixSet::from_nets(&cn_ip.cidrs, cn_ip.reverse_match);
    assert!(cn_set.contains(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))));
    assert!(!cn_set.contains(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    assert!(cn_set.contains(IpAddr::V6(Ipv6Addr::from_str("240e:123::1").unwrap())));
    assert!(!cn_set.contains(IpAddr::V6(Ipv6Addr::from_str("2606:4700::1").unwrap())));

    let non_priv = load_geoip_bytes(&ip_bytes, "non_private", "mem").unwrap();
    let non_priv_set = IpPrefixSet::from_nets(&non_priv.cidrs, non_priv.reverse_match);
    assert!(!non_priv_set.contains(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
    assert!(non_priv_set.contains(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
}

#[test]
fn ip_prefix_set_longest_prefix_match_v4_and_v6() {
    let mut set = IpPrefixSet::new();
    set.insert_str("10.0.0.0/8").unwrap();
    set.insert_str("10.10.0.0/16").unwrap();
    set.insert_str("10.10.10.5").unwrap(); // bare IP -> /32
    set.insert_str("2001:db8::/32").unwrap();
    set.insert_str("2001:db8:abcd::/48").unwrap();

    assert_eq!(
        set.longest_prefix_match(IpAddr::V4(Ipv4Addr::new(10, 10, 10, 5))),
        Some(IpNet::from_str("10.10.10.5/32").unwrap())
    );
    assert_eq!(
        set.longest_prefix_match(IpAddr::V4(Ipv4Addr::new(10, 10, 1, 1))),
        Some(IpNet::from_str("10.10.0.0/16").unwrap())
    );
    assert_eq!(
        set.longest_prefix_match(IpAddr::V4(Ipv4Addr::new(10, 99, 1, 1))),
        Some(IpNet::from_str("10.0.0.0/8").unwrap())
    );
    assert_eq!(
        set.longest_prefix_match(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
        None
    );

    assert_eq!(
        set.longest_prefix_match(IpAddr::V6(
            Ipv6Addr::from_str("2001:db8:abcd:1::1").unwrap()
        )),
        Some(IpNet::from_str("2001:db8:abcd::/48").unwrap())
    );
    assert_eq!(
        set.longest_prefix_match(IpAddr::V6(Ipv6Addr::from_str("2001:db8:1::1").unwrap())),
        Some(IpNet::from_str("2001:db8::/32").unwrap())
    );
}

#[test]
fn adblock_matcher_syntax_and_whitelist_precedence() {
    let rules = r#"
! Title: Test AdBlock List
[Adblock Plus 2.0]
# Cosmetic rule should be ignored
example.com##.ad-banner

||doubleclick.net^$important
@@||safe.doubleclick.net^
|exact-ad.tracker.io|
/^telemetry\d+\.metrics\.org$/$important
0.0.0.0 banner.site.org pop.site.org localhost
127.0.0.1 spy.site.org
bare-ads.net
@@||allowed.bare-ads.net^
"#;

    let matcher = AdBlockMatcher::from_text(rules).expect("parse adblock");

    // `||domain^` blocks self & subdomains, but `@@` whitelist takes precedence!
    assert_eq!(
        matcher.evaluate("doubleclick.net"),
        AdBlockDecision::Block
    );
    assert!(matcher.is_blocked("stats.doubleclick.net"));
    assert_eq!(
        matcher.evaluate("safe.doubleclick.net"),
        AdBlockDecision::Allow
    );
    assert!(!matcher.is_blocked("sub.safe.doubleclick.net"));

    // `|exact|` only matches exact hostname.
    assert!(matcher.is_blocked("exact-ad.tracker.io"));
    assert!(!matcher.is_blocked("sub.exact-ad.tracker.io"));

    // `/regex/` matches regex pattern after stripping `$important`.
    assert!(matcher.is_blocked("telemetry99.metrics.org"));
    assert!(!matcher.is_blocked("telemetry-alpha.metrics.org"));

    // Hosts lines match listed hostnames while skipping localhost.
    assert!(matcher.is_blocked("banner.site.org"));
    assert!(matcher.is_blocked("pop.site.org"));
    assert!(matcher.is_blocked("spy.site.org"));
    assert!(!matcher.is_blocked("localhost"));

    // Bare domain defaults to subdomain suffix matching, still overridable by `@@`.
    assert!(matcher.is_blocked("bare-ads.net"));
    assert!(matcher.is_blocked("cdn.bare-ads.net"));
    assert!(!matcher.is_blocked("allowed.bare-ads.net"));
}

#[test]
fn hosts_and_redirect_matchers() {
    let hosts_txt = r#"
# Standard /etc/hosts format
192.168.1.10 nas.lan nas.local
2001:db8::10 nas.lan

# Host-first and wildcard suffix formats
full:router.lan 10.10.10.1
domain:home.internal 10.10.10.254
"#;
    let hosts = HostsMatcher::from_text(hosts_txt).unwrap();
    assert_eq!(
        hosts.lookup("nas.lan", RecordType::A),
        Some(vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))])
    );
    assert_eq!(
        hosts.lookup("nas.lan", RecordType::AAAA),
        Some(vec![IpAddr::V6(Ipv6Addr::from_str("2001:db8::10").unwrap())])
    );
    assert_eq!(
        hosts.lookup("nas.lan", RecordType::ANY).unwrap().len(),
        2
    );
    assert_eq!(
        hosts.lookup("router.lan", RecordType::A),
        Some(vec![IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1))])
    );
    assert_eq!(
        hosts.lookup("sub.home.internal", RecordType::A),
        Some(vec![IpAddr::V4(Ipv4Addr::new(10, 10, 10, 254))])
    );

    let redirect_txt = r#"
alias.example.com real.example.net
promo.example.com -> target.cdn.net
*.legacy.example modern.example
"#;
    let redirect = RedirectMatcher::from_text(redirect_txt).unwrap();
    assert_eq!(
        redirect.lookup("alias.example.com").as_deref(),
        Some("real.example.net")
    );
    assert_eq!(
        redirect.lookup("promo.example.com").as_deref(),
        Some("target.cdn.net")
    );
    assert_eq!(
        redirect.lookup("api.legacy.example").as_deref(),
        Some("modern.example")
    );
    assert_eq!(redirect.lookup("other.example"), None);
}

#[tokio::test]
async fn rule_registry_arcswap_hot_reload_fail_safe_and_quick_action() {
    let dir = tempdir().unwrap();
    let adblock_path = dir.path().join("adblock.txt");
    let custom_path = dir.path().join("custom.txt");

    write_file_atomic(&adblock_path, "||ads.example.com^\n").unwrap();
    write_file_atomic(&custom_path, "domain:cn-site.org\n").unwrap();

    let mut configs = BTreeMap::new();
    configs.insert(
        "adblock".to_string(),
        RuleSetConfig {
            kind: RuleSetKind::Adblock,
            source: RuleSource::File {
                path: "adblock.txt".to_string(),
            },
        },
    );
    configs.insert(
        "custom".to_string(),
        RuleSetConfig {
            kind: RuleSetKind::Domain,
            source: RuleSource::File {
                path: "custom.txt".to_string(),
            },
        },
    );

    let registry = Arc::new(RuleRegistry::new(dir.path(), configs));
    assert!(registry.match_domain("adblock", "ads.example.com").await.unwrap());
    assert!(registry.match_domain("custom", "a.cn-site.org").await.unwrap());

    // Quick action: whitelist `ads.example.com` (replaces conflicting block rule atomically).
    assert!(
        apply_quick_rule_action(&adblock_path, QuickRuleAction::Allow, "ads.example.com").unwrap()
    );
    // Applying same action again is deduplicated (no-op).
    assert!(
        !apply_quick_rule_action(&adblock_path, QuickRuleAction::Allow, "ads.example.com").unwrap()
    );

    let report = registry.reload().await;
    assert!(!report.has_errors());
    assert!(!registry.match_domain("adblock", "ads.example.com").await.unwrap());

    // Corrupt `custom.txt` with invalid regex -> reload fails gracefully and RETAINS old snapshot!
    write_file_atomic(&custom_path, "regex:[unclosed\n").unwrap();
    let err_report = registry.reload().await;
    assert!(err_report.has_errors());
    assert_eq!(err_report.failed.len(), 1);
    assert_eq!(err_report.failed[0].0, "custom");

    // Old matcher for `custom` is still serving uninterrupted!
    assert!(registry.match_domain("custom", "a.cn-site.org").await.unwrap());
    let metas = registry.list_meta();
    let custom_meta = metas.iter().find(|m| m.id == "custom").unwrap();
    assert!(custom_meta.last_error.is_some());

    // Start `notify` file watcher and fix `custom.txt` -> auto-reloads via ArcSwap!
    let _watcher = registry
        .start_watcher(Duration::from_millis(50))
        .await
        .expect("start watcher");
    write_file_atomic(&custom_path, "domain:reloaded-site.org\n").unwrap();

    // Poll briefly (up to 3s) for OS filesystem event + debounce + ArcSwap update.
    let mut reloaded = false;
    for _ in 0..60 {
        if registry
            .match_domain("custom", "sub.reloaded-site.org")
            .await
            .unwrap()
        {
            reloaded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(reloaded, "notify watcher should have hot-reloaded custom.txt");
    let custom_meta_after = registry
        .list_meta()
        .into_iter()
        .find(|m| m.id == "custom")
        .unwrap();
    assert!(custom_meta_after.last_error.is_none());
}

#[test]
fn tab_and_whitespace_inline_comments_are_stripped() {
    // IpPrefixSet with tab-delimited inline comments
    let ip_txt = "10.0.0.0/8\t# LAN\n192.168.1.0/24  \t # Home\n2001:db8::/32\t# IPv6 doc\n";
    let ip_set = IpPrefixSet::from_text(ip_txt).expect("tab comments should parse cleanly");
    assert!(ip_set.contains(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
    assert!(ip_set.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42))));
    assert!(ip_set.contains(IpAddr::V6(Ipv6Addr::from_str("2001:db8::1").unwrap())));

    // HostsMatcher with tab-delimited inline comments
    let hosts_txt = "192.168.10.1\tnas.tab.lan\t# NAS\nfull:gw.tab.lan\t192.168.10.254\t\t# GW\n";
    let hosts = HostsMatcher::from_text(hosts_txt).unwrap();
    assert_eq!(
        hosts.lookup("nas.tab.lan", RecordType::A),
        Some(vec![IpAddr::V4(Ipv4Addr::new(192, 168, 10, 1))])
    );
    assert_eq!(
        hosts.lookup("gw.tab.lan", RecordType::A),
        Some(vec![IpAddr::V4(Ipv4Addr::new(192, 168, 10, 254))])
    );

    // RedirectMatcher with tab-delimited inline comments (must NOT leak `# comment` into target)
    let redir_txt = "src.tab.test\tdst.tab.test\t# redirect comment\na.tab.test -> b.tab.test\t# arrow comment\n";
    let redir = RedirectMatcher::from_text(redir_txt).unwrap();
    assert_eq!(redir.lookup("src.tab.test").as_deref(), Some("dst.tab.test"));
    assert_eq!(redir.lookup("a.tab.test").as_deref(), Some("b.tab.test"));

    // DomainMatcher with tab-delimited inline comments
    let dom_txt = "domain:tab.example.com\t# suffix\nfull:exact.other.example.com\t# exact\n";
    let dom = DomainMatcher::from_text(dom_txt).unwrap();
    assert!(dom.matches("sub.tab.example.com"));
    assert!(dom.matches("exact.other.example.com"));
    assert!(!dom.matches("sub.exact.other.example.com"));
}

#[tokio::test]
async fn rule_registry_concurrent_reload_and_update_configs_never_revert_to_stale_config() {
    let dir = tempdir().unwrap();

    // Seed a large initial rule set so `reload()` spends nontrivial CPU time in `spawn_blocking`.
    let big_entries: Vec<String> = (0..3000)
        .map(|i| format!("domain:old-{i}.stale.example"))
        .collect();

    let mut initial_cfg = BTreeMap::new();
    initial_cfg.insert(
        "rs".to_string(),
        RuleSetConfig {
            kind: RuleSetKind::Domain,
            source: RuleSource::Inline {
                entries: big_entries,
            },
        },
    );

    let registry = Arc::new(RuleRegistry::new(dir.path(), initial_cfg));

    let mut new_cfg = BTreeMap::new();
    new_cfg.insert(
        "rs".to_string(),
        RuleSetConfig {
            kind: RuleSetKind::Domain,
            source: RuleSource::Inline {
                entries: vec!["domain:fresh.new.example".to_string()],
            },
        },
    );

    // Run 10 concurrent reloads interleaved with `update_configs(new_cfg)`.
    // Regardless of scheduling order, once `update_configs` runs, no earlier `reload()`
    // may overwrite the snapshot back to the old config.
    let mut reload_handles = Vec::new();
    for _ in 0..5 {
        let r = Arc::clone(&registry);
        reload_handles.push(tokio::spawn(async move { r.reload().await }));
    }

    let update_report = registry.update_configs(new_cfg).await;

    for _ in 0..5 {
        let r = Arc::clone(&registry);
        reload_handles.push(tokio::spawn(async move { r.reload().await }));
    }

    let mut versions = vec![update_report.version];
    for h in reload_handles {
        versions.push(h.await.unwrap().version);
    }

    // All reload/update versions are distinct because `reload_lock` serializes them.
    versions.sort_unstable();
    versions.dedup();
    assert_eq!(versions.len(), 11);

    // Final snapshot MUST reflect `new_cfg`, never stale `initial_cfg`.
    assert!(
        registry
            .match_domain("rs", "sub.fresh.new.example")
            .await
            .unwrap()
    );
    assert!(
        !registry
            .match_domain("rs", "old-0.stale.example")
            .await
            .unwrap()
    );
}
