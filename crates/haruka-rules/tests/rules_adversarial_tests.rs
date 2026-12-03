use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;

use haruka_pipeline::{RuleProvider, RuleSetConfig, RuleSetKind, RuleSource};
use haruka_rules::{
    AdBlockDecision, AdBlockMatcher, DomainMatcher, GeoCidr, GeoDomain, GeoDomainType, GeoIp,
    GeoIpList, GeoSite, GeoSiteList, HostsMatcher, IpPrefixSet, RedirectMatcher, RuleRegistry,
    encode_geoip_list, encode_geosite_list, load_geoip_bytes, load_geosite_bytes,
    write_file_atomic,
};
use hickory_proto::rr::RecordType;
use tempfile::tempdir;

#[test]
fn v2ray_wire_geosite_and_geoip_precision_mixed_case_and_evil_prefix_guard() {
    // Construct V2Ray GeoSiteList with mixed-case tags (`GoOgLe-Cn`, `MiXeD`) and all 4 domain types.
    let geosite_bytes = encode_geosite_list(&GeoSiteList {
        entry: vec![
            GeoSite {
                country_code: "GoOgLe-Cn".to_string(),
                domain: vec![
                    GeoDomain {
                        r#type: GeoDomainType::Domain as i32,
                        value: "google.com".to_string(),
                        attribute: vec![],
                    },
                    GeoDomain {
                        r#type: GeoDomainType::Full as i32,
                        value: "exact.only.org".to_string(),
                        attribute: vec![],
                    },
                    GeoDomain {
                        r#type: GeoDomainType::Plain as i32,
                        value: "tracking-pixel".to_string(),
                        attribute: vec![],
                    },
                    GeoDomain {
                        r#type: GeoDomainType::Regex as i32,
                        value: r"^edge-\d+\.cdn\.net$".to_string(),
                        attribute: vec![],
                    },
                ],
            },
            GeoSite {
                country_code: "MiXeD".to_string(),
                domain: vec![GeoDomain {
                    r#type: GeoDomainType::Domain as i32,
                    value: "Example.ORG".to_string(),
                    attribute: vec![],
                }],
            },
        ],
    });

    // Lookup with different casing (`google-cn`, `MIXED`).
    let google_domains = load_geosite_bytes(&geosite_bytes, "google-cn", "mem.dat").unwrap();
    let matcher = DomainMatcher::from_geo_domains(&google_domains).unwrap();

    // `domain:google.com` matches exact & subdomains, NEVER `evilgoogle.com` or `google.com.evil.org`.
    assert!(matcher.matches("google.com"));
    assert!(matcher.matches("mail.google.com"));
    assert!(matcher.matches("SUB.MAIL.GOOGLE.COM."));
    assert!(!matcher.matches("evilgoogle.com"));
    assert!(!matcher.matches("mygoogle.com"));
    assert!(!matcher.matches("google.com.attacker.net"));

    // `full:` matches exact only.
    assert!(matcher.matches("exact.only.org"));
    assert!(!matcher.matches("sub.exact.only.org"));

    // `plain:` matches substring.
    assert!(matcher.matches("a.tracking-pixel.io"));

    // `regex:` matches regex.
    assert!(matcher.matches("edge-12.cdn.net"));
    assert!(!matcher.matches("edge-ab.cdn.net"));

    let mixed_domains = load_geosite_bytes(&geosite_bytes, "MIXED", "mem.dat").unwrap();
    let mixed_matcher = DomainMatcher::from_geo_domains(&mixed_domains).unwrap();
    assert!(mixed_matcher.matches("api.example.org"));
    assert!(!mixed_matcher.matches("badexample.org"));

    // Construct V2Ray GeoIpList using raw 4-byte IPv4 and 16-byte IPv6 CIDR wire bytes.
    let v4_octets = Ipv4Addr::new(223, 5, 5, 0).octets().to_vec();
    let v6_octets = Ipv6Addr::from_str("2400:3200::").unwrap().octets().to_vec();
    assert_eq!(v4_octets.len(), 4);
    assert_eq!(v6_octets.len(), 16);

    let geoip_bytes = encode_geoip_list(&GeoIpList {
        entry: vec![GeoIp {
            country_code: "cN".to_string(),
            cidr: vec![
                GeoCidr {
                    ip: v4_octets,
                    prefix: 24,
                },
                GeoCidr {
                    ip: v6_octets,
                    prefix: 32,
                },
            ],
            reverse_match: false,
        }],
    });

    let cn_ip = load_geoip_bytes(&geoip_bytes, "CN", "geoip.dat").unwrap();
    let ip_set = IpPrefixSet::from_nets(&cn_ip.cidrs, cn_ip.reverse_match);
    assert!(ip_set.contains(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))));
    assert!(!ip_set.contains(IpAddr::V4(Ipv4Addr::new(223, 5, 6, 5))));
    assert!(ip_set.contains(IpAddr::V6(Ipv6Addr::from_str("2400:3200::1").unwrap())));
    assert!(!ip_set.contains(IpAddr::V6(Ipv6Addr::from_str("2400:3201::1").unwrap())));
}

#[test]
fn adblock_whitelist_strictly_overrides_block_and_no_evil_suffix_leak() {
    let text = r#"
! Adversarial AdBlock rules
||ads.com^
@@||allow.ads.com^
||google.com^
"#;
    let matcher = AdBlockMatcher::from_text(text).unwrap();

    // Blocked domain & subdomains
    assert_eq!(matcher.evaluate("ads.com"), AdBlockDecision::Block);
    assert!(matcher.is_blocked("track.ads.com"));

    // Whitelist `@@||allow.ads.com^` strictly overrides `||ads.com^` for itself and subdomains
    assert_eq!(matcher.evaluate("allow.ads.com"), AdBlockDecision::Allow);
    assert!(!matcher.is_blocked("allow.ads.com"));
    assert_eq!(
        matcher.evaluate("cdn.allow.ads.com"),
        AdBlockDecision::Allow
    );
    assert!(!matcher.is_blocked("cdn.allow.ads.com"));

    // Unrelated prefix must NOT false-positive
    assert_eq!(matcher.evaluate("myads.com"), AdBlockDecision::NoMatch);
    assert!(!matcher.is_blocked("evilgoogle.com"));
}

#[tokio::test]
async fn hosts_redirect_and_arcswap_bad_file_rollback_retains_old_snapshot() {
    let dir = tempdir().unwrap();
    let hosts_path = dir.path().join("hosts.txt");
    let redirect_path = dir.path().join("redirect.txt");
    let domain_path = dir.path().join("domain.txt");

    write_file_atomic(
        &hosts_path,
        "192.168.10.10 nas.local\n2001:db8::10 nas.local\n",
    )
    .unwrap();
    write_file_atomic(&redirect_path, "old.example.com target.example.net\n").unwrap();
    write_file_atomic(&domain_path, "domain:google.com\n").unwrap();

    // Verify direct matcher parsing edge cases
    let hosts = HostsMatcher::from_text("10.0.0.1 router.lan\t# tab comment\n").unwrap();
    assert_eq!(
        hosts.lookup("router.lan", RecordType::A),
        Some(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))])
    );
    let redir = RedirectMatcher::from_text("*.cdn.old -> cdn.new\t# inline\n").unwrap();
    assert_eq!(redir.lookup("img.cdn.old").as_deref(), Some("cdn.new"));

    let mut configs = BTreeMap::new();
    configs.insert(
        "hosts".into(),
        RuleSetConfig {
            kind: RuleSetKind::Hosts,
            source: RuleSource::File {
                path: "hosts.txt".into(),
            },
        },
    );
    configs.insert(
        "redirect".into(),
        RuleSetConfig {
            kind: RuleSetKind::Redirect,
            source: RuleSource::File {
                path: "redirect.txt".into(),
            },
        },
    );
    configs.insert(
        "dom".into(),
        RuleSetConfig {
            kind: RuleSetKind::Domain,
            source: RuleSource::File {
                path: "domain.txt".into(),
            },
        },
    );

    let registry = Arc::new(RuleRegistry::new(dir.path(), configs));
    assert_eq!(
        registry
            .lookup_hosts("hosts", "nas.local", RecordType::A)
            .await
            .unwrap(),
        Some(vec![IpAddr::V4(Ipv4Addr::new(192, 168, 10, 10))])
    );
    assert_eq!(
        registry
            .lookup_redirect("redirect", "old.example.com")
            .await
            .unwrap()
            .as_deref(),
        Some("target.example.net")
    );
    assert!(registry.match_domain("dom", "mail.google.com").await.unwrap());
    assert!(!registry.match_domain("dom", "evilgoogle.com").await.unwrap());

    // Corrupt `domain.txt` with invalid regex and `hosts.txt` by removing it -> reload fails but ArcSwap retains old snapshot!
    write_file_atomic(&domain_path, "regex:[invalid(\n").unwrap();
    std::fs::remove_file(&hosts_path).unwrap();

    let report = registry.reload().await;
    assert!(report.has_errors());
    assert_eq!(report.failed.len(), 2);

    // Old snapshots still serve uninterrupted
    assert!(registry.match_domain("dom", "mail.google.com").await.unwrap());
    assert_eq!(
        registry
            .lookup_hosts("hosts", "nas.local", RecordType::A)
            .await
            .unwrap(),
        Some(vec![IpAddr::V4(Ipv4Addr::new(192, 168, 10, 10))])
    );
}
