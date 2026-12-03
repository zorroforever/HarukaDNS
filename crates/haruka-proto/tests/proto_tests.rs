use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use haruka_proto::{
    DnsPacket, EcsSubnet, InboundProtocol, ProtoWrapperError, QueryContext, SpanStatus, TraceSpan,
    TtlClampPolicy, attach_redirect_cname, build_ip_response, build_noerror, build_null_ip,
    build_nxdomain, build_refused, build_servfail, clamp_ttl, default_cloudflare_cidrs,
    extract_ecs, extract_response_ips, fisher_yates_shuffle, inject_ecs, is_svcb_or_https,
    is_type65, min_ttl, optimize_cloudflare_ips, parse_fqdn, query_is_svcb_or_https,
    query_is_type65, strip_aaaa, strip_ecs,
};
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME};
use hickory_proto::rr::{RData, Record, RecordType};
use rand::SeedableRng;
use rand::rngs::StdRng;

#[test]
fn dns_packet_roundtrip_and_zero_panic_on_malformed_bytes() {
    let pkt = DnsPacket::new_query(0x1234, "Example.COM", RecordType::A).expect("valid query");
    let wire = pkt.to_bytes().expect("encode wire");
    let decoded = DnsPacket::from_bytes(&wire).expect("decode wire");

    let q = decoded.primary_query().expect("primary query");
    assert_eq!(q.normalized_name, "example.com");
    assert_eq!(q.qtype, RecordType::A);
    assert_eq!(decoded.message().metadata.id, 0x1234);

    // Zero-panic checks on malformed / truncated wire buffers.
    for bad in [&[][..], &[0x00, 0x01], &[0xff; 7], &[0x12, 0x34, 0x01, 0x00, 0x00, 0x05]] {
        let res = DnsPacket::from_bytes(bad);
        assert!(matches!(res, Err(ProtoWrapperError::Decode(_))));
    }

    // Empty question section returns MissingQuestion.
    let empty_msg = Message::new(1, MessageType::Query, OpCode::Query);
    let empty_pkt = DnsPacket::from_message(empty_msg);
    assert!(matches!(
        empty_pkt.primary_query(),
        Err(ProtoWrapperError::MissingQuestion)
    ));
}

#[test]
fn response_builders_and_redirect_cname() {
    let req_a = DnsPacket::new_query(42, "alias.example.com", RecordType::A)
        .unwrap()
        .into_message();
    let req_aaaa = DnsPacket::new_query(43, "alias.example.com", RecordType::AAAA)
        .unwrap()
        .into_message();
    let req_https = DnsPacket::new_query(44, "alias.example.com", RecordType::HTTPS)
        .unwrap()
        .into_message();

    assert_eq!(
        build_nxdomain(&req_a).metadata.response_code,
        ResponseCode::NXDomain
    );
    assert_eq!(
        build_refused(&req_a).metadata.response_code,
        ResponseCode::Refused
    );
    assert_eq!(
        build_servfail(&req_a).metadata.response_code,
        ResponseCode::ServFail
    );

    let null_v4 = build_null_ip(&req_a, 60);
    assert_eq!(null_v4.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        extract_response_ips(&null_v4),
        vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]
    );

    let null_v6 = build_null_ip(&req_aaaa, 60);
    assert_eq!(
        extract_response_ips(&null_v6),
        vec![IpAddr::V6(Ipv6Addr::UNSPECIFIED)]
    );

    let null_https = build_null_ip(&req_https, 60);
    assert_eq!(null_https.metadata.response_code, ResponseCode::NoError);
    assert!(null_https.answers.is_empty());

    // Redirect CNAME restoration test.
    let orig = parse_fqdn("alias.example.com").unwrap();
    let target = parse_fqdn("real.cdn.example.net").unwrap();
    let target_req = DnsPacket::new_query(42, "real.cdn.example.net", RecordType::A)
        .unwrap()
        .into_message();
    let mut resp = build_ip_response(
        &target_req,
        &[IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        300,
    );
    attach_redirect_cname(&mut resp, &orig, &target, 120);

    assert_eq!(resp.queries[0].name(), &orig);
    assert_eq!(resp.answers.len(), 2);
    assert_eq!(resp.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(resp.answers[0].name, orig);
    assert_eq!(resp.answers[0].ttl, 120);
    assert_eq!(resp.answers[1].record_type(), RecordType::A);

    // SERVFAIL & REFUSED must restore original QNAME without prepending CNAME.
    let mut servfail_resp = build_servfail(&target_req);
    attach_redirect_cname(&mut servfail_resp, &orig, &target, 120);
    assert_eq!(servfail_resp.queries[0].name(), &orig);
    assert!(servfail_resp.answers.is_empty());

    let mut refused_resp = build_refused(&target_req);
    attach_redirect_cname(&mut refused_resp, &orig, &target, 120);
    assert_eq!(refused_resp.queries[0].name(), &orig);
    assert!(refused_resp.answers.is_empty());

    // NXDOMAIN still restores QNAME and prepends CNAME per RFC 1034.
    let mut nx_resp = build_nxdomain(&target_req);
    attach_redirect_cname(&mut nx_resp, &orig, &target, 120);
    assert_eq!(nx_resp.queries[0].name(), &orig);
    assert_eq!(nx_resp.answers.len(), 1);
    assert_eq!(nx_resp.answers[0].record_type(), RecordType::CNAME);
}

#[test]
fn edns_ecs_extract_inject_strip_and_masking() {
    let ecs_v4 =
        EcsSubnet::from_client_ip(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)), 24, 56).unwrap();
    assert_eq!(ecs_v4.addr, IpAddr::V4(Ipv4Addr::new(114, 114, 114, 0)));
    assert_eq!(ecs_v4.source_prefix, 24);
    assert_eq!(ecs_v4.to_cidr_string(), "114.114.114.0/24");

    let ecs_v6 = EcsSubnet::from_cidr("240e:1234:5678:abcd::1/56").unwrap();
    assert_eq!(
        ecs_v6.addr,
        IpAddr::V6(Ipv6Addr::from_str("240e:1234:5678:ab00::").unwrap())
    );
    assert_eq!(ecs_v6.source_prefix, 56);

    assert!(matches!(
        EcsSubnet::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 33, 0),
        Err(ProtoWrapperError::InvalidEcsPrefix { .. })
    ));

    let mut msg = DnsPacket::new_query(100, "www.qq.com", RecordType::A)
        .unwrap()
        .into_message();
    assert!(extract_ecs(&msg).is_none());

    inject_ecs(&mut msg, ecs_v4);
    let wire = DnsPacket::from_message(msg).to_bytes().unwrap();
    let mut roundtripped = DnsPacket::from_bytes(&wire).unwrap().into_message();
    assert_eq!(extract_ecs(&roundtripped), Some(ecs_v4));

    assert!(strip_ecs(&mut roundtripped));
    assert!(extract_ecs(&roundtripped).is_none());
    assert!(!strip_ecs(&mut roundtripped));
}

#[test]
fn type65_detection_and_strip_aaaa() {
    let https_msg = DnsPacket::new_query(1, "apple.com", RecordType::HTTPS)
        .unwrap()
        .into_message();
    let svcb_msg = DnsPacket::new_query(2, "_dns.resolver.arpa", RecordType::SVCB)
        .unwrap()
        .into_message();
    let a_msg = DnsPacket::new_query(3, "apple.com", RecordType::A)
        .unwrap()
        .into_message();

    assert!(is_type65(RecordType::HTTPS));
    assert!(!is_type65(RecordType::SVCB));
    assert!(is_svcb_or_https(RecordType::HTTPS));
    assert!(is_svcb_or_https(RecordType::SVCB));
    assert!(!is_svcb_or_https(RecordType::A));
    assert!(query_is_type65(&https_msg));
    assert!(query_is_svcb_or_https(&svcb_msg));
    assert!(!query_is_svcb_or_https(&a_msg));

    let name = parse_fqdn("dualstack.example.com").unwrap();
    let mut resp = build_noerror(
        &a_msg,
        vec![
            Record::from_rdata(name.clone(), 120, RData::A(A(Ipv4Addr::new(1, 2, 3, 4)))),
            Record::from_rdata(
                name.clone(),
                120,
                RData::AAAA(AAAA(Ipv6Addr::from_str("2001:db8::1").unwrap())),
            ),
        ],
    );
    resp.add_additional(Record::from_rdata(
        name,
        120,
        RData::AAAA(AAAA(Ipv6Addr::from_str("2001:db8::2").unwrap())),
    ));

    let removed = strip_aaaa(&mut resp);
    assert_eq!(removed, 2);
    assert_eq!(resp.answers.len(), 1);
    assert_eq!(resp.answers[0].record_type(), RecordType::A);
    assert!(resp.additionals.is_empty());
}

#[test]
fn ttl_clamping_min_max_fixed_and_inverted_bounds() {
    let req = DnsPacket::new_query(7, "ttl.example.com", RecordType::A)
        .unwrap()
        .into_message();
    let name = parse_fqdn("ttl.example.com").unwrap();
    let mut resp = build_noerror(
        &req,
        vec![
            Record::from_rdata(name.clone(), 10, RData::A(A(Ipv4Addr::new(1, 1, 1, 1)))),
            Record::from_rdata(name.clone(), 86_400, RData::A(A(Ipv4Addr::new(2, 2, 2, 2)))),
            Record::from_rdata(name, 300, RData::A(A(Ipv4Addr::new(3, 3, 3, 3)))),
        ],
    );

    assert_eq!(min_ttl(&resp), Some(10));

    let changed = clamp_ttl(&mut resp, &TtlClampPolicy::range(Some(60), Some(3600)));
    assert_eq!(changed, 2);
    assert_eq!(resp.answers[0].ttl, 60);
    assert_eq!(resp.answers[1].ttl, 3600);
    assert_eq!(resp.answers[2].ttl, 300);
    assert_eq!(min_ttl(&resp), Some(60));

    let fixed_changed = clamp_ttl(&mut resp, &TtlClampPolicy::fixed(15));
    assert_eq!(fixed_changed, 3);
    assert!(resp.answers.iter().all(|r| r.ttl == 15));

    // Inverted bounds must not panic.
    let inverted = TtlClampPolicy::range(Some(500), Some(100));
    assert_eq!(inverted.apply(50), 100);
}

#[test]
fn cloudflare_ip_optimization_and_fisher_yates_shuffle() {
    let req = DnsPacket::new_query(9, "cf.example.com", RecordType::A)
        .unwrap()
        .into_message();
    let name = parse_fqdn("cf.example.com").unwrap();
    let alias = parse_fqdn("cf.example.com.cdn.cloudflare.net").unwrap();
    let cf_cidrs = default_cloudflare_cidrs();

    let preferred_v4 = vec![
        Ipv4Addr::new(104, 16, 1, 1),
        Ipv4Addr::new(104, 16, 1, 2),
        Ipv4Addr::new(104, 16, 1, 3),
        Ipv4Addr::new(104, 16, 1, 4),
    ];

    // Non-Cloudflare IP is untouched.
    let mut non_cf = build_noerror(
        &req,
        vec![Record::from_rdata(
            name.clone(),
            120,
            RData::A(A(Ipv4Addr::new(223, 5, 5, 5))),
        )],
    );
    let mut rng = StdRng::seed_from_u64(42);
    assert!(!optimize_cloudflare_ips(
        &mut non_cf,
        &cf_cidrs,
        &preferred_v4,
        &[],
        Some(2),
        &mut rng
    ));
    assert_eq!(
        extract_response_ips(&non_cf),
        vec![IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))]
    );

    // Cloudflare IP replaced with shuffled preferred pool while CNAME is preserved.
    let mut cf_resp = build_noerror(
        &req,
        vec![
            Record::from_rdata(name.clone(), 300, RData::CNAME(CNAME(alias.clone()))),
            Record::from_rdata(alias.clone(), 180, RData::A(A(Ipv4Addr::new(104, 16, 132, 229)))),
            Record::from_rdata(alias.clone(), 180, RData::A(A(Ipv4Addr::new(172, 67, 1, 10)))),
        ],
    );
    assert!(optimize_cloudflare_ips(
        &mut cf_resp,
        &cf_cidrs,
        &preferred_v4,
        &[],
        Some(2),
        &mut rng
    ));
    assert_eq!(cf_resp.answers.len(), 3);
    assert_eq!(cf_resp.answers[0].record_type(), RecordType::CNAME);
    let replaced_ips = extract_response_ips(&cf_resp);
    assert_eq!(replaced_ips.len(), 2);
    for ip in &replaced_ips {
        match ip {
            IpAddr::V4(v4) => assert!(preferred_v4.contains(v4)),
            IpAddr::V6(_) => panic!("expected IPv4"),
        }
    }
    assert_eq!(cf_resp.answers[1].name, alias);
    assert_eq!(cf_resp.answers[1].ttl, 180);

    // Fisher-Yates produces distinct orderings across seeds.
    let mut seq1 = vec![1, 2, 3, 4, 5, 6, 7, 8];
    let mut seq2 = seq1.clone();
    fisher_yates_shuffle(&mut seq1, &mut StdRng::seed_from_u64(1));
    fisher_yates_shuffle(&mut seq2, &mut StdRng::seed_from_u64(999));
    assert_ne!(seq1, seq2);
}

#[test]
fn query_context_and_nested_trace_span_serialization() {
    let mut req = DnsPacket::new_query(77, "Original.Example.COM", RecordType::A)
        .unwrap()
        .into_message();
    let ecs = EcsSubnet::from_cidr("203.0.113.0/24").unwrap();
    inject_ecs(&mut req, ecs);

    let mut ctx = QueryContext::from_message(
        req,
        IpAddr::V4(Ipv4Addr::new(10, 10, 10, 5)),
        InboundProtocol::Doh,
    )
    .unwrap();
    assert_eq!(ctx.original_qname_normalized, "original.example.com");
    assert_eq!(ctx.ecs, Some(ecs));

    let rewritten = parse_fqdn("target.example.net").unwrap();
    ctx.rewrite_qname(rewritten);
    assert_eq!(ctx.original_qname_normalized, "original.example.com");
    assert_eq!(ctx.current_qname_normalized(), "target.example.net");

    let child_primary = TraceSpan::new("race::primary", "race_branch", SpanStatus::Cancelled, 100, 50_000)
        .with_branch("primary");
    let child_secondary = TraceSpan::new("race::secondary", "race_branch", SpanStatus::Ok, 100, 12_000)
        .with_branch("secondary");
    let race_span = TraceSpan::new("fallback_1", "fallback_race", SpanStatus::Ok, 100, 50_000)
        .with_children(vec![child_primary, child_secondary]);
    ctx.record_span(race_span);
    ctx.finalize_trace();

    let json = serde_json::to_string(&ctx.trace).expect("serialize QueryTrace");
    let decoded: haruka_proto::QueryTrace =
        serde_json::from_str(&json).expect("deserialize QueryTrace");
    assert_eq!(decoded.qname, "original.example.com");
    assert_eq!(decoded.spans.len(), 1);
    assert_eq!(decoded.spans[0].children.len(), 2);
    assert_eq!(decoded.spans[0].children[0].status, SpanStatus::Cancelled);
    assert_eq!(decoded.spans[0].children[1].status, SpanStatus::Ok);
}
