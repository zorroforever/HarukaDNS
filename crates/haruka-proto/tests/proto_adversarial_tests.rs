use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use haruka_proto::{
    DEFAULT_EDNS_PAYLOAD_SIZE, DnsPacket, EcsSubnet, InboundProtocol, ProtoWrapperError,
    QueryContext, TtlClampPolicy, attach_redirect_cname, build_ip_response, build_noerror,
    build_null_ip, build_response, clamp_ttl, default_cloudflare_cidrs, extract_ecs,
    extract_response_ips, fisher_yates_shuffle, has_a_records, has_aaaa_records, inject_ecs,
    is_svcb_or_https, is_type65, mask_ip, min_ttl, normalize_domain_name, optimize_cloudflare_ips,
    parse_fqdn, query_is_svcb_or_https, query_is_type65, strip_aaaa, strip_ecs,
};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, TXT};
use hickory_proto::rr::{RData, Record, RecordType};
use rand::SeedableRng;
use rand::rngs::StdRng;

#[test]
fn malformed_and_truncated_wire_packets_never_panic() {
    // Self-referential compression pointer at offset 12 (0xC0 0x0C) with qdcount=1.
    let self_loop_ptr = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C, 0x00,
        0x01, 0x00, 0x01,
    ];
    // Out-of-bounds compression pointer pointing past packet end (offset 0xFF).
    let oob_ptr = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0xFF, 0x00,
        0x01, 0x00, 0x01,
    ];
    // Header claims 1 question, label claims length 40, but only 3 bytes follow.
    let truncated_label = [
        0xAA, 0xBB, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 40, b'a', b'b',
        b'c',
    ];
    // Header claims 10 questions and 10 answers, but body is empty.
    let inflated_counts = [
        0x00, 0x01, 0x81, 0x80, 0x00, 0x0A, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x00,
    ];
    // Invalid label length > 63 (0x40 = 64, reserved/extended label).
    let invalid_label_len = [
        0x00, 0x02, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, b'a', 0x00,
        0x00, 0x01, 0x00, 0x01,
    ];

    let corpus: Vec<&[u8]> = vec![
        &[],
        &[0x00],
        &[0x12, 0x34, 0x01, 0x00, 0x00],
        &[0xFF; 11],
        &self_loop_ptr,
        &oob_ptr,
        &truncated_label,
        &inflated_counts,
        &invalid_label_len,
    ];

    for (idx, payload) in corpus.iter().enumerate() {
        let res = DnsPacket::from_bytes(payload);
        assert!(
            matches!(res, Err(ProtoWrapperError::Decode(_))),
            "corpus #{idx} expected Decode error, got {res:?}"
        );
    }

    // Truncate a valid encoded DNS packet at every byte prefix from 0..wire.len()-1.
    let valid_wire = DnsPacket::new_query(0x4242, "sub.example.com", RecordType::A)
        .unwrap()
        .to_bytes()
        .unwrap();
    for cut in 0..valid_wire.len() {
        let res = DnsPacket::from_bytes(&valid_wire[..cut]);
        assert!(
            matches!(res, Err(ProtoWrapperError::Decode(_))),
            "truncated valid wire at len {cut}/{} must fail cleanly",
            valid_wire.len()
        );
    }
}

#[test]
fn empty_question_wire_and_context_and_invalid_fqdn_boundaries() {
    // Valid 12-byte DNS header with qdcount = 0.
    let empty_q_wire = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let pkt = DnsPacket::from_bytes(&empty_q_wire).expect("12-byte zero-question header decodes");
    assert!(matches!(
        pkt.primary_query(),
        Err(ProtoWrapperError::MissingQuestion)
    ));
    assert!(!query_is_type65(pkt.message()));
    assert!(!query_is_svcb_or_https(pkt.message()));

    let ctx_err = QueryContext::from_message(
        pkt.into_message(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundProtocol::Udp,
    );
    assert!(matches!(ctx_err, Err(ProtoWrapperError::MissingQuestion)));

    // Empty / whitespace / malformed FQDNs.
    for bad_name in ["", "   ", "double..dot.com"] {
        assert!(
            matches!(
                parse_fqdn(bad_name),
                Err(ProtoWrapperError::InvalidDomainName { .. })
            ),
            "expected InvalidDomainName for {bad_name:?}"
        );
    }
    let overlong_label = format!("{}.example.com", "a".repeat(64));
    assert!(matches!(
        parse_fqdn(&overlong_label),
        Err(ProtoWrapperError::InvalidDomainName { .. })
    ));

    // Root and mixed-case normalization.
    let root = parse_fqdn(".").unwrap();
    assert_eq!(normalize_domain_name(&root), ".");
    let mixed = parse_fqdn("  WWW.Example.COM.  ").unwrap();
    assert_eq!(normalize_domain_name(&mixed), "www.example.com");
}

#[test]
fn type65_and_svcb_detection_and_null_ip_nodata_behavior() {
    let https_req = DnsPacket::new_query(0x1001, "cdn.apple.com", RecordType::HTTPS)
        .unwrap()
        .into_message();
    let svcb_req = DnsPacket::new_query(0x1002, "_443._https.example.com", RecordType::SVCB)
        .unwrap()
        .into_message();
    let txt_req = DnsPacket::new_query(0x1003, "example.com", RecordType::TXT)
        .unwrap()
        .into_message();

    assert!(is_type65(RecordType::HTTPS));
    assert!(!is_type65(RecordType::SVCB));
    assert!(is_svcb_or_https(RecordType::HTTPS));
    assert!(is_svcb_or_https(RecordType::SVCB));
    assert!(!is_svcb_or_https(RecordType::TXT));

    assert!(query_is_type65(&https_req));
    assert!(!query_is_type65(&svcb_req));
    assert!(query_is_svcb_or_https(&https_req));
    assert!(query_is_svcb_or_https(&svcb_req));
    assert!(!query_is_svcb_or_https(&txt_req));

    // NullIp for HTTPS / SVCB produces NOERROR with empty answers (NODATA).
    for req in [&https_req, &svcb_req] {
        let resp = build_null_ip(req, 60);
        assert_eq!(resp.metadata.id, req.metadata.id);
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(resp.metadata.recursion_available);
        assert!(resp.answers.is_empty());
    }
}

#[test]
fn strip_aaaa_preserves_other_records_and_edns_opt() {
    let mut req = DnsPacket::new_query(0x2001, "dual.example.org", RecordType::ANY)
        .unwrap()
        .into_message();
    let mut edns = Edns::new();
    edns.set_max_payload(1400);
    req.set_edns(edns);

    let name = parse_fqdn("dual.example.org").unwrap();
    let cname_target = parse_fqdn("edge.example.org").unwrap();
    let mut resp = build_noerror(
        &req,
        vec![
            Record::from_rdata(name.clone(), 120, RData::CNAME(CNAME(cname_target.clone()))),
            Record::from_rdata(
                cname_target.clone(),
                120,
                RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
            ),
            Record::from_rdata(
                cname_target.clone(),
                120,
                RData::AAAA(AAAA(Ipv6Addr::from_str("2606:2800:220:1::1").unwrap())),
            ),
            Record::from_rdata(
                cname_target.clone(),
                120,
                RData::TXT(TXT::try_new(["v=spf1 -all".as_bytes()].into_iter()).unwrap()),
            ),
        ],
    );
    resp.add_additional(Record::from_rdata(
        cname_target.clone(),
        120,
        RData::AAAA(AAAA(Ipv6Addr::from_str("2606:2800:220:1::2").unwrap())),
    ));
    resp.add_additional(Record::from_rdata(
        cname_target,
        120,
        RData::A(A(Ipv4Addr::new(93, 184, 216, 35))),
    ));

    assert!(has_a_records(&resp));
    assert!(has_aaaa_records(&resp));

    let removed = strip_aaaa(&mut resp);
    assert_eq!(removed, 2);
    assert!(has_a_records(&resp));
    assert!(!has_aaaa_records(&resp));
    assert_eq!(resp.answers.len(), 3); // CNAME + A + TXT preserved
    assert_eq!(resp.additionals.len(), 1); // additional A preserved
    assert!(resp.edns.is_some()); // EDNS0 OPT preserved

    // Idempotent on second call.
    assert_eq!(strip_aaaa(&mut resp), 0);
}

#[test]
fn edns0_ecs_overwrite_merge_with_existing_opt_and_prefix_boundaries() {
    // Prefix boundary masking for IPv4 (0, 24, 32) and IPv6 (0, 56, 128).
    assert_eq!(
        mask_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)), 0),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    );
    assert_eq!(
        mask_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)), 32),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))
    );
    let v6_full = Ipv6Addr::from_str("240e:1234:5678:abcd::ffff").unwrap();
    assert_eq!(mask_ip(IpAddr::V6(v6_full), 0), IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    assert_eq!(mask_ip(IpAddr::V6(v6_full), 128), IpAddr::V6(v6_full));

    // Invalid prefix bounds (both source and scope).
    assert!(matches!(
        EcsSubnet::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 33, 0),
        Err(ProtoWrapperError::InvalidEcsPrefix { .. })
    ));
    assert!(matches!(
        EcsSubnet::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 24, 33),
        Err(ProtoWrapperError::InvalidEcsPrefix { .. })
    ));
    assert!(matches!(
        EcsSubnet::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 129, 0),
        Err(ProtoWrapperError::InvalidEcsPrefix { .. })
    ));
    assert!(matches!(
        EcsSubnet::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 56, 129),
        Err(ProtoWrapperError::InvalidEcsPrefix { .. })
    ));
    assert!(matches!(
        EcsSubnet::from_cidr("not-a-cidr"),
        Err(ProtoWrapperError::InvalidCidr { .. })
    ));

    // Build message with pre-existing OPT (custom payload=4096, DO=true, experimental EDNS option 65001).
    let mut msg = DnsPacket::new_query(0x3001, "ecs.example.com", RecordType::A)
        .unwrap()
        .into_message();
    let mut existing_edns = Edns::new();
    existing_edns.set_version(0);
    existing_edns.set_max_payload(4096);
    existing_edns.set_dnssec_ok(true);
    let custom_opt_bytes = vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    existing_edns
        .options_mut()
        .insert(EdnsOption::Unknown(65001, custom_opt_bytes.clone()));
    msg.set_edns(existing_edns);

    // 1. Inject initial IPv4 ECS -> must merge into existing OPT without clobbering payload/DO/custom opt.
    let ecs1 = EcsSubnet::from_cidr("114.114.114.99/24").unwrap();
    inject_ecs(&mut msg, ecs1);
    let edns_after_1 = msg.edns.as_ref().expect("edns preserved");
    assert_eq!(edns_after_1.max_payload(), 4096);
    assert!(edns_after_1.flags().dnssec_ok);
    assert_eq!(
        edns_after_1.option(EdnsCode::Unknown(65001)),
        Some(&EdnsOption::Unknown(65001, custom_opt_bytes.clone()))
    );
    assert_eq!(extract_ecs(&msg), Some(ecs1));

    // 2. Overwrite with IPv6 ECS -> replaces old Subnet, still preserves payload/DO/custom opt across wire.
    let ecs2 = EcsSubnet::from_cidr("240e:1234:5678:abcd::1/56").unwrap();
    inject_ecs(&mut msg, ecs2);
    let wire = DnsPacket::from_message(msg).to_bytes().unwrap();
    let mut decoded = DnsPacket::from_bytes(&wire).unwrap().into_message();
    assert_eq!(extract_ecs(&decoded), Some(ecs2));
    let decoded_edns = decoded.edns.as_ref().expect("decoded edns");
    assert_eq!(decoded_edns.max_payload(), 4096);
    assert!(decoded_edns.flags().dnssec_ok);
    assert_eq!(
        decoded_edns.option(EdnsCode::Unknown(65001)),
        Some(&EdnsOption::Unknown(65001, custom_opt_bytes.clone()))
    );

    // 3. Strip ECS -> removes Subnet only, retains OPT & custom option.
    assert!(strip_ecs(&mut decoded));
    assert!(extract_ecs(&decoded).is_none());
    assert_eq!(
        decoded
            .edns
            .as_ref()
            .unwrap()
            .option(EdnsCode::Unknown(65001)),
        Some(&EdnsOption::Unknown(65001, custom_opt_bytes))
    );

    // 4. Inject ECS on message without OPT creates default 1232 payload OPT.
    let mut plain = DnsPacket::new_query(0x3002, "plain.example.com", RecordType::A)
        .unwrap()
        .into_message();
    inject_ecs(&mut plain, ecs1);
    assert_eq!(
        plain.edns.as_ref().unwrap().max_payload(),
        DEFAULT_EDNS_PAYLOAD_SIZE
    );

    // 5. build_response clamps tiny request EDNS payload up to 512.
    let mut tiny_edns_req = DnsPacket::new_query(0x3003, "tiny.example.com", RecordType::A)
        .unwrap()
        .into_message();
    let mut tiny = Edns::new();
    tiny.set_max_payload(256);
    tiny_edns_req.set_edns(tiny);
    let resp = build_response(&tiny_edns_req, ResponseCode::NoError);
    assert_eq!(resp.edns.as_ref().unwrap().max_payload(), 512);
}

#[test]
fn ttl_clamping_boundaries_authority_additional_and_ddns_fixed_5s() {
    let mut req = DnsPacket::new_query(0x4001, "ddns.home.arpa", RecordType::A)
        .unwrap()
        .into_message();
    req.set_edns(Edns::new());

    let name = parse_fqdn("ddns.home.arpa").unwrap();
    let mut resp = build_noerror(
        &req,
        vec![
            Record::from_rdata(name.clone(), 0, RData::A(A(Ipv4Addr::new(10, 0, 0, 1)))),
            Record::from_rdata(name.clone(), 120, RData::A(A(Ipv4Addr::new(10, 0, 0, 2)))),
            Record::from_rdata(name.clone(), 86_400, RData::A(A(Ipv4Addr::new(10, 0, 0, 3)))),
        ],
    );
    resp.add_authority(Record::from_rdata(
        name.clone(),
        10,
        RData::TXT(TXT::try_new(["auth".as_bytes()].into_iter()).unwrap()),
    ));
    resp.add_additional(Record::from_rdata(
        name.clone(),
        99_999,
        RData::A(A(Ipv4Addr::new(10, 0, 0, 4))),
    ));

    // Noop policy makes 0 changes.
    assert_eq!(clamp_ttl(&mut resp, &TtlClampPolicy::default()), 0);

    // Range clamp [60, 3600] affects answers, authorities, and non-OPT additionals.
    let changed = clamp_ttl(&mut resp, &TtlClampPolicy::range(Some(60), Some(3600)));
    assert_eq!(changed, 4); // 0->60, 86400->3600, auth 10->60, add 99999->3600
    assert_eq!(resp.answers[0].ttl, 60);
    assert_eq!(resp.answers[1].ttl, 120);
    assert_eq!(resp.answers[2].ttl, 3600);
    assert_eq!(resp.authorities[0].ttl, 60);
    assert_eq!(resp.additionals[0].ttl, 3600);
    assert_eq!(min_ttl(&resp), Some(60));

    // DDNS fixed 5s takes precedence even if min/max are also set.
    let ddns_policy = TtlClampPolicy {
        min: Some(60),
        max: Some(3600),
        fixed: Some(5),
    };
    let fixed_changes = clamp_ttl(&mut resp, &ddns_policy);
    assert_eq!(fixed_changes, 5);
    assert!(resp.answers.iter().all(|r| r.ttl == 5));
    assert!(resp.authorities.iter().all(|r| r.ttl == 5));
    assert!(resp.additionals.iter().all(|r| r.ttl == 5));
    assert_eq!(min_ttl(&resp), Some(5));

    // Empty message min_ttl returns None.
    let empty_resp = Message::new(1, MessageType::Response, OpCode::Query);
    assert_eq!(min_ttl(&empty_resp), None);
}

#[test]
fn cloudflare_ip_optimization_dual_stack_edges_and_shuffle_variance() {
    let req = DnsPacket::new_query(0x5001, "cf-dual.example.com", RecordType::ANY)
        .unwrap()
        .into_message();
    let name = parse_fqdn("cf-dual.example.com").unwrap();
    let cf_cidrs = default_cloudflare_cidrs();

    let preferred_v4 = vec![
        Ipv4Addr::new(104, 16, 10, 1),
        Ipv4Addr::new(104, 16, 10, 2),
        Ipv4Addr::new(104, 16, 10, 3),
        Ipv4Addr::new(104, 16, 10, 4),
    ];
    let preferred_v6 = vec![
        Ipv6Addr::from_str("2606:4700:10::1").unwrap(),
        Ipv6Addr::from_str("2606:4700:10::2").unwrap(),
        Ipv6Addr::from_str("2606:4700:10::3").unwrap(),
    ];

    // Empty CIDRs or empty pools return false and do not mutate answers.
    let mut untouched = build_ip_response(
        &req,
        &[IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229))],
        120,
    );
    let mut rng = StdRng::seed_from_u64(7);
    assert!(!optimize_cloudflare_ips(
        &mut untouched,
        &[],
        &preferred_v4,
        &preferred_v6,
        Some(2),
        &mut rng
    ));
    assert!(!optimize_cloudflare_ips(
        &mut untouched,
        &cf_cidrs,
        &[],
        &[],
        Some(2),
        &mut rng
    ));
    assert_eq!(
        extract_response_ips(&untouched),
        vec![IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229))]
    );

    // Mixed CF v4 + CF v6 + non-CF v4: only CF records are replaced, non-CF is preserved.
    let mut mixed = build_noerror(
        &req,
        vec![
            Record::from_rdata(name.clone(), 90, RData::A(A(Ipv4Addr::new(104, 16, 132, 229)))),
            Record::from_rdata(name.clone(), 90, RData::A(A(Ipv4Addr::new(8, 8, 8, 8)))),
            Record::from_rdata(
                name.clone(),
                90,
                RData::AAAA(AAAA(Ipv6Addr::from_str("2606:4700::1111").unwrap())),
            ),
        ],
    );
    assert!(optimize_cloudflare_ips(
        &mut mixed,
        &cf_cidrs,
        &preferred_v4,
        &preferred_v6,
        Some(2),
        &mut rng
    ));
    let ips = extract_response_ips(&mixed);
    // 1 non-CF v4 + 2 preferred v4 + 2 preferred v6 = 5
    assert_eq!(ips.len(), 5);
    assert!(ips.contains(&IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    let v4_preferred_hits = ips
        .iter()
        .filter(|ip| matches!(ip, IpAddr::V4(v4) if preferred_v4.contains(v4)))
        .count();
    let v6_preferred_hits = ips
        .iter()
        .filter(|ip| matches!(ip, IpAddr::V6(v6) if preferred_v6.contains(v6)))
        .count();
    assert_eq!(v4_preferred_hits, 2);
    assert_eq!(v6_preferred_hits, 2);

    // Shuffle edge cases (0 and 1 elements) + multi-seed distinct permutations.
    let mut empty: Vec<u32> = vec![];
    fisher_yates_shuffle(&mut empty, &mut rng);
    assert!(empty.is_empty());

    let mut single = vec![42];
    fisher_yates_shuffle(&mut single, &mut rng);
    assert_eq!(single, vec![42]);

    let mut seen_orders = HashSet::new();
    for seed in 0..16u64 {
        let mut items = vec![1, 2, 3, 4, 5, 6];
        fisher_yates_shuffle(&mut items, &mut StdRng::seed_from_u64(seed));
        seen_orders.insert(items);
    }
    assert!(
        seen_orders.len() >= 8,
        "Fisher-Yates should yield diverse permutations across seeds, got {}",
        seen_orders.len()
    );

    // Redirect CNAME when original == rewritten does NOT prepend redundant CNAME.
    let same = parse_fqdn("same.example.com").unwrap();
    let req_same = DnsPacket::new_query(0x5002, "same.example.com", RecordType::A)
        .unwrap()
        .into_message();
    let mut resp_same = build_ip_response(&req_same, &[IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))], 60);
    attach_redirect_cname(&mut resp_same, &same, &same, 60);
    assert_eq!(resp_same.answers.len(), 1);
    assert_eq!(resp_same.answers[0].record_type(), RecordType::A);
}
