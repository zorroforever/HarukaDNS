use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use hickory_proto::op::Message;
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use ipnet::IpNet;
use rand::{Rng, RngExt};
use serde::{Deserialize, Serialize};

/// Returns `true` if `qtype` is `HTTPS` (Type 65).
pub fn is_type65(qtype: RecordType) -> bool {
    qtype == RecordType::HTTPS
}

/// Returns `true` if `qtype` is `SVCB` (Type 64) or `HTTPS` (Type 65).
pub fn is_svcb_or_https(qtype: RecordType) -> bool {
    matches!(qtype, RecordType::SVCB | RecordType::HTTPS)
}

/// Returns `true` if the message's primary query is `HTTPS` (Type 65).
pub fn query_is_type65(msg: &Message) -> bool {
    msg.queries
        .first()
        .map(|q| is_type65(q.query_type()))
        .unwrap_or(false)
}

/// Returns `true` if the message's primary query is `SVCB` (Type 64) or `HTTPS` (Type 65).
pub fn query_is_svcb_or_https(msg: &Message) -> bool {
    msg.queries
        .first()
        .map(|q| is_svcb_or_https(q.query_type()))
        .unwrap_or(false)
}

/// Returns `true` if the response answer section contains at least one `A` record.
pub fn has_a_records(msg: &Message) -> bool {
    msg.answers
        .iter()
        .any(|r| r.record_type() == RecordType::A)
}

/// Returns `true` if the response answer section contains at least one `AAAA` record.
pub fn has_aaaa_records(msg: &Message) -> bool {
    msg.answers
        .iter()
        .any(|r| r.record_type() == RecordType::AAAA)
}

/// Strip all `AAAA` records from the answer and additional sections of a DNS response.
/// Returns the total number of `AAAA` records removed.
pub fn strip_aaaa(msg: &mut Message) -> usize {
    let ans_before = msg.answers.len();
    msg.answers.retain(|r| r.record_type() != RecordType::AAAA);
    let removed_ans = ans_before - msg.answers.len();

    let add_before = msg.additionals.len();
    msg.additionals
        .retain(|r| r.record_type() != RecordType::AAAA);
    let removed_add = add_before - msg.additionals.len();

    removed_ans + removed_add
}

/// TTL clamping policy for DNS response records.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TtlClampPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<u32>,
    /// Fixed TTL override (e.g., for DDNS domains). Takes precedence over `min`/`max`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed: Option<u32>,
}

impl TtlClampPolicy {
    pub fn fixed(ttl: u32) -> Self {
        Self {
            min: None,
            max: None,
            fixed: Some(ttl),
        }
    }

    pub fn range(min: Option<u32>, max: Option<u32>) -> Self {
        Self {
            min,
            max,
            fixed: None,
        }
    }

    pub fn is_noop(&self) -> bool {
        self.min.is_none() && self.max.is_none() && self.fixed.is_none()
    }

    /// Compute the clamped TTL for a single record without panicking even if `min > max`.
    pub fn apply(&self, ttl: u32) -> u32 {
        if let Some(fixed) = self.fixed {
            return fixed;
        }
        let mut out = ttl;
        if let Some(min) = self.min {
            out = out.max(min);
        }
        if let Some(max) = self.max {
            out = out.min(max);
        }
        out
    }
}

/// Apply `TtlClampPolicy` to all answer, authority, and non-OPT additional records.
/// Returns the number of records whose TTL was modified.
pub fn clamp_ttl(msg: &mut Message, policy: &TtlClampPolicy) -> usize {
    if policy.is_noop() {
        return 0;
    }

    let mut changed = 0usize;
    for rec in msg
        .answers
        .iter_mut()
        .chain(msg.authorities.iter_mut())
        .chain(msg.additionals.iter_mut())
    {
        if rec.record_type() == RecordType::OPT {
            continue;
        }
        let new_ttl = policy.apply(rec.ttl);
        if new_ttl != rec.ttl {
            rec.ttl = new_ttl;
            changed += 1;
        }
    }
    changed
}

/// Return the minimum TTL across all answer records, if any exist.
pub fn min_ttl(msg: &Message) -> Option<u32> {
    msg.answers.iter().map(|r| r.ttl).min()
}

/// Built-in Cloudflare public IPv4 & IPv6 CIDR ranges (from https://www.cloudflare.com/ips/).
pub fn default_cloudflare_cidrs() -> Vec<IpNet> {
    const CIDRS: &[&str] = &[
        // IPv4
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
        // IPv6
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    ];
    CIDRS
        .iter()
        .filter_map(|s| IpNet::from_str(s).ok())
        .collect()
}

/// Explicit in-place Fisher-Yates (Knuth) shuffle.
pub fn fisher_yates_shuffle<T, R: Rng + ?Sized>(items: &mut [T], rng: &mut R) {
    if items.len() <= 1 {
        return;
    }
    for i in (1..items.len()).rev() {
        let j = rng.random_range(0..=i);
        items.swap(i, j);
    }
}

/// Replace Cloudflare IPv4/IPv6 answer records with Fisher-Yates shuffled preferred IPs.
///
/// Non-Cloudflare records (including `CNAME` records) are preserved intact.
/// Returns `true` if at least one `A` or `AAAA` record was replaced.
pub fn optimize_cloudflare_ips<R: Rng + ?Sized>(
    msg: &mut Message,
    cf_cidrs: &[IpNet],
    preferred_v4: &[Ipv4Addr],
    preferred_v6: &[Ipv6Addr],
    max_ips: Option<usize>,
    rng: &mut R,
) -> bool {
    if cf_cidrs.is_empty() || (preferred_v4.is_empty() && preferred_v6.is_empty()) {
        return false;
    }

    let mut matched_v4_template: Option<(hickory_proto::rr::Name, u32, usize)> = None;
    let mut matched_v6_template: Option<(hickory_proto::rr::Name, u32, usize)> = None;
    let mut kept_records = Vec::with_capacity(msg.answers.len());

    for rec in msg.answers.drain(..) {
        match &rec.data {
            RData::A(a)
                if !preferred_v4.is_empty()
                    && cf_cidrs.iter().any(|net| net.contains(&IpAddr::V4(a.0))) =>
            {
                match &mut matched_v4_template {
                    Some((_, _, count)) => *count += 1,
                    None => matched_v4_template = Some((rec.name.clone(), rec.ttl, 1)),
                }
            }
            RData::AAAA(aaaa)
                if !preferred_v6.is_empty()
                    && cf_cidrs
                        .iter()
                        .any(|net| net.contains(&IpAddr::V6(aaaa.0))) =>
            {
                match &mut matched_v6_template {
                    Some((_, _, count)) => *count += 1,
                    None => matched_v6_template = Some((rec.name.clone(), rec.ttl, 1)),
                }
            }
            _ => kept_records.push(rec),
        }
    }

    let mut replaced = false;

    if let Some((owner_name, ttl, matched_count)) = matched_v4_template {
        let mut pool = preferred_v4.to_vec();
        fisher_yates_shuffle(&mut pool, rng);
        let limit = max_ips.unwrap_or(matched_count).max(1).min(pool.len());
        for ip in pool.into_iter().take(limit) {
            kept_records.push(Record::from_rdata(owner_name.clone(), ttl, RData::A(A(ip))));
        }
        replaced = true;
    }

    if let Some((owner_name, ttl, matched_count)) = matched_v6_template {
        let mut pool = preferred_v6.to_vec();
        fisher_yates_shuffle(&mut pool, rng);
        let limit = max_ips.unwrap_or(matched_count).max(1).min(pool.len());
        for ip in pool.into_iter().take(limit) {
            kept_records.push(Record::from_rdata(
                owner_name.clone(),
                ttl,
                RData::AAAA(AAAA(ip)),
            ));
        }
        replaced = true;
    }

    msg.answers = kept_records;
    replaced
}

/// Convenience wrapper for `optimize_cloudflare_ips` using thread-local RNG.
pub fn optimize_cloudflare_ips_with_default_rng(
    msg: &mut Message,
    cf_cidrs: &[IpNet],
    preferred_v4: &[Ipv4Addr],
    preferred_v6: &[Ipv6Addr],
    max_ips: Option<usize>,
) -> bool {
    let mut rng = rand::rng();
    optimize_cloudflare_ips(msg, cf_cidrs, preferred_v4, preferred_v6, max_ips, &mut rng)
}
