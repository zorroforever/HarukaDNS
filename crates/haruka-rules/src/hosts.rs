use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;

use hickory_proto::rr::RecordType;

use crate::domain_matcher::{normalize_rule_domain, strip_inline_comment};
use crate::error::RulesResult;

/// Static Hosts lookup table supporting IPv4/IPv6 records, exact (`full:`) and suffix (`domain:`) entries.
#[derive(Debug, Default, Clone)]
pub struct HostsMatcher {
    exact: HashMap<String, Vec<IpAddr>>,
    suffix: Vec<(String, Vec<IpAddr>)>,
}

impl HostsMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse standard `/etc/hosts` or `domain/full:host ip` multi-line text.
    ///
    /// Supported line formats:
    /// - `192.168.1.10 nas.lan nas.local` (standard hosts format: IP first, then 1+ hostnames)
    /// - `full:nas.lan 192.168.1.10` / `nas.lan 192.168.1.10 2001:db8::10` (host first, then 1+ IPs)
    /// - `domain:lan.home 192.168.1.1` (wildcard suffix host entry)
    pub fn from_text(content: &str) -> RulesResult<Self> {
        let mut matcher = Self::new();
        for line in content.lines() {
            matcher.add_line(line);
        }
        Ok(matcher)
    }

    pub fn add_line(&mut self, raw_line: &str) {
        let cleaned = strip_inline_comment(raw_line).trim();
        if cleaned.is_empty() {
            return;
        }

        let tokens: Vec<&str> = cleaned.split_whitespace().collect();
        if tokens.len() < 2 {
            return;
        }

        // Format A: `<ip> <host1> [host2 ...]`
        if let Ok(ip) = IpAddr::from_str(tokens[0]) {
            for &host_tok in &tokens[1..] {
                self.insert_host_ip(host_tok, ip);
            }
            return;
        }

        // Format B: `<host> <ip1> [ip2 ...]`
        let host_tok = tokens[0];
        for &ip_tok in &tokens[1..] {
            if let Ok(ip) = IpAddr::from_str(ip_tok) {
                self.insert_host_ip(host_tok, ip);
            }
        }
    }

    pub fn insert_exact(&mut self, domain: &str, ip: IpAddr) {
        let norm = normalize_rule_domain(domain);
        if norm.is_empty() {
            return;
        }
        let ips = self.exact.entry(norm).or_default();
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }

    pub fn insert_suffix(&mut self, domain: &str, ip: IpAddr) {
        let norm = normalize_rule_domain(domain);
        if norm.is_empty() {
            return;
        }
        if let Some((_, ips)) = self.suffix.iter_mut().find(|(d, _)| d == &norm) {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        } else {
            self.suffix.push((norm, vec![ip]));
            // Keep longer (more specific) suffixes first.
            self.suffix.sort_by_key(|b| std::cmp::Reverse(b.0.len()));
        }
    }

    /// Look up IP addresses matching `domain` and `qtype` (`A` -> IPv4, `AAAA` -> IPv6, `ANY` -> all).
    pub fn lookup(&self, domain: &str, qtype: RecordType) -> Option<Vec<IpAddr>> {
        let norm = normalize_rule_domain(domain);
        if norm.is_empty() {
            return None;
        }

        let raw_ips = self.exact.get(&norm).or_else(|| {
            self.suffix.iter().find_map(|(suffix, ips)| {
                if norm == *suffix || norm.ends_with(&format!(".{suffix}")) {
                    Some(ips)
                } else {
                    None
                }
            })
        })?;

        let filtered: Vec<IpAddr> = raw_ips
            .iter()
            .copied()
            .filter(|ip| match qtype {
                RecordType::A => ip.is_ipv4(),
                RecordType::AAAA => ip.is_ipv6(),
                RecordType::ANY => true,
                _ => false,
            })
            .collect();

        if filtered.is_empty() {
            None
        } else {
            Some(filtered)
        }
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.suffix.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn insert_host_ip(&mut self, host_tok: &str, ip: IpAddr) {
        if let Some(rest) = host_tok.strip_prefix("domain:") {
            self.insert_suffix(rest, ip);
        } else if let Some(rest) = host_tok.strip_prefix("*.") {
            self.insert_suffix(rest, ip);
        } else if let Some(rest) = host_tok.strip_prefix("full:") {
            self.insert_exact(rest, ip);
        } else {
            self.insert_exact(host_tok, ip);
        }
    }
}
