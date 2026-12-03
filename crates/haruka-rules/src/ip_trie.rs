use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::domain_matcher::strip_inline_comment;
use crate::error::{RulesError, RulesResult};

#[derive(Debug, Default, Clone, Copy)]
struct TrieNode {
    children: [Option<u32>; 2],
    /// Present when this node marks the end of an inserted prefix of length `prefix_len`.
    matched_prefix: Option<u8>,
}

/// Arena-backed O(1) (at most 32 steps for IPv4, 128 for IPv6) binary prefix trie
/// supporting both IPv4 and IPv6 longest-prefix matching.
#[derive(Debug, Clone)]
pub struct IpPrefixSet {
    v4_nodes: Vec<TrieNode>,
    v6_nodes: Vec<TrieNode>,
    count: usize,
    reverse_match: bool,
}

impl Default for IpPrefixSet {
    fn default() -> Self {
        Self::new()
    }
}

impl IpPrefixSet {
    pub fn new() -> Self {
        Self {
            v4_nodes: vec![TrieNode::default()],
            v6_nodes: vec![TrieNode::default()],
            count: 0,
            reverse_match: false,
        }
    }

    pub fn with_reverse_match(mut self, reverse: bool) -> Self {
        self.reverse_match = reverse;
        self
    }

    pub fn reverse_match(&self) -> bool {
        self.reverse_match
    }

    /// Insert an `IpNet` (IPv4 or IPv6 CIDR).
    pub fn insert(&mut self, net: IpNet) {
        match net {
            IpNet::V4(v4) => self.insert_v4(v4.trunc()),
            IpNet::V6(v6) => self.insert_v6(v6.trunc()),
        }
    }

    /// Parse and insert a CIDR (`192.168.0.0/16`) or bare IP (`1.1.1.1` -> `/32`).
    pub fn insert_str(&mut self, raw: &str) -> RulesResult<()> {
        let trimmed = strip_inline_comment(raw).trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let net = parse_ip_or_cidr(trimmed)?;
        self.insert(net);
        Ok(())
    }

    /// Build an `IpPrefixSet` from multi-line CIDR/IP text.
    pub fn from_text(content: &str) -> RulesResult<Self> {
        let mut set = Self::new();
        for line in content.lines() {
            set.insert_str(line)?;
        }
        Ok(set)
    }

    /// Build an `IpPrefixSet` from a slice of `IpNet` entries.
    pub fn from_nets(nets: &[IpNet], reverse_match: bool) -> Self {
        let mut set = Self::new().with_reverse_match(reverse_match);
        for &net in nets {
            set.insert(net);
        }
        set
    }

    /// Return `true` if `ip` matches this set (honoring `reverse_match`).
    pub fn contains(&self, ip: IpAddr) -> bool {
        let matched = self.longest_prefix_match(ip).is_some();
        if self.reverse_match { !matched } else { matched }
    }

    /// Find the most specific (longest-prefix) CIDR matching `ip`.
    pub fn longest_prefix_match(&self, ip: IpAddr) -> Option<IpNet> {
        match ip {
            IpAddr::V4(v4) => self.lpm_v4(v4).map(IpNet::V4),
            IpAddr::V6(v6) => self.lpm_v6(v6).map(IpNet::V6),
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn insert_v4(&mut self, net: Ipv4Net) {
        let bits = u32::from(net.network());
        let prefix = net.prefix_len();
        let mut curr = 0usize;

        for depth in 0..prefix {
            let bit = ((bits >> (31 - depth)) & 1) as usize;
            if let Some(next) = self.v4_nodes[curr].children[bit] {
                curr = next as usize;
            } else {
                let next = self.v4_nodes.len() as u32;
                self.v4_nodes.push(TrieNode::default());
                self.v4_nodes[curr].children[bit] = Some(next);
                curr = next as usize;
            }
        }

        if self.v4_nodes[curr].matched_prefix.is_none() {
            self.v4_nodes[curr].matched_prefix = Some(prefix);
            self.count += 1;
        }
    }

    fn insert_v6(&mut self, net: Ipv6Net) {
        let bits = u128::from(net.network());
        let prefix = net.prefix_len();
        let mut curr = 0usize;

        for depth in 0..prefix {
            let bit = ((bits >> (127 - depth)) & 1) as usize;
            if let Some(next) = self.v6_nodes[curr].children[bit] {
                curr = next as usize;
            } else {
                let next = self.v6_nodes.len() as u32;
                self.v6_nodes.push(TrieNode::default());
                self.v6_nodes[curr].children[bit] = Some(next);
                curr = next as usize;
            }
        }

        if self.v6_nodes[curr].matched_prefix.is_none() {
            self.v6_nodes[curr].matched_prefix = Some(prefix);
            self.count += 1;
        }
    }

    fn lpm_v4(&self, ip: Ipv4Addr) -> Option<Ipv4Net> {
        let bits = u32::from(ip);
        let mut curr = 0usize;
        let mut best = self.v4_nodes[0].matched_prefix;

        for depth in 0..32u8 {
            let bit = ((bits >> (31 - depth)) & 1) as usize;
            let Some(next) = self.v4_nodes[curr].children[bit] else {
                break;
            };
            curr = next as usize;
            if let Some(prefix) = self.v4_nodes[curr].matched_prefix {
                best = Some(prefix);
            }
        }

        best.and_then(|prefix| Ipv4Net::new(ip, prefix).ok().map(|n| n.trunc()))
    }

    fn lpm_v6(&self, ip: Ipv6Addr) -> Option<Ipv6Net> {
        let bits = u128::from(ip);
        let mut curr = 0usize;
        let mut best = self.v6_nodes[0].matched_prefix;

        for depth in 0..128u8 {
            let bit = ((bits >> (127 - depth)) & 1) as usize;
            let Some(next) = self.v6_nodes[curr].children[bit] else {
                break;
            };
            curr = next as usize;
            if let Some(prefix) = self.v6_nodes[curr].matched_prefix {
                best = Some(prefix);
            }
        }

        best.and_then(|prefix| Ipv6Net::new(ip, prefix).ok().map(|n| n.trunc()))
    }
}

pub fn parse_ip_or_cidr(input: &str) -> RulesResult<IpNet> {
    let trimmed = input.trim();
    if trimmed.contains('/') {
        IpNet::from_str(trimmed)
            .map(|n| n.trunc())
            .map_err(|err| RulesError::InvalidIpOrCidr {
                input: trimmed.to_string(),
                reason: err.to_string(),
            })
    } else {
        let ip = IpAddr::from_str(trimmed).map_err(|err| RulesError::InvalidIpOrCidr {
            input: trimmed.to_string(),
            reason: err.to_string(),
        })?;
        Ok(IpNet::from(ip))
    }
}
