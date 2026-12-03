use crate::domain_matcher::{DomainMatcher, normalize_rule_domain};
use crate::error::RulesResult;

/// Detailed AdBlock evaluation outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdBlockDecision {
    /// Explicitly whitelisted by an `@@` exception rule (overrides any block rule).
    Allow,
    /// Blocked by a matching block rule.
    Block,
    /// Neither allow nor block rules matched.
    NoMatch,
}

/// DNS-level AdBlock filter list matcher supporting AdGuard / ABP / Hosts syntax.
///
/// Whitelist (`@@`) rules always take precedence over block rules.
#[derive(Debug, Default, Clone)]
pub struct AdBlockMatcher {
    allow: DomainMatcher,
    block: DomainMatcher,
}

impl AdBlockMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse a multi-line AdBlock filter text.
    pub fn from_text(content: &str) -> RulesResult<Self> {
        let mut matcher = Self::new();
        for line in content.lines() {
            matcher.add_line(line)?;
        }
        Ok(matcher)
    }

    /// Parse and insert a single AdBlock / hosts / bare-domain line.
    pub fn add_line(&mut self, raw_line: &str) -> RulesResult<()> {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('!')
            || trimmed.starts_with('#')
            || trimmed.starts_with('[')
        {
            return Ok(());
        }

        // Ignore cosmetic / element-hiding filters not applicable to DNS.
        if trimmed.contains("##") || trimmed.contains("#@#") || trimmed.contains("#?#") {
            return Ok(());
        }

        // Check `@@` exception prefix (whitelist).
        let (is_allow, body) = match trimmed.strip_prefix("@@") {
            Some(rest) => (true, rest.trim()),
            None => (false, trimmed),
        };

        let target = if is_allow {
            &mut self.allow
        } else {
            &mut self.block
        };

        // Regex rule `/pattern/` (with optional trailing `$modifiers`).
        if let Some(after_first_slash) = body.strip_prefix('/')
            && let Some((pattern, _mods)) = split_regex_rule(after_first_slash)
        {
            if !pattern.is_empty() {
                target.add_regex(pattern)?;
            }
            return Ok(());
        }

        // Strip AdBlock modifiers such as `$important`, `$third-party`, `$dnstype=...`.
        let rule_part = match body.split_once('$') {
            Some((prefix, _modifiers)) => prefix.trim(),
            None => body,
        };
        if rule_part.is_empty() {
            return Ok(());
        }

        // Hosts-style block line: `0.0.0.0 ad.example.com ...`, `127.0.0.1 ...`, `:: ...`.
        if !is_allow && is_hosts_block_prefix(rule_part) {
            let mut parts = rule_part.split_whitespace();
            let _ip = parts.next();
            for host in parts {
                if host.starts_with('#') {
                    break;
                }
                let norm = normalize_rule_domain(host);
                if is_valid_dns_hostname(&norm) && !is_localhost_name(&norm) {
                    target.add_full(&norm);
                }
            }
            return Ok(());
        }

        // `||domain.example^` or `||domain.example` -> suffix match (self + subdomains).
        if let Some(rest) = rule_part.strip_prefix("||") {
            let domain = rest.trim_end_matches('^').trim_end_matches('|');
            if is_valid_dns_hostname(domain) {
                target.add_suffix(domain);
            }
            return Ok(());
        }

        // `|exact.domain|` or `|exact.domain^` -> exact full match.
        if let Some(rest) = rule_part.strip_prefix('|') {
            let domain = rest.trim_end_matches('|').trim_end_matches('^');
            if is_valid_dns_hostname(domain) {
                target.add_full(domain);
            }
            return Ok(());
        }

        // Strip trailing `^` if present on a bare domain rule.
        let bare = rule_part.trim_end_matches('^');
        // Skip URL path / wildcard-path rules that are not pure DNS hostnames.
        if bare.contains('/') || bare.contains('?') || bare.contains('*') {
            return Ok(());
        }

        if is_valid_dns_hostname(bare) {
            // Bare domain defaults to subdomain/suffix matching.
            target.add_suffix(bare);
        }

        Ok(())
    }

    /// Evaluate `domain` returning `Allow`, `Block`, or `NoMatch`.
    pub fn evaluate(&self, domain: &str) -> AdBlockDecision {
        if self.allow.matches(domain) {
            AdBlockDecision::Allow
        } else if self.block.matches(domain) {
            AdBlockDecision::Block
        } else {
            AdBlockDecision::NoMatch
        }
    }

    /// Return `true` iff `domain` should be blocked (whitelist always overrides block).
    pub fn is_blocked(&self, domain: &str) -> bool {
        self.evaluate(domain) == AdBlockDecision::Block
    }

    pub fn allow_len(&self) -> usize {
        self.allow.len()
    }

    pub fn block_len(&self) -> usize {
        self.block.len()
    }

    pub fn len(&self) -> usize {
        self.allow.len() + self.block.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn split_regex_rule(after_first_slash: &str) -> Option<(&str, &str)> {
    // Locate the closing unescaped `/` (e.g. `^ads\..*\.com$/$important` or `^ads\..*$/`).
    let bytes = after_first_slash.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'/' {
            let pattern = &after_first_slash[..i];
            let tail = after_first_slash[i + 1..].trim();
            if tail.is_empty() || tail.starts_with('$') {
                return Some((pattern, tail));
            }
            return None;
        }
        i += 1;
    }
    None
}

fn is_hosts_block_prefix(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    let Some(first) = parts.next() else {
        return false;
    };
    let has_second = parts.next().is_some();
    has_second && matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1")
}

fn is_localhost_name(norm: &str) -> bool {
    matches!(
        norm,
        "localhost"
            | "localhost.localdomain"
            | "local"
            | "broadcasthost"
            | "ip6-localhost"
            | "ip6-loopback"
            | "ip6-localnet"
            | "ip6-mcastprefix"
            | "ip6-allnodes"
            | "ip6-allrouters"
            | "ip6-allhosts"
            | "0.0.0.0"
    )
}

fn is_valid_dns_hostname(input: &str) -> bool {
    let norm = normalize_rule_domain(input);
    if norm.is_empty() || norm.len() > 253 || !norm.contains('.') {
        return false;
    }
    norm.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}
