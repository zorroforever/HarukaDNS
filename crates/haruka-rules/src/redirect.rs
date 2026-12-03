use std::collections::HashMap;

use crate::domain_matcher::{normalize_rule_domain, strip_inline_comment};
use crate::error::RulesResult;

/// Domain redirect lookup table mapping source QNAMEs to target QNAMEs.
#[derive(Debug, Default, Clone)]
pub struct RedirectMatcher {
    exact: HashMap<String, String>,
    suffix: Vec<(String, String)>,
}

impl RedirectMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse multi-line `redirect.txt` entries:
    /// - `src.example.com dst.example.net`
    /// - `src.example.com -> dst.example.net`
    /// - `full:src.example.com dst.example.net`
    /// - `domain:old.example.com new.example.net` / `*.old.example.com new.example.net`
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

        let pair = if let Some((left, right)) = cleaned.split_once("->") {
            Some((left.trim(), right.trim()))
        } else {
            let mut parts = cleaned.split_whitespace();
            match (parts.next(), parts.next()) {
                (Some(left), Some(right)) => Some((left, right)),
                _ => None,
            }
        };

        let Some((src_raw, dst_raw)) = pair else {
            return;
        };
        let dst = normalize_rule_domain(dst_raw);
        if dst.is_empty() {
            return;
        }

        if let Some(rest) = src_raw
            .strip_prefix("domain:")
            .or_else(|| src_raw.strip_prefix("*."))
        {
            let src = normalize_rule_domain(rest);
            if !src.is_empty() {
                if let Some((_, existing)) = self.suffix.iter_mut().find(|(s, _)| s == &src) {
                    *existing = dst;
                } else {
                    self.suffix.push((src, dst));
                    self.suffix.sort_by_key(|b| std::cmp::Reverse(b.0.len()));
                }
            }
        } else {
            let src = normalize_rule_domain(src_raw.strip_prefix("full:").unwrap_or(src_raw));
            if !src.is_empty() {
                self.exact.insert(src, dst);
            }
        }
    }

    pub fn lookup(&self, domain: &str) -> Option<String> {
        let norm = normalize_rule_domain(domain);
        if norm.is_empty() {
            return None;
        }
        if let Some(target) = self.exact.get(&norm) {
            return Some(target.clone());
        }
        self.suffix.iter().find_map(|(suffix, target)| {
            if norm == *suffix || norm.ends_with(&format!(".{suffix}")) {
                Some(target.clone())
            } else {
                None
            }
        })
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.suffix.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
