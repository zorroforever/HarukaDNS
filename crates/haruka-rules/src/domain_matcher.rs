use std::collections::{HashMap, HashSet};

use regex::Regex;

use crate::error::{RulesError, RulesResult};
use crate::geodata::{GeoDomain, GeoDomainType};

#[derive(Debug, Default, Clone)]
struct SuffixTrieNode {
    children: HashMap<String, usize>,
    terminal: bool,
}

/// Reversed-label suffix trie for fast `domain:` (self + any subdomain) matching.
#[derive(Debug, Clone)]
pub struct SuffixTrie {
    nodes: Vec<SuffixTrieNode>,
    count: usize,
}

impl Default for SuffixTrie {
    fn default() -> Self {
        Self::new()
    }
}

impl SuffixTrie {
    pub fn new() -> Self {
        Self {
            nodes: vec![SuffixTrieNode::default()],
            count: 0,
        }
    }

    /// Insert a domain suffix (normalized lowercase without leading/trailing dots).
    pub fn insert(&mut self, domain: &str) {
        let normalized = normalize_rule_domain(domain);
        if normalized.is_empty() {
            return;
        }
        let mut curr = 0usize;
        for label in normalized.rsplit('.') {
            if label.is_empty() {
                continue;
            }
            if let Some(&next) = self.nodes[curr].children.get(label) {
                curr = next;
            } else {
                let next = self.nodes.len();
                self.nodes.push(SuffixTrieNode::default());
                self.nodes[curr].children.insert(label.to_string(), next);
                curr = next;
            }
        }
        if !self.nodes[curr].terminal {
            self.nodes[curr].terminal = true;
            self.count += 1;
        }
    }

    /// Return `true` if `domain` equals any inserted suffix or is a subdomain of one.
    pub fn matches(&self, domain: &str) -> bool {
        let normalized = normalize_rule_domain(domain);
        if normalized.is_empty() {
            return false;
        }
        let mut curr = 0usize;
        for label in normalized.rsplit('.') {
            if label.is_empty() {
                continue;
            }
            match self.nodes[curr].children.get(label) {
                Some(&next) => {
                    curr = next;
                    if self.nodes[curr].terminal {
                        return true;
                    }
                }
                None => return false,
            }
        }
        self.nodes[curr].terminal
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// Multi-strategy domain matcher combining suffix trie (`domain:`), exact hash set (`full:`),
/// substring list (`keyword:`), and precompiled regular expressions (`regex:`).
#[derive(Debug, Default, Clone)]
pub struct DomainMatcher {
    suffix_trie: SuffixTrie,
    full_set: HashSet<String>,
    keywords: Vec<String>,
    regexes: Vec<Regex>,
}

impl DomainMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_suffix(&mut self, domain: &str) {
        self.suffix_trie.insert(domain);
    }

    pub fn add_full(&mut self, domain: &str) {
        let normalized = normalize_rule_domain(domain);
        if !normalized.is_empty() {
            self.full_set.insert(normalized);
        }
    }

    pub fn add_keyword(&mut self, keyword: &str) {
        let trimmed = keyword.trim().to_ascii_lowercase();
        if !trimmed.is_empty() {
            self.keywords.push(trimmed);
        }
    }

    pub fn add_regex(&mut self, pattern: &str) -> RulesResult<()> {
        let trimmed = pattern.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let compiled = Regex::new(trimmed).map_err(|err| RulesError::InvalidRegex {
            pattern: trimmed.to_string(),
            reason: err.to_string(),
        })?;
        self.regexes.push(compiled);
        Ok(())
    }

    /// Add a single text rule line supporting `domain:`, `full:`, `keyword:`, `regex:`/`regexp:`,
    /// or bare domain (defaults to `domain:` suffix match).
    pub fn add_rule_line(&mut self, raw_line: &str) -> RulesResult<()> {
        let line = strip_inline_comment(raw_line).trim();
        if line.is_empty() {
            return Ok(());
        }

        if let Some(rest) = line.strip_prefix("domain:") {
            self.add_suffix(rest);
        } else if let Some(rest) = line.strip_prefix("full:") {
            self.add_full(rest);
        } else if let Some(rest) = line.strip_prefix("keyword:") {
            self.add_keyword(rest);
        } else if let Some(rest) = line
            .strip_prefix("regexp:")
            .or_else(|| line.strip_prefix("regex:"))
        {
            self.add_regex(rest)?;
        } else {
            self.add_suffix(line);
        }

        Ok(())
    }

    /// Parse a multi-line domain rule text into a `DomainMatcher`.
    pub fn from_text(content: &str) -> RulesResult<Self> {
        let mut matcher = Self::new();
        for line in content.lines() {
            matcher.add_rule_line(line)?;
        }
        Ok(matcher)
    }

    /// Build a `DomainMatcher` from decoded V2Ray `GeoDomain` entries.
    pub fn from_geo_domains(domains: &[GeoDomain]) -> RulesResult<Self> {
        let mut matcher = Self::new();
        for entry in domains {
            match entry.kind() {
                GeoDomainType::Domain => matcher.add_suffix(&entry.value),
                GeoDomainType::Full => matcher.add_full(&entry.value),
                GeoDomainType::Plain => matcher.add_keyword(&entry.value),
                GeoDomainType::Regex => matcher.add_regex(&entry.value)?,
            }
        }
        Ok(matcher)
    }

    /// Return `true` if `domain` matches any rule in this matcher.
    pub fn matches(&self, domain: &str) -> bool {
        let normalized = normalize_rule_domain(domain);
        if normalized.is_empty() {
            return false;
        }
        if self.full_set.contains(&normalized) {
            return true;
        }
        if self.suffix_trie.matches(&normalized) {
            return true;
        }
        if self.keywords.iter().any(|kw| normalized.contains(kw.as_str())) {
            return true;
        }
        self.regexes.iter().any(|re| re.is_match(&normalized))
    }

    pub fn len(&self) -> usize {
        self.suffix_trie.len() + self.full_set.len() + self.keywords.len() + self.regexes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub fn normalize_rule_domain(domain: &str) -> String {
    domain
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub(crate) fn strip_inline_comment(line: &str) -> &str {
    let trimmed = line.trim();
    if trimmed.starts_with('#') || trimmed.starts_with('!') || trimmed.starts_with("//") {
        return "";
    }
    let bytes = trimmed.as_bytes();
    for (idx, ch) in trimmed.char_indices() {
        if ch.is_whitespace() && bytes.get(idx + ch.len_utf8()) == Some(&b'#') {
            return trimmed[..idx].trim_end();
        }
    }
    trimmed
}
