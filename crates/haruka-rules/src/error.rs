use thiserror::Error;

/// Errors produced by `haruka-rules` parsing, loading, and watching operations.
#[derive(Debug, Error)]
pub enum RulesError {
    #[error("I/O error on '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to decode V2Ray GeoData protobuf: {0}")]
    GeoDataDecode(String),

    #[error("tag '{tag}' not found in GeoData '{source_name}'")]
    GeoTagNotFound { source_name: String, tag: String },

    #[error("invalid regex pattern '{pattern}': {reason}")]
    InvalidRegex { pattern: String, reason: String },

    #[error("invalid IP or CIDR '{input}': {reason}")]
    InvalidIpOrCidr { input: String, reason: String },

    #[error("invalid rule set '{rule_set_id}': {reason}")]
    InvalidRuleSet { rule_set_id: String, reason: String },

    #[error("file watcher error: {0}")]
    Watcher(String),
}

pub type RulesResult<T> = Result<T, RulesError>;
