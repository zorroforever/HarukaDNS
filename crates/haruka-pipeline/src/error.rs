use thiserror::Error;

/// Runtime and configuration errors for `haruka-pipeline`.
#[derive(Debug, Error)]
pub enum PipelineError {
    #[error("configuration serialization/deserialization error: {0}")]
    Serde(String),

    #[error("pipeline validation failed: {0}")]
    Validation(String),

    #[error("pipeline '{0}' has no entry node")]
    MissingEntry(String),

    #[error("node '{0}' not found in pipeline graph")]
    NodeNotFound(String),

    #[error("maximum execution hop limit ({0}) exceeded; possible cycle")]
    MaxHopsExceeded(usize),

    #[error("rule provider error for rule set '{rule_set_id}': {message}")]
    RuleProvider {
        rule_set_id: String,
        message: String,
    },

    #[error("cache provider error for cache '{cache_id}': {message}")]
    CacheProvider { cache_id: String, message: String },

    #[error("upstream provider error for group '{group_id}': {message}")]
    UpstreamProvider { group_id: String, message: String },

    #[error("protocol error: {0}")]
    Proto(#[from] haruka_proto::ProtoWrapperError),
}

pub type PipelineResult<T> = Result<T, PipelineError>;
