use thiserror::Error;

/// Errors produced by `haruka-cache`.
#[derive(Debug, Error)]
pub enum CacheError {
    #[error("cache '{0}' not found in CacheManager")]
    CacheNotFound(String),

    #[error("DNS wire encoding/decoding error: {0}")]
    Proto(#[from] haruka_proto::ProtoWrapperError),

    #[error("singleflight leader failed or aborted: {0}")]
    Singleflight(String),

    #[error("persistence I/O error on '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("persistence codec error: {0}")]
    Codec(String),

    #[error("refresh callback failed: {0}")]
    Refresh(String),
}

pub type CacheResult<T> = Result<T, CacheError>;
