use thiserror::Error;

/// Errors returned by `haruka-upstream` transports, bootstrapper, proxies, and pools.
#[derive(Debug, Error)]
pub enum UpstreamError {
    #[error("invalid upstream URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },

    #[error("unsupported protocol '{0}'")]
    UnsupportedProtocol(String),

    #[error("proxy error: {0}")]
    Proxy(String),

    #[error("proxy protocol mismatch: {0}")]
    UnsupportedProxy(String),

    #[error("TLS configuration error: {0}")]
    Tls(String),

    #[error("bootstrap resolution failed for '{host}': {reason}")]
    Bootstrap { host: String, reason: String },

    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("DNS protocol error: {0}")]
    Proto(#[from] haruka_proto::ProtoWrapperError),

    #[error("HTTP/DoH error: {0}")]
    Http(String),

    #[error("QUIC/DoQ error: {0}")]
    Quic(String),

    #[error("upstream request timed out after {0}ms")]
    Timeout(u64),

    #[error("upstream group '{0}' not found")]
    GroupNotFound(String),

    #[error("upstream endpoint index {index} out of bounds for group '{group_id}'")]
    EndpointNotFound { group_id: String, index: usize },

    #[error("all upstreams in group '{group_id}' failed: {reason}")]
    AllFailed { group_id: String, reason: String },
}

pub type UpstreamResult<T> = Result<T, UpstreamError>;
