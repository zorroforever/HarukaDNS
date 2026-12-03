use thiserror::Error;

/// Errors returned by `haruka-server` inbound listeners and runtime management.
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid listen address '{addr}': {reason}")]
    InvalidListenAddr { addr: String, reason: String },

    #[error("TLS configuration error: {0}")]
    Tls(String),

    #[error("QUIC server error: {0}")]
    Quic(String),

    #[error("pipeline '{0}' not found in RuntimeSnapshot")]
    PipelineNotFound(String),

    #[error("listener '{0}' configuration error: {1}")]
    Config(String, String),

    #[error("DNS protocol error: {0}")]
    Proto(#[from] haruka_proto::ProtoWrapperError),

    #[error("pipeline execution error: {0}")]
    Pipeline(#[from] haruka_pipeline::PipelineError),
}

pub type ServerResult<T> = Result<T, ServerError>;
