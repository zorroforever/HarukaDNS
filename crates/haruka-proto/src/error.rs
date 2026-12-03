use thiserror::Error;

/// Errors returned by `haruka-proto` without panicking on malformed inputs.
#[derive(Debug, Error)]
pub enum ProtoWrapperError {
    #[error("failed to decode DNS wire packet: {0}")]
    Decode(String),

    #[error("failed to encode DNS wire packet: {0}")]
    Encode(String),

    #[error("DNS message contains no question section")]
    MissingQuestion,

    #[error("invalid domain name '{name}': {reason}")]
    InvalidDomainName { name: String, reason: String },

    #[error("invalid ECS prefix length {prefix} for address {addr}")]
    InvalidEcsPrefix { addr: String, prefix: u8 },

    #[error("invalid CIDR '{cidr}': {reason}")]
    InvalidCidr { cidr: String, reason: String },
}

pub type ProtoWrapperResult<T> = Result<T, ProtoWrapperError>;
