pub mod bootstrap;
pub mod crypto;
pub mod error;
pub mod pool;
pub mod proxy;
pub mod transport;

pub use bootstrap::BootstrapResolver;
pub use crypto::{
    build_client_tls_config, build_tls_connector, install_crypto_provider, parse_server_name,
};
pub use error::{UpstreamError, UpstreamResult};
pub use pool::{UpstreamHealthSnapshot, UpstreamHealthStatus, UpstreamPoolManager};
pub use proxy::{AsyncStream, BoxedStream, connect_tcp_stream};
pub use transport::{
    ParsedEndpoint, UpstreamProtocol, UpstreamTransport, build_transport, build_transport_with_ca,
    read_dns_frame, write_dns_frame,
};
