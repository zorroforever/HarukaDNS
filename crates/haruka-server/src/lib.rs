pub mod doh;
pub mod doq;
pub mod dot;
pub mod error;
pub mod manager;
pub mod snapshot;
pub mod tcp;
pub mod tls;
pub mod udp;

pub use doh::{DohServer, build_doh_router};
pub use doq::DoqServer;
pub use dot::DotServer;
pub use error::{ServerError, ServerResult};
pub use manager::ServerManager;
pub use snapshot::{
    ExecutedWireQuery, QueryLogRecord, QueryObserver, RuntimeSnapshot, SharedRuntime,
    execute_wire_query,
};
pub use tcp::TcpServer;
pub use tls::load_server_tls_config;
pub use udp::UdpServer;
