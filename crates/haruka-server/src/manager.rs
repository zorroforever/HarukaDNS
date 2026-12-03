use std::collections::BTreeMap;
use std::net::SocketAddr;

use haruka_pipeline::{ListenerConfig, ListenerProtocol};
use tokio_util::sync::CancellationToken;

use crate::doh::DohServer;
use crate::doq::DoqServer;
use crate::dot::DotServer;
use crate::error::ServerResult;
use crate::snapshot::SharedRuntime;
use crate::tcp::TcpServer;
use crate::udp::UdpServer;

enum RunningListener {
    Udp(UdpServer),
    Tcp(TcpServer),
    Dot(DotServer),
    Doh(DohServer),
    Doq(DoqServer),
}

impl RunningListener {
    fn local_addr(&self) -> SocketAddr {
        match self {
            Self::Udp(s) => s.local_addr(),
            Self::Tcp(s) => s.local_addr(),
            Self::Dot(s) => s.local_addr(),
            Self::Doh(s) => s.local_addr(),
            Self::Doq(s) => s.local_addr(),
        }
    }

    async fn wait(self) {
        match self {
            Self::Udp(s) => s.wait().await,
            Self::Tcp(s) => s.wait().await,
            Self::Dot(s) => s.wait().await,
            Self::Doh(s) => s.wait().await,
            Self::Doq(s) => s.wait().await,
        }
    }
}

/// Manages all enabled inbound DNS listeners (UDP/TCP/DoT/DoH/DoQ) sharing one `SharedRuntime`
/// and coordinated graceful shutdown.
pub struct ServerManager {
    shutdown: CancellationToken,
    listeners: BTreeMap<String, RunningListener>,
}

impl ServerManager {
    /// Bind and start all enabled listeners in `listeners`.
    /// On partial startup failure, already-started listeners are gracefully cancelled.
    pub async fn start(listeners_cfg: &[ListenerConfig], runtime: SharedRuntime) -> ServerResult<Self> {
        let shutdown = CancellationToken::new();
        let mut listeners = BTreeMap::new();

        for cfg in listeners_cfg {
            if !cfg.enabled {
                continue;
            }
            let started = match cfg.protocol {
                ListenerProtocol::Udp => {
                    UdpServer::bind(cfg, runtime.clone(), shutdown.child_token())
                        .await
                        .map(RunningListener::Udp)
                }
                ListenerProtocol::Tcp => {
                    TcpServer::bind(cfg, runtime.clone(), shutdown.child_token())
                        .await
                        .map(RunningListener::Tcp)
                }
                ListenerProtocol::Dot => {
                    DotServer::bind(cfg, runtime.clone(), shutdown.child_token())
                        .await
                        .map(RunningListener::Dot)
                }
                ListenerProtocol::Doh => {
                    DohServer::bind(cfg, runtime.clone(), shutdown.child_token())
                        .await
                        .map(RunningListener::Doh)
                }
                ListenerProtocol::Doq => {
                    DoqServer::bind(cfg, runtime.clone(), shutdown.child_token())
                        .await
                        .map(RunningListener::Doq)
                }
            };

            match started {
                Ok(server) => {
                    tracing::info!(
                        listener = %cfg.id,
                        protocol = ?cfg.protocol,
                        addr = %server.local_addr(),
                        pipeline = %cfg.pipeline,
                        "started inbound DNS listener"
                    );
                    listeners.insert(cfg.id.clone(), server);
                }
                Err(err) => {
                    shutdown.cancel();
                    for (_, srv) in listeners {
                        srv.wait().await;
                    }
                    return Err(err);
                }
            }
        }

        Ok(Self {
            shutdown,
            listeners,
        })
    }

    /// Return the actual bound socket addresses keyed by listener ID.
    pub fn bound_addrs(&self) -> BTreeMap<String, SocketAddr> {
        self.listeners
            .iter()
            .map(|(id, srv)| (id.clone(), srv.local_addr()))
            .collect()
    }

    /// Trigger graceful shutdown across all listeners and await task completion.
    pub async fn shutdown(self) {
        self.shutdown.cancel();
        for (_, srv) in self.listeners {
            srv.wait().await;
        }
    }
}
