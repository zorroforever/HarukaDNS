use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use haruka_pipeline::ListenerConfig;
use haruka_proto::InboundProtocol;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::error::{ServerError, ServerResult};
use crate::snapshot::SharedRuntime;
use crate::tcp::serve_dns_stream;
use crate::tls::load_server_tls_config;

const DEFAULT_DOT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Running DNS-over-TLS (RFC 7858) inbound listener backed by `tokio-rustls` (`ring`).
pub struct DotServer {
    local_addr: SocketAddr,
    task: JoinHandle<()>,
}

impl DotServer {
    pub async fn bind(
        cfg: &ListenerConfig,
        runtime: SharedRuntime,
        shutdown: CancellationToken,
    ) -> ServerResult<Self> {
        let tls_cfg = cfg.tls.as_ref().ok_or_else(|| {
            ServerError::Config(cfg.id.clone(), "DoT listener requires tls configuration".into())
        })?;
        let server_tls = load_server_tls_config(tls_cfg, vec![b"dot".to_vec()])?;
        let acceptor = TlsAcceptor::from(server_tls);

        let addr: SocketAddr = cfg
            .listen
            .parse()
            .map_err(|e| ServerError::InvalidListenAddr {
                addr: cfg.listen.clone(),
                reason: format!("{e}"),
            })?;
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let pipeline_name = cfg.pipeline.clone();
        let listener_id = cfg.id.clone();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((tcp, peer)) => {
                                let _ = tcp.set_nodelay(true);
                                let acc = acceptor.clone();
                                let rt = Arc::clone(&runtime);
                                let pipe = pipeline_name.clone();
                                let lid = listener_id.clone();
                                let token = shutdown.clone();

                                tokio::spawn(async move {
                                    match tokio::time::timeout(
                                        Duration::from_secs(10),
                                        acc.accept(tcp),
                                    )
                                    .await
                                    {
                                        Ok(Ok(tls_stream)) => {
                                            serve_dns_stream(
                                                tls_stream,
                                                peer,
                                                rt,
                                                pipe,
                                                lid,
                                                InboundProtocol::Dot,
                                                DEFAULT_DOT_IDLE_TIMEOUT,
                                                token,
                                            )
                                            .await;
                                        }
                                        Ok(Err(err)) => {
                                            tracing::debug!(listener = %lid, peer = %peer, error = %err, "DoT TLS handshake failed");
                                        }
                                        Err(_) => {
                                            tracing::debug!(listener = %lid, peer = %peer, "DoT TLS handshake timed out");
                                        }
                                    }
                                });
                            }
                            Err(err) => {
                                tracing::warn!(listener = %listener_id, error = %err, "DoT accept error");
                            }
                        }
                    }
                }
            }
        });

        Ok(Self { local_addr, task })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn wait(self) {
        let _ = self.task.await;
    }
}
