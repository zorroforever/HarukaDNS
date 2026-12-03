use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use haruka_pipeline::ListenerConfig;
use haruka_proto::InboundProtocol;
use haruka_upstream::{read_dns_frame, write_dns_frame};
use quinn::crypto::rustls::QuicServerConfig;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::error::{ServerError, ServerResult};
use crate::snapshot::{SharedRuntime, execute_wire_query};
use crate::tls::load_server_tls_config;

const DOQ_STREAM_TIMEOUT: Duration = Duration::from_secs(15);

/// Running DNS-over-QUIC (RFC 9250) inbound listener backed by `quinn` (`rustls` + `ring`).
pub struct DoqServer {
    local_addr: SocketAddr,
    task: JoinHandle<()>,
}

impl DoqServer {
    pub async fn bind(
        cfg: &ListenerConfig,
        runtime: SharedRuntime,
        shutdown: CancellationToken,
    ) -> ServerResult<Self> {
        let tls_cfg = cfg.tls.as_ref().ok_or_else(|| {
            ServerError::Config(cfg.id.clone(), "DoQ listener requires tls configuration".into())
        })?;
        let server_tls = load_server_tls_config(tls_cfg, vec![b"doq".to_vec()])?;
        let quic_crypto = QuicServerConfig::try_from(server_tls)
            .map_err(|e| ServerError::Quic(e.to_string()))?;
        let quic_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));

        let addr: SocketAddr = cfg
            .listen
            .parse()
            .map_err(|e| ServerError::InvalidListenAddr {
                addr: cfg.listen.clone(),
                reason: format!("{e}"),
            })?;

        let endpoint =
            quinn::Endpoint::server(quic_cfg, addr).map_err(|e| ServerError::Quic(e.to_string()))?;
        let local_addr = endpoint.local_addr()?;
        let pipeline_name = cfg.pipeline.clone();
        let listener_id = cfg.id.clone();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    incoming = endpoint.accept() => {
                        match incoming {
                            Some(connecting) => {
                                let rt = Arc::clone(&runtime);
                                let pipe = pipeline_name.clone();
                                let lid = listener_id.clone();
                                let token = shutdown.clone();
                                tokio::spawn(async move {
                                    match connecting.await {
                                        Ok(conn) => {
                                            handle_doq_connection(conn, rt, pipe, lid, token).await;
                                        }
                                        Err(err) => {
                                            tracing::debug!(listener = %lid, error = %err, "DoQ handshake failed");
                                        }
                                    }
                                });
                            }
                            None => break,
                        }
                    }
                }
            }
            endpoint.close(0u32.into(), b"shutdown");
            let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.wait_idle()).await;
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

async fn handle_doq_connection(
    conn: quinn::Connection,
    runtime: SharedRuntime,
    pipeline_name: String,
    listener_id: String,
    shutdown: CancellationToken,
) {
    let peer = conn.remote_address();
    loop {
        let bi = tokio::select! {
            _ = shutdown.cancelled() => break,
            res = conn.accept_bi() => res,
        };

        let (mut send, mut recv) = match bi {
            Ok(streams) => streams,
            Err(_) => break,
        };

        let rt = Arc::clone(&runtime);
        let pipe = pipeline_name.clone();
        let lid = listener_id.clone();

        tokio::spawn(async move {
            let frame = match tokio::time::timeout(DOQ_STREAM_TIMEOUT, read_dns_frame(&mut recv))
                .await
            {
                Ok(Ok(bytes)) => bytes,
                _ => return,
            };

            match execute_wire_query(
                &rt,
                &pipe,
                &frame,
                peer.ip(),
                peer.port(),
                InboundProtocol::Doq,
                &lid,
            )
            .await
            {
                Ok(out) => {
                    if let Some(wire) = out.response_wire {
                        let _ = write_dns_frame(&mut send, &wire).await;
                    }
                    let _ = send.finish();
                }
                Err(err) => {
                    tracing::debug!(listener = %lid, peer = %peer, error = %err, "DoQ query error");
                }
            }
        });
    }
}
