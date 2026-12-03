use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use haruka_pipeline::ListenerConfig;
use haruka_proto::InboundProtocol;
use haruka_upstream::{read_dns_frame, write_dns_frame};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::error::{ServerError, ServerResult};
use crate::snapshot::{SharedRuntime, execute_wire_query};

const DEFAULT_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Running Do53 TCP inbound listener supporting RFC 7766 pipelining.
pub struct TcpServer {
    local_addr: SocketAddr,
    task: JoinHandle<()>,
}

impl TcpServer {
    pub async fn bind(
        cfg: &ListenerConfig,
        runtime: SharedRuntime,
        shutdown: CancellationToken,
    ) -> ServerResult<Self> {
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
                            Ok((stream, peer)) => {
                                let _ = stream.set_nodelay(true);
                                let rt = Arc::clone(&runtime);
                                let pipe = pipeline_name.clone();
                                let lid = listener_id.clone();
                                let token = shutdown.clone();
                                tokio::spawn(async move {
                                    serve_dns_stream(
                                        stream,
                                        peer,
                                        rt,
                                        pipe,
                                        lid,
                                        InboundProtocol::Tcp,
                                        DEFAULT_STREAM_IDLE_TIMEOUT,
                                        token,
                                    )
                                    .await;
                                });
                            }
                            Err(err) => {
                                tracing::warn!(listener = %listener_id, error = %err, "TCP accept error");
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

/// Shared concurrent RFC 7766 / RFC 7858 pipelined DNS stream handler for TCP and DoT.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_dns_stream<S>(
    stream: S,
    peer: SocketAddr,
    runtime: SharedRuntime,
    pipeline_name: String,
    listener_id: String,
    protocol: InboundProtocol,
    idle_timeout: Duration,
    shutdown: CancellationToken,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(128);

    let writer_task = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if write_dns_frame(&mut writer, &frame).await.is_err() {
                break;
            }
        }
    });

    loop {
        let read_res = tokio::select! {
            _ = shutdown.cancelled() => break,
            res = tokio::time::timeout(idle_timeout, read_dns_frame(&mut reader)) => res,
        };

        let frame = match read_res {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(_)) => break, // EOF or framing error
            Err(_) => break,     // idle timeout
        };

        let rt = Arc::clone(&runtime);
        let pipe = pipeline_name.clone();
        let lid = listener_id.clone();
        let tx_clone = tx.clone();

        tokio::spawn(async move {
            match execute_wire_query(
                &rt,
                &pipe,
                &frame,
                peer.ip(),
                peer.port(),
                protocol,
                &lid,
            )
            .await
            {
                Ok(out) => {
                    if let Some(wire) = out.response_wire {
                        let _ = tx_clone.send(wire).await;
                    }
                }
                Err(err) => {
                    tracing::debug!(listener = %lid, peer = %peer, error = %err, "TCP/DoT DNS query error");
                }
            }
        });
    }

    drop(tx);
    let _ = writer_task.await;
}
