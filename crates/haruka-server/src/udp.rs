use std::net::SocketAddr;
use std::sync::Arc;

use haruka_pipeline::ListenerConfig;
use haruka_proto::{DnsPacket, InboundProtocol};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::error::{ServerError, ServerResult};
use crate::snapshot::{SharedRuntime, execute_wire_query};

const MAX_UDP_RECV_BUF: usize = 4096;

/// Running Do53 UDP inbound listener.
pub struct UdpServer {
    local_addr: SocketAddr,
    task: JoinHandle<()>,
}

impl UdpServer {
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

        let socket = Arc::new(UdpSocket::bind(addr).await?);
        let local_addr = socket.local_addr()?;
        let pipeline_name = cfg.pipeline.clone();
        let listener_id = cfg.id.clone();

        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_UDP_RECV_BUF];
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    recv = socket.recv_from(&mut buf) => {
                        match recv {
                            Ok((len, peer)) => {
                                let packet = buf[..len].to_vec();
                                let sock = Arc::clone(&socket);
                                let rt = Arc::clone(&runtime);
                                let pipe = pipeline_name.clone();
                                let lid = listener_id.clone();
                                tokio::spawn(async move {
                                    handle_udp_packet(sock, rt, pipe, lid, packet, peer).await;
                                });
                            }
                            Err(err) => {
                                tracing::warn!(listener = %listener_id, error = %err, "UDP recv_from error");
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

async fn handle_udp_packet(
    socket: Arc<UdpSocket>,
    runtime: SharedRuntime,
    pipeline_name: String,
    listener_id: String,
    packet: Vec<u8>,
    peer: SocketAddr,
) {
    let outcome = match execute_wire_query(
        &runtime,
        &pipeline_name,
        &packet,
        peer.ip(),
        peer.port(),
        InboundProtocol::Udp,
        &listener_id,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            tracing::debug!(listener = %listener_id, peer = %peer, error = %err, "dropped invalid UDP DNS packet");
            return;
        }
    };

    let Some(mut wire) = outcome.response_wire else {
        return;
    };

    let max_udp = outcome.client_udp_payload.clamp(512, 4096);
    if wire.len() > max_udp
        && let Some(msg) = outcome.response_msg
    {
        let truncated = msg.truncate();
        if let Ok(trunc_wire) = DnsPacket::from_message(truncated).to_bytes() {
            wire = trunc_wire;
        }
    }

    if let Err(err) = socket.send_to(&wire, peer).await {
        tracing::debug!(listener = %listener_id, peer = %peer, error = %err, "UDP send_to error");
    }
}
