use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use haruka_pipeline::ListenerConfig;
use haruka_proto::InboundProtocol;
use hyper::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

use crate::error::{ServerError, ServerResult};
use crate::snapshot::{SharedRuntime, execute_wire_query};
use crate::tls::load_server_tls_config;

const DNS_MESSAGE_MIME: &str = "application/dns-message";
const MAX_DOH_BODY_BYTES: usize = 65_535;

#[derive(Clone)]
struct DohState {
    runtime: SharedRuntime,
    pipeline_name: String,
    listener_id: String,
}

#[derive(Deserialize)]
struct DohGetParams {
    dns: String,
}

/// Build a reusable RFC 8484 `axum::Router` handling both `GET /dns-query?dns=...`
/// and `POST /dns-query` (`application/dns-message`).
///
/// Can be served standalone by `DohServer` or nested onto the M4 control plane router.
pub fn build_doh_router(
    runtime: SharedRuntime,
    pipeline_name: impl Into<String>,
    listener_id: impl Into<String>,
    doh_path: &str,
) -> Router {
    let path = normalize_doh_path(doh_path);
    let state = DohState {
        runtime,
        pipeline_name: pipeline_name.into(),
        listener_id: listener_id.into(),
    };

    Router::new()
        .route(&path, get(handle_doh_get).post(handle_doh_post))
        .layer(DefaultBodyLimit::max(MAX_DOH_BODY_BYTES))
        .with_state(state)
}

fn normalize_doh_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "/dns-query".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

async fn handle_doh_get(
    State(state): State<DohState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Query(params): Query<DohGetParams>,
) -> Response {
    let decoded = URL_SAFE_NO_PAD
        .decode(params.dns.as_bytes())
        .or_else(|_| URL_SAFE.decode(params.dns.as_bytes()));

    let wire = match decoded {
        Ok(b) if !b.is_empty() && b.len() <= MAX_DOH_BODY_BYTES => b,
        _ => return (StatusCode::BAD_REQUEST, "invalid base64url dns parameter").into_response(),
    };

    dispatch_doh_query(state, peer.map(|Extension(ConnectInfo(sa))| sa), wire).await
}

async fn handle_doh_post(
    State(state): State<DohState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let is_dns_msg = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| {
            ct.split(';')
                .next()
                .map(|m| m.trim().eq_ignore_ascii_case(DNS_MESSAGE_MIME))
                .unwrap_or(false)
        })
        .unwrap_or(false);

    if !is_dns_msg {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/dns-message",
        )
            .into_response();
    }

    if body.is_empty() {
        return (StatusCode::BAD_REQUEST, "empty DNS message body").into_response();
    }
    if body.len() > MAX_DOH_BODY_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            "DNS message body exceeds 65535 bytes",
        )
            .into_response();
    }

    dispatch_doh_query(
        state,
        peer.map(|Extension(ConnectInfo(sa))| sa),
        body.to_vec(),
    )
    .await
}

async fn dispatch_doh_query(
    state: DohState,
    peer: Option<SocketAddr>,
    wire: Vec<u8>,
) -> Response {
    let (client_ip, client_port) = peer
        .map(|sa| (sa.ip(), sa.port()))
        .unwrap_or((IpAddr::V4(Ipv4Addr::LOCALHOST), 0));

    match execute_wire_query(
        &state.runtime,
        &state.pipeline_name,
        &wire,
        client_ip,
        client_port,
        InboundProtocol::Doh,
        &state.listener_id,
    )
    .await
    {
        Ok(out) => match out.response_wire {
            Some(resp_wire) => {
                let mut headers = HeaderMap::new();
                headers.insert(
                    header::CONTENT_TYPE,
                    header::HeaderValue::from_static(DNS_MESSAGE_MIME),
                );
                if let Ok(cc) =
                    header::HeaderValue::from_str(&format!("max-age={}", out.min_ttl))
                {
                    headers.insert(header::CACHE_CONTROL, cc);
                }
                (StatusCode::OK, headers, resp_wire).into_response()
            }
            None => StatusCode::NO_CONTENT.into_response(),
        },
        Err(err) => {
            tracing::debug!(listener = %state.listener_id, error = %err, "DoH query decode/execution error");
            (StatusCode::BAD_REQUEST, err.to_string()).into_response()
        }
    }
}

/// Running DNS-over-HTTPS (RFC 8484) inbound server supporting HTTPS (TLS ALPN H2+H1)
/// or plain HTTP (when `tls` is `None`, e.g. behind a reverse proxy).
pub struct DohServer {
    local_addr: SocketAddr,
    task: JoinHandle<()>,
}

impl DohServer {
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

        let doh_path = cfg.doh_path.as_deref().unwrap_or("/dns-query");
        let router = build_doh_router(runtime, &cfg.pipeline, &cfg.id, doh_path);

        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let listener_id = cfg.id.clone();

        if let Some(ref tls_cfg) = cfg.tls {
            let server_tls =
                load_server_tls_config(tls_cfg, vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
            let acceptor = TlsAcceptor::from(server_tls);

            let task = tokio::spawn(async move {
                let graceful = GracefulShutdown::new();
                loop {
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        accepted = listener.accept() => {
                            match accepted {
                                Ok((tcp, peer)) => {
                                    let _ = tcp.set_nodelay(true);
                                    let acc = acceptor.clone();
                                    let svc_router = router.clone();
                                    let lid = listener_id.clone();
                                    let watcher = graceful.watcher();

                                    tokio::spawn(async move {
                                        let tls_stream = match tokio::time::timeout(
                                            Duration::from_secs(10),
                                            acc.accept(tcp),
                                        )
                                        .await
                                        {
                                            Ok(Ok(s)) => s,
                                            Ok(Err(err)) => {
                                                tracing::debug!(listener = %lid, peer = %peer, error = %err, "DoH TLS handshake failed");
                                                return;
                                            }
                                            Err(_) => {
                                                tracing::debug!(listener = %lid, peer = %peer, "DoH TLS handshake timed out");
                                                return;
                                            }
                                        };

                                        let tower_svc = tower::service_fn(move |mut req: Request<hyper::body::Incoming>| {
                                            req.extensions_mut().insert(ConnectInfo(peer));
                                            svc_router.clone().oneshot(req)
                                        });
                                        let hyper_svc = TowerToHyperService::new(tower_svc);
                                        let builder = AutoHttpBuilder::new(TokioExecutor::new());
                                        let conn_fut = builder
                                            .serve_connection(TokioIo::new(tls_stream), hyper_svc);
                                        let _ = watcher.watch(conn_fut).await;
                                    });
                                }
                                Err(err) => {
                                    tracing::warn!(listener = %listener_id, error = %err, "DoH TLS accept error");
                                }
                            }
                        }
                    }
                }
                let _ = tokio::time::timeout(Duration::from_secs(5), graceful.shutdown()).await;
            });

            Ok(Self { local_addr, task })
        } else {
            let task = tokio::spawn(async move {
                let make_svc = router.into_make_service_with_connect_info::<SocketAddr>();
                if let Err(err) = axum::serve(listener, make_svc)
                    .with_graceful_shutdown(async move { shutdown.cancelled().await })
                    .await
                {
                    tracing::warn!(listener = %listener_id, error = %err, "DoH HTTP serve error");
                }
            });

            Ok(Self { local_addr, task })
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn wait(self) {
        let _ = self.task.await;
    }
}
