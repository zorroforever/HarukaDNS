use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::{Buf, Bytes};
use haruka_pipeline::{ProxyConfig, ProxyKind, UpstreamEndpointConfig};
use haruka_proto::DnsPacket;
use hickory_proto::op::Message;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use quinn::crypto::rustls::QuicClientConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tokio_rustls::TlsConnector;
use url::Url;

use crate::bootstrap::BootstrapResolver;
use crate::crypto::{build_client_tls_config, build_tls_connector, install_crypto_provider, parse_server_name};
use crate::error::{UpstreamError, UpstreamResult};
use crate::proxy::connect_tcp_stream;

const MAX_DNS_FRAME_SIZE: usize = 65_535;
const TCP_PIPELINE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const DOH_H2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(20);
const DOH_H2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Parsed upstream endpoint protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamProtocol {
    Udp,
    Tcp,
    TcpPipeline,
    Dot,
    Doh,
    Doh3,
    Doq,
}

impl UpstreamProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::TcpPipeline => "tcp+pipeline",
            Self::Dot => "dot",
            Self::Doh => "doh",
            Self::Doh3 => "doh3",
            Self::Doq => "doq",
        }
    }

    pub fn is_udp_or_quic(&self) -> bool {
        matches!(self, Self::Udp | Self::Doq | Self::Doh3)
    }
}

/// Parsed endpoint target details.
#[derive(Debug, Clone)]
pub struct ParsedEndpoint {
    pub id: String,
    pub raw_url: String,
    pub protocol: UpstreamProtocol,
    pub host: String,
    pub port: u16,
    pub doh_path: String,
    pub timeout: Duration,
    pub insecure_skip_verify: bool,
    pub ca_cert_path: Option<PathBuf>,
}

impl ParsedEndpoint {
    pub fn parse(cfg: &UpstreamEndpointConfig, group_timeout_ms: u64) -> UpstreamResult<Self> {
        let parsed = Url::parse(cfg.url.trim()).map_err(|e| UpstreamError::InvalidUrl {
            url: cfg.url.clone(),
            reason: e.to_string(),
        })?;

        let protocol = match parsed.scheme().to_ascii_lowercase().as_str() {
            "udp" => UpstreamProtocol::Udp,
            "tcp" => UpstreamProtocol::Tcp,
            "tcp+pipeline" => UpstreamProtocol::TcpPipeline,
            "tls" | "dot" => UpstreamProtocol::Dot,
            "https" | "doh" => UpstreamProtocol::Doh,
            "h3" | "doh3" => UpstreamProtocol::Doh3,
            "quic" | "doq" => UpstreamProtocol::Doq,
            other => return Err(UpstreamError::UnsupportedProtocol(other.to_string())),
        };

        let host = parsed
            .host_str()
            .ok_or_else(|| UpstreamError::InvalidUrl {
                url: cfg.url.clone(),
                reason: "missing host".to_string(),
            })?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();

        let default_port = match protocol {
            UpstreamProtocol::Udp | UpstreamProtocol::Tcp | UpstreamProtocol::TcpPipeline => 53,
            UpstreamProtocol::Dot | UpstreamProtocol::Doq => 853,
            UpstreamProtocol::Doh | UpstreamProtocol::Doh3 => 443,
        };
        let port = parsed.port().unwrap_or(default_port);

        let mut doh_path = parsed.path().to_string();
        if doh_path.is_empty() || doh_path == "/" {
            doh_path = "/dns-query".to_string();
        }
        if let Some(q) = parsed.query() {
            doh_path = format!("{doh_path}?{q}");
        }

        let timeout = Duration::from_millis(cfg.timeout_ms.unwrap_or(group_timeout_ms).max(100));

        Ok(Self {
            id: cfg.id.clone(),
            raw_url: cfg.url.clone(),
            protocol,
            host,
            port,
            doh_path,
            timeout,
            insecure_skip_verify: cfg.insecure_skip_verify,
            ca_cert_path: None,
        })
    }

    pub fn authority(&self) -> String {
        let host_fmt = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default_port = match self.protocol {
            UpstreamProtocol::Doh | UpstreamProtocol::Doh3 => 443,
            UpstreamProtocol::Dot | UpstreamProtocol::Doq => 853,
            _ => 53,
        };
        if self.port == default_port {
            host_fmt
        } else {
            format!("{host_fmt}:{}", self.port)
        }
    }
}

/// Unified asynchronous upstream transport trait covering UDP, TCP(+pipeline), DoT, DoH, DoH3, and DoQ.
#[async_trait]
pub trait UpstreamTransport: Send + Sync {
    fn id(&self) -> &str;
    fn protocol(&self) -> UpstreamProtocol;
    async fn exchange(&self, request: &Message) -> UpstreamResult<Message>;
}

/// Construct the concrete `UpstreamTransport` for an endpoint configuration.
pub fn build_transport(
    cfg: &UpstreamEndpointConfig,
    group_timeout_ms: u64,
    group_bootstrap: &[String],
    proxy: Option<ProxyConfig>,
) -> UpstreamResult<Arc<dyn UpstreamTransport>> {
    build_transport_with_ca(cfg, group_timeout_ms, group_bootstrap, proxy, None)
}

/// Construct an `UpstreamTransport` optionally trusting an extra PEM CA certificate (useful for testing).
pub fn build_transport_with_ca(
    cfg: &UpstreamEndpointConfig,
    group_timeout_ms: u64,
    group_bootstrap: &[String],
    proxy: Option<ProxyConfig>,
    ca_cert_path: Option<PathBuf>,
) -> UpstreamResult<Arc<dyn UpstreamTransport>> {
    install_crypto_provider();

    let mut endpoint = ParsedEndpoint::parse(cfg, group_timeout_ms)?;
    endpoint.ca_cert_path = ca_cert_path;

    if let Some(ref p) = proxy
        && endpoint.protocol.is_udp_or_quic()
    {
        let reason = match p.kind {
            ProxyKind::Http => format!(
                "HTTP proxy cannot tunnel {} endpoint '{}'",
                endpoint.protocol.as_str(),
                endpoint.id
            ),
            ProxyKind::Socks5 => format!(
                "SOCKS5 UDP associate is unsupported for {} endpoint '{}' in this transport",
                endpoint.protocol.as_str(),
                endpoint.id
            ),
        };
        return Err(UpstreamError::UnsupportedProxy(reason));
    }

    let bootstrap_list = cfg.bootstrap.as_deref().unwrap_or(group_bootstrap);
    let bootstrap = Arc::new(BootstrapResolver::new(bootstrap_list)?);

    let transport: Arc<dyn UpstreamTransport> = match endpoint.protocol {
        UpstreamProtocol::Udp => Arc::new(UdpTransport {
            endpoint,
            bootstrap,
        }),
        UpstreamProtocol::Tcp => Arc::new(TcpTransport {
            endpoint,
            bootstrap,
            proxy,
        }),
        UpstreamProtocol::TcpPipeline => Arc::new(TcpPipelineTransport::new(
            endpoint,
            bootstrap,
            proxy,
        )),
        UpstreamProtocol::Dot => {
            let connector = build_tls_connector(
                vec![b"dot".to_vec()],
                endpoint.ca_cert_path.as_deref(),
                endpoint.insecure_skip_verify,
            )?;
            Arc::new(DotTransport {
                endpoint,
                bootstrap,
                proxy,
                connector,
            })
        }
        UpstreamProtocol::Doh => {
            let connector = build_tls_connector(
                vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                endpoint.ca_cert_path.as_deref(),
                endpoint.insecure_skip_verify,
            )?;
            Arc::new(DohTransport::new(endpoint, bootstrap, proxy, connector))
        }
        UpstreamProtocol::Doh3 => {
            let tls_cfg = build_client_tls_config(
                vec![b"h3".to_vec()],
                endpoint.ca_cert_path.as_deref(),
                endpoint.insecure_skip_verify,
            )?;
            Arc::new(Doh3Transport {
                endpoint,
                bootstrap,
                tls_cfg,
            })
        }
        UpstreamProtocol::Doq => {
            let tls_cfg = build_client_tls_config(
                vec![b"doq".to_vec()],
                endpoint.ca_cert_path.as_deref(),
                endpoint.insecure_skip_verify,
            )?;
            Arc::new(DoqTransport {
                endpoint,
                bootstrap,
                tls_cfg,
            })
        }
    };

    Ok(transport)
}

// ============================================================================
// UDP Transport (with automatic TC=1 TCP fallback)
// ============================================================================

struct UdpTransport {
    endpoint: ParsedEndpoint,
    bootstrap: Arc<BootstrapResolver>,
}

#[async_trait]
impl UpstreamTransport for UdpTransport {
    fn id(&self) -> &str {
        &self.endpoint.id
    }

    fn protocol(&self) -> UpstreamProtocol {
        UpstreamProtocol::Udp
    }

    async fn exchange(&self, request: &Message) -> UpstreamResult<Message> {
        let ips = self.bootstrap.resolve(&self.endpoint.host).await?;
        let wire = DnsPacket::from_message(request.clone()).to_bytes()?;
        let per_ip_timeout = if ips.len() > 1 {
            (self.endpoint.timeout / ips.len() as u32).max(Duration::from_millis(250))
        } else {
            self.endpoint.timeout
        };

        let mut last_err: Option<UpstreamError> = None;
        for &server_ip in &ips {
            let target = SocketAddr::new(server_ip, self.endpoint.port);
            let bind_addr: SocketAddr = if target.is_ipv4() {
                "0.0.0.0:0".parse().unwrap()
            } else {
                "[::]:0".parse().unwrap()
            };

            let attempt = tokio::time::timeout(per_ip_timeout, async {
                let sock = UdpSocket::bind(bind_addr).await?;
                sock.connect(target).await?;
                sock.send(&wire).await?;

                let mut buf = vec![0u8; 4096];
                let n = sock.recv(&mut buf).await?;
                Ok::<Message, UpstreamError>(DnsPacket::from_bytes(&buf[..n])?.into_message())
            })
            .await;

            match attempt {
                Ok(Ok(resp_msg)) => {
                    if resp_msg.metadata.truncation {
                        let mut tcp_stream = connect_tcp_stream(
                            &self.endpoint.host,
                            self.endpoint.port,
                            &[server_ip],
                            None,
                            self.endpoint.timeout,
                        )
                        .await?;
                        return exchange_length_prefixed(
                            &mut tcp_stream,
                            &wire,
                            self.endpoint.timeout,
                        )
                        .await;
                    }
                    return Ok(resp_msg);
                }
                Ok(Err(err)) => last_err = Some(err),
                Err(_) => {
                    last_err = Some(UpstreamError::Timeout(per_ip_timeout.as_millis() as u64))
                }
            }
        }

        Err(last_err.unwrap_or(UpstreamError::Timeout(
            self.endpoint.timeout.as_millis() as u64,
        )))
    }
}

// ============================================================================
// Plain TCP Transport (RFC 7766)
// ============================================================================

struct TcpTransport {
    endpoint: ParsedEndpoint,
    bootstrap: Arc<BootstrapResolver>,
    proxy: Option<ProxyConfig>,
}

#[async_trait]
impl UpstreamTransport for TcpTransport {
    fn id(&self) -> &str {
        &self.endpoint.id
    }

    fn protocol(&self) -> UpstreamProtocol {
        UpstreamProtocol::Tcp
    }

    async fn exchange(&self, request: &Message) -> UpstreamResult<Message> {
        let ips = resolve_for_stream(&self.bootstrap, &self.endpoint.host, &self.proxy).await?;
        let wire = DnsPacket::from_message(request.clone()).to_bytes()?;
        let mut stream = connect_tcp_stream(
            &self.endpoint.host,
            self.endpoint.port,
            &ips,
            self.proxy.as_ref(),
            self.endpoint.timeout,
        )
        .await?;
        exchange_length_prefixed(&mut stream, &wire, self.endpoint.timeout).await
    }
}

// ============================================================================
// TCP Pipeline Transport (persistent multiplexed connection + ID remapping)
// ============================================================================

type PendingMap = Arc<std::sync::Mutex<HashMap<u16, oneshot::Sender<UpstreamResult<Vec<u8>>>>>>;

/// RAII guard removing an unused `local_id` from `PendingMap` if the caller Future is dropped/cancelled.
struct PendingGuard {
    pending: PendingMap,
    local_id: u16,
    armed: bool,
}

impl PendingGuard {
    fn new(pending: PendingMap, local_id: u16) -> Self {
        Self {
            pending,
            local_id,
            armed: true,
        }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if self.armed
            && let Ok(mut map) = self.pending.lock()
        {
            map.remove(&self.local_id);
        }
    }
}

struct PipelineConn {
    write_tx: mpsc::Sender<Vec<u8>>,
    pending: PendingMap,
    last_used: Arc<std::sync::Mutex<Instant>>,
    shutdown_tx: watch::Sender<bool>,
}

impl Drop for PipelineConn {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

struct TcpPipelineTransport {
    endpoint: ParsedEndpoint,
    bootstrap: Arc<BootstrapResolver>,
    proxy: Option<ProxyConfig>,
    conn: Mutex<Option<Arc<PipelineConn>>>,
    next_id: AtomicU16,
}

impl TcpPipelineTransport {
    fn new(
        endpoint: ParsedEndpoint,
        bootstrap: Arc<BootstrapResolver>,
        proxy: Option<ProxyConfig>,
    ) -> Self {
        Self {
            endpoint,
            bootstrap,
            proxy,
            conn: Mutex::new(None),
            next_id: AtomicU16::new(1),
        }
    }

    async fn get_or_connect(&self) -> UpstreamResult<Arc<PipelineConn>> {
        let mut guard = self.conn.lock().await;
        if let Some(ref existing) = *guard {
            let idle = existing
                .last_used
                .lock()
                .map(|t| t.elapsed())
                .unwrap_or(TCP_PIPELINE_IDLE_TIMEOUT);
            if !existing.write_tx.is_closed() && idle < TCP_PIPELINE_IDLE_TIMEOUT {
                if let Ok(mut t) = existing.last_used.lock() {
                    *t = Instant::now();
                }
                return Ok(Arc::clone(existing));
            }
            // Trigger immediate reader/writer task exit on stale connection replacement.
            let _ = existing.shutdown_tx.send(true);
        }

        let ips = resolve_for_stream(&self.bootstrap, &self.endpoint.host, &self.proxy).await?;
        let stream = connect_tcp_stream(
            &self.endpoint.host,
            self.endpoint.port,
            &ips,
            self.proxy.as_ref(),
            self.endpoint.timeout,
        )
        .await?;

        let (mut reader, mut writer) = tokio::io::split(stream);
        let (write_tx, mut write_rx) = mpsc::channel::<Vec<u8>>(256);
        let pending: PendingMap = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let last_used = Arc::new(std::sync::Mutex::new(Instant::now()));
        let (shutdown_tx, mut shutdown_rx_reader) = watch::channel(false);
        let mut shutdown_rx_writer = shutdown_tx.subscribe();

        let pending_reader = Arc::clone(&pending);
        let last_used_reader = Arc::clone(&last_used);
        let shutdown_tx_reader = shutdown_tx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = wait_shutdown(&mut shutdown_rx_reader) => {
                        fail_all_pending(&pending_reader, "tcp+pipeline connection closed");
                        break;
                    }
                    res = read_dns_frame(&mut reader) => {
                        match res {
                            Ok(frame) => {
                                if let Ok(mut t) = last_used_reader.lock() {
                                    *t = Instant::now();
                                }
                                if frame.len() >= 2 {
                                    let id = u16::from_be_bytes([frame[0], frame[1]]);
                                    let tx = pending_reader.lock().ok().and_then(|mut m| m.remove(&id));
                                    if let Some(tx) = tx {
                                        let _ = tx.send(Ok(frame));
                                    }
                                }
                            }
                            Err(err) => {
                                fail_all_pending(&pending_reader, &err.to_string());
                                let _ = shutdown_tx_reader.send(true);
                                break;
                            }
                        }
                    }
                }
            }
        });

        let pending_writer = Arc::clone(&pending);
        let last_used_writer = Arc::clone(&last_used);
        let shutdown_tx_writer = shutdown_tx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = wait_shutdown(&mut shutdown_rx_writer) => {
                        let _ = writer.shutdown().await;
                        break;
                    }
                    maybe_frame = write_rx.recv() => {
                        let Some(frame) = maybe_frame else {
                            let _ = writer.shutdown().await;
                            break;
                        };
                        if let Ok(mut t) = last_used_writer.lock() {
                            *t = Instant::now();
                        }
                        if let Err(err) = write_dns_frame(&mut writer, &frame).await {
                            fail_all_pending(&pending_writer, &err.to_string());
                            let _ = shutdown_tx_writer.send(true);
                            break;
                        }
                    }
                }
            }
        });

        let created = Arc::new(PipelineConn {
            write_tx,
            pending,
            last_used,
            shutdown_tx,
        });
        *guard = Some(Arc::clone(&created));
        Ok(created)
    }

    async fn try_exchange_once(&self, request: &Message) -> UpstreamResult<Message> {
        let conn = self.get_or_connect().await?;
        let orig_id = request.metadata.id;

        // Allocate an unused local transaction ID to avoid collision across multiplexed queries.
        let (local_id, rx) = {
            let mut map = conn
                .pending
                .lock()
                .map_err(|_| UpstreamError::Io(std::io::Error::other("pending lock poisoned")))?;
            let mut candidate = self.next_id.fetch_add(1, Ordering::Relaxed);
            let mut attempts = 0usize;
            while map.contains_key(&candidate) && attempts < 65535 {
                candidate = self.next_id.fetch_add(1, Ordering::Relaxed);
                attempts += 1;
            }
            if map.contains_key(&candidate) {
                return Err(UpstreamError::Io(std::io::Error::other(
                    "tcp+pipeline transaction ID table exhausted",
                )));
            }
            let (tx, rx) = oneshot::channel();
            map.insert(candidate, tx);
            (candidate, rx)
        };

        // RAII guard ensures `local_id` is removed even if this Future is dropped/cancelled mid-await.
        let guard = PendingGuard::new(Arc::clone(&conn.pending), local_id);

        let mut remapped = request.clone();
        remapped.metadata.id = local_id;
        let wire = DnsPacket::from_message(remapped).to_bytes()?;

        if conn.write_tx.send(wire).await.is_err() {
            return Err(UpstreamError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "tcp+pipeline writer closed",
            )));
        }

        let resp_bytes = match tokio::time::timeout(self.endpoint.timeout, rx).await {
            Ok(Ok(Ok(bytes))) => {
                guard.disarm();
                bytes
            }
            Ok(Ok(Err(err))) => {
                guard.disarm();
                return Err(err);
            }
            Ok(Err(_)) => {
                guard.disarm();
                return Err(UpstreamError::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "tcp+pipeline connection closed before reply",
                )));
            }
            Err(_) => {
                // `guard` drop removes `local_id` from `conn.pending`.
                return Err(UpstreamError::Timeout(
                    self.endpoint.timeout.as_millis() as u64,
                ));
            }
        };

        let mut msg = DnsPacket::from_bytes(&resp_bytes)?.into_message();
        msg.metadata.id = orig_id;
        Ok(msg)
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|&v| v).await;
}

fn fail_all_pending(pending: &PendingMap, msg: &str) {
    if let Ok(mut map) = pending.lock() {
        for (_, tx) in map.drain() {
            let _ = tx.send(Err(UpstreamError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                msg.to_string(),
            ))));
        }
    }
}

#[async_trait]
impl UpstreamTransport for TcpPipelineTransport {
    fn id(&self) -> &str {
        &self.endpoint.id
    }

    fn protocol(&self) -> UpstreamProtocol {
        UpstreamProtocol::TcpPipeline
    }

    async fn exchange(&self, request: &Message) -> UpstreamResult<Message> {
        match self.try_exchange_once(request).await {
            Ok(msg) => Ok(msg),
            Err(UpstreamError::Io(_)) => {
                // Clear stale connection and retry once on a fresh TCP stream.
                *self.conn.lock().await = None;
                self.try_exchange_once(request).await
            }
            Err(other) => Err(other),
        }
    }
}

// ============================================================================
// DoT Transport (RFC 7858 via tokio-rustls)
// ============================================================================

struct DotTransport {
    endpoint: ParsedEndpoint,
    bootstrap: Arc<BootstrapResolver>,
    proxy: Option<ProxyConfig>,
    connector: TlsConnector,
}

#[async_trait]
impl UpstreamTransport for DotTransport {
    fn id(&self) -> &str {
        &self.endpoint.id
    }

    fn protocol(&self) -> UpstreamProtocol {
        UpstreamProtocol::Dot
    }

    async fn exchange(&self, request: &Message) -> UpstreamResult<Message> {
        let ips = resolve_for_stream(&self.bootstrap, &self.endpoint.host, &self.proxy).await?;
        let wire = DnsPacket::from_message(request.clone()).to_bytes()?;
        let tcp = connect_tcp_stream(
            &self.endpoint.host,
            self.endpoint.port,
            &ips,
            self.proxy.as_ref(),
            self.endpoint.timeout,
        )
        .await?;

        let server_name = parse_server_name(&self.endpoint.host)?;
        let mut tls_stream = tokio::time::timeout(
            self.endpoint.timeout,
            self.connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| UpstreamError::Timeout(self.endpoint.timeout.as_millis() as u64))?
        .map_err(|e| UpstreamError::Tls(format!("DoT handshake failed: {e}")))?;

        exchange_length_prefixed(&mut tls_stream, &wire, self.endpoint.timeout).await
    }
}

// ============================================================================
// DoH Transport (RFC 8484 POST via hyper pooled H2 / H1 fallback over tokio-rustls)
// ============================================================================

#[derive(Clone)]
struct PooledH2Client {
    generation: u64,
    sender: hyper::client::conn::http2::SendRequest<Full<Bytes>>,
}

enum DohAttempt {
    PooledH2(PooledH2Client),
    Http1(hyper::Response<hyper::body::Incoming>),
}

struct DohTransport {
    endpoint: ParsedEndpoint,
    bootstrap: Arc<BootstrapResolver>,
    proxy: Option<ProxyConfig>,
    connector: TlsConnector,
    h2_pool: Mutex<Option<PooledH2Client>>,
    next_generation: AtomicU64,
}

impl DohTransport {
    fn new(
        endpoint: ParsedEndpoint,
        bootstrap: Arc<BootstrapResolver>,
        proxy: Option<ProxyConfig>,
        connector: TlsConnector,
    ) -> Self {
        Self {
            endpoint,
            bootstrap,
            proxy,
            connector,
            h2_pool: Mutex::new(None),
            next_generation: AtomicU64::new(1),
        }
    }

    fn build_post_request(&self, wire: &[u8]) -> UpstreamResult<Request<Full<Bytes>>> {
        let uri = format!("https://{}{}", self.endpoint.authority(), self.endpoint.doh_path);
        Request::builder()
            .method(Method::POST)
            .uri(&uri)
            .header(http::header::HOST, self.endpoint.authority())
            .header(http::header::CONTENT_TYPE, "application/dns-message")
            .header(http::header::ACCEPT, "application/dns-message")
            .header(http::header::CONTENT_LENGTH, wire.len())
            .body(Full::new(Bytes::copy_from_slice(wire)))
            .map_err(|e| UpstreamError::Http(e.to_string()))
    }

    async fn remaining_timeout(&self, deadline: Instant) -> UpstreamResult<Duration> {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(UpstreamError::Timeout(
                self.endpoint.timeout.as_millis() as u64,
            ));
        }
        Ok(rem)
    }

    async fn read_http_response(
        resp: hyper::Response<hyper::body::Incoming>,
    ) -> UpstreamResult<Bytes> {
        let status = resp.status();
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| UpstreamError::Http(format!("read DoH body failed: {e}")))?
            .to_bytes();

        if status != StatusCode::OK {
            return Err(UpstreamError::Http(format!(
                "DoH server returned HTTP {status}"
            )));
        }
        Ok(body)
    }

    async fn open_tls_stream(
        &self,
        deadline: Instant,
    ) -> UpstreamResult<tokio_rustls::client::TlsStream<crate::proxy::BoxedStream>> {
        let ips = resolve_for_stream(&self.bootstrap, &self.endpoint.host, &self.proxy).await?;
        let rem = self.remaining_timeout(deadline).await?;
        let tcp = connect_tcp_stream(
            &self.endpoint.host,
            self.endpoint.port,
            &ips,
            self.proxy.as_ref(),
            rem,
        )
        .await?;

        let server_name = parse_server_name(&self.endpoint.host)?;
        let rem = self.remaining_timeout(deadline).await?;
        tokio::time::timeout(rem, self.connector.connect(server_name, tcp))
            .await
            .map_err(|_| UpstreamError::Timeout(self.endpoint.timeout.as_millis() as u64))?
            .map_err(|e| UpstreamError::Tls(format!("DoH TLS handshake failed: {e}")))
    }

    async fn acquire_connection(
        &self,
        deadline: Instant,
        wire: &[u8],
    ) -> UpstreamResult<(DohAttempt, bool)> {
        let rem = self.remaining_timeout(deadline).await?;
        let mut guard = tokio::time::timeout(rem, self.h2_pool.lock())
            .await
            .map_err(|_| UpstreamError::Timeout(self.endpoint.timeout.as_millis() as u64))?;

        if let Some(existing) = guard.as_ref() {
            if !existing.sender.is_closed() {
                return Ok((DohAttempt::PooledH2(existing.clone()), true));
            }
            *guard = None;
        }

        let tls_stream = self.open_tls_stream(deadline).await?;
        let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
        let io = TokioIo::new(tls_stream);

        if is_h2 {
            let rem = self.remaining_timeout(deadline).await?;
            let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
            builder
                .timer(TokioTimer::new())
                .keep_alive_interval(Some(DOH_H2_KEEP_ALIVE_INTERVAL))
                .keep_alive_timeout(DOH_H2_KEEP_ALIVE_TIMEOUT)
                .keep_alive_while_idle(true);

            let (sender, conn) = tokio::time::timeout(rem, builder.handshake(io))
                .await
                .map_err(|_| UpstreamError::Timeout(self.endpoint.timeout.as_millis() as u64))?
                .map_err(|e| UpstreamError::Http(format!("H2 handshake failed: {e}")))?;

            tokio::spawn(async move {
                if let Err(err) = conn.await {
                    tracing::debug!(error = %err, "DoH HTTP/2 connection closed");
                }
            });

            let client = PooledH2Client {
                generation: self.next_generation.fetch_add(1, Ordering::Relaxed),
                sender,
            };
            *guard = Some(client.clone());
            return Ok((DohAttempt::PooledH2(client), false));
        }

        // Release H2 pool lock before running one-shot HTTP/1.1 handshake + request.
        drop(guard);

        let rem = self.remaining_timeout(deadline).await?;
        let http_req = self.build_post_request(wire)?;
        let resp = tokio::time::timeout(rem, async {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|e| UpstreamError::Http(format!("H1 handshake failed: {e}")))?;
            tokio::spawn(async move {
                if let Err(err) = conn.await {
                    tracing::debug!(error = %err, "DoH HTTP/1.1 connection closed");
                }
            });
            sender
                .send_request(http_req)
                .await
                .map_err(|e| UpstreamError::Http(format!("H1 request failed: {e}")))
        })
        .await
        .map_err(|_| UpstreamError::Timeout(self.endpoint.timeout.as_millis() as u64))??;

        Ok((DohAttempt::Http1(resp), false))
    }

    async fn invalidate_h2_if_matches(&self, generation: u64) {
        let mut guard = self.h2_pool.lock().await;
        if guard.as_ref().is_some_and(|c| c.generation == generation) {
            *guard = None;
        }
    }

    async fn send_once(
        &self,
        deadline: Instant,
        wire: &[u8],
    ) -> Result<Bytes, (UpstreamError, Option<u64>)> {
        let (attempt, reused) = self
            .acquire_connection(deadline, wire)
            .await
            .map_err(|e| (e, None))?;

        match attempt {
            DohAttempt::PooledH2(mut client) => {
                let retry_gen = if reused { Some(client.generation) } else { None };
                let http_req = self.build_post_request(wire).map_err(|e| (e, None))?;
                let rem = self.remaining_timeout(deadline).await.map_err(|e| (e, None))?;

                let body = tokio::time::timeout(rem, async {
                    client
                        .sender
                        .ready()
                        .await
                        .map_err(|e| UpstreamError::Http(format!("H2 sender not ready: {e}")))?;
                    let resp = client
                        .sender
                        .send_request(http_req)
                        .await
                        .map_err(|e| UpstreamError::Http(format!("H2 request failed: {e}")))?;
                    Self::read_http_response(resp).await
                })
                .await
                .map_err(|_| {
                    (
                        UpstreamError::Timeout(self.endpoint.timeout.as_millis() as u64),
                        None,
                    )
                })?
                .map_err(|err| {
                    // Only transport/stream errors on a reused H2 connection qualify for retry,
                    // never non-200 HTTP status responses from an intact server.
                    let retryable = match &err {
                        UpstreamError::Http(msg) => !msg.starts_with("DoH server returned HTTP "),
                        _ => false,
                    };
                    (err, if retryable { retry_gen } else { None })
                })?;

                Ok(body)
            }
            DohAttempt::Http1(resp) => {
                let rem = self.remaining_timeout(deadline).await.map_err(|e| (e, None))?;
                let body = tokio::time::timeout(rem, Self::read_http_response(resp))
                    .await
                    .map_err(|_| {
                        (
                            UpstreamError::Timeout(self.endpoint.timeout.as_millis() as u64),
                            None,
                        )
                    })?
                    .map_err(|e| (e, None))?;
                Ok(body)
            }
        }
    }
}

#[async_trait]
impl UpstreamTransport for DohTransport {
    fn id(&self) -> &str {
        &self.endpoint.id
    }

    fn protocol(&self) -> UpstreamProtocol {
        UpstreamProtocol::Doh
    }

    async fn exchange(&self, request: &Message) -> UpstreamResult<Message> {
        let wire = DnsPacket::from_message(request.clone()).to_bytes()?;
        let deadline = Instant::now() + self.endpoint.timeout;

        let resp_bytes = match self.send_once(deadline, &wire).await {
            Ok(bytes) => bytes,
            Err((_err, Some(failed_gen))) if Instant::now() < deadline => {
                self.invalidate_h2_if_matches(failed_gen).await;
                self.send_once(deadline, &wire).await.map_err(|(e, _)| e)?
            }
            Err((err, _)) => return Err(err),
        };

        Ok(DnsPacket::from_bytes(&resp_bytes)?.into_message())
    }
}

// ============================================================================
// DoH3 Transport (HTTP/3 over QUIC via h3 + h3-quinn)
// ============================================================================

struct Doh3Transport {
    endpoint: ParsedEndpoint,
    bootstrap: Arc<BootstrapResolver>,
    tls_cfg: Arc<rustls::ClientConfig>,
}

#[async_trait]
impl UpstreamTransport for Doh3Transport {
    fn id(&self) -> &str {
        &self.endpoint.id
    }

    fn protocol(&self) -> UpstreamProtocol {
        UpstreamProtocol::Doh3
    }

    async fn exchange(&self, request: &Message) -> UpstreamResult<Message> {
        let ips = self.bootstrap.resolve(&self.endpoint.host).await?;
        let wire = DnsPacket::from_message(request.clone()).to_bytes()?;
        let uri = format!("https://{}{}", self.endpoint.authority(), self.endpoint.doh_path);

        let (endpoint, conn) = connect_quic_with_fallback(
            &ips,
            self.endpoint.port,
            &self.endpoint.host,
            &self.tls_cfg,
            self.endpoint.timeout,
        )
        .await?;

        let body_bytes = tokio::time::timeout(self.endpoint.timeout, async {
            let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(conn))
                .await
                .map_err(|e| UpstreamError::Http(format!("H3 handshake failed: {e}")))?;

            let driver_handle = tokio::spawn(async move {
                let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
            });

            let req = Request::builder()
                .method(Method::POST)
                .uri(&uri)
                .header(http::header::CONTENT_TYPE, "application/dns-message")
                .header(http::header::ACCEPT, "application/dns-message")
                .header(http::header::CONTENT_LENGTH, wire.len())
                .body(())
                .map_err(|e| UpstreamError::Http(e.to_string()))?;

            let mut stream = send_request
                .send_request(req)
                .await
                .map_err(|e| UpstreamError::Http(format!("H3 send_request failed: {e}")))?;
            stream
                .send_data(Bytes::from(wire))
                .await
                .map_err(|e| UpstreamError::Http(format!("H3 send_data failed: {e}")))?;
            stream
                .finish()
                .await
                .map_err(|e| UpstreamError::Http(format!("H3 finish failed: {e}")))?;

            let resp = stream
                .recv_response()
                .await
                .map_err(|e| UpstreamError::Http(format!("H3 recv_response failed: {e}")))?;
            if resp.status() != StatusCode::OK {
                return Err(UpstreamError::Http(format!(
                    "DoH3 server returned HTTP {}",
                    resp.status()
                )));
            }

            let mut out = Vec::new();
            while let Some(chunk) = stream
                .recv_data()
                .await
                .map_err(|e| UpstreamError::Http(format!("H3 recv_data failed: {e}")))?
            {
                out.extend_from_slice(chunk.chunk());
            }

            drop(send_request);
            driver_handle.abort();
            Ok::<Vec<u8>, UpstreamError>(out)
        })
        .await
        .map_err(|_| UpstreamError::Timeout(self.endpoint.timeout.as_millis() as u64))??;

        endpoint.close(0u32.into(), b"done");
        Ok(DnsPacket::from_bytes(&body_bytes)?.into_message())
    }
}

// ============================================================================
// DoQ Transport (RFC 9250 via quinn)
// ============================================================================

struct DoqTransport {
    endpoint: ParsedEndpoint,
    bootstrap: Arc<BootstrapResolver>,
    tls_cfg: Arc<rustls::ClientConfig>,
}

#[async_trait]
impl UpstreamTransport for DoqTransport {
    fn id(&self) -> &str {
        &self.endpoint.id
    }

    fn protocol(&self) -> UpstreamProtocol {
        UpstreamProtocol::Doq
    }

    async fn exchange(&self, request: &Message) -> UpstreamResult<Message> {
        let ips = self.bootstrap.resolve(&self.endpoint.host).await?;

        // RFC 9250 §4.2.1: client MUST set DNS message ID to 0 on DoQ queries and restore it locally.
        let orig_id = request.metadata.id;
        let mut doq_req = request.clone();
        doq_req.metadata.id = 0;
        let wire = DnsPacket::from_message(doq_req).to_bytes()?;

        let (endpoint, conn) = connect_quic_with_fallback(
            &ips,
            self.endpoint.port,
            &self.endpoint.host,
            &self.tls_cfg,
            self.endpoint.timeout,
        )
        .await?;

        let mut resp_msg = tokio::time::timeout(self.endpoint.timeout, async {
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| UpstreamError::Quic(format!("DoQ open_bi failed: {e}")))?;

            write_dns_frame(&mut send, &wire).await?;
            send.finish()
                .map_err(|e| UpstreamError::Quic(format!("DoQ finish stream failed: {e}")))?;

            let resp_bytes = read_dns_frame(&mut recv).await?;
            let msg = DnsPacket::from_bytes(&resp_bytes)?.into_message();
            conn.close(0u32.into(), b"done");
            Ok::<Message, UpstreamError>(msg)
        })
        .await
        .map_err(|_| UpstreamError::Timeout(self.endpoint.timeout.as_millis() as u64))??;

        endpoint.close(0u32.into(), b"done");
        resp_msg.metadata.id = orig_id;
        Ok(resp_msg)
    }
}

/// Connect a QUIC client connection across `ips` with Happy Eyeballs stagger (150ms)
/// so dual-stack hostnames (such as `localhost` -> `[::1, 127.0.0.1]`) connect without
/// waiting a full timeout on an unreachable IP family.
async fn connect_quic_with_fallback(
    ips: &[IpAddr],
    port: u16,
    server_name: &str,
    tls_cfg: &Arc<rustls::ClientConfig>,
    timeout: Duration,
) -> UpstreamResult<(quinn::Endpoint, quinn::Connection)> {
    use futures_util::stream::{FuturesUnordered, StreamExt};

    if ips.is_empty() {
        return Err(UpstreamError::Quic(
            "no resolved IP addresses for QUIC upstream".to_string(),
        ));
    }

    let quic_crypto = QuicClientConfig::try_from(Arc::clone(tls_cfg))
        .map_err(|e| UpstreamError::Quic(e.to_string()))?;
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

    let mut attempts = FuturesUnordered::new();
    for (idx, &ip) in ips.iter().enumerate() {
        let target = SocketAddr::new(ip, port);
        let bind_addr: SocketAddr = if target.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let cfg = client_cfg.clone();
        let sni = server_name.to_string();
        let delay = Duration::from_millis((idx as u64) * 150);

        attempts.push(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let mut ep =
                quinn::Endpoint::client(bind_addr).map_err(|e| UpstreamError::Quic(e.to_string()))?;
            ep.set_default_client_config(cfg);
            let conn = ep
                .connect(target, &sni)
                .map_err(|e| UpstreamError::Quic(e.to_string()))?
                .await
                .map_err(|e| UpstreamError::Quic(format!("QUIC connect to {target} failed: {e}")))?;
            Ok::<(quinn::Endpoint, quinn::Connection), UpstreamError>((ep, conn))
        });
    }

    tokio::time::timeout(timeout, async {
        let mut last_err = None;
        while let Some(res) = attempts.next().await {
            match res {
                Ok(pair) => return Ok(pair),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| UpstreamError::Quic("all QUIC addresses failed".into())))
    })
    .await
    .map_err(|_| UpstreamError::Timeout(timeout.as_millis() as u64))?
}

// ============================================================================
// Shared Stream & Frame Helpers
// ============================================================================

async fn resolve_for_stream(
    bootstrap: &BootstrapResolver,
    host: &str,
    proxy: &Option<ProxyConfig>,
) -> UpstreamResult<Vec<IpAddr>> {
    // When using a proxy, resolve via bootstrap if configured or IP literal; if hostname fails
    // bootstrap, allow SOCKS5/HTTP proxy to resolve the remote hostname directly.
    match bootstrap.resolve(host).await {
        Ok(ips) => Ok(ips),
        Err(err) => {
            if proxy.is_some() {
                Ok(Vec::new())
            } else {
                Err(err)
            }
        }
    }
}

async fn exchange_length_prefixed<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    wire: &[u8],
    timeout: Duration,
) -> UpstreamResult<Message> {
    let resp_bytes = tokio::time::timeout(timeout, async {
        write_dns_frame(stream, wire).await?;
        stream.flush().await?;
        read_dns_frame(stream).await
    })
    .await
    .map_err(|_| UpstreamError::Timeout(timeout.as_millis() as u64))??;

    Ok(DnsPacket::from_bytes(&resp_bytes)?.into_message())
}

pub async fn write_dns_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    wire: &[u8],
) -> UpstreamResult<()> {
    let len = u16::try_from(wire.len()).map_err(|_| {
        UpstreamError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "DNS TCP frame exceeds 65535 bytes",
        ))
    })?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(wire).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_dns_frame<R: AsyncRead + Unpin>(reader: &mut R) -> UpstreamResult<Vec<u8>> {
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).await?;
    let frame_len = u16::from_be_bytes(len_buf) as usize;
    if frame_len == 0 || frame_len > MAX_DNS_FRAME_SIZE {
        return Err(UpstreamError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid DNS frame length {frame_len}"),
        )));
    }
    let mut buf = vec![0u8; frame_len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_guard_removes_entry_on_drop_and_noop_when_disarmed() {
        let pending: PendingMap = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (tx1, _rx1) = oneshot::channel();
        let (tx2, _rx2) = oneshot::channel();
        {
            let mut map = pending.lock().unwrap();
            map.insert(10, tx1);
            map.insert(20, tx2);
        }

        // Dropped while armed -> entry 10 is removed.
        {
            let _g1 = PendingGuard::new(Arc::clone(&pending), 10);
        }
        assert!(!pending.lock().unwrap().contains_key(&10));
        assert!(pending.lock().unwrap().contains_key(&20));

        // Disarmed -> entry 20 stays untouched by guard drop.
        {
            let g2 = PendingGuard::new(Arc::clone(&pending), 20);
            g2.disarm();
        }
        assert!(pending.lock().unwrap().contains_key(&20));
    }
}
