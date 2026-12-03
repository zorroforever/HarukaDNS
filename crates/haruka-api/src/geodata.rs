use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dashmap::DashMap;
use haruka_rules::RuleRegistry;
use http_body_util::BodyExt;
use hyper::Request;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::auth::now_unix_ms;
use crate::error::{ApiError, ApiResult};
use crate::observer::{GeoDataTaskView, MetricsObserver};

static TASK_SEQ: AtomicU64 = AtomicU64::new(1);
static TMP_BIN_SEQ: AtomicU64 = AtomicU64::new(1);
const MAX_REDIRECTS: usize = 5;
const MAX_DOWNLOAD_BYTES: usize = 128 * 1024 * 1024;

/// Resolve `relative_or_name` inside `data_dir`, strictly forbidding traversal outside `data_dir`.
pub fn resolve_within_data_dir(data_dir: &Path, raw_path: &str) -> ApiResult<PathBuf> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(ApiError::BadRequest("file path cannot be empty".to_string()));
    }

    let req_path = Path::new(trimmed);
    let rel_path = if req_path.is_absolute() {
        // Only permit absolute paths that explicitly lie inside `data_dir` or canonicalized `data_dir`.
        let canon_base = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
        if let Ok(rel) = req_path.strip_prefix(data_dir) {
            rel
        } else if let Ok(rel) = req_path.strip_prefix(&canon_base) {
            rel
        } else {
            return Err(ApiError::BadRequest(
                "absolute paths outside data_dir are forbidden".to_string(),
            ));
        }
    } else {
        req_path
    };

    let mut normalized = PathBuf::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => normalized.push(seg),
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err(ApiError::BadRequest(
                        "path traversal outside data_dir is forbidden".to_string(),
                    ));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(ApiError::BadRequest("invalid path component".to_string()));
            }
        }
    }

    if normalized.as_os_str().is_empty() {
        return Err(ApiError::BadRequest("invalid empty target path".to_string()));
    }
    Ok(data_dir.join(normalized))
}

/// Apply optional `github_proxy` prefix safely, then validate `http`/`https` + SSRF rules.
pub fn prepare_geodata_url(raw_url: &str, github_proxy: Option<&str>) -> ApiResult<Url> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|e| ApiError::BadRequest(format!("invalid download URL: {e}")))?;

    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ApiError::BadRequest(format!(
            "unsupported URL scheme '{}' (only http/https allowed)",
            parsed.scheme()
        )));
    }
    validate_url_static(&parsed)?;

    let effective = if let Some(proxy) = github_proxy.map(str::trim).filter(|s| !s.is_empty()) {
        let mut p = Url::parse(proxy)
            .map_err(|e| ApiError::BadRequest(format!("invalid github_proxy URL: {e}")))?;
        if !matches!(p.scheme(), "http" | "https") {
            return Err(ApiError::BadRequest(
                "github_proxy must use http or https".to_string(),
            ));
        }
        validate_url_static(&p)?;
        if parsed
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case("github.com") || h.eq_ignore_ascii_case("raw.githubusercontent.com"))
        {
            let base_str = p.as_str().trim_end_matches('/');
            let combined = format!("{base_str}/{}", parsed.as_str());
            p = Url::parse(&combined)
                .map_err(|e| ApiError::BadRequest(format!("invalid proxied URL: {e}")))?;
            validate_url_static(&p)?;
            p
        } else {
            parsed
        }
    } else {
        parsed
    };

    Ok(effective)
}

fn validate_url_static(url: &Url) -> ApiResult<()> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(ApiError::BadRequest(format!(
            "unsupported URL scheme '{}'",
            url.scheme()
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ApiError::BadRequest(
            "URL userinfo credentials are not permitted".to_string(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| ApiError::BadRequest("URL missing host".to_string()))?;

    let host_lower = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
    {
        return Err(ApiError::BadRequest(format!(
            "SSRF blocked: private/local hostname '{host}' is forbidden"
        )));
    }

    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>()
        && !is_public_ip(ip)
    {
        return Err(ApiError::BadRequest(format!(
            "SSRF blocked: non-public IP '{ip}' is forbidden"
        )));
    }
    Ok(())
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
            let is_bench = octets[0] == 198 && (octets[1] & 0b1111_1110) == 18;
            let is_test_net = (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113);
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !is_cgnat
                && !is_bench
                && !is_test_net
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_ula
                && !is_link_local
        }
    }
}

/// Manages async GeoData download tasks with SSRF defense, SHA-256 verification, and WS progress.
pub struct GeoDataManager {
    data_dir: PathBuf,
    tasks: Arc<DashMap<String, GeoDataTaskView>>,
    observer: Arc<MetricsObserver>,
}

impl GeoDataManager {
    pub fn new(data_dir: PathBuf, observer: Arc<MetricsObserver>) -> Self {
        Self {
            data_dir,
            tasks: Arc::new(DashMap::new()),
            observer,
        }
    }

    pub fn get_task(&self, id: &str) -> Option<GeoDataTaskView> {
        self.tasks.get(id).map(|e| e.value().clone())
    }

    /// Validate parameters synchronously, register a pending task, and spawn the async download.
    pub fn start_update(
        &self,
        raw_url: String,
        target_rel_path: String,
        expected_sha256: Option<String>,
        github_proxy: Option<String>,
        rule_registry: Arc<RuleRegistry>,
    ) -> ApiResult<GeoDataTaskView> {
        let effective_url = prepare_geodata_url(&raw_url, github_proxy.as_deref())?;
        let target_full_path = resolve_within_data_dir(&self.data_dir, &target_rel_path)?;

        let normalized_sha = expected_sha256
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        if let Some(ref hex_sha) = normalized_sha
            && (hex_sha.len() != 64 || !hex_sha.chars().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(ApiError::BadRequest(
                "sha256 must be a 64-character hex digest".to_string(),
            ));
        }

        let task_id = format!(
            "geo_{:x}_{}",
            now_unix_ms(),
            TASK_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let initial = GeoDataTaskView {
            task_id: task_id.clone(),
            status: "pending".to_string(),
            url: effective_url.to_string(),
            target_path: target_rel_path,
            downloaded_bytes: 0,
            total_bytes: None,
            sha256: normalized_sha.clone(),
            error: None,
            started_at_unix_ms: now_unix_ms(),
            finished_at_unix_ms: None,
        };
        self.tasks.insert(task_id.clone(), initial.clone());
        self.observer.emit_task_progress(initial.clone());

        let tasks = Arc::clone(&self.tasks);
        let observer = Arc::clone(&self.observer);
        let task_id_bg = task_id.clone();
        tokio::spawn(async move {
            let mut running = initial.clone();
            running.status = "running".to_string();
            tasks.insert(task_id_bg.clone(), running.clone());
            observer.emit_task_progress(running);

            let res = download_and_install(
                effective_url,
                &target_full_path,
                normalized_sha.as_deref(),
                &task_id_bg,
                &tasks,
                &observer,
            )
            .await;

            match res {
                Ok(digest) => {
                    let _ = rule_registry.reload().await;
                    if let Some(mut entry) = tasks.get_mut(&task_id_bg) {
                        entry.status = "completed".to_string();
                        entry.sha256 = Some(digest);
                        entry.finished_at_unix_ms = Some(now_unix_ms());
                        observer.emit_task_progress(entry.clone());
                    }
                }
                Err(err) => {
                    if let Some(mut entry) = tasks.get_mut(&task_id_bg) {
                        entry.status = "failed".to_string();
                        entry.error = Some(err.to_string());
                        entry.finished_at_unix_ms = Some(now_unix_ms());
                        observer.emit_task_progress(entry.clone());
                    }
                }
            }
        });

        Ok(self.get_task(&task_id).expect("task inserted"))
    }
}

async fn resolve_public_addr(url: &Url) -> ApiResult<SocketAddr> {
    validate_url_static(url)?;
    let host = url
        .host_str()
        .ok_or_else(|| ApiError::BadRequest("URL missing host".to_string()))?
        .trim_matches(['[', ']']);
    let port = url
        .port_or_known_default()
        .ok_or_else(|| ApiError::BadRequest("URL missing port".to_string()))?;

    let addrs = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| ApiError::BadGateway(format!("DNS lookup timed out for {host}")))?
    .map_err(|e| ApiError::BadGateway(format!("DNS lookup failed for {host}: {e}")))?;

    let mut chosen = None;
    for addr in addrs {
        if !is_public_ip(addr.ip()) {
            return Err(ApiError::BadRequest(format!(
                "SSRF blocked: resolved IP '{}' for '{host}' is non-public",
                addr.ip()
            )));
        }
        if chosen.is_none() {
            chosen = Some(addr);
        }
    }

    chosen.ok_or_else(|| ApiError::BadGateway(format!("no addresses resolved for {host}")))
}

async fn download_and_install(
    mut current_url: Url,
    target_path: &Path,
    expected_sha256: Option<&str>,
    task_id: &str,
    tasks: &DashMap<String, GeoDataTaskView>,
    observer: &MetricsObserver,
) -> ApiResult<String> {
    haruka_upstream::install_crypto_provider();
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = Arc::new(
        ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );
    let connector = TlsConnector::from(tls_cfg);

    for _ in 0..=MAX_REDIRECTS {
        let peer_addr = resolve_public_addr(&current_url).await?;
        let host = current_url
            .host_str()
            .ok_or_else(|| ApiError::BadRequest("missing host".to_string()))?
            .to_string();
        let port = current_url.port_or_known_default().unwrap_or(443);

        let tcp = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(peer_addr))
            .await
            .map_err(|_| ApiError::BadGateway(format!("connect timeout to {peer_addr}")))?
            .map_err(|e| ApiError::BadGateway(format!("connect failed to {peer_addr}: {e}")))?;

        let path_and_query = match current_url.query() {
            Some(q) => format!("{}?{q}", current_url.path()),
            None => current_url.path().to_string(),
        };
        let host_header = if (current_url.scheme() == "https" && port == 443)
            || (current_url.scheme() == "http" && port == 80)
        {
            host.clone()
        } else {
            format!("{host}:{port}")
        };

        let mut resp = if current_url.scheme() == "https" {
            let sni = ServerName::try_from(host.clone())
                .map_err(|e| ApiError::BadRequest(format!("invalid TLS SNI '{host}': {e}")))?;
            let tls_stream = tokio::time::timeout(
                Duration::from_secs(15),
                connector.connect(sni, tcp),
            )
            .await
            .map_err(|_| ApiError::BadGateway("TLS handshake timed out".to_string()))?
            .map_err(|e| ApiError::BadGateway(format!("TLS handshake failed: {e}")))?;
            send_http1(TokioIo::new(tls_stream), &host_header, &path_and_query).await?
        } else {
            send_http1(TokioIo::new(tcp), &host_header, &path_and_query).await?
        };

        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| ApiError::BadGateway("redirect missing Location header".to_string()))?;
            let next_url = current_url
                .join(loc)
                .map_err(|e| ApiError::BadGateway(format!("invalid redirect URL: {e}")))?;
            validate_url_static(&next_url)?;
            current_url = next_url;
            continue;
        }

        if !resp.status().is_success() {
            return Err(ApiError::BadGateway(format!(
                "upstream returned HTTP {}",
                resp.status()
            )));
        }

        let total_bytes = resp
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());

        if let Some(mut entry) = tasks.get_mut(task_id) {
            entry.total_bytes = total_bytes;
            observer.emit_task_progress(entry.clone());
        }

        let mut downloaded = Vec::new();
        let mut hasher = Sha256::new();
        let mut last_emit_bytes = 0u64;

        while let Some(frame_res) = resp.body_mut().frame().await {
            let frame = frame_res
                .map_err(|e| ApiError::BadGateway(format!("response stream error: {e}")))?;
            if let Ok(chunk) = frame.into_data() {
                if downloaded.len() + chunk.len() > MAX_DOWNLOAD_BYTES {
                    return Err(ApiError::BadGateway(
                        "geodata download exceeded 128 MiB limit".to_string(),
                    ));
                }
                hasher.update(&chunk);
                downloaded.extend_from_slice(&chunk);

                let dl_len = downloaded.len() as u64;
                if dl_len.saturating_sub(last_emit_bytes) >= 256 * 1024 {
                    last_emit_bytes = dl_len;
                    if let Some(mut entry) = tasks.get_mut(task_id) {
                        entry.downloaded_bytes = dl_len;
                        observer.emit_task_progress(entry.clone());
                    }
                }
            }
        }

        let digest = hex::encode(hasher.finalize());
        if let Some(mut entry) = tasks.get_mut(task_id) {
            entry.downloaded_bytes = downloaded.len() as u64;
            observer.emit_task_progress(entry.clone());
        }

        if let Some(expected) = expected_sha256
            && digest != expected
        {
            return Err(ApiError::BadGateway(format!(
                "SHA-256 mismatch: expected {expected}, got {digest}"
            )));
        }

        let target = target_path.to_path_buf();
        tokio::task::spawn_blocking(move || write_bytes_atomic(&target, &downloaded))
            .await
            .map_err(|e| ApiError::Internal(format!("write task join error: {e}")))??;

        return Ok(digest);
    }

    Err(ApiError::BadGateway("too many HTTP redirects".to_string()))
}

async fn send_http1<IO>(
    io: IO,
    host_header: &str,
    path_and_query: &str,
) -> ApiResult<hyper::Response<hyper::body::Incoming>>
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| ApiError::BadGateway(format!("HTTP handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(http::Method::GET)
        .uri(path_and_query)
        .header(http::header::HOST, host_header)
        .header(http::header::USER_AGENT, "HarukaDNS/0.1")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .map_err(|e| ApiError::Internal(format!("failed to build HTTP request: {e}")))?;

    tokio::time::timeout(Duration::from_secs(20), sender.send_request(req))
        .await
        .map_err(|_| ApiError::BadGateway("HTTP response headers timed out".to_string()))?
        .map_err(|e| ApiError::BadGateway(format!("HTTP request failed: {e}")))
}

fn write_bytes_atomic(path: &Path, data: &[u8]) -> ApiResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            ApiError::Internal(format!("failed to create {}: {e}", parent.display()))
        })?;
    }

    let seq = TMP_BIN_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("geodata.dat");
    let tmp = path.with_file_name(format!(".{fname}.tmp.{pid}.{seq}"));

    {
        let mut file = std::fs::File::create(&tmp).map_err(|e| {
            ApiError::Internal(format!("failed to create {}: {e}", tmp.display()))
        })?;
        file.write_all(data)
            .and_then(|_| file.sync_all())
            .map_err(|e| ApiError::Internal(format!("failed writing {}: {e}", tmp.display())))?;
    }

    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        ApiError::Internal(format!("failed renaming to {}: {e}", path.display()))
    })?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_and_path_traversal_guards_block_unsafe_targets() {
        assert!(prepare_geodata_url("file:///etc/passwd", None).is_err());
        assert!(prepare_geodata_url("http://127.0.0.1/geoip.dat", None).is_err());
        assert!(prepare_geodata_url("http://10.0.0.5/geosite.dat", None).is_err());
        assert!(prepare_geodata_url("http://169.254.169.254/latest/meta-data", None).is_err());
        assert!(prepare_geodata_url("https://localhost/geosite.dat", None).is_err());
        assert!(prepare_geodata_url("https://[::1]/geosite.dat", None).is_err());

        let proxied = prepare_geodata_url(
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
            Some("https://mirror.ghproxy.example/"),
        )
        .unwrap();
        assert!(proxied.as_str().starts_with("https://mirror.ghproxy.example/https://github.com/"));

        let base = Path::new("/tmp/haruka-data");
        assert!(resolve_within_data_dir(base, "../etc/passwd").is_err());
        assert!(resolve_within_data_dir(base, "/etc/passwd").is_err());
        assert!(resolve_within_data_dir(base, "/tmp/haruka-data/rules/../../etc/passwd").is_err());
        assert_eq!(
            resolve_within_data_dir(base, "rules/../geosite.dat").unwrap(),
            base.join("geosite.dat")
        );

        let abs_base = std::env::temp_dir().join("haruka-data-abs-test");
        let abs_traversal = abs_base
            .join("rules")
            .join("..")
            .join("..")
            .join("etc")
            .join("passwd");
        assert!(resolve_within_data_dir(&abs_base, abs_traversal.to_str().unwrap()).is_err());
        let abs_valid = abs_base.join("rules").join("..").join("geosite.dat");
        assert_eq!(
            resolve_within_data_dir(&abs_base, abs_valid.to_str().unwrap()).unwrap(),
            abs_base.join("geosite.dat")
        );
    }
}
