use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::{Duration, Instant};

use haruka_proto::{DnsPacket, extract_response_ips, min_ttl};
use hickory_proto::rr::RecordType;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::RwLock;

use crate::error::{UpstreamError, UpstreamResult};

const DEFAULT_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(3);
const MIN_BOOTSTRAP_TTL_SECS: u64 = 30;
const MAX_BOOTSTRAP_TTL_SECS: u64 = 3600;

#[derive(Debug, Clone)]
struct CachedBootstrap {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

/// Resolves upstream domain names using configured Bootstrap DNS servers (IP:port)
/// with TTL caching, avoiding circular dependency on the system DNS resolver.
pub struct BootstrapResolver {
    servers: Vec<SocketAddr>,
    cache: RwLock<HashMap<String, CachedBootstrap>>,
    timeout: Duration,
}

impl BootstrapResolver {
    pub fn new(raw_servers: &[String]) -> UpstreamResult<Self> {
        let mut servers = Vec::with_capacity(raw_servers.len());
        for raw in raw_servers {
            servers.push(parse_bootstrap_addr(raw)?);
        }
        Ok(Self {
            servers,
            cache: RwLock::new(HashMap::new()),
            timeout: DEFAULT_BOOTSTRAP_TIMEOUT,
        })
    }

    /// Resolve `host` to one or more `IpAddr`s.
    /// IP literals return immediately; hostnames query Bootstrap DNS servers (or OS lookup
    /// only when no bootstrap servers were configured).
    pub async fn resolve(&self, host: &str) -> UpstreamResult<Vec<IpAddr>> {
        let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
        if let Ok(ip) = IpAddr::from_str(trimmed) {
            return Ok(vec![ip]);
        }

        let key = trimmed.to_ascii_lowercase();
        {
            let guard = self.cache.read().await;
            if let Some(entry) = guard.get(&key)
                && Instant::now() < entry.expires_at
            {
                return Ok(entry.ips.clone());
            }
        }

        if self.servers.is_empty() {
            // No bootstrap configured: fallback to OS resolver.
            let addrs: Vec<IpAddr> = tokio::time::timeout(
                self.timeout,
                tokio::net::lookup_host((trimmed, 0u16)),
            )
            .await
            .map_err(|_| UpstreamError::Bootstrap {
                host: trimmed.to_string(),
                reason: "system resolver timed out".to_string(),
            })?
            .map_err(|e| UpstreamError::Bootstrap {
                host: trimmed.to_string(),
                reason: e.to_string(),
            })?
            .map(|sa| sa.ip())
            .collect();

            if addrs.is_empty() {
                return Err(UpstreamError::Bootstrap {
                    host: trimmed.to_string(),
                    reason: "system resolver returned no addresses".to_string(),
                });
            }
            self.store_cache(&key, addrs.clone(), 60).await;
            return Ok(addrs);
        }

        let mut last_err = String::new();
        for &server in &self.servers {
            match self.query_bootstrap_server(server, trimmed).await {
                Ok((ips, ttl_secs)) if !ips.is_empty() => {
                    self.store_cache(&key, ips.clone(), ttl_secs).await;
                    return Ok(ips);
                }
                Ok(_) => {
                    last_err = format!("bootstrap {server} returned empty A/AAAA");
                }
                Err(err) => {
                    last_err = format!("bootstrap {server}: {err}");
                }
            }
        }

        Err(UpstreamError::Bootstrap {
            host: trimmed.to_string(),
            reason: last_err,
        })
    }

    async fn store_cache(&self, key: &str, ips: Vec<IpAddr>, ttl_secs: u64) {
        let clamped = ttl_secs.clamp(MIN_BOOTSTRAP_TTL_SECS, MAX_BOOTSTRAP_TTL_SECS);
        self.cache.write().await.insert(
            key.to_string(),
            CachedBootstrap {
                ips,
                expires_at: Instant::now() + Duration::from_secs(clamped),
            },
        );
    }

    async fn query_bootstrap_server(
        &self,
        server: SocketAddr,
        host: &str,
    ) -> UpstreamResult<(Vec<IpAddr>, u64)> {
        let pkt_a = DnsPacket::new_query(rand_tx_id(), host, RecordType::A)?;
        let resp_a = exchange_udp_with_tcp_fallback(server, &pkt_a.to_bytes()?, self.timeout).await;

        let mut ips = Vec::new();
        let mut min_ttl_val: Option<u32> = None;

        if let Ok(msg) = resp_a {
            let msg_ips = extract_response_ips(&msg);
            if !msg_ips.is_empty() {
                min_ttl_val = min_ttl(&msg);
                ips.extend(msg_ips);
            }
        }

        // If A yielded nothing, try AAAA too.
        if ips.is_empty() {
            let pkt_aaaa = DnsPacket::new_query(rand_tx_id(), host, RecordType::AAAA)?;
            if let Ok(msg) =
                exchange_udp_with_tcp_fallback(server, &pkt_aaaa.to_bytes()?, self.timeout).await
            {
                let msg_ips = extract_response_ips(&msg);
                if !msg_ips.is_empty() {
                    min_ttl_val = min_ttl(&msg);
                    ips.extend(msg_ips);
                }
            }
        }

        Ok((ips, u64::from(min_ttl_val.unwrap_or(60))))
    }
}

async fn exchange_udp_with_tcp_fallback(
    server: SocketAddr,
    wire: &[u8],
    timeout: Duration,
) -> UpstreamResult<hickory_proto::op::Message> {
    let bind_addr: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(server).await?;
    sock.send(wire).await?;

    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| UpstreamError::Timeout(timeout.as_millis() as u64))??;

    let msg = DnsPacket::from_bytes(&buf[..n])?.into_message();
    if msg.metadata.truncation {
        return exchange_tcp_once(server, wire, timeout).await;
    }
    Ok(msg)
}

async fn exchange_tcp_once(
    server: SocketAddr,
    wire: &[u8],
    timeout: Duration,
) -> UpstreamResult<hickory_proto::op::Message> {
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(server).await?;
        let len = u16::try_from(wire.len())
            .map_err(|_| UpstreamError::Bootstrap {
                host: server.to_string(),
                reason: "query exceeds 65535 bytes".to_string(),
            })?;
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(wire).await?;
        stream.flush().await?;

        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        let mut resp_buf = vec![0u8; resp_len];
        stream.read_exact(&mut resp_buf).await?;
        Ok(DnsPacket::from_bytes(&resp_buf)?.into_message())
    })
    .await
    .map_err(|_| UpstreamError::Timeout(timeout.as_millis() as u64))?
}

fn parse_bootstrap_addr(raw: &str) -> UpstreamResult<SocketAddr> {
    let trimmed = raw.trim();
    let without_scheme = trimmed
        .strip_prefix("udp://")
        .or_else(|| trimmed.strip_prefix("tcp://"))
        .unwrap_or(trimmed);

    if let Ok(sa) = SocketAddr::from_str(without_scheme) {
        return Ok(sa);
    }
    if let Ok(ip) = IpAddr::from_str(without_scheme.trim_matches(|c| c == '[' || c == ']')) {
        return Ok(SocketAddr::new(ip, 53));
    }
    Err(UpstreamError::InvalidUrl {
        url: raw.to_string(),
        reason: "bootstrap server must be an IP or IP:port".to_string(),
    })
}

fn rand_tx_id() -> u16 {
    static SEQ: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(1);
    SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}
