use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use haruka_pipeline::{ProxyConfig, ProxyKind};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use crate::error::{UpstreamError, UpstreamResult};

/// Unified async stream trait implemented by direct TCP, SOCKS5 tunnels, and HTTP CONNECT tunnels.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub type BoxedStream = Box<dyn AsyncStream>;

/// Connect a TCP stream to `(target_host, target_port)` directly or via `SOCKS5` / `HTTP CONNECT`.
pub async fn connect_tcp_stream(
    target_host: &str,
    target_port: u16,
    resolved_ips: &[IpAddr],
    proxy: Option<&ProxyConfig>,
    timeout: Duration,
) -> UpstreamResult<BoxedStream> {
    match proxy {
        None => connect_direct(resolved_ips, target_port, timeout).await,
        Some(cfg) => match cfg.kind {
            ProxyKind::Socks5 => {
                connect_socks5(cfg, target_host, target_port, resolved_ips, timeout).await
            }
            ProxyKind::Http => {
                connect_http_tunnel(cfg, target_host, target_port, resolved_ips, timeout).await
            }
        },
    }
}

async fn connect_direct(
    resolved_ips: &[IpAddr],
    port: u16,
    timeout: Duration,
) -> UpstreamResult<BoxedStream> {
    if resolved_ips.is_empty() {
        return Err(UpstreamError::Io(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "no resolved IP addresses for upstream",
        )));
    }

    let mut last_err = None;
    for &ip in resolved_ips {
        let addr = SocketAddr::new(ip, port);
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(Box::new(stream));
            }
            Ok(Err(err)) => last_err = Some(err),
            Err(_) => {
                last_err = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("TCP connect to {addr} timed out"),
                ))
            }
        }
    }

    Err(UpstreamError::Io(last_err.unwrap_or_else(|| {
        std::io::Error::other("TCP connect failed")
    })))
}

/// Pure-async RFC 1928 SOCKS5 + RFC 1929 Username/Password authentication client.
async fn connect_socks5(
    proxy: &ProxyConfig,
    target_host: &str,
    target_port: u16,
    resolved_ips: &[IpAddr],
    timeout: Duration,
) -> UpstreamResult<BoxedStream> {
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(&proxy.addr)
            .await
            .map_err(|e| UpstreamError::Proxy(format!("connect SOCKS5 {}: {e}", proxy.addr)))?;
        let _ = stream.set_nodelay(true);

        let has_auth = proxy.username.is_some() || proxy.password.is_some();
        if has_auth {
            // Offer NO AUTH (0x00) and USERNAME/PASSWORD (0x02).
            stream
                .write_all(&[0x05, 0x02, 0x00, 0x02])
                .await
                .map_err(|e| UpstreamError::Proxy(e.to_string()))?;
        } else {
            stream
                .write_all(&[0x05, 0x01, 0x00])
                .await
                .map_err(|e| UpstreamError::Proxy(e.to_string()))?;
        }

        let mut method_rep = [0u8; 2];
        stream
            .read_exact(&mut method_rep)
            .await
            .map_err(|e| UpstreamError::Proxy(e.to_string()))?;
        if method_rep[0] != 0x05 {
            return Err(UpstreamError::Proxy(format!(
                "invalid SOCKS5 version {}",
                method_rep[0]
            )));
        }

        match method_rep[1] {
            0x00 => {}
            0x02 => {
                let user = proxy.username.as_deref().unwrap_or("");
                let pass = proxy.password.as_deref().unwrap_or("");
                if user.len() > 255 || pass.len() > 255 {
                    return Err(UpstreamError::Proxy(
                        "SOCKS5 username/password exceeds 255 bytes".to_string(),
                    ));
                }
                let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
                auth_req.push(0x01); // RFC 1929 subnegotiation v1
                auth_req.push(user.len() as u8);
                auth_req.extend_from_slice(user.as_bytes());
                auth_req.push(pass.len() as u8);
                auth_req.extend_from_slice(pass.as_bytes());
                stream
                    .write_all(&auth_req)
                    .await
                    .map_err(|e| UpstreamError::Proxy(e.to_string()))?;

                let mut auth_rep = [0u8; 2];
                stream
                    .read_exact(&mut auth_rep)
                    .await
                    .map_err(|e| UpstreamError::Proxy(e.to_string()))?;
                if auth_rep[1] != 0x00 {
                    return Err(UpstreamError::Proxy(format!(
                        "SOCKS5 authentication failed (status={})",
                        auth_rep[1]
                    )));
                }
            }
            0xFF => {
                return Err(UpstreamError::Proxy(
                    "SOCKS5 server rejected all offered authentication methods".to_string(),
                ));
            }
            other => {
                return Err(UpstreamError::Proxy(format!(
                    "unsupported SOCKS5 authentication method 0x{other:02x}"
                )));
            }
        }

        // Send CONNECT request. Prefer resolved IP if available, else ATYP=0x03 domain name.
        let mut req = Vec::with_capacity(64);
        req.extend_from_slice(&[0x05, 0x01, 0x00]);
        let target_ip = resolved_ips
            .first()
            .copied()
            .or_else(|| IpAddr::from_str(target_host).ok());

        match target_ip {
            Some(IpAddr::V4(v4)) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            Some(IpAddr::V6(v6)) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
            None => {
                let host_bytes = target_host.as_bytes();
                if host_bytes.len() > 255 {
                    return Err(UpstreamError::Proxy(
                        "SOCKS5 target domain exceeds 255 bytes".to_string(),
                    ));
                }
                req.push(0x03);
                req.push(host_bytes.len() as u8);
                req.extend_from_slice(host_bytes);
            }
        }
        req.extend_from_slice(&target_port.to_be_bytes());
        stream
            .write_all(&req)
            .await
            .map_err(|e| UpstreamError::Proxy(e.to_string()))?;

        // Read SOCKS5 reply header: VER, REP, RSV, ATYP.
        let mut rep_hdr = [0u8; 4];
        stream
            .read_exact(&mut rep_hdr)
            .await
            .map_err(|e| UpstreamError::Proxy(e.to_string()))?;
        if rep_hdr[0] != 0x05 || rep_hdr[1] != 0x00 {
            return Err(UpstreamError::Proxy(format!(
                "SOCKS5 CONNECT failed (ver={}, rep=0x{:02x})",
                rep_hdr[0], rep_hdr[1]
            )));
        }

        // Consume BND.ADDR + BND.PORT
        match rep_hdr[3] {
            0x01 => {
                let mut skip = [0u8; 4 + 2];
                stream
                    .read_exact(&mut skip)
                    .await
                    .map_err(|e| UpstreamError::Proxy(e.to_string()))?;
            }
            0x04 => {
                let mut skip = [0u8; 16 + 2];
                stream
                    .read_exact(&mut skip)
                    .await
                    .map_err(|e| UpstreamError::Proxy(e.to_string()))?;
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream
                    .read_exact(&mut len)
                    .await
                    .map_err(|e| UpstreamError::Proxy(e.to_string()))?;
                let mut skip = vec![0u8; len[0] as usize + 2];
                stream
                    .read_exact(&mut skip)
                    .await
                    .map_err(|e| UpstreamError::Proxy(e.to_string()))?;
            }
            atyp => {
                return Err(UpstreamError::Proxy(format!(
                    "SOCKS5 invalid reply ATYP 0x{atyp:02x}"
                )));
            }
        }

        Ok(Box::new(stream) as BoxedStream)
    })
    .await
    .map_err(|_| UpstreamError::Timeout(timeout.as_millis() as u64))?
}

/// Pure-async HTTP CONNECT proxy client with optional Basic Authentication.
async fn connect_http_tunnel(
    proxy: &ProxyConfig,
    target_host: &str,
    target_port: u16,
    resolved_ips: &[IpAddr],
    timeout: Duration,
) -> UpstreamResult<BoxedStream> {
    validate_connect_target_host(target_host)?;

    let authority = if let Some(ip) = resolved_ips.first() {
        match ip {
            IpAddr::V4(v4) => format!("{v4}:{target_port}"),
            IpAddr::V6(v6) => format!("[{v6}]:{target_port}"),
        }
    } else if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    validate_connect_target_host(&authority)?;

    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(&proxy.addr)
            .await
            .map_err(|e| UpstreamError::Proxy(format!("connect HTTP proxy {}: {e}", proxy.addr)))?;
        let _ = stream.set_nodelay(true);

        let mut req = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
        );
        if proxy.username.is_some() || proxy.password.is_some() {
            let user = proxy.username.as_deref().unwrap_or("");
            let pass = proxy.password.as_deref().unwrap_or("");
            let encoded = BASE64_STD.encode(format!("{user}:{pass}"));
            req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
        }
        req.push_str("\r\n");

        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| UpstreamError::Proxy(e.to_string()))?;
        stream
            .flush()
            .await
            .map_err(|e| UpstreamError::Proxy(e.to_string()))?;

        // Read response headers until `\r\n\r\n` (cap 16 KiB).
        let mut buf = Vec::with_capacity(512);
        let mut temp = [0u8; 1024];
        let header_end;
        loop {
            let n = stream
                .read(&mut temp)
                .await
                .map_err(|e| UpstreamError::Proxy(e.to_string()))?;
            if n == 0 {
                return Err(UpstreamError::Proxy(
                    "HTTP proxy closed connection during CONNECT".to_string(),
                ));
            }
            buf.extend_from_slice(&temp[..n]);
            if let Some(pos) = find_header_end(&buf) {
                header_end = pos;
                break;
            }
            if buf.len() > 16 * 1024 {
                return Err(UpstreamError::Proxy(
                    "HTTP CONNECT response header too large".to_string(),
                ));
            }
        }

        let header_text = String::from_utf8_lossy(&buf[..header_end]);
        let status_line = header_text.lines().next().unwrap_or("");
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status_code) {
            return Err(UpstreamError::Proxy(format!(
                "HTTP CONNECT rejected: '{status_line}'"
            )));
        }

        let leftover = buf[header_end + 4..].to_vec();
        if leftover.is_empty() {
            Ok(Box::new(stream) as BoxedStream)
        } else {
            Ok(Box::new(PrefixedStream {
                prefix: leftover,
                offset: 0,
                inner: stream,
            }) as BoxedStream)
        }
    })
    .await
    .map_err(|_| UpstreamError::Timeout(timeout.as_millis() as u64))?
}

fn validate_connect_target_host(input: &str) -> UpstreamResult<()> {
    if input.is_empty()
        || input
            .chars()
            .any(|c| c == '\r' || c == '\n' || c == '\0' || c.is_whitespace() || c.is_control())
    {
        return Err(UpstreamError::Proxy(
            "HTTP CONNECT target contains forbidden control or whitespace characters".to_string(),
        ));
    }
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

struct PrefixedStream {
    prefix: Vec<u8>,
    offset: usize,
    inner: TcpStream,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.offset += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
