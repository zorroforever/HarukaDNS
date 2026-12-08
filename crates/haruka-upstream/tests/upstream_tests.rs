use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use bytes::Bytes;
use haruka_pipeline::{
    ProxyConfig, ProxyKind, UpstreamEndpointConfig, UpstreamGroupConfig, UpstreamProvider,
    UpstreamStrategy,
};
use haruka_proto::{
    DnsPacket, InboundProtocol, QueryContext, build_ip_response, extract_response_ips,
};
use haruka_upstream::{
    BootstrapResolver, UpstreamError, UpstreamHealthStatus, UpstreamPoolManager, build_transport,
    build_transport_with_ca, connect_tcp_stream, install_crypto_provider, read_dns_frame,
    write_dns_frame,
};
use hickory_proto::rr::RecordType;
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::crypto::rustls::QuicServerConfig;
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio_rustls::TlsAcceptor;

fn make_query(id: u16, domain: &str) -> hickory_proto::op::Message {
    DnsPacket::new_query(id, domain, RecordType::A)
        .unwrap()
        .into_message()
}

/// Spawn a mock TCP DNS server answering each query with a deterministic IP based on qname hash or fixed IP.
async fn spawn_mock_tcp_dns(
    fixed_ip: Ipv4Addr,
    delay_ms: u64,
    fail_first_n: usize,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let hits = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                while let Ok(frame) = read_dns_frame(&mut stream).await {
                    let count = hits.fetch_add(1, Ordering::SeqCst);
                    if count < fail_first_n {
                        break; // simulate abrupt drop
                    }
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    let req = DnsPacket::from_bytes(&frame).unwrap().into_message();
                    let resp = build_ip_response(&req, &[IpAddr::V4(fixed_ip)], 120);
                    let wire = DnsPacket::from_message(resp).to_bytes().unwrap();
                    if write_dns_frame(&mut stream, &wire).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    (addr, hits)
}

#[tokio::test]
async fn udp_transport_falls_back_to_tcp_on_tc_bit() {
    // Bind BOTH UDP and TCP on the same 127.0.0.1:<port>, avoiding Windows Hyper-V excluded ephemeral ranges.
    let (tcp_listener, udp_sock, addr) = {
        let mut bound = None;
        for port in 31500..31700 {
            let candidate: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            if let Ok(udp) = UdpSocket::bind(candidate).await
                && let Ok(tcp) = TcpListener::bind(candidate).await
            {
                bound = Some((tcp, udp, candidate));
                break;
            }
        }
        bound.expect("failed to bind both UDP and TCP on same loopback port")
    };

    let udp_hits = Arc::new(AtomicUsize::new(0));
    let tcp_hits = Arc::new(AtomicUsize::new(0));
    let udp_hits_c = Arc::clone(&udp_hits);
    let tcp_hits_c = Arc::clone(&tcp_hits);

    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            udp_hits_c.fetch_add(1, Ordering::SeqCst);
            let req = DnsPacket::from_bytes(&buf[..n]).unwrap().into_message();
            let mut resp = build_ip_response(&req, &[], 60);
            resp.metadata.truncation = true;
            let wire = DnsPacket::from_message(resp).to_bytes().unwrap();
            let _ = udp_sock.send_to(&wire, peer).await;
        }
    });

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp_listener.accept().await {
            let tcp_hits = Arc::clone(&tcp_hits_c);
            tokio::spawn(async move {
                if let Ok(frame) = read_dns_frame(&mut stream).await {
                    tcp_hits.fetch_add(1, Ordering::SeqCst);
                    let req = DnsPacket::from_bytes(&frame).unwrap().into_message();
                    let resp = build_ip_response(
                        &req,
                        &[IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
                        300,
                    );
                    let wire = DnsPacket::from_message(resp).to_bytes().unwrap();
                    let _ = write_dns_frame(&mut stream, &wire).await;
                }
            });
        }
    });

    let cfg = UpstreamEndpointConfig {
        id: "udp1".into(),
        url: format!("udp://{addr}"),
        bootstrap: None,
        timeout_ms: Some(2000),
        insecure_skip_verify: false,
    };
    let transport = build_transport(&cfg, 2000, &[], None).unwrap();
    let resp = transport.exchange(&make_query(42, "tc.example.com")).await.unwrap();

    assert_eq!(udp_hits.load(Ordering::SeqCst), 1);
    assert_eq!(tcp_hits.load(Ordering::SeqCst), 1);
    assert_eq!(resp.metadata.id, 42);
    assert_eq!(
        extract_response_ips(&resp),
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
    );
}

#[tokio::test]
async fn tcp_pipeline_multiplexes_same_client_id_out_of_order_and_reconnects() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_count_c = Arc::clone(&conn_count);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let cidx = conn_count_c.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut rd, wr) = tokio::io::split(stream);
                let wr = Arc::new(tokio::sync::Mutex::new(wr));
                let mut req_idx = 0usize;
                while let Ok(frame) = read_dns_frame(&mut rd).await {
                    req_idx += 1;
                    // On connection 0, drop after 10 pipelined requests to test auto-reconnect on query 11.
                    if cidx == 0 && req_idx > 10 {
                        break;
                    }
                    let wr = Arc::clone(&wr);
                    tokio::spawn(async move {
                        let req = DnsPacket::from_bytes(&frame).unwrap().into_message();
                        let qname = haruka_proto::normalize_domain_name(req.queries[0].name());
                        // Delay even queries longer than odd queries to force out-of-order replies!
                        let last_octet: u8 = qname
                            .strip_prefix("q")
                            .and_then(|s| s.strip_suffix(".test"))
                            .and_then(|n| n.parse().ok())
                            .unwrap_or(1);
                        if last_octet.is_multiple_of(2) {
                            tokio::time::sleep(Duration::from_millis(35)).await;
                        } else {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        let resp = build_ip_response(
                            &req,
                            &[IpAddr::V4(Ipv4Addr::new(10, 0, 0, last_octet))],
                            60,
                        );
                        let wire = DnsPacket::from_message(resp).to_bytes().unwrap();
                        let mut guard = wr.lock().await;
                        let _ = write_dns_frame(&mut *guard, &wire).await;
                    });
                }
            });
        }
    });

    let cfg = UpstreamEndpointConfig {
        id: "pipe1".into(),
        url: format!("tcp+pipeline://{addr}"),
        bootstrap: None,
        timeout_ms: Some(3000),
        insecure_skip_verify: false,
    };
    let transport = build_transport(&cfg, 3000, &[], None).unwrap();

    // Fire 10 concurrent requests ALL using identical initial `id = 0x1234`.
    let mut futs = Vec::new();
    for i in 1..=10u8 {
        let t = Arc::clone(&transport);
        futs.push(tokio::spawn(async move {
            let req = make_query(0x1234, &format!("q{i}.test"));
            let resp = t.exchange(&req).await.unwrap();
            assert_eq!(resp.metadata.id, 0x1234);
            assert_eq!(
                extract_response_ips(&resp),
                vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, i))]
            );
        }));
    }
    for f in futs {
        f.await.unwrap();
    }

    // Only 1 TCP connection should have been opened for all 10 pipelined requests!
    assert_eq!(conn_count.load(Ordering::SeqCst), 1);

    // 11th request hits simulated EOF on conn 0 -> transport automatically reconnects and succeeds!
    let resp11 = transport.exchange(&make_query(0x1234, "q11.test")).await.unwrap();
    assert_eq!(
        extract_response_ips(&resp11),
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 11))]
    );
    assert_eq!(conn_count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn bootstrap_resolver_resolves_and_caches_with_ttl() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let boot_addr = udp.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = Arc::clone(&calls);

    tokio::spawn(async move {
        let mut buf = vec![0u8; 1024];
        while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
            calls_c.fetch_add(1, Ordering::SeqCst);
            let req = DnsPacket::from_bytes(&buf[..n]).unwrap().into_message();
            let resp = build_ip_response(&req, &[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 42))], 120);
            let wire = DnsPacket::from_message(resp).to_bytes().unwrap();
            let _ = udp.send_to(&wire, peer).await;
        }
    });

    let resolver = BootstrapResolver::new(&[boot_addr.to_string()]).unwrap();
    let ips1 = resolver.resolve("dns.internal.test").await.unwrap();
    let ips2 = resolver.resolve("dns.internal.test").await.unwrap();
    assert_eq!(ips1, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 42))]);
    assert_eq!(ips2, ips1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // IP literal never touches bootstrap DNS.
    let literal = resolver.resolve("1.1.1.1").await.unwrap();
    assert_eq!(literal, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn socks5_auth_and_http_connect_proxy_tunnels() {
    let (dns_addr, dns_hits) = spawn_mock_tcp_dns(Ipv4Addr::new(8, 8, 4, 4), 0, 0).await;

    // 1. Mock SOCKS5 server requiring user="haruka", pass="secret123"
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = socks_listener.accept().await {
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if client.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if !methods.contains(&0x02) {
                    let _ = client.write_all(&[0x05, 0xFF]).await;
                    return;
                }
                let _ = client.write_all(&[0x05, 0x02]).await;

                // RFC 1929 auth
                let mut ver_ulen = [0u8; 2];
                if client.read_exact(&mut ver_ulen).await.is_err() {
                    return;
                }
                let mut ubuf = vec![0u8; ver_ulen[1] as usize];
                let _ = client.read_exact(&mut ubuf).await;
                let mut plen = [0u8; 1];
                let _ = client.read_exact(&mut plen).await;
                let mut pbuf = vec![0u8; plen[0] as usize];
                let _ = client.read_exact(&mut pbuf).await;

                if ubuf != b"haruka" || pbuf != b"secret123" {
                    let _ = client.write_all(&[0x01, 0x01]).await;
                    return;
                }
                let _ = client.write_all(&[0x01, 0x00]).await;

                // CONNECT request
                let mut req_hdr = [0u8; 4];
                if client.read_exact(&mut req_hdr).await.is_err() {
                    return;
                }
                let target = match req_hdr[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        let mut port = [0u8; 2];
                        let _ = client.read_exact(&mut ip).await;
                        let _ = client.read_exact(&mut port).await;
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), u16::from_be_bytes(port))
                    }
                    _ => return,
                };

                let mut upstream = tokio::net::TcpStream::connect(target).await.unwrap();
                let _ = client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    // 2. Mock HTTP CONNECT proxy requiring Basic auth "admin:pw"
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let expected_auth = format!("Proxy-Authorization: Basic {}", BASE64_STD.encode("admin:pw"));
    tokio::spawn(async move {
        while let Ok((mut client, _)) = http_listener.accept().await {
            let expected_auth = expected_auth.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                loop {
                    let n = client.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&buf);
                if !text.contains(&expected_auth) {
                    let _ = client
                        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                        .await;
                    return;
                }
                let target_str = text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap();
                let mut upstream = tokio::net::TcpStream::connect(target_str).await.unwrap();
                let _ = client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    // Test SOCKS5 success
    let ep_cfg = UpstreamEndpointConfig {
        id: "tcp_proxied".into(),
        url: format!("tcp://{dns_addr}"),
        bootstrap: None,
        timeout_ms: Some(2000),
        insecure_skip_verify: false,
    };
    let socks_ok = build_transport(
        &ep_cfg,
        2000,
        &[],
        Some(ProxyConfig {
            kind: ProxyKind::Socks5,
            addr: socks_addr.to_string(),
            username: Some("haruka".into()),
            password: Some("secret123".into()),
        }),
    )
    .unwrap();
    let resp_socks = socks_ok.exchange(&make_query(1, "proxied.test")).await.unwrap();
    assert_eq!(
        extract_response_ips(&resp_socks),
        vec![IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4))]
    );

    // Test SOCKS5 wrong password fails
    let socks_bad = build_transport(
        &ep_cfg,
        2000,
        &[],
        Some(ProxyConfig {
            kind: ProxyKind::Socks5,
            addr: socks_addr.to_string(),
            username: Some("haruka".into()),
            password: Some("wrong".into()),
        }),
    )
    .unwrap();
    assert!(matches!(
        socks_bad.exchange(&make_query(2, "proxied.test")).await,
        Err(UpstreamError::Proxy(_))
    ));

    // Test HTTP CONNECT success
    let http_ok = build_transport(
        &ep_cfg,
        2000,
        &[],
        Some(ProxyConfig {
            kind: ProxyKind::Http,
            addr: http_addr.to_string(),
            username: Some("admin".into()),
            password: Some("pw".into()),
        }),
    )
    .unwrap();
    let resp_http = http_ok.exchange(&make_query(3, "proxied.test")).await.unwrap();
    assert_eq!(
        extract_response_ips(&resp_http),
        vec![IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4))]
    );
    assert_eq!(dns_hits.load(Ordering::SeqCst), 2);

    // Test HTTP proxy + DoQ fails cleanly with UnsupportedProxy
    let doq_cfg = UpstreamEndpointConfig {
        id: "bad_doq".into(),
        url: "doq://127.0.0.1:853".into(),
        bootstrap: None,
        timeout_ms: None,
        insecure_skip_verify: false,
    };
    let err = build_transport(
        &doq_cfg,
        2000,
        &[],
        Some(ProxyConfig {
            kind: ProxyKind::Http,
            addr: http_addr.to_string(),
            username: None,
            password: None,
        }),
    )
    .err()
    .expect("HTTP proxy + DoQ must fail");
    assert!(matches!(err, UpstreamError::UnsupportedProxy(_)));
}

#[tokio::test]
async fn pool_manager_strategies_health_and_probe() {
    let (slow_addr, slow_hits) = spawn_mock_tcp_dns(Ipv4Addr::new(1, 1, 1, 1), 180, 0).await;
    let (fast_addr, fast_hits) = spawn_mock_tcp_dns(Ipv4Addr::new(2, 2, 2, 2), 5, 0).await;

    let mut groups = BTreeMap::new();
    groups.insert(
        "conc".into(),
        UpstreamGroupConfig {
            upstreams: vec![
                UpstreamEndpointConfig {
                    id: "slow".into(),
                    url: format!("tcp://{slow_addr}"),
                    bootstrap: None,
                    timeout_ms: Some(1500),
                    insecure_skip_verify: false,
                },
                UpstreamEndpointConfig {
                    id: "fast".into(),
                    url: format!("tcp://{fast_addr}"),
                    bootstrap: None,
                    timeout_ms: Some(1500),
                    insecure_skip_verify: false,
                },
            ],
            strategy: UpstreamStrategy::Concurrent,
            ..UpstreamGroupConfig::default()
        },
    );
    groups.insert(
        "fastest_grp".into(),
        UpstreamGroupConfig {
            upstreams: vec![
                UpstreamEndpointConfig {
                    id: "slow_f".into(),
                    url: format!("tcp://{slow_addr}"),
                    bootstrap: None,
                    timeout_ms: Some(1500),
                    insecure_skip_verify: false,
                },
                UpstreamEndpointConfig {
                    id: "fast_f".into(),
                    url: format!("tcp://{fast_addr}"),
                    bootstrap: None,
                    timeout_ms: Some(1500),
                    insecure_skip_verify: false,
                },
            ],
            strategy: UpstreamStrategy::Fastest,
            ..UpstreamGroupConfig::default()
        },
    );
    groups.insert(
        "seq_grp".into(),
        UpstreamGroupConfig {
            upstreams: vec![
                UpstreamEndpointConfig {
                    id: "dead".into(),
                    url: "tcp://127.0.0.1:1".into(),
                    bootstrap: None,
                    timeout_ms: Some(300),
                    insecure_skip_verify: false,
                },
                UpstreamEndpointConfig {
                    id: "backup".into(),
                    url: format!("tcp://{fast_addr}"),
                    bootstrap: None,
                    timeout_ms: Some(1500),
                    insecure_skip_verify: false,
                },
            ],
            strategy: UpstreamStrategy::Sequential,
            ..UpstreamGroupConfig::default()
        },
    );

    let pool = UpstreamPoolManager::from_configs(&groups, &BTreeMap::new()).unwrap();
    let ctx = QueryContext::from_message(
        make_query(10, "pool.test"),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundProtocol::Udp,
    )
    .unwrap();

    // 1. Concurrent picks fast endpoint in <100ms
    let conc_resp = pool.query("conc", &make_query(10, "pool.test"), &ctx).await.unwrap();
    assert_eq!(conc_resp.upstream_id, "fast");
    assert_eq!(
        extract_response_ips(&conc_resp.message),
        vec![IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2))]
    );

    // 2. Probe both endpoints in `fastest_grp`, then `Fastest` chooses `fast_f` exclusively!
    let snap_slow = pool.probe_endpoint("fastest_grp", 0).await.unwrap();
    let snap_fast = pool.probe_endpoint("fastest_grp", 1).await.unwrap();
    assert_eq!(snap_slow.status, UpstreamHealthStatus::Healthy);
    assert_eq!(snap_fast.status, UpstreamHealthStatus::Healthy);
    assert!(snap_fast.ewma_rtt_ms.unwrap() < snap_slow.ewma_rtt_ms.unwrap());

    let slow_before = slow_hits.load(Ordering::SeqCst);
    let fast_before = fast_hits.load(Ordering::SeqCst);
    let fastest_resp = pool
        .query("fastest_grp", &make_query(11, "pool.test"), &ctx)
        .await
        .unwrap();
    assert_eq!(fastest_resp.upstream_id, "fast_f");
    assert_eq!(slow_hits.load(Ordering::SeqCst), slow_before);
    assert_eq!(fast_hits.load(Ordering::SeqCst), fast_before + 1);

    // 3. Sequential fails over from dead endpoint to backup and marks dead endpoint Degraded.
    let seq_resp = pool
        .query("seq_grp", &make_query(12, "pool.test"), &ctx)
        .await
        .unwrap();
    assert_eq!(seq_resp.upstream_id, "backup");

    let all_health = pool.health_snapshots().await;
    let dead_health = all_health.iter().find(|h| h.endpoint_id == "dead").unwrap();
    assert_eq!(dead_health.status, UpstreamHealthStatus::Degraded);
    assert!(dead_health.last_error.is_some());
}

#[tokio::test]
async fn doh3_transport_loopback_with_self_signed_ca() {
    install_crypto_provider();
    let dir = tempdir().unwrap();
    let cert = generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));

    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &cert_pem).unwrap();

    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];

    let quic_cfg = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(Arc::new(tls_cfg)).unwrap(),
    ));
    let endpoint = quinn::Endpoint::server(quic_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let h3_addr = endpoint.local_addr().unwrap();

    // Minimal H3 server responding with `192.0.2.33`
    tokio::spawn(async move {
        if let Some(connecting) = endpoint.accept().await
            && let Ok(conn) = connecting.await
            && let Ok(mut h3_conn) =
                h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
            && let Ok(Some(resolver)) = h3_conn.accept().await
            && let Ok((_req, mut stream)) = resolver.resolve_request().await
        {
            use bytes::Buf;
            let mut body = Vec::new();
            while let Ok(Some(chunk)) = stream.recv_data().await {
                body.extend_from_slice(chunk.chunk());
            }
            let dns_req = DnsPacket::from_bytes(&body).unwrap().into_message();
            let dns_resp =
                build_ip_response(&dns_req, &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 33))], 90);
            let wire = DnsPacket::from_message(dns_resp).to_bytes().unwrap();

            let resp = Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/dns-message")
                .body(())
                .unwrap();
            let _ = stream.send_response(resp).await;
            let _ = stream.send_data(Bytes::from(wire)).await;
            let _ = stream.finish().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    let ep_cfg = UpstreamEndpointConfig {
        id: "h3_local".into(),
        url: format!("h3://localhost:{}/dns-query", h3_addr.port()),
        bootstrap: None,
        timeout_ms: Some(3000),
        insecure_skip_verify: false,
    };
    let transport = build_transport_with_ca(&ep_cfg, 3000, &[], None, Some(ca_path)).unwrap();
    let resp = transport.exchange(&make_query(77, "h3.example.com")).await.unwrap();
    assert_eq!(
        extract_response_ips(&resp),
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 33))]
    );
}

#[tokio::test]
async fn tcp_pipeline_cancellation_cleans_pending_and_reuses_connection() {
    // Mock TCP server delaying 100ms per sequential frame so concurrent callers are parked on rx.await when aborted,
    // while draining 8 queued frames in ~800ms (well within the 3000ms exchange timeout).
    let (addr, hits) = spawn_mock_tcp_dns(Ipv4Addr::new(10, 88, 88, 88), 100, 0).await;

    let cfg = UpstreamEndpointConfig {
        id: "pipe_cancel".into(),
        url: format!("tcp+pipeline://{addr}"),
        bootstrap: None,
        timeout_ms: Some(3000),
        insecure_skip_verify: false,
    };
    let transport = build_transport(&cfg, 3000, &[], None).unwrap();

    // Warm up connection once.
    let warm = transport.exchange(&make_query(1, "warm.test")).await.unwrap();
    assert_eq!(warm.metadata.id, 1);

    // Launch 8 concurrent queries and abort/cancel them after 25ms (simulating Concurrent race drop).
    let mut tasks = Vec::new();
    for i in 10..18u16 {
        let t = Arc::clone(&transport);
        tasks.push(tokio::spawn(async move {
            let _ = t.exchange(&make_query(i, &format!("drop{i}.test"))).await;
        }));
    }
    tokio::time::sleep(Duration::from_millis(25)).await;
    for t in tasks {
        t.abort();
    }

    // Subsequent request on the same transport succeeds cleanly without leaked/colliding pending IDs.
    let after = transport
        .exchange(&make_query(99, "after-cancel.test"))
        .await
        .unwrap();
    assert_eq!(after.metadata.id, 99);
    assert_eq!(
        extract_response_ips(&after),
        vec![IpAddr::V4(Ipv4Addr::new(10, 88, 88, 88))]
    );
    assert!(hits.load(Ordering::SeqCst) >= 2);
}

#[tokio::test]
async fn http_connect_rejects_crlf_and_whitespace_header_injection() {
    let proxy = ProxyConfig {
        kind: ProxyKind::Http,
        addr: "127.0.0.1:8080".to_string(),
        username: None,
        password: None,
    };

    for bad_host in [
        "evil.test\r\nX-Injected: 1",
        "evil.test\nHost: attacker",
        "bad host.test",
        "null\0host.test",
        "",
    ] {
        let res = connect_tcp_stream(bad_host, 443, &[], Some(&proxy), Duration::from_secs(1)).await;
        assert!(
            matches!(res, Err(UpstreamError::Proxy(_))),
            "expected Proxy error for host {bad_host:?}"
        );
    }
}

async fn spawn_mock_doh_server(
    alpn: Vec<Vec<u8>>,
    fixed_ip: Ipv4Addr,
    drop_first_conn_on_req_n: Option<usize>,
) -> (SocketAddr, PathBuf, Arc<AtomicUsize>, Arc<AtomicUsize>, tempfile::TempDir) {
    install_crypto_provider();
    let dir = tempdir().unwrap();
    let cert = generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let cert_pem = cert.cert.pem();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));

    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &cert_pem).unwrap();

    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    tls_cfg.alpn_protocols = alpn.clone();

    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handshakes = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let handshakes_c = Arc::clone(&handshakes);
    let requests_c = Arc::clone(&requests);
    let use_h2 = alpn.iter().any(|p| p == b"h2");

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let handshakes_inner = Arc::clone(&handshakes_c);
            let requests_inner = Arc::clone(&requests_c);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let conn_idx = handshakes_inner.fetch_add(1, Ordering::SeqCst) + 1;
                let conn_reqs = Arc::new(AtomicUsize::new(0));
                let (drop_tx, drop_rx) = tokio::sync::oneshot::channel::<()>();
                let drop_tx = Arc::new(std::sync::Mutex::new(Some(drop_tx)));

                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let requests_inner = Arc::clone(&requests_inner);
                    let conn_reqs = Arc::clone(&conn_reqs);
                    let drop_tx = Arc::clone(&drop_tx);
                    async move {
                        let req_in_conn = conn_reqs.fetch_add(1, Ordering::SeqCst) + 1;
                        let drop_sender = if conn_idx == 1
                            && drop_first_conn_on_req_n == Some(req_in_conn)
                        {
                            drop_tx.lock().unwrap().take()
                        } else {
                            None
                        };
                        if let Some(tx) = drop_sender {
                            let _ = tx.send(());
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                        requests_inner.fetch_add(1, Ordering::SeqCst);
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let dns_req = DnsPacket::from_bytes(&body).unwrap().into_message();
                        let dns_resp =
                            build_ip_response(&dns_req, &[IpAddr::V4(fixed_ip)], 120);
                        let wire = DnsPacket::from_message(dns_resp).to_bytes().unwrap();
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/dns-message")
                                .body(Full::new(Bytes::from(wire)))
                                .unwrap(),
                        )
                    }
                });

                let io = TokioIo::new(tls);
                if use_h2 {
                    let conn_fut = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, svc);
                    tokio::select! {
                        _ = conn_fut => {}
                        _ = drop_rx => {}
                    }
                } else {
                    let conn_fut = hyper::server::conn::http1::Builder::new().serve_connection(io, svc);
                    tokio::select! {
                        _ = conn_fut => {}
                        _ = drop_rx => {}
                    }
                }
            });
        }
    });

    (addr, ca_path, handshakes, requests, dir)
}

#[tokio::test]
async fn doh_h2_reuses_single_connection_across_sequential_and_concurrent_queries() {
    let (addr, ca_path, handshakes, requests, _dir) =
        spawn_mock_doh_server(vec![b"h2".to_vec()], Ipv4Addr::new(192, 0, 2, 88), None).await;

    let ep_cfg = UpstreamEndpointConfig {
        id: "doh_h2_pool".into(),
        url: format!("https://localhost:{}/dns-query", addr.port()),
        bootstrap: None,
        timeout_ms: Some(3000),
        insecure_skip_verify: false,
    };
    let transport = build_transport_with_ca(&ep_cfg, 3000, &[], None, Some(ca_path)).unwrap();

    // 5 sequential queries reuse the exact same TLS + HTTP/2 connection.
    for id in 1..=5u16 {
        let resp = transport
            .exchange(&make_query(id, &format!("seq-{id}.example.com")))
            .await
            .unwrap();
        assert_eq!(resp.metadata.id, id);
        assert_eq!(
            extract_response_ips(&resp),
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 88))]
        );
    }

    // 8 concurrent multiplexed queries also share that single HTTP/2 connection.
    let mut handles = Vec::new();
    for id in 100..108u16 {
        let t = Arc::clone(&transport);
        handles.push(tokio::spawn(async move {
            let resp = t
                .exchange(&make_query(id, &format!("mux-{id}.example.com")))
                .await
                .unwrap();
            assert_eq!(resp.metadata.id, id);
            assert_eq!(
                extract_response_ips(&resp),
                vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 88))]
            );
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    assert_eq!(handshakes.load(Ordering::SeqCst), 1);
    assert_eq!(requests.load(Ordering::SeqCst), 13);
}

#[tokio::test]
async fn doh_h2_transparently_recovers_after_server_closes_connection() {
    // Connection #1 serves req 1 cleanly, then forcibly drops on req 2 without replying.
    // DohTransport must invalidate the stale H2 sender, reconnect once, and succeed transparently.
    let (addr, ca_path, handshakes, requests, _dir) =
        spawn_mock_doh_server(vec![b"h2".to_vec()], Ipv4Addr::new(198, 51, 100, 44), Some(2)).await;

    let ep_cfg = UpstreamEndpointConfig {
        id: "doh_h2_reconnect".into(),
        url: format!("https://localhost:{}/dns-query", addr.port()),
        bootstrap: None,
        timeout_ms: Some(3000),
        insecure_skip_verify: false,
    };
    let transport = build_transport_with_ca(&ep_cfg, 3000, &[], None, Some(ca_path)).unwrap();

    // Query #1 warms connection #1.
    let r1 = transport.exchange(&make_query(1, "first.example.com")).await.unwrap();
    assert_eq!(r1.metadata.id, 1);
    assert_eq!(handshakes.load(Ordering::SeqCst), 1);

    // Query #2 triggers server-side drop on connection #1, retries transparently on connection #2.
    let r2 = transport.exchange(&make_query(2, "second.example.com")).await.unwrap();
    assert_eq!(r2.metadata.id, 2);
    assert_eq!(
        extract_response_ips(&r2),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44))]
    );
    assert_eq!(handshakes.load(Ordering::SeqCst), 2);

    // Query #3 reuses the newly recovered connection #2 without a 3rd handshake.
    let r3 = transport.exchange(&make_query(3, "third.example.com")).await.unwrap();
    assert_eq!(r3.metadata.id, 3);
    assert_eq!(handshakes.load(Ordering::SeqCst), 2);
    assert_eq!(requests.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn doh_http1_fallback_works_when_alpn_negotiates_http1() {
    let (addr, ca_path, handshakes, requests, _dir) =
        spawn_mock_doh_server(vec![b"http/1.1".to_vec()], Ipv4Addr::new(203, 0, 113, 19), None)
            .await;

    let ep_cfg = UpstreamEndpointConfig {
        id: "doh_h1_fallback".into(),
        url: format!("https://localhost:{}/dns-query", addr.port()),
        bootstrap: None,
        timeout_ms: Some(3000),
        insecure_skip_verify: false,
    };
    let transport = build_transport_with_ca(&ep_cfg, 3000, &[], None, Some(ca_path)).unwrap();

    for id in 1..=2u16 {
        let resp = transport
            .exchange(&make_query(id, &format!("h1-{id}.example.com")))
            .await
            .unwrap();
        assert_eq!(resp.metadata.id, id);
        assert_eq!(
            extract_response_ips(&resp),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 19))]
        );
    }

    assert_eq!(handshakes.load(Ordering::SeqCst), 2);
    assert_eq!(requests.load(Ordering::SeqCst), 2);
}
