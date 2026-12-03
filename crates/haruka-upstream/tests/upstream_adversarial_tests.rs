use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use haruka_pipeline::{
    ProxyConfig, ProxyKind, UpstreamEndpointConfig, UpstreamGroupConfig, UpstreamProvider,
    UpstreamStrategy,
};
use haruka_proto::{
    DnsPacket, InboundProtocol, QueryContext, build_ip_response, extract_response_ips,
};
use haruka_upstream::{
    UpstreamError, UpstreamHealthStatus, UpstreamPoolManager, build_transport_with_ca,
    install_crypto_provider, read_dns_frame, write_dns_frame,
};
use hickory_proto::rr::RecordType;
use quinn::crypto::rustls::QuicServerConfig;
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn make_query(id: u16, domain: &str) -> hickory_proto::op::Message {
    DnsPacket::new_query(id, domain, RecordType::A)
        .unwrap()
        .into_message()
}

#[tokio::test]
async fn proxy_tunnels_drive_dot_with_auth_and_reject_bad_credentials() {
    install_crypto_provider();
    let dir = tempdir().unwrap();
    let cert = generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let cert_path = dir.path().join("dot_ca.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();

    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    // Local DoT server on 127.0.0.1:0
    let dot_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dot_addr = dot_listener.local_addr().unwrap();
    let dot_hits = Arc::new(AtomicUsize::new(0));
    let dot_hits_c = Arc::clone(&dot_hits);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = dot_listener.accept().await {
            let acceptor = acceptor.clone();
            let hits = Arc::clone(&dot_hits_c);
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    while let Ok(frame) = read_dns_frame(&mut tls).await {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let req = DnsPacket::from_bytes(&frame).unwrap().into_message();
                        let resp =
                            build_ip_response(&req, &[IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))], 120);
                        let wire = DnsPacket::from_message(resp).to_bytes().unwrap();
                        if write_dns_frame(&mut tls, &wire).await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });

    // Local SOCKS5 proxy requiring user="u1", pass="p1"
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
                let _ = client.write_all(&[0x05, 0x02]).await;

                let mut ver_ulen = [0u8; 2];
                if client.read_exact(&mut ver_ulen).await.is_err() {
                    return;
                }
                let mut u = vec![0u8; ver_ulen[1] as usize];
                let _ = client.read_exact(&mut u).await;
                let mut plen = [0u8; 1];
                let _ = client.read_exact(&mut plen).await;
                let mut p = vec![0u8; plen[0] as usize];
                let _ = client.read_exact(&mut p).await;
                if u != b"u1" || p != b"p1" {
                    let _ = client.write_all(&[0x01, 0x01]).await;
                    return;
                }
                let _ = client.write_all(&[0x01, 0x00]).await;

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
                    0x03 => {
                        let mut len = [0u8; 1];
                        let _ = client.read_exact(&mut len).await;
                        let mut host = vec![0u8; len[0] as usize];
                        let _ = client.read_exact(&mut host).await;
                        let mut port = [0u8; 2];
                        let _ = client.read_exact(&mut port).await;
                        let host_str = String::from_utf8_lossy(&host);
                        let resolved: SocketAddr = format!("{host_str}:{}", u16::from_be_bytes(port))
                            .parse()
                            .unwrap_or(dot_addr);
                        resolved
                    }
                    0x04 => {
                        let mut ip = [0u8; 16];
                        let mut port = [0u8; 2];
                        let _ = client.read_exact(&mut ip).await;
                        let _ = client.read_exact(&mut port).await;
                        let _ = (ip, port);
                        dot_addr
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

    // Local HTTP CONNECT proxy requiring Basic Auth "alice:wonder"
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let expected_auth = format!(
        "Proxy-Authorization: Basic {}",
        BASE64_STD.encode("alice:wonder")
    );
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
                let target_port = text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|hp| hp.rsplit(':').next())
                    .and_then(|p| p.parse::<u16>().ok())
                    .unwrap();
                let mut upstream = tokio::net::TcpStream::connect(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    target_port,
                ))
                .await
                .unwrap();
                let _ = client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    let dot_ep = UpstreamEndpointConfig {
        id: "dot_proxied".into(),
        url: format!("tls://localhost:{}", dot_addr.port()),
        bootstrap: Some(vec![]),
        timeout_ms: Some(3000),
        insecure_skip_verify: false,
    };

    // 1. SOCKS5 + DoT success
    let socks_dot = build_transport_with_ca(
        &dot_ep,
        3000,
        &[],
        Some(ProxyConfig {
            kind: ProxyKind::Socks5,
            addr: socks_addr.to_string(),
            username: Some("u1".into()),
            password: Some("p1".into()),
        }),
        Some(cert_path.clone()),
    )
    .unwrap();
    let r1 = socks_dot.exchange(&make_query(11, "socks-dot.test")).await.unwrap();
    assert_eq!(extract_response_ips(&r1), vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]);

    // 2. SOCKS5 + DoT wrong password rejected
    let socks_dot_bad = build_transport_with_ca(
        &dot_ep,
        3000,
        &[],
        Some(ProxyConfig {
            kind: ProxyKind::Socks5,
            addr: socks_addr.to_string(),
            username: Some("u1".into()),
            password: Some("wrong".into()),
        }),
        Some(cert_path.clone()),
    )
    .unwrap();
    assert!(matches!(
        socks_dot_bad.exchange(&make_query(12, "socks-dot.test")).await,
        Err(UpstreamError::Proxy(_))
    ));

    // 3. HTTP CONNECT + DoT success
    let http_dot = build_transport_with_ca(
        &dot_ep,
        3000,
        &[],
        Some(ProxyConfig {
            kind: ProxyKind::Http,
            addr: http_addr.to_string(),
            username: Some("alice".into()),
            password: Some("wonder".into()),
        }),
        Some(cert_path.clone()),
    )
    .unwrap();
    let r2 = http_dot.exchange(&make_query(13, "http-dot.test")).await.unwrap();
    assert_eq!(extract_response_ips(&r2), vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]);

    // 4. HTTP CONNECT + DoT bad credentials -> 407 Proxy error
    let http_dot_bad = build_transport_with_ca(
        &dot_ep,
        3000,
        &[],
        Some(ProxyConfig {
            kind: ProxyKind::Http,
            addr: http_addr.to_string(),
            username: Some("alice".into()),
            password: Some("badpw".into()),
        }),
        Some(cert_path),
    )
    .unwrap();
    let err_407 = http_dot_bad
        .exchange(&make_query(14, "http-dot.test"))
        .await
        .unwrap_err();
    assert!(
        matches!(err_407, UpstreamError::Proxy(ref msg) if msg.contains("407")),
        "expected HTTP 407 Proxy error, got {err_407:?}"
    );
    assert_eq!(dot_hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn doq_outbound_zeroes_wire_id_per_rfc9250_and_restores_client_id() {
    install_crypto_provider();
    let dir = tempdir().unwrap();
    let cert = generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let cert_path = dir.path().join("doq_ca.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();

    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    tls_cfg.alpn_protocols = vec![b"doq".to_vec()];

    let quic_cfg = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(Arc::new(tls_cfg)).unwrap(),
    ));
    let endpoint = quinn::Endpoint::server(quic_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let doq_addr = endpoint.local_addr().unwrap();

    let observed_wire_id = Arc::new(AtomicUsize::new(9999));
    let observed_wire_id_c = Arc::clone(&observed_wire_id);

    tokio::spawn(async move {
        if let Some(connecting) = endpoint.accept().await
            && let Ok(conn) = connecting.await
            && let Ok((mut send, mut recv)) = conn.accept_bi().await
        {
            let frame = read_dns_frame(&mut recv).await.unwrap();
            let dns_req = DnsPacket::from_bytes(&frame).unwrap().into_message();
            observed_wire_id_c.store(dns_req.metadata.id as usize, Ordering::SeqCst);

            let dns_resp =
                build_ip_response(&dns_req, &[IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))], 60);
            let wire = DnsPacket::from_message(dns_resp).to_bytes().unwrap();
            let _ = write_dns_frame(&mut send, &wire).await;
            let _ = send.finish();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    let ep_cfg = UpstreamEndpointConfig {
        id: "doq_rfc9250".into(),
        url: format!("doq://localhost:{}", doq_addr.port()),
        bootstrap: None,
        timeout_ms: Some(3000),
        insecure_skip_verify: false,
    };
    let transport = build_transport_with_ca(&ep_cfg, 3000, &[], None, Some(cert_path)).unwrap();
    let resp = transport.exchange(&make_query(0xCAFE, "rfc9250.test")).await.unwrap();

    assert_eq!(
        observed_wire_id.load(Ordering::SeqCst),
        0,
        "RFC 9250 requires DoQ wire query ID to be 0"
    );
    assert_eq!(resp.metadata.id, 0xCAFE);
    assert_eq!(
        extract_response_ips(&resp),
        vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]
    );
}

#[tokio::test]
async fn fastest_strategy_dynamically_switches_when_rtt_flips_and_health_tracks_accurately() {
    // Endpoint A starts fast (5ms) then flips to slow (220ms); Endpoint B stays steady at 20ms.
    let a_delay = Arc::new(AtomicU64::new(5));
    let a_fail = Arc::new(AtomicBool::new(false));
    let a_hits = Arc::new(AtomicUsize::new(0));
    let b_hits = Arc::new(AtomicUsize::new(0));

    let spawn_dynamic_tcp = |ip: Ipv4Addr, delay: Arc<AtomicU64>, fail: Arc<AtomicBool>, hits: Arc<AtomicUsize>| async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let delay = Arc::clone(&delay);
                let fail = Arc::clone(&fail);
                let hits = Arc::clone(&hits);
                tokio::spawn(async move {
                    while let Ok(frame) = read_dns_frame(&mut stream).await {
                        hits.fetch_add(1, Ordering::SeqCst);
                        if fail.load(Ordering::SeqCst) {
                            break;
                        }
                        let d = delay.load(Ordering::SeqCst);
                        if d > 0 {
                            tokio::time::sleep(Duration::from_millis(d)).await;
                        }
                        let req = DnsPacket::from_bytes(&frame).unwrap().into_message();
                        let resp = build_ip_response(&req, &[IpAddr::V4(ip)], 60);
                        let wire = DnsPacket::from_message(resp).to_bytes().unwrap();
                        if write_dns_frame(&mut stream, &wire).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    };

    let addr_a = spawn_dynamic_tcp(
        Ipv4Addr::new(10, 1, 1, 1),
        Arc::clone(&a_delay),
        Arc::clone(&a_fail),
        Arc::clone(&a_hits),
    )
    .await;
    let addr_b = spawn_dynamic_tcp(
        Ipv4Addr::new(10, 2, 2, 2),
        Arc::new(AtomicU64::new(20)),
        Arc::new(AtomicBool::new(false)),
        Arc::clone(&b_hits),
    )
    .await;

    let mut groups = BTreeMap::new();
    groups.insert(
        "dyn".into(),
        UpstreamGroupConfig {
            upstreams: vec![
                UpstreamEndpointConfig {
                    id: "ep_a".into(),
                    url: format!("tcp://{addr_a}"),
                    bootstrap: None,
                    timeout_ms: Some(1500),
                    insecure_skip_verify: false,
                },
                UpstreamEndpointConfig {
                    id: "ep_b".into(),
                    url: format!("tcp://{addr_b}"),
                    bootstrap: None,
                    timeout_ms: Some(1500),
                    insecure_skip_verify: false,
                },
            ],
            strategy: UpstreamStrategy::Fastest,
            ..UpstreamGroupConfig::default()
        },
    );

    let pool = UpstreamPoolManager::from_configs(&groups, &BTreeMap::new()).unwrap();
    let ctx = QueryContext::from_message(
        make_query(1, "dyn.test"),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundProtocol::Udp,
    )
    .unwrap();

    // Probe both: A (~5ms) < B (~20ms) -> Fastest selects A.
    let s_a1 = pool.probe_endpoint("dyn", 0).await.unwrap();
    let s_b1 = pool.probe_endpoint("dyn", 1).await.unwrap();
    assert_eq!(s_a1.status, UpstreamHealthStatus::Healthy);
    assert_eq!(s_b1.status, UpstreamHealthStatus::Healthy);

    let r1 = pool.query("dyn", &make_query(2, "dyn.test"), &ctx).await.unwrap();
    assert_eq!(r1.upstream_id, "ep_a");

    // Flip A's RTT to 220ms and probe A several times so EWMA crosses B's ~20ms.
    a_delay.store(220, Ordering::SeqCst);
    for _ in 0..4 {
        let _ = pool.probe_endpoint("dyn", 0).await.unwrap();
    }

    let r2 = pool.query("dyn", &make_query(3, "dyn.test"), &ctx).await.unwrap();
    assert_eq!(r2.upstream_id, "ep_b");

    // Verify health snapshot counters.
    let snaps = pool.health_snapshots().await;
    let snap_a = snaps.iter().find(|s| s.endpoint_id == "ep_a").unwrap();
    let snap_b = snaps.iter().find(|s| s.endpoint_id == "ep_b").unwrap();
    assert_eq!(snap_a.total_requests, 6); // 1 initial probe + 1 query + 4 probes
    assert_eq!(snap_a.success_requests, 6);
    assert_eq!(snap_a.failure_requests, 0);
    assert_eq!(snap_b.total_requests, 2); // 1 probe + 1 query
    assert!(snap_a.ewma_rtt_ms.unwrap() > snap_b.ewma_rtt_ms.unwrap());
}
