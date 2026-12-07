use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use futures_util::stream::{FuturesUnordered, StreamExt};
use haruka_pipeline::{
    PipelineError, PipelineResult, ProxyConfig, UpstreamEndpointConfig, UpstreamGroupConfig,
    UpstreamProvider, UpstreamResponse, UpstreamStrategy,
};
use haruka_proto::{DnsPacket, QueryContext};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::error::{UpstreamError, UpstreamResult};
use crate::transport::{UpstreamTransport, build_transport_with_ca};

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Health classification of an upstream endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamHealthStatus {
    Unknown,
    Healthy,
    Degraded,
    Unhealthy,
}

/// Real-time health snapshot exposed to M4 REST API (`GET /api/v1/upstreams/health`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamHealthSnapshot {
    pub group_id: String,
    pub endpoint_idx: usize,
    pub endpoint_id: String,
    pub protocol: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_ref: Option<String>,
    pub status: UpstreamHealthStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_rtt_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ewma_rtt_ms: Option<f64>,
    pub total_requests: u64,
    pub success_requests: u64,
    pub failure_requests: u64,
    pub success_rate: f64,
    pub approx_qps: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_unix_ms: Option<u64>,
}

struct EndpointMetrics {
    started_at: Instant,
    total_requests: AtomicU64,
    success_requests: AtomicU64,
    failure_requests: AtomicU64,
    consecutive_failures: AtomicU64,
    /// Stored as microseconds (`0` = unmeasured).
    last_rtt_us: AtomicU64,
    /// Stored as microseconds (`0` = unmeasured).
    ewma_rtt_us: AtomicU64,
    last_checked_unix_ms: AtomicU64,
    last_error: Mutex<Option<String>>,
}

impl EndpointMetrics {
    fn new() -> Self {
        Self {
            started_at: Instant::now(),
            total_requests: AtomicU64::new(0),
            success_requests: AtomicU64::new(0),
            failure_requests: AtomicU64::new(0),
            consecutive_failures: AtomicU64::new(0),
            last_rtt_us: AtomicU64::new(0),
            ewma_rtt_us: AtomicU64::new(0),
            last_checked_unix_ms: AtomicU64::new(0),
            last_error: Mutex::new(None),
        }
    }

    async fn record_success(&self, rtt_us: u64) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.success_requests.fetch_add(1, Ordering::Relaxed);
        self.consecutive_failures.store(0, Ordering::Relaxed);
        self.last_rtt_us.store(rtt_us.max(1), Ordering::Relaxed);
        self.last_checked_unix_ms
            .store(now_unix_ms(), Ordering::Relaxed);

        // Exponentially Weighted Moving Average (alpha = 0.25)
        let prev = self.ewma_rtt_us.load(Ordering::Relaxed);
        let next = if prev == 0 {
            rtt_us.max(1)
        } else {
            (prev * 3 + rtt_us.max(1)) / 4
        };
        self.ewma_rtt_us.store(next, Ordering::Relaxed);
        *self.last_error.lock().await = None;
    }

    async fn record_failure(&self, err_msg: String) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.failure_requests.fetch_add(1, Ordering::Relaxed);
        self.consecutive_failures.fetch_add(1, Ordering::Relaxed);
        self.last_checked_unix_ms
            .store(now_unix_ms(), Ordering::Relaxed);
        *self.last_error.lock().await = Some(err_msg);
    }

    /// Sort key for `Fastest` strategy: lower score is preferred; failing endpoints are penalized.
    fn fastest_score_us(&self) -> u64 {
        let fails = self.consecutive_failures.load(Ordering::Relaxed);
        let base = match self.ewma_rtt_us.load(Ordering::Relaxed) {
            0 => 10_000, // unmeasured: optimistic 10ms baseline so it gets sampled
            v => v,
        };
        base.saturating_add(fails.saturating_mul(2_000_000))
    }

    async fn snapshot(
        &self,
        group_id: &str,
        endpoint_idx: usize,
        cfg: &UpstreamEndpointConfig,
        protocol: &str,
        proxy_ref: Option<String>,
    ) -> UpstreamHealthSnapshot {
        let total = self.total_requests.load(Ordering::Relaxed);
        let success = self.success_requests.load(Ordering::Relaxed);
        let failure = self.failure_requests.load(Ordering::Relaxed);
        let consec = self.consecutive_failures.load(Ordering::Relaxed);
        let last_rtt = self.last_rtt_us.load(Ordering::Relaxed);
        let ewma_rtt = self.ewma_rtt_us.load(Ordering::Relaxed);
        let last_checked = self.last_checked_unix_ms.load(Ordering::Relaxed);
        let last_error = self.last_error.lock().await.clone();

        let status = if total == 0 {
            UpstreamHealthStatus::Unknown
        } else if consec >= 3 {
            UpstreamHealthStatus::Unhealthy
        } else if consec > 0 {
            UpstreamHealthStatus::Degraded
        } else {
            UpstreamHealthStatus::Healthy
        };

        let elapsed_secs = self.started_at.elapsed().as_secs_f64().max(1.0);
        let success_rate = if total == 0 {
            1.0
        } else {
            success as f64 / total as f64
        };

        UpstreamHealthSnapshot {
            group_id: group_id.to_string(),
            endpoint_idx,
            endpoint_id: cfg.id.clone(),
            protocol: protocol.to_string(),
            url: cfg.url.clone(),
            proxy_ref,
            status,
            last_rtt_ms: (last_rtt > 0).then(|| last_rtt as f64 / 1000.0),
            ewma_rtt_ms: (ewma_rtt > 0).then(|| ewma_rtt as f64 / 1000.0),
            total_requests: total,
            success_requests: success,
            failure_requests: failure,
            success_rate,
            approx_qps: total as f64 / elapsed_secs,
            last_error,
            last_checked_unix_ms: (last_checked > 0).then_some(last_checked),
        }
    }
}

struct ManagedEndpoint {
    config: UpstreamEndpointConfig,
    transport: Arc<dyn UpstreamTransport>,
    metrics: Arc<EndpointMetrics>,
}

struct ManagedGroup {
    id: String,
    strategy: UpstreamStrategy,
    proxy_ref: Option<String>,
    endpoints: Vec<ManagedEndpoint>,
}

/// Manages all configured upstream groups and endpoints, implementing `haruka_pipeline::UpstreamProvider`
/// with `Concurrent`, `Fastest`, and `Sequential` dispatch strategies plus live health telemetry.
pub struct UpstreamPoolManager {
    groups: BTreeMap<String, Arc<ManagedGroup>>,
}

impl UpstreamPoolManager {
    /// Construct an `UpstreamPoolManager` from `HarukaConfig.upstream_groups` and `HarukaConfig.proxies`.
    pub fn from_configs(
        group_configs: &BTreeMap<String, UpstreamGroupConfig>,
        proxies: &BTreeMap<String, ProxyConfig>,
    ) -> UpstreamResult<Self> {
        Self::from_configs_with_ca(group_configs, proxies, None)
    }

    /// Construct with an optional extra CA PEM certificate (used for self-signed test servers).
    pub fn from_configs_with_ca(
        group_configs: &BTreeMap<String, UpstreamGroupConfig>,
        proxies: &BTreeMap<String, ProxyConfig>,
        ca_cert_path: Option<PathBuf>,
    ) -> UpstreamResult<Self> {
        let mut groups = BTreeMap::new();

        for (group_id, group_cfg) in group_configs {
            let proxy = match &group_cfg.proxy_ref {
                Some(pid) => Some(
                    proxies
                        .get(pid)
                        .cloned()
                        .ok_or_else(|| {
                            UpstreamError::Proxy(format!(
                                "upstream group '{group_id}' references unknown proxy '{pid}'"
                            ))
                        })?,
                ),
                None => None,
            };

            let mut endpoints = Vec::with_capacity(group_cfg.upstreams.len());
            for ep_cfg in &group_cfg.upstreams {
                let transport = build_transport_with_ca(
                    ep_cfg,
                    group_cfg.timeout_ms,
                    &group_cfg.bootstrap,
                    proxy.clone(),
                    ca_cert_path.clone(),
                )?;
                endpoints.push(ManagedEndpoint {
                    config: ep_cfg.clone(),
                    transport,
                    metrics: Arc::new(EndpointMetrics::new()),
                });
            }

            groups.insert(
                group_id.clone(),
                Arc::new(ManagedGroup {
                    id: group_id.clone(),
                    strategy: group_cfg.strategy,
                    proxy_ref: group_cfg.proxy_ref.clone(),
                    endpoints,
                }),
            );
        }

        Ok(Self { groups })
    }

    /// Return real-time health snapshots for every endpoint across all upstream groups.
    pub async fn health_snapshots(&self) -> Vec<UpstreamHealthSnapshot> {
        let mut out = Vec::new();
        for group in self.groups.values() {
            for (idx, ep) in group.endpoints.iter().enumerate() {
                out.push(
                    ep.metrics
                        .snapshot(
                            &group.id,
                            idx,
                            &ep.config,
                            ep.transport.protocol().as_str(),
                            group.proxy_ref.clone(),
                        )
                        .await,
                );
            }
        }
        out
    }

    /// Actively probe a specific upstream endpoint (`POST /api/v1/upstreams/{id}/probe`).
    pub async fn probe_endpoint(
        &self,
        group_id: &str,
        endpoint_idx: usize,
    ) -> UpstreamResult<UpstreamHealthSnapshot> {
        let group = self
            .groups
            .get(group_id)
            .ok_or_else(|| UpstreamError::GroupNotFound(group_id.to_string()))?;
        let ep = group
            .endpoints
            .get(endpoint_idx)
            .ok_or_else(|| UpstreamError::EndpointNotFound {
                group_id: group_id.to_string(),
                index: endpoint_idx,
            })?;

        let probe_req = DnsPacket::new_query(0x7001, ".", RecordType::NS)?.into_message();
        let start = Instant::now();
        match ep.transport.exchange(&probe_req).await {
            Ok(_) => {
                let rtt_us = start.elapsed().as_micros() as u64;
                ep.metrics.record_success(rtt_us).await;
            }
            Err(err) => {
                ep.metrics.record_failure(err.to_string()).await;
            }
        }

        Ok(ep
            .metrics
            .snapshot(
                &group.id,
                endpoint_idx,
                &ep.config,
                ep.transport.protocol().as_str(),
                group.proxy_ref.clone(),
            )
            .await)
    }

    /// Query a named upstream group directly using its configured strategy.
    pub async fn query_group(
        &self,
        group_id: &str,
        request: &Message,
    ) -> UpstreamResult<UpstreamResponse> {
        let group = self
            .groups
            .get(group_id)
            .ok_or_else(|| UpstreamError::GroupNotFound(group_id.to_string()))?;

        if group.endpoints.is_empty() {
            return Err(UpstreamError::AllFailed {
                group_id: group_id.to_string(),
                reason: "upstream group has no endpoints".to_string(),
            });
        }

        match group.strategy {
            UpstreamStrategy::Concurrent => query_concurrent(group, request).await,
            UpstreamStrategy::Fastest => query_fastest(group, request).await,
            UpstreamStrategy::Sequential => query_sequential(group, request).await,
        }
    }
}

#[async_trait]
impl UpstreamProvider for UpstreamPoolManager {
    async fn query(
        &self,
        group_id: &str,
        request: &Message,
        _ctx: &QueryContext,
    ) -> PipelineResult<UpstreamResponse> {
        self.query_group(group_id, request)
            .await
            .map_err(|err| PipelineError::UpstreamProvider {
                group_id: group_id.to_string(),
                message: err.to_string(),
            })
    }
}

async fn query_single_endpoint(
    ep: &ManagedEndpoint,
    request: &Message,
) -> UpstreamResult<UpstreamResponse> {
    let start = Instant::now();
    match ep.transport.exchange(request).await {
        Ok(msg) => {
            let rtt_us = start.elapsed().as_micros() as u64;
            ep.metrics.record_success(rtt_us).await;
            Ok(UpstreamResponse {
                message: msg,
                upstream_id: ep.config.id.clone(),
                server_addr: Some(ep.config.url.clone()),
                rtt_us,
            })
        }
        Err(err) => {
            ep.metrics.record_failure(err.to_string()).await;
            Err(err)
        }
    }
}

fn concurrent_response_rank(msg: &Message) -> u8 {
    match msg.metadata.response_code {
        // Positive valid answer: NOERROR with at least one RR wins immediately.
        ResponseCode::NoError if !msg.answers.is_empty() => 3,
        // Empty NOERROR (NODATA) outranks negative NXDOMAIN and server errors.
        ResponseCode::NoError => 2,
        ResponseCode::NXDomain => 1,
        _ => 0,
    }
}

async fn query_concurrent(
    group: &ManagedGroup,
    request: &Message,
) -> UpstreamResult<UpstreamResponse> {
    let mut futs = FuturesUnordered::new();
    for ep in &group.endpoints {
        let transport = Arc::clone(&ep.transport);
        let metrics = Arc::clone(&ep.metrics);
        let ep_id = ep.config.id.clone();
        let ep_url = ep.config.url.clone();
        let req = request.clone();

        futs.push(async move {
            let start = Instant::now();
            match transport.exchange(&req).await {
                Ok(msg) => {
                    let rtt_us = start.elapsed().as_micros() as u64;
                    metrics.record_success(rtt_us).await;
                    Ok(UpstreamResponse {
                        message: msg,
                        upstream_id: ep_id,
                        server_addr: Some(ep_url),
                        rtt_us,
                    })
                }
                Err(err) => {
                    metrics.record_failure(err.to_string()).await;
                    Err(err)
                }
            }
        });
    }

    let mut errors = Vec::new();
    let mut best_fallback: Option<(u8, UpstreamResponse)> = None;
    while let Some(res) = futs.next().await {
        match res {
            Ok(ok) => {
                let rank = concurrent_response_rank(&ok.message);
                if rank == 3 {
                    // Dropping `futs` cancels all slower in-flight endpoint futures immediately.
                    return Ok(ok);
                }
                let replace = match &best_fallback {
                    None => true,
                    Some((best_rank, _)) => rank > *best_rank,
                };
                if replace {
                    best_fallback = Some((rank, ok));
                }
            }
            Err(err) => errors.push(err.to_string()),
        }
    }

    if let Some((_, fallback)) = best_fallback {
        return Ok(fallback);
    }

    Err(UpstreamError::AllFailed {
        group_id: group.id.clone(),
        reason: errors.join("; "),
    })
}

async fn query_fastest(
    group: &ManagedGroup,
    request: &Message,
) -> UpstreamResult<UpstreamResponse> {
    let mut order: Vec<usize> = (0..group.endpoints.len()).collect();
    order.sort_by_key(|&idx| group.endpoints[idx].metrics.fastest_score_us());

    let mut errors = Vec::new();
    for idx in order {
        let ep = &group.endpoints[idx];
        match query_single_endpoint(ep, request).await {
            Ok(ok) => return Ok(ok),
            Err(err) => errors.push(format!("{}: {err}", ep.config.id)),
        }
    }

    Err(UpstreamError::AllFailed {
        group_id: group.id.clone(),
        reason: errors.join("; "),
    })
}

async fn query_sequential(
    group: &ManagedGroup,
    request: &Message,
) -> UpstreamResult<UpstreamResponse> {
    let mut errors = Vec::new();
    for ep in &group.endpoints {
        match query_single_endpoint(ep, request).await {
            Ok(ok) => return Ok(ok),
            Err(err) => errors.push(format!("{}: {err}", ep.config.id)),
        }
    }

    Err(UpstreamError::AllFailed {
        group_id: group.id.clone(),
        reason: errors.join("; "),
    })
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use haruka_proto::{build_ip_response, build_noerror, extract_response_ips};
    use hickory_proto::op::ResponseCode;
    use tokio::net::UdpSocket;

    use super::*;

    async fn spawn_mock_udp_responder(
        mode: &'static str,
        delay_ms: u64,
        ip: Option<Ipv4Addr>,
    ) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let req = DnsPacket::from_bytes(&buf[..n]).unwrap().into_message();
                let wire = tokio::spawn(async move {
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    let resp = match mode {
                        "answer" => build_ip_response(&req, &[IpAddr::V4(ip.unwrap())], 120),
                        "empty_noerror" => build_noerror(&req, Vec::new()),
                        "nxdomain" => {
                            let mut m = build_noerror(&req, Vec::new());
                            m.metadata.response_code = ResponseCode::NXDomain;
                            m
                        }
                        "servfail" => {
                            let mut m = build_noerror(&req, Vec::new());
                            m.metadata.response_code = ResponseCode::ServFail;
                            m
                        }
                        _ => build_noerror(&req, Vec::new()),
                    };
                    DnsPacket::from_message(resp).to_bytes().unwrap()
                })
                .await
                .unwrap();
                let _ = sock.send_to(&wire, peer).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn concurrent_waits_past_fast_nxdomain_for_slow_valid_answer() {
        let fast_nx = spawn_mock_udp_responder("nxdomain", 0, None).await;
        let slow_corp =
            spawn_mock_udp_responder("answer", 60, Some(Ipv4Addr::new(10, 88, 12, 34))).await;

        let mut groups = BTreeMap::new();
        groups.insert(
            "cn".to_string(),
            UpstreamGroupConfig {
                upstreams: vec![
                    UpstreamEndpointConfig {
                        id: "public_dnspod".into(),
                        url: format!("udp://{fast_nx}"),
                        bootstrap: None,
                        timeout_ms: Some(1500),
                        insecure_skip_verify: false,
                    },
                    UpstreamEndpointConfig {
                        id: "corp_intranet".into(),
                        url: format!("udp://{slow_corp}"),
                        bootstrap: None,
                        timeout_ms: Some(1500),
                        insecure_skip_verify: false,
                    },
                ],
                bootstrap: vec![],
                strategy: UpstreamStrategy::Concurrent,
                proxy_ref: None,
                ecs: None,
                timeout_ms: 2000,
            },
        );

        let mgr = UpstreamPoolManager::from_configs(&groups, &BTreeMap::new()).unwrap();
        let req = DnsPacket::new_query(0x1234, "git.corp.internal", RecordType::A)
            .unwrap()
            .into_message();

        let resp = mgr.query_group("cn", &req).await.unwrap();
        assert_eq!(resp.upstream_id, "corp_intranet");
        assert_eq!(resp.message.metadata.response_code, ResponseCode::NoError);
        assert_eq!(
            extract_response_ips(&resp.message),
            vec![IpAddr::V4(Ipv4Addr::new(10, 88, 12, 34))]
        );
    }

    #[tokio::test]
    async fn concurrent_fallback_priority_prefers_empty_noerror_then_nxdomain_over_servfail() {
        let fast_servfail = spawn_mock_udp_responder("servfail", 0, None).await;
        let mid_nxdomain = spawn_mock_udp_responder("nxdomain", 25, None).await;
        let slow_nodata = spawn_mock_udp_responder("empty_noerror", 50, None).await;

        let mut groups = BTreeMap::new();
        groups.insert(
            "mix".to_string(),
            UpstreamGroupConfig {
                upstreams: vec![
                    UpstreamEndpointConfig {
                        id: "s1".into(),
                        url: format!("udp://{fast_servfail}"),
                        bootstrap: None,
                        timeout_ms: Some(1500),
                        insecure_skip_verify: false,
                    },
                    UpstreamEndpointConfig {
                        id: "s2".into(),
                        url: format!("udp://{mid_nxdomain}"),
                        bootstrap: None,
                        timeout_ms: Some(1500),
                        insecure_skip_verify: false,
                    },
                    UpstreamEndpointConfig {
                        id: "s3".into(),
                        url: format!("udp://{slow_nodata}"),
                        bootstrap: None,
                        timeout_ms: Some(1500),
                        insecure_skip_verify: false,
                    },
                ],
                bootstrap: vec![],
                strategy: UpstreamStrategy::Concurrent,
                proxy_ref: None,
                ecs: None,
                timeout_ms: 2000,
            },
        );
        groups.insert(
            "err_only".to_string(),
            UpstreamGroupConfig {
                upstreams: vec![
                    UpstreamEndpointConfig {
                        id: "s1".into(),
                        url: format!("udp://{fast_servfail}"),
                        bootstrap: None,
                        timeout_ms: Some(1500),
                        insecure_skip_verify: false,
                    },
                    UpstreamEndpointConfig {
                        id: "s2".into(),
                        url: format!("udp://{mid_nxdomain}"),
                        bootstrap: None,
                        timeout_ms: Some(1500),
                        insecure_skip_verify: false,
                    },
                ],
                bootstrap: vec![],
                strategy: UpstreamStrategy::Concurrent,
                proxy_ref: None,
                ecs: None,
                timeout_ms: 2000,
            },
        );

        let mgr = UpstreamPoolManager::from_configs(&groups, &BTreeMap::new()).unwrap();
        let req = DnsPacket::new_query(0x2222, "nodata.example.com", RecordType::AAAA)
            .unwrap()
            .into_message();

        let resp_nodata = mgr.query_group("mix", &req).await.unwrap();
        assert_eq!(resp_nodata.upstream_id, "s3");
        assert_eq!(resp_nodata.message.metadata.response_code, ResponseCode::NoError);
        assert!(resp_nodata.message.answers.is_empty());

        let resp_nx = mgr.query_group("err_only", &req).await.unwrap();
        assert_eq!(resp_nx.upstream_id, "s2");
        assert_eq!(resp_nx.message.metadata.response_code, ResponseCode::NXDomain);
    }
}
