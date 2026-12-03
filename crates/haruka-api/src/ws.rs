use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Query, Request, State};
use axum::response::IntoResponse;
use futures_util::{SinkExt, StreamExt};
use http::HeaderMap;
use serde::Deserialize;
use tokio::sync::broadcast::error::RecvError;

use crate::auth::RequiredAccess;
use crate::error::{ApiError, ApiResult};
use crate::observer::{LiveEvent, ws_envelope};
use crate::state::ApiState;

#[derive(Debug, Deserialize)]
pub struct WsQuery {
    #[serde(default)]
    pub topics: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
}

/// `GET /api/v1/ws/live?topics=metrics,logs,pipeline,tasks`
pub async fn handle_ws_live(
    State(state): State<Arc<ApiState>>,
    headers: HeaderMap,
    Query(query): Query<WsQuery>,
    req: Request,
) -> ApiResult<impl IntoResponse> {
    let _principal = state
        .auth
        .authenticate(&headers, query.token.as_deref(), RequiredAccess::Read)
        .await?;

    let (mut parts, _body) = req.into_parts();
    let ws = WebSocketUpgrade::from_request_parts(&mut parts, &state)
        .await
        .map_err(|e| ApiError::BadRequest(format!("WebSocket upgrade required: {e}")))?;
    let topics = parse_topics(query.topics.as_deref());
    Ok(ws.on_upgrade(move |socket| run_ws_session(socket, state, topics)))
}

fn parse_topics(raw: Option<&str>) -> HashSet<String> {
    let mut set = HashSet::new();
    match raw {
        Some(s) if !s.trim().is_empty() => {
            for part in s.split(',') {
                let p = part.trim().to_ascii_lowercase();
                if !p.is_empty() {
                    set.insert(p);
                }
            }
        }
        _ => {
            set.insert("metrics".to_string());
            set.insert("logs".to_string());
            set.insert("pipeline".to_string());
            set.insert("tasks".to_string());
        }
    }
    set
}

async fn run_ws_session(socket: WebSocket, state: Arc<ApiState>, topics: HashSet<String>) {
    let (mut sink, mut stream) = socket.split();
    let mut rx = state.observer.subscribe();

    // Emit an immediate initial snapshot on subscribed polling topics so UI paints without wait.
    if topics.contains("metrics")
        && let Some(msg) = ws_envelope("metrics", &LiveEvent::MetricsTick(state.observer.overview()))
        && sink.send(Message::Text(msg.into())).await.is_err()
    {
        return;
    }
    if topics.contains("pipeline")
        && let Some(msg) = ws_envelope(
            "pipeline",
            &LiveEvent::PipelineEdgeStats(state.observer.pipeline_stats()),
        )
        && sink.send(Message::Text(msg.into())).await.is_err()
    {
        return;
    }

    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                if topics.contains("metrics")
                    && let Some(msg) = ws_envelope("metrics", &LiveEvent::MetricsTick(state.observer.overview()))
                    && sink.send(Message::Text(msg.into())).await.is_err()
                {
                    break;
                }
                if topics.contains("pipeline")
                    && let Some(msg) = ws_envelope("pipeline", &LiveEvent::PipelineEdgeStats(state.observer.pipeline_stats()))
                    && sink.send(Message::Text(msg.into())).await.is_err()
                {
                    break;
                }
            }
            ev = rx.recv() => {
                match ev {
                    Ok(live_ev) => {
                        let topic = match &live_ev {
                            LiveEvent::MetricsTick(_) => "metrics",
                            LiveEvent::LogEntry(_) => "logs",
                            LiveEvent::PipelineEdgeStats(_) => "pipeline",
                            LiveEvent::TaskProgress(_) => "tasks",
                        };
                        if topics.contains(topic)
                            && let Some(payload) = ws_envelope(topic, &live_ev)
                            && sink.send(Message::Text(payload.into())).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                }
            }
            inbound = stream.next() => {
                match inbound {
                    Some(Ok(Message::Ping(bytes))) => {
                        if sink.send(Message::Pong(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}
