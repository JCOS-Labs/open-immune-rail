//! Zero-downtime live HTTP reverse proxy with:
//! 1. Dynamic steering across `Blue`, `Green`, and `Decoy` (external URL or embedded in-process Mirage VFS).
//! 2. Outbound Response Exfiltration Circuit Breaker ("Reverse Firewall") with automatic `<1 ms` Blue->Green failover.
//! 3. Drop-in `/authz` Forward-Auth endpoint for 3-line Caddy / Traefik / Nginx integration.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::Router;
use serde_json::json;

use immune_core::state::CLEAN_LANE_HEADER;
use immune_core::{ActiveCell, QuarantineAction, Severity, ThreatVerdict};
use immune_decoy::synthesize_cognitive_decoy;

use crate::inspect::{InspectEngine, OutboundVerdict, RequestContext, inspect_outbound_response};

#[derive(Debug, Clone)]
pub struct ProxyUpstreams {
    pub blue_url: String,
    pub green_url: String,
    /// Pass `"embedded"` (default) to serve the Mirage Cognitive Labyrinth in-process
    /// with zero extra setup, or pass an `http://...` URL to forward to an external
    /// air-gapped Docker decoy container!
    pub decoy_url: String,
    pub trust_forwarded_for: bool,
}

#[derive(Clone)]
struct ProxyState {
    engine: Arc<InspectEngine>,
    upstreams: ProxyUpstreams,
    client: reqwest::Client,
}

pub fn build_immune_proxy_router(engine: Arc<InspectEngine>, upstreams: ProxyUpstreams) -> Router {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("reqwest client builds");
    let state = ProxyState {
        engine,
        upstreams,
        client,
    };
    Router::new()
        .route("/_oir/authz", get(forward_auth_handler).post(forward_auth_handler))
        .fallback(any(proxy_handler))
        .with_state(state)
}

/// Drop-in Forward-Auth handler (`/_oir/authz`) for Caddy (`forward_auth`), Traefik, and Nginx (`auth_request`).
async fn forward_auth_handler(
    State(state): State<ProxyState>,
    headers: HeaderMap,
    req: Request,
) -> Response {
    let source_ip = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
        .or_else(|| {
            req.extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|c| c.0.ip().to_string())
        })
        .unwrap_or_else(|| "127.0.0.1".to_string());

    let orig_uri = headers
        .get("x-forwarded-uri")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("/");
    let (path, query) = orig_uri.split_once('?').unwrap_or((orig_uri, ""));
    let method = headers
        .get("x-forwarded-method")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("GET");
    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let clean_tok = headers
        .get(CLEAN_LANE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let verdict = state.engine.evaluate(&RequestContext {
        source_ip,
        method: method.to_string(),
        path: path.to_string(),
        query: query.to_string(),
        user_agent: ua.to_string(),
        ja4: headers
            .get("x-ja4-fingerprint")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
        authorization: auth,
        clean_lane_token: clean_tok,
        body_preview: String::new(),
    });

    match verdict {
        ThreatVerdict::Allow { cell, .. } => (
            StatusCode::OK,
            [("x-oir-verdict", "ALLOW"), ("x-oir-active-cell", match cell {
                ActiveCell::Blue => "BLUE",
                ActiveCell::Green => "GREEN",
            })],
            "OK",
        )
            .into_response(),
        ThreatVerdict::ShuntToDecoy { reason, .. } => (
            StatusCode::FORBIDDEN,
            [
                ("x-oir-verdict", "SHUNT_TO_DECOY"),
                ("x-oir-reason", reason.as_str()),
            ],
            "Shunted by open-immune-rail",
        )
            .into_response(),
        ThreatVerdict::DropEdge { reason, .. } => (
            StatusCode::FORBIDDEN,
            [
                ("x-oir-verdict", "DROP_EDGE"),
                ("x-oir-reason", reason.as_str()),
            ],
            "Dropped by open-immune-rail",
        )
            .into_response(),
    }
}

async fn proxy_handler(State(state): State<ProxyState>, req: Request) -> Response {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string());

    let source_ip = if state.upstreams.trust_forwarded_for {
        req.headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or(peer_ip)
    } else {
        peer_ip
    };

    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path().to_string();
    let query = uri.query().unwrap_or("").to_string();
    let headers = req.headers().clone();

    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let ja4 = headers
        .get("x-ja4-fingerprint")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let authorization = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let clean_lane_token = headers
        .get(CLEAN_LANE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let body_bytes = match axum::body::to_bytes(req.into_body(), 32 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, "Body exceeds limit").into_response(),
    };
    let preview_len = body_bytes.len().min(4096);
    let body_preview = String::from_utf8_lossy(&body_bytes[..preview_len]).to_string();

    let verdict = state.engine.evaluate(&RequestContext {
        source_ip: source_ip.clone(),
        method: method.as_str().to_string(),
        path: path.clone(),
        query: query.clone(),
        user_agent,
        ja4,
        authorization,
        clean_lane_token,
        body_preview,
    });

    let mut is_protected_caller = false;
    let (target_base, lane_label) = match verdict {
        ThreatVerdict::DropEdge { reason, .. } => {
            return (
                StatusCode::FORBIDDEN,
                [("x-oir-lane", "DROP_EDGE")],
                format!("Blocked by open-immune-rail ({reason})\n"),
            )
                .into_response();
        }
        ThreatVerdict::ShuntToDecoy { .. } => {
            // Zero-config embedded Mirage Cognitive Labyrinth mode!
            if state.upstreams.decoy_url.eq_ignore_ascii_case("embedded")
                || state.upstreams.decoy_url.is_empty()
            {
                let honey = state.engine.state.mint_honeytoken(&source_ip, &path);
                let mut resp =
                    synthesize_cognitive_decoy(&source_ip, &path, &query, &honey.token);
                resp.headers_mut().insert(
                    HeaderName::from_static("x-oir-lane"),
                    HeaderValue::from_static("DECOY_EMBEDDED"),
                );
                return resp;
            }
            (&state.upstreams.decoy_url, "DECOY_QUARANTINE")
        }
        ThreatVerdict::Allow {
            cell: ActiveCell::Blue,
            protected,
            ..
        } => {
            is_protected_caller = protected;
            (&state.upstreams.blue_url, "CLEAN_BLUE")
        }
        ThreatVerdict::Allow {
            cell: ActiveCell::Green,
            protected,
            ..
        } => {
            is_protected_caller = protected;
            (&state.upstreams.green_url, "CLEAN_GREEN")
        }
    };

    let target_url = if query.is_empty() {
        format!("{}{}", target_base.trim_end_matches('/'), path)
    } else {
        format!("{}{}?{}", target_base.trim_end_matches('/'), path, query)
    };

    let Ok(req_method) = reqwest::Method::from_bytes(method.as_str().as_bytes()) else {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    };
    let mut outbound = state.client.request(req_method, &target_url);
    for (k, v) in &headers {
        if k.as_str().eq_ignore_ascii_case("host")
            || k.as_str().eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        if let Ok(val) = v.to_str() {
            outbound = outbound.header(k.as_str(), val);
        }
    }
    outbound = outbound
        .header("x-oir-source-ip", &source_ip)
        .header("x-oir-lane", lane_label)
        .body(body_bytes);

    match outbound.send().await {
        Ok(upstream_resp) => {
            let status = StatusCode::from_u16(upstream_resp.status().as_u16())
                .unwrap_or(StatusCode::BAD_GATEWAY);
            let resp_headers = upstream_resp.headers().clone();
            let resp_body = upstream_resp.bytes().await.unwrap_or_default();

            // OUTBOUND EXFILTRATION CIRCUIT BREAKER ("Reverse Firewall"):
            // If an unverified caller triggered a zero-day leak of private keys or raw secrets,
            // sever the response BEFORE a single byte leaves the box and flip Blue->Green!
            if !is_protected_caller
                && lane_label.starts_with("CLEAN_")
                && let OutboundVerdict::SeverExfiltration { marker_label } =
                    inspect_outbound_response(&resp_body)
            {
                state.engine.state.record_outbound_exfil_block();
                state.engine.state.quarantine_ip(
                    &source_ip,
                    QuarantineAction::ShuntToDecoy,
                    &format!("outbound_exfil_circuit_breaker:{marker_label}"),
                    100,
                    3600,
                );
                let new_cell = state
                    .engine
                    .state
                    .failover_cell(&format!("outbound_exfil_detected:{marker_label}:{path}"));
                let _ = state.engine.state.ledger.append(
                    "OUTBOUND_EXFILTRATION_SEVERED",
                    Severity::Critical,
                    Some(source_ip),
                    Some(path),
                    "RESPONSE_SEVERED_AND_CELL_FAILED_OVER",
                    json!({
                        "secret_marker": marker_label,
                        "new_active_cell": new_cell,
                    }),
                );
                return (
                    StatusCode::BAD_GATEWAY,
                    [("x-oir-lane", "EXFIL_CIRCUIT_BREAKER_SEVERED")],
                    "Upstream response severed by open-immune-rail data-loss circuit breaker.\n",
                )
                    .into_response();
            }

            let mut builder = Response::builder().status(status);
            for (k, v) in &resp_headers {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_str().as_bytes()),
                    HeaderValue::from_bytes(v.as_bytes()),
                ) {
                    builder = builder.header(hn, hv);
                }
            }
            builder = builder.header("x-oir-lane", lane_label);
            builder
                .body(Body::from(resp_body))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            format!("Upstream cell unreachable ({lane_label}): {err}"),
        )
            .into_response(),
    }
}
