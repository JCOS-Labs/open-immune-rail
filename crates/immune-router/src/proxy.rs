//! Defensive HTTP reverse proxy with:
//! 1. Dynamic steering across `Blue`, `Green`, and `Decoy` (external URL or embedded in-process Mirage VFS).
//! 2. Outbound Response Exfiltration Circuit Breaker ("Reverse Firewall") with health-gated Blue to Green recovery.
//! 3. Drop-in `/authz` Forward-Auth endpoint for 3-line Caddy / Traefik / Nginx integration.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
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
    /// separately deployed decoy service.
    pub decoy_url: String,
    /// Only a local, exclusive gateway can assert one canonical client IP (and JA4).
    pub trust_forwarded_for: bool,
    /// Explicit opt-in for automatic Blue to Green recovery.
    pub standby_health_path: Option<String>,
    /// Offer only the local assessment endpoint. Never send requests to an origin.
    pub observe_only: bool,
    /// Emit `x-oir-lane` debug headers and descriptive block bodies.
    /// Defaults to `false` so external callers / AI agents cannot fingerprint the proxy or decoy.
    pub expose_debug_headers: bool,
    /// Maximum concurrent in-flight proxied requests (default 256).
    pub max_in_flight: usize,
    /// Request body read timeout in seconds (default 15, prevents Slowloris exhaustion).
    pub body_read_timeout_secs: u64,
    /// Bounded tarpit delay in ms for embedded Mirage decoy mode (default 1200ms).
    pub embedded_decoy_delay_ms: u64,
}

impl Default for ProxyUpstreams {
    fn default() -> Self {
        Self {
            blue_url: String::new(),
            green_url: String::new(),
            decoy_url: "embedded".into(),
            trust_forwarded_for: false,
            standby_health_path: None,
            observe_only: false,
            expose_debug_headers: false,
            max_in_flight: 256,
            body_read_timeout_secs: 15,
            embedded_decoy_delay_ms: 1_200,
        }
    }
}

#[derive(Clone)]
struct ProxyState {
    engine: Arc<InspectEngine>,
    upstreams: ProxyUpstreams,
    client: reqwest::Client,
    in_flight: Arc<tokio::sync::Semaphore>,
    decoy_tarpit: Arc<tokio::sync::Semaphore>,
}

pub fn build_immune_proxy_router(engine: Arc<InspectEngine>, upstreams: ProxyUpstreams) -> Router {
    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(std::time::Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("reqwest client builds");
    let permits = upstreams.max_in_flight.max(1);
    let state = ProxyState {
        engine,
        upstreams,
        client,
        in_flight: Arc::new(tokio::sync::Semaphore::new(permits)),
        decoy_tarpit: Arc::new(tokio::sync::Semaphore::new(8)),
    };
    Router::new()
        .route(
            "/_oir/authz",
            get(forward_auth_handler).post(forward_auth_handler),
        )
        .fallback(any(proxy_handler))
        .with_state(state)
}

/// Drop-in Forward-Auth handler (`/_oir/authz`) for Caddy (`forward_auth`), Traefik, and Nginx (`auth_request`).
async fn forward_auth_handler(
    State(state): State<ProxyState>,
    headers: HeaderMap,
    req: Request,
) -> Response {
    if !state.upstreams.trust_forwarded_for {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(source_ip) = client_address(&req, true) else {
        return StatusCode::BAD_REQUEST.into_response();
    };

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

    if state.upstreams.observe_only {
        let disposition = match verdict {
            ThreatVerdict::Allow { .. } => "WOULD_ALLOW",
            ThreatVerdict::DropEdge { .. } => "WOULD_DROP",
            ThreatVerdict::ShuntToDecoy { .. } => "WOULD_DIVERT",
        };
        return (
            StatusCode::OK,
            [("x-oir-verdict", disposition)],
            "OBSERVATION_ONLY",
        )
            .into_response();
    }
    match verdict {
        ThreatVerdict::Allow { cell, .. } => (
            StatusCode::OK,
            [
                ("x-oir-verdict", "ALLOW"),
                (
                    "x-oir-active-cell",
                    match cell {
                        ActiveCell::Blue => "BLUE",
                        ActiveCell::Green => "GREEN",
                    },
                ),
            ],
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

fn client_address(req: &Request, forwarded: bool) -> Option<String> {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()?
        .0
        .ip()
        .to_canonical();
    if !forwarded {
        return Some(peer.to_string());
    }
    if !peer.is_loopback() {
        return None;
    }
    let mut ips = req.headers().get_all("x-forwarded-for").iter();
    let ip = ips
        .next()?
        .to_str()
        .ok()?
        .trim()
        .parse::<std::net::IpAddr>()
        .ok()?;
    if ips.next().is_some() {
        return None;
    }
    Some(ip.to_canonical().to_string())
}

// Only a synthetic page class and fresh, non-authorizing token cross the
// boundary. Never forward original paths, query strings, bodies or headers.
fn decoy_page(path: &str) -> &'static str {
    match path.to_ascii_lowercase().as_str() {
        "/.env" | "/.env.local" | "/.env.production" => "/.env",
        "/.git/config" => "/.git/config",
        p if p.contains("vault") || p.contains("challenge") => "/vault/challenge",
        p if p.contains("graphql") || p.contains("backup") => "/backup",
        _ => "/",
    }
}

async fn external_decoy(state: &ProxyState, path: &str, ip: &str) -> Response {
    let page = decoy_page(path);
    let token = state.engine.state.mint_honeytoken(ip, page);
    let url = format!(
        "{}{}",
        state.upstreams.decoy_url.trim_end_matches('/'),
        page
    );
    let request = state
        .client
        .get(url)
        .timeout(std::time::Duration::from_secs(4))
        .header("x-oir-decoy-token", token.token);
    let Ok(mut reply) = request.send().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if !reply.status().is_success() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let mut body = Vec::new();
    loop {
        match reply.chunk().await {
            Ok(None) => break,
            Ok(Some(chunk)) if body.len() + chunk.len() <= 65536 => body.extend_from_slice(&chunk),
            _ => return StatusCode::BAD_GATEWAY.into_response(),
        }
    }
    let mime = if page.starts_with("/.") {
        "text/plain"
    } else {
        "application/json"
    };
    let mut resp = (
        [
            ("content-type", mime),
            ("cache-control", "no-store"),
            ("x-content-type-options", "nosniff"),
            ("content-security-policy", "default-src 'none'; sandbox"),
        ],
        body,
    )
        .into_response();
    if state.upstreams.expose_debug_headers {
        resp.headers_mut().insert(
            HeaderName::from_static("x-oir-lane"),
            HeaderValue::from_static("DECOY_QUARANTINE"),
        );
    }
    resp
}

async fn proxy_handler(State(state): State<ProxyState>, req: Request) -> Response {
    if state.upstreams.observe_only {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(source_ip) = client_address(&req, state.upstreams.trust_forwarded_for) else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    let Ok(_permit) = state.in_flight.try_acquire() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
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
    // Only trust x-ja4-fingerprint when asserted by a verified loopback TLS edge
    // so an untrusted internet caller cannot poison another client's JA4 fingerprint.
    let ja4 = if state.upstreams.trust_forwarded_for {
        headers
            .get("x-ja4-fingerprint")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    } else {
        None
    };
    let authorization = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let clean_lane_token = headers
        .get(CLEAN_LANE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let read_timeout = std::time::Duration::from_secs(state.upstreams.body_read_timeout_secs.max(1));
    let body_bytes = match tokio::time::timeout(
        read_timeout,
        axum::body::to_bytes(req.into_body(), 32 * 1024 * 1024),
    )
    .await
    {
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
        Ok(Ok(b)) => b,
        Ok(Err(_)) => return (StatusCode::PAYLOAD_TOO_LARGE, "Body exceeds limit").into_response(),
    };
    let preview_len = body_bytes.len().min(65_536);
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

    let (target_base, lane_label) = match verdict {
        ThreatVerdict::DropEdge { reason, .. } => {
            if state.upstreams.expose_debug_headers {
                return (
                    StatusCode::FORBIDDEN,
                    [("x-oir-lane", "DROP_EDGE")],
                    format!("Blocked by open-immune-rail ({reason})\n"),
                )
                    .into_response();
            }
            return (StatusCode::FORBIDDEN, "Forbidden\n").into_response();
        }
        ThreatVerdict::ShuntToDecoy { .. } => {
            // Zero-config embedded Mirage Cognitive Labyrinth mode with bounded tarpit!
            if state.upstreams.decoy_url.eq_ignore_ascii_case("embedded")
                || state.upstreams.decoy_url.is_empty()
            {
                let Ok(_tarpit_permit) = state.decoy_tarpit.clone().try_acquire_owned() else {
                    return (StatusCode::FORBIDDEN, "Forbidden\n").into_response();
                };
                if state.upstreams.embedded_decoy_delay_ms > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(
                        state.upstreams.embedded_decoy_delay_ms,
                    ))
                    .await;
                }
                let honey = state.engine.state.mint_honeytoken(&source_ip, &path);
                let mut resp = synthesize_cognitive_decoy(&source_ip, &path, &query, &honey.token);
                if state.upstreams.expose_debug_headers {
                    resp.headers_mut().insert(
                        HeaderName::from_static("x-oir-lane"),
                        HeaderValue::from_static("DECOY_EMBEDDED"),
                    );
                }
                return resp;
            }
            return external_decoy(&state, &path, &source_ip).await;
        }
        ThreatVerdict::Allow {
            cell: ActiveCell::Blue,
            ..
        } => (&state.upstreams.blue_url, "CLEAN_BLUE"),
        ThreatVerdict::Allow {
            cell: ActiveCell::Green,
            ..
        } => (&state.upstreams.green_url, "CLEAN_GREEN"),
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
        let name = k.as_str();
        if matches!(
            name,
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "proxy-authorization"
                | "proxy-connection"
                | "keep-alive"
                | "upgrade"
                | "te"
                | "trailer"
                | "forwarded"
                | "x-real-ip"
                | "accept-encoding"
        ) || name.starts_with("x-oir-")
            || name.starts_with("x-forwarded-")
            || name.starts_with("tailscale-")
        {
            continue;
        }
        if let Ok(val) = v.to_str() {
            outbound = outbound.header(k.as_str(), val);
        }
    }
    outbound = outbound
        .header("accept-encoding", "identity")
        .header("x-forwarded-for", &source_ip)
        .header("x-oir-source-ip", &source_ip)
        .header("x-oir-lane", lane_label)
        .body(body_bytes);

    match outbound
        .timeout(std::time::Duration::from_secs(60))
        .send()
        .await
    {
        Ok(mut upstream_resp) => {
            let status = StatusCode::from_u16(upstream_resp.status().as_u16())
                .unwrap_or(StatusCode::BAD_GATEWAY);
            let resp_headers = upstream_resp.headers().clone();
            // Buffered mode does not silently forward undecoded payloads,
            // partial upstream reads, or pretend to support event streams.
            if resp_headers
                .get_all("content-encoding")
                .iter()
                .any(|h| !h.as_bytes().eq_ignore_ascii_case(b"identity"))
                || resp_headers
                    .get("content-type")
                    .and_then(|h| h.to_str().ok())
                    .is_some_and(|m| {
                        m.split(';')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .eq_ignore_ascii_case("text/event-stream")
                    })
            {
                return StatusCode::BAD_GATEWAY.into_response();
            }
            let mut resp_body = Vec::new();
            loop {
                match upstream_resp.chunk().await {
                    Ok(None) => break,
                    Ok(Some(c)) if resp_body.len() + c.len() <= 32 * 1024 * 1024 => {
                        resp_body.extend_from_slice(&c)
                    }
                    _ => return StatusCode::BAD_GATEWAY.into_response(),
                }
            }

            // A trusted operator is exempt from bans, never from leak prevention.
            if let OutboundVerdict::SeverExfiltration { marker_label } =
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
                let mut switched = false;
                if lane_label == "CLEAN_BLUE"
                    && let Some(path) = state.upstreams.standby_health_path.as_deref()
                {
                    let url = format!(
                        "{}{}",
                        state.upstreams.green_url.trim_end_matches('/'),
                        path
                    );
                    let ready = state
                        .client
                        .get(url)
                        .timeout(std::time::Duration::from_secs(2))
                        .send()
                        .await
                        .is_ok_and(|r| r.status().is_success());
                    if ready {
                        switched = state.engine.state.promote_ready_green(&marker_label);
                    }
                }
                let new_cell = state.engine.state.active_cell();
                let _ = state.engine.state.ledger.append(
                    "OUTBOUND_EXFILTRATION_SEVERED",
                    Severity::Critical,
                    Some(source_ip),
                    Some(path),
                    if switched {
                        "RESPONSE_SEVERED_AND_CELL_FAILED_OVER"
                    } else {
                        "RESPONSE_SEVERED"
                    },
                    json!({
                        "secret_marker": marker_label,
                        "new_active_cell": new_cell,
                    }),
                );
                if state.upstreams.expose_debug_headers {
                    return (
                        StatusCode::BAD_GATEWAY,
                        [("x-oir-lane", "EXFIL_CIRCUIT_BREAKER_SEVERED")],
                        "Upstream response severed by open-immune-rail data-loss circuit breaker.\n",
                    )
                        .into_response();
                }
                return (StatusCode::BAD_GATEWAY, "Bad Gateway\n").into_response();
            }

            let mut builder = Response::builder().status(status);
            for (k, v) in &resp_headers {
                if matches!(
                    k.as_str(),
                    "connection"
                        | "transfer-encoding"
                        | "keep-alive"
                        | "trailer"
                        | "upgrade"
                        | "proxy-authenticate"
                ) || k.as_str().starts_with("x-oir-")
                {
                    continue;
                }
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_str().as_bytes()),
                    HeaderValue::from_bytes(v.as_bytes()),
                ) {
                    builder = builder.header(hn, hv);
                }
            }
            if state.upstreams.expose_debug_headers {
                builder = builder.header("x-oir-lane", lane_label);
            }
            builder
                .body(Body::from(resp_body))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(_) => (StatusCode::BAD_GATEWAY, "Upstream unavailable").into_response(),
    }
}

#[cfg(test)]
mod checks {
    use super::*;
    use crate::InspectConfig;
    use immune_core::{CleanLaneSigner, ForensicLedger, ImmuneState, ProtectedNetworks};

    #[test]
    fn identity_is_bound_to_the_transport() {
        let mut req = Request::new(Body::empty());
        assert!(client_address(&req, false).is_none());
        req.extensions_mut().insert(ConnectInfo(
            "192.0.2.10:1234".parse::<SocketAddr>().unwrap(),
        ));
        req.headers_mut()
            .insert("x-forwarded-for", "192.0.2.25".parse().unwrap());
        assert_eq!(client_address(&req, false).as_deref(), Some("192.0.2.10"));
        assert!(client_address(&req, true).is_none());
        req.extensions_mut()
            .insert(ConnectInfo("127.0.0.1:1234".parse::<SocketAddr>().unwrap()));
        assert_eq!(client_address(&req, true).as_deref(), Some("192.0.2.25"));
        req.headers_mut()
            .append("x-forwarded-for", "192.0.2.26".parse().unwrap());
        assert!(client_address(&req, true).is_none());
        req.headers_mut().remove("x-forwarded-for");
        assert!(client_address(&req, true).is_none());
    }

    async fn local(app: Router) -> String {
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", socket.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(
                socket,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap()
        });
        url
    }

    #[tokio::test]
    async fn observer_classifies_without_proxying_or_enforcing() {
        let state = Arc::new(ImmuneState::new(
            ProtectedNetworks::default(),
            Arc::new(ForensicLedger::in_memory(None)),
            CleanLaneSigner::random(),
        ));
        let proxy = local(build_immune_proxy_router(
            Arc::new(InspectEngine::new(state.clone(), InspectConfig::default())),
            ProxyUpstreams {
                blue_url: String::new(),
                green_url: String::new(),
                decoy_url: String::new(),
                trust_forwarded_for: true,
                observe_only: true,
                standby_health_path: None,
                ..Default::default()
            },
        ))
        .await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        for (ip, uri, expected) in [
            ("192.0.2.30", "/.env", "WOULD_DIVERT"),
            ("192.0.2.31", "/invoices", "WOULD_ALLOW"),
        ] {
            let resp = client
                .get(format!("{proxy}/_oir/authz"))
                .header("x-forwarded-for", ip)
                .header("x-forwarded-uri", uri)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            assert_eq!(resp.headers()["x-oir-verdict"], expected);
        }
        assert!(state.list_honeytokens().is_empty());
        assert_eq!(client.get(proxy).send().await.unwrap().status(), 404);
    }

    #[tokio::test]
    async fn separate_decoy_receives_only_synthetic_request() {
        let decoy = local(Router::new().fallback(any(|r: Request| async move {
            let valid = r.uri() == "/.env"
                && r.method() == "GET"
                && r.headers().get("x-oir-decoy-token").is_some()
                && [
                    "authorization",
                    "cookie",
                    "x-private-info",
                    "x-forwarded-for",
                    "x-oir-source-ip",
                ]
                .iter()
                .all(|k| !r.headers().contains_key(*k))
                && axum::body::to_bytes(r.into_body(), 64)
                    .await
                    .unwrap()
                    .is_empty();
            if valid {
                ([("set-cookie", "ignored=yes")], "synthetic").into_response()
            } else {
                StatusCode::BAD_REQUEST.into_response()
            }
        })))
        .await;
        let state = Arc::new(ImmuneState::new(
            ProtectedNetworks::default(),
            Arc::new(ForensicLedger::in_memory(None)),
            CleanLaneSigner::random(),
        ));
        let proxy = local(build_immune_proxy_router(
            Arc::new(InspectEngine::new(state.clone(), InspectConfig::default())),
            ProxyUpstreams {
                blue_url: String::new(),
                green_url: String::new(),
                decoy_url: decoy,
                trust_forwarded_for: true,
                observe_only: false,
                standby_health_path: None,
                ..Default::default()
            },
        ))
        .await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let resp = client
            .post(format!("{proxy}/.env?private=sample"))
            .header("x-forwarded-for", "192.0.2.30")
            .header("authorization", "Bearer placeholder")
            .header("cookie", "user=example")
            .header("x-private-info", "private")
            .body("private dummy payload")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert!(!resp.headers().contains_key("set-cookie"));
        assert_eq!(resp.text().await.unwrap(), "synthetic");
        assert_eq!(state.list_honeytokens().len(), 1);
    }

    #[tokio::test]
    async fn protected_user_is_safe_from_late_marker_and_unhealthy_backup() {
        let blue = local(Router::new().fallback(get(|| async {
            format!("{}{}", "x".repeat(64 * 1024), "-----BEGIN PRIVATE KEY-----")
        })))
        .await;
        let green =
            local(Router::new().fallback(get(|| async { StatusCode::SERVICE_UNAVAILABLE }))).await;
        let state = Arc::new(ImmuneState::new(
            ProtectedNetworks::default(),
            Arc::new(ForensicLedger::in_memory(None)),
            CleanLaneSigner::random(),
        ));
        let proxy = local(build_immune_proxy_router(
            Arc::new(InspectEngine::new(state.clone(), InspectConfig::default())),
            ProxyUpstreams {
                blue_url: blue,
                green_url: green,
                decoy_url: "embedded".into(),
                trust_forwarded_for: false,
                observe_only: false,
                standby_health_path: Some("/ready".into()),
                ..Default::default()
            },
        ))
        .await;
        let resp = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(proxy)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 502);
        assert!(!resp.text().await.unwrap().contains("PRIVATE KEY"));
        assert_eq!(state.active_cell(), ActiveCell::Blue);
        assert_eq!(state.metrics_snapshot().quarantined_ip_count, 0);
        assert!(state.promote_ready_green("test"));
        assert!(!state.promote_ready_green("duplicate"));
        assert_eq!(state.active_cell(), ActiveCell::Green);
        assert_eq!(state.metrics_snapshot().cell_failovers, 1);
    }

    #[tokio::test]
    async fn stealth_default_hides_oir_headers_and_ignores_untrusted_ja4() {
        let state = Arc::new(ImmuneState::new(
            ProtectedNetworks::default(),
            Arc::new(ForensicLedger::in_memory(None)),
            CleanLaneSigner::random(),
        ));
        let proxy = local(build_immune_proxy_router(
            Arc::new(InspectEngine::new(state.clone(), InspectConfig::default())),
            ProxyUpstreams {
                blue_url: String::new(),
                green_url: String::new(),
                decoy_url: "embedded".into(),
                trust_forwarded_for: false,
                embedded_decoy_delay_ms: 0,
                ..Default::default()
            },
        ))
        .await;
        // Simulate external client hitting /.env with a spoofed JA4 header (via trust_forwarded_for=true vs false)
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let resp = client
            .get(format!("{proxy}/.env"))
            .header("x-ja4-fingerprint", "t13d1516h2_spoofed_victim")
            .send()
            .await
            .unwrap();
        // Loopback is protected, so verify decoy stealth directly on an external IP via forwarded mode:
        assert!(resp.headers().get("x-oir-lane").is_none());
        assert!(
            state
                .check_ja4_quarantine("t13d1516h2_spoofed_victim")
                .is_none()
        );

        let stealth_proxy = local(build_immune_proxy_router(
            Arc::new(InspectEngine::new(state.clone(), InspectConfig::default())),
            ProxyUpstreams {
                decoy_url: "embedded".into(),
                trust_forwarded_for: true,
                embedded_decoy_delay_ms: 0,
                ..Default::default()
            },
        ))
        .await;
        let decoy_resp = client
            .get(format!("{stealth_proxy}/.env"))
            .header("x-forwarded-for", "203.0.113.88")
            .send()
            .await
            .unwrap();
        assert_eq!(decoy_resp.status(), StatusCode::OK);
        assert!(decoy_resp.headers().get("x-oir-lane").is_none());
        let body = decoy_resp.text().await.unwrap();
        assert!(body.contains("sk_live_v2_"));
        assert!(!body.contains("oir_canary"));
        assert!(!body.contains("open-immune-rail"));
    }
}
