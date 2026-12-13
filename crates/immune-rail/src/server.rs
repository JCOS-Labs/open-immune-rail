//! Localhost Axum REST control plane (`immune-rail serve --bind 127.0.0.1:8797`).

use std::fs::File;
use std::io::Read;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::registry::ImmuneCommandRegistry;

pub const MAX_HTTP_BODY_BYTES: usize = 32 * 1024 * 1024;

static BINARY_SHA256: OnceLock<Option<String>> = OnceLock::new();

pub fn current_binary_sha256() -> Option<String> {
    BINARY_SHA256
        .get_or_init(|| {
            let exe = std::env::current_exe().ok()?;
            let mut file = File::open(exe).ok()?;
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = file.read(&mut buf).ok()?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Some(hex::encode(hasher.finalize()))
        })
        .clone()
}

pub fn control_secret() -> anyhow::Result<String> {
    let token = std::env::var("OIR_CONTROL_TOKEN").unwrap_or_default();
    anyhow::ensure!(
        token.len() >= 32 && token.bytes().all(|b| b.is_ascii_graphic()),
        "set OIR_CONTROL_TOKEN to a random secret of at least 32 printable characters"
    );
    Ok(token)
}

pub fn local_bind(address: &str) -> anyhow::Result<std::net::SocketAddr> {
    let addr = address.parse::<std::net::SocketAddr>()?;
    anyhow::ensure!(
        addr.ip().is_loopback(),
        "control and trusted local connections require a loopback address"
    );
    Ok(addr)
}

async fn authorize(
    State(expected): State<[u8; 32]>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    use subtle::ConstantTimeEq;
    let Some(bearer) = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let actual: [u8; 32] = Sha256::digest(bearer.as_bytes()).into();
    if !bool::from(actual.ct_eq(&expected)) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(req).await
}

pub fn build_control_router(registry: Arc<ImmuneCommandRegistry>, secret: &str) -> Router {
    let digest: [u8; 32] = Sha256::digest(secret.as_bytes()).into();
    Router::new()
        .route("/health", get(health_handler))
        .route("/tools", get(list_tools_handler))
        .route("/tools/{name}", post(invoke_tool_handler))
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .layer(axum::middleware::from_fn_with_state(digest, authorize))
        .with_state(registry)
}

async fn health_handler(State(reg): State<Arc<ImmuneCommandRegistry>>) -> Json<Value> {
    let t0 = Instant::now();
    let chain = reg.state.ledger.verify_chain();
    Json(json!({
        "status": if chain.valid { "healthy" } else { "invalid_ledger" },
        "service": "open-immune-rail",
        "version": env!("CARGO_PKG_VERSION"),
        "active_cell": reg.state.active_cell(),
        "yara_rule_count": reg.av.rule_count(),
        "tool_count": reg.descriptors().len(),
        "forensic_chain_valid": chain.valid,
        "checkpoint": reg.state.ledger.checkpoint(),
        "binary_sha256": current_binary_sha256(),
        "elapsed_ms": (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
    }))
}

async fn list_tools_handler(State(reg): State<Arc<ImmuneCommandRegistry>>) -> Json<Value> {
    Json(json!({
        "tools": reg.descriptors(),
        "binary_sha256": current_binary_sha256(),
    }))
}

async fn invoke_tool_handler(
    State(reg): State<Arc<ImmuneCommandRegistry>>,
    Path(name): Path<String>,
    Json(payload): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let t0 = Instant::now();
    let resolved = reg
        .descriptors()
        .into_iter()
        .find(|d| d.name == name || d.name.replace('.', "_") == name)
        .map(|d| d.name)
        .unwrap_or(name);

    let reg_worker = Arc::clone(&reg);
    let resolved_worker = resolved.clone();
    let join_res =
        tokio::task::spawn_blocking(move || reg_worker.execute(&resolved_worker, &payload)).await;

    let elapsed_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;
    let bin_sha = current_binary_sha256();

    match join_res {
        Ok(Ok(result)) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "tool": resolved,
                "elapsed_ms": elapsed_ms,
                "binary_sha256": bin_sha,
                "result": result,
            })),
        ),
        Ok(Err(err)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "tool": resolved,
                "elapsed_ms": elapsed_ms,
                "binary_sha256": bin_sha,
                "error": format!("{err:#}"),
            })),
        ),
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "ok": false,
                "tool": resolved,
                "elapsed_ms": elapsed_ms,
                "error": format!("worker panic: {join_err}"),
            })),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn control_requires_loopback_and_token() {
        assert!(local_bind("0.0.0.0:8797").is_err());
        assert!(local_bind("[::]:8797").is_err());
        assert!(local_bind("[::1]:8797").is_ok());
        let (state, av) = crate::build_core_services(None, None).unwrap();
        let app = build_control_router(
            Arc::new(ImmuneCommandRegistry::new(state, av)),
            "synthetic-test-only",
        );
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", socket.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        for path in ["/health", "/tools", "/tools/immune_status"] {
            let r = if path.ends_with("status") {
                client.post(format!("{url}{path}"))
            } else {
                client.get(format!("{url}{path}"))
            };
            assert_eq!(r.send().await.unwrap().status(), 401);
        }
        let r = client.get(format!("{url}/health"));
        assert_eq!(
            r.try_clone()
                .unwrap()
                .bearer_auth("wrong")
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        let response = r.bearer_auth("synthetic-test-only").send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.json::<Value>().await.unwrap()["checkpoint"]["event_count"],
            0
        );
    }
}
