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

pub fn build_control_router(registry: Arc<ImmuneCommandRegistry>) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/tools", get(list_tools_handler))
        .route("/tools/{name}", post(invoke_tool_handler))
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .with_state(registry)
}

async fn health_handler(State(reg): State<Arc<ImmuneCommandRegistry>>) -> Json<Value> {
    let t0 = Instant::now();
    let chain = reg.state.ledger.verify_chain();
    Json(json!({
        "status": "healthy",
        "service": "open-immune-rail",
        "version": env!("CARGO_PKG_VERSION"),
        "active_cell": reg.state.active_cell(),
        "yara_rule_count": reg.av.rule_count(),
        "tool_count": reg.descriptors().len(),
        "forensic_chain_valid": chain.valid,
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
    let join_res = tokio::task::spawn_blocking(move || {
        reg_worker.execute(&resolved_worker, &payload)
    })
    .await;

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
