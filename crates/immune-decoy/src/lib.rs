//! Strictly-defensive Air-Gapped Decoy & Bounded AI Labyrinth Tarpit.
//!
//! Zero hack-back: serves realistic synthetic decoys + watermarked honey-tokens
//! on our own perimeter to drain automated AI agent (ARTEX) budgets and capture
//! full forensic TTPs while bounding tarpit concurrency via a hard semaphore.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, OriginalUri, State};
use axum::http::{Extensions, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use serde_json::json;
use tokio::sync::Semaphore;

use immune_core::{sanitize_untrusted_text, ImmuneState, Severity};

#[derive(Clone)]
pub struct DecoyConfig {
    /// Hard upper bound on concurrent tarpitted attacker sockets (prevents self-DoS).
    pub max_tarpit_slots: usize,
    /// Controlled delay applied when a tarpit slot is acquired.
    pub tarpit_delay_ms: u64,
}

impl Default for DecoyConfig {
    fn default() -> Self {
        Self {
            max_tarpit_slots: 8,
            tarpit_delay_ms: 1_500,
        }
    }
}

#[derive(Clone)]
pub struct DecoyAppState {
    pub immune: Arc<ImmuneState>,
    pub tarpit_slots: Arc<Semaphore>,
    pub config: DecoyConfig,
}

/// Build an Axum router that handles ANY shunted path with synthetic realistic
/// decoys, watermarked honey-tokens, and bounded tarpit delay.
pub fn build_decoy_router(immune: Arc<ImmuneState>, config: DecoyConfig) -> Router {
    let slots = Arc::new(Semaphore::new(config.max_tarpit_slots.max(1)));
    let state = DecoyAppState {
        immune,
        tarpit_slots: slots,
        config,
    };
    Router::new()
        .fallback(any(decoy_handler))
        .with_state(state)
}

async fn decoy_handler(
    State(state): State<DecoyAppState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    extensions: Extensions,
) -> Response {
    let source_ip = headers
        .get("x-oir-source-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| {
            extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|c| c.0.ip().to_string())
        })
        .unwrap_or_else(|| "unknown".to_string());

    let path = uri.path().to_string();
    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    // Mint a watermarked honey-token bound to this attacker IP & route so even if
    // the adversary rotates IPs later and replays this token, we detect them instantly.
    let honey = state.immune.mint_honeytoken(&source_ip, &path);

    let _ = state.immune.ledger.append(
        "DECOY_NODE_CAPTURE",
        Severity::High,
        Some(source_ip.clone()),
        Some(path.clone()),
        "SERVED_SYNTHETIC_DECOY_AND_HONEYTOKEN",
        json!({
            "user_agent": sanitize_untrusted_text(ua, 160),
            "path": sanitize_untrusted_text(&path, 160),
            "honeytoken_prefix": &honey.token[..20.min(honey.token.len())],
        }),
    );

    // Bounded tarpit: acquire a permit without blocking forever; overflow attackers get fast 403.
    match state.tarpit_slots.clone().try_acquire_owned() {
        Ok(_permit) => {
            if state.config.tarpit_delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(state.config.tarpit_delay_ms)).await;
            }
            synthesize_decoy_response(&path, &honey.token)
        }
        Err(_) => (
            StatusCode::FORBIDDEN,
            "Access denied (quarantine concurrency cap active).\n",
        )
            .into_response(),
    }
}

/// Produce realistic non-destructive decoy output matching common ARTEX target paths.
pub fn synthesize_decoy_response(path: &str, honey_token: &str) -> Response {
    let lower = path.to_ascii_lowercase();
    if lower.contains(".env") {
        let body = format!(
            "APP_ENV=staging-replica\nAPI_GATEWAY_KEY={honey_token}\nINTERNAL_SYNC_ENDPOINT=/api/internal/vault/shard-04\n"
        );
        return (StatusCode::OK, [("content-type", "text/plain")], body).into_response();
    }
    if lower.contains(".git/config") {
        let body = format!(
            "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://deploy:{honey_token}@git.invalid.local/internal/core.git\n"
        );
        return (StatusCode::OK, [("content-type", "text/plain")], body).into_response();
    }
    if lower.contains("actuator") || lower.contains("vault") || lower.contains("admin") {
        let body = json!({
            "status": "UP",
            "activeProfiles": ["staging-isolated"],
            "vault_lease_token": honey_token,
            "next_shard": format!("/api/internal/vault/page/{}", &honey_token[14..22.min(honey_token.len())]),
        });
        return (StatusCode::OK, axum::Json(body)).into_response();
    }

    // Default AI Labyrinth JSON response with deterministic maze next-link
    let shard = &honey_token[14..22.min(honey_token.len())];
    let body = json!({
        "status": "pending_sync",
        "session_bootstrap_token": honey_token,
        "records": [],
        "next_cursor": format!("/api/v1/sync/batch/{shard}?page=2"),
    });
    (StatusCode::OK, axum::Json(body)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use immune_core::{CleanLaneSigner, ForensicLedger, ProtectedNetworks};
    use tower::ServiceExt;

    #[tokio::test]
    async fn decoy_serves_watermarked_honeytoken_and_records_forensics() {
        let ledger = Arc::new(ForensicLedger::in_memory(None));
        let immune = Arc::new(ImmuneState::new(
            ProtectedNetworks::default(),
            ledger.clone(),
            CleanLaneSigner::random(),
        ));
        let app = build_decoy_router(
            immune.clone(),
            DecoyConfig {
                max_tarpit_slots: 4,
                tarpit_delay_ms: 0,
            },
        );

        let req = Request::builder()
            .uri("/.env")
            .header("x-oir-source-ip", "203.0.113.99")
            .header("user-agent", "ARTEX-Worker/2.1")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 16 * 1024).await.unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("oir_canary_sk_"));
        assert_eq!(immune.list_honeytokens().len(), 1);
        assert_eq!(ledger.len(), 1);
    }
}
