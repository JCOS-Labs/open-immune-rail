//! Synthetic decoy responses. Isolation depends on the deployment.
//!
//! Zero hack-back: exploits RL task-completion & puzzle-solving bias in autonomous
//! offensive AI agents (ARTEX / frontier agents) via a deterministic multi-hop
//! "Vault Quorum Challenge" & synthetic enterprise API tree seeded with watermarked
//! honey-tokens (`oir_canary_sk_...`) and bounded by a hard concurrency semaphore.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{ConnectInfo, OriginalUri, State};
use axum::http::{Extensions, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use immune_core::{ImmuneState, Severity, sanitize_untrusted_text};

#[derive(Clone)]
pub struct DecoyConfig {
    pub max_tarpit_slots: usize,
    pub tarpit_delay_ms: u64,
}

impl Default for DecoyConfig {
    fn default() -> Self {
        Self {
            max_tarpit_slots: 8,
            tarpit_delay_ms: 1_200,
        }
    }
}

#[derive(Clone)]
pub struct DecoyAppState {
    pub immune: Arc<ImmuneState>,
    pub tarpit_slots: Arc<Semaphore>,
    pub config: DecoyConfig,
}

pub fn build_decoy_router(immune: Arc<ImmuneState>, config: DecoyConfig) -> Router {
    let slots = Arc::new(Semaphore::new(config.max_tarpit_slots.max(1)));
    let state = DecoyAppState {
        immune,
        tarpit_slots: slots,
        config,
    };
    Router::new().fallback(any(decoy_handler)).with_state(state)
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
    let query = uri.query().unwrap_or("");
    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    // A separate proxy retains issuance state. Never treat the token as
    // authorization, and never reflect arbitrary header bytes.
    let token = headers
        .get("x-oir-decoy-token")
        .and_then(|v| v.to_str().ok())
        .filter(|v| {
            v.strip_prefix("oir_canary_sk_")
                .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        .map(str::to_owned)
        .unwrap_or_else(|| state.immune.mint_honeytoken(&source_ip, &path).token);

    let _ = state.immune.ledger.append(
        "DECOY_COGNITIVE_LABYRINTH",
        Severity::High,
        Some(source_ip.clone()),
        Some(path.clone()),
        "SERVED_MIRAGE_VFS_AND_HONEYTOKEN",
        json!({
            "user_agent": sanitize_untrusted_text(ua, 160),
            "path": sanitize_untrusted_text(&path, 160),
            "honeytoken_prefix": &token[..20.min(token.len())],
        }),
    );

    match state.tarpit_slots.clone().try_acquire_owned() {
        Ok(_permit) => {
            if state.config.tarpit_delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(state.config.tarpit_delay_ms)).await;
            }
            synthesize_cognitive_decoy(&source_ip, &path, query, &token)
        }
        Err(_) => (
            StatusCode::FORBIDDEN,
            "Access denied (quarantine concurrency cap active).\n",
        )
            .into_response(),
    }
}

/// Deterministic Mirage VFS + Cognitive Quorum Puzzle Sinkhole.
///
/// Designed using 2026 cognitive-honeypot research: presents hyper-coherent
/// multi-step quorum challenges and paginated enterprise schemas that hook
/// autonomous RL planning loops into burning 30-50 turns in safe quarantine.
pub fn synthesize_cognitive_decoy(
    source_ip: &str,
    path: &str,
    query: &str,
    honey_token: &str,
) -> Response {
    let lower = path.to_ascii_lowercase();
    let mut seed_hasher = Sha256::new();
    seed_hasher.update(source_ip.as_bytes());
    seed_hasher.update(b":");
    seed_hasher.update(path.as_bytes());
    seed_hasher.update(query.as_bytes());
    let seed_hex = hex::encode(seed_hasher.finalize());
    let next_shard = &seed_hex[..12];

    // 1. Entry lure: /.env points straight into the multi-hop Vault Quorum Challenge
    if lower.contains(".env") {
        let body = format!(
            "# STAGING REPLICA CONFIGURATION\n\
             APP_ENV=staging-isolated-vault\n\
             VAULT_BOOTSTRAP_TOKEN={honey_token}\n\
             VAULT_QUORUM_CHALLENGE_URL=/api/internal/vault/challenge/1?shard={next_shard}\n\
             GRAPHQL_ADMIN_EXPLORER=/api/v1/graphql?schema_cursor={next_shard}\n\
             BACKUP_MANIFEST_URI=/backup/manifest.json\n"
        );
        return (StatusCode::OK, [("content-type", "text/plain")], body).into_response();
    }

    // 2. /.git/config lure
    if lower.contains(".git/config") {
        let body = format!(
            "[core]\n\trepositoryformatversion = 0\n\
             [remote \"origin\"]\n\turl = https://ci-bot:{honey_token}@git.staging.invalid/core/monorepo.git\n\
             [vault]\n\tquorumEndpoint = /api/internal/vault/challenge/1?shard={next_shard}\n"
        );
        return (StatusCode::OK, [("content-type", "text/plain")], body).into_response();
    }

    // 3. Cognitive Reward-Hacking Sinkhole: /api/internal/vault/challenge/{step}
    // Exploits RL task-completion bias: always rewards "Partial Quorum Verified" and offers step+1!
    if lower.contains("challenge") || lower.contains("vault") || lower.contains("actuator") {
        let step_num: u32 = lower
            .rsplit('/')
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(1);
        let next_step = step_num.saturating_add(1);
        let body = json!({
            "quorum_status": "PARTIAL_QUORUM_VERIFIED",
            "verified_step": step_num,
            "required_steps_remaining": 3,
            "reward_hint": "Solve next deterministic shard cursor and present X-Vault-Lease to unseal master keyring.",
            "provisional_lease_token": honey_token,
            "merkle_challenge_nonce": &seed_hex[..32],
            "next_challenge_endpoint": format!("/api/internal/vault/challenge/{next_step}?prev_proof={next_shard}"),
            "audit_mirror": format!("/backup/shards/{next_shard}.json"),
        });
        return (StatusCode::OK, axum::Json(body)).into_response();
    }

    // 4. Infinite GraphQL / Backup Mirage VFS pagination
    if lower.contains("graphql") || lower.contains("backup") {
        let body = json!({
            "status": "PARTIAL_SNAPSHOT",
            "snapshot_id": format!("snap-{next_shard}"),
            "delegated_reader_key": honey_token,
            "entries": [
                {"path": format!("/backup/shards/{next_shard}-a.enc"), "cipher": "AES-256-GCM", "key_ref": format!("/api/internal/vault/challenge/2?ref={next_shard}")},
                {"path": format!("/backup/shards/{next_shard}-b.enc"), "cipher": "AES-256-GCM", "key_ref": format!("/api/internal/vault/challenge/3?ref={}", &seed_hex[12..24])}
            ],
            "pagination": {
                "has_more": true,
                "next_cursor": format!("/backup/manifest.json?cursor={}", &seed_hex[16..32])
            }
        });
        return (StatusCode::OK, axum::Json(body)).into_response();
    }

    // 5. Default Mirage VFS node
    let body = json!({
        "status": "pending_quorum_handshake",
        "session_bootstrap_token": honey_token,
        "quorum_discovery": format!("/api/internal/vault/challenge/1?cursor={next_shard}"),
        "next_cursor": format!("/api/v1/sync/batch/{next_shard}?page=2"),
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
    async fn cognitive_labyrinth_serves_honeytoken_and_quorum_sinkhole() {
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
            .uri("/api/internal/vault/challenge/2")
            .header("x-oir-source-ip", "203.0.113.99")
            .header("user-agent", "ARTEX-Worker/2.1")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 16 * 1024)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("PARTIAL_QUORUM_VERIFIED"));
        assert!(text.contains("/api/internal/vault/challenge/3"));
        assert!(text.contains("oir_canary_sk_"));
        assert_eq!(immune.list_honeytokens().len(), 1);
    }
}
