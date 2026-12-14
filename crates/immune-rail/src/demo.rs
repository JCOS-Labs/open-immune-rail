//! `immune-rail demo`: 1-command self-contained live cyber-warfare simulation.
//!
//! Spins up real localhost `Blue`, `Green`, `Decoy`, and `Immune Proxy` servers on
//! ephemeral TCP ports and executes 7 live HTTP attack & continuity stages over real
//! sockets, checking example responses and triple-signature chain integrity.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Result, ensure};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};

use immune_core::state::CLEAN_LANE_HEADER;
use immune_core::{ActiveCell, CleanLaneSigner, ForensicLedger, ImmuneState, ProtectedNetworks};
use immune_decoy::{DecoyConfig, build_decoy_router};
use immune_router::{InspectConfig, InspectEngine, ProxyUpstreams, build_immune_proxy_router};

pub async fn run_live_demo() -> Result<Value> {
    println!("=========================================================================");
    println!("  open-immune-rail v1.0.0 — LOCAL DEFENSE AND RECOVERY CHECK");
    println!("=========================================================================");

    // 1. Boot mock Blue & Green production cells + separate loopback Decoy + Immune Proxy
    let blue_app = Router::new()
        .route(
            "/api/orders",
            get(|| async { Json(json!({"cell": "BLUE", "orders": [101, 102]})) }),
        )
        .route(
            "/api/public/intake",
            get(|| async { Json(json!({"cell": "BLUE", "intake": "open"})) }),
        )
        .route(
            "/api/zeroday/leak",
            get(|| async {
                "HTTP_DUMP:\n-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgw...\n"
            }),
        )
        .fallback(get(|| async { Json(json!({"cell": "BLUE", "ok": true})) }));

    let green_app = Router::new()
        .route(
            "/api/orders",
            get(|| async { Json(json!({"cell": "GREEN", "orders": [101, 102]})) }),
        )
        .route(
            "/api/public/intake",
            get(|| async { Json(json!({"cell": "GREEN", "intake": "open"})) }),
        )
        .fallback(get(|| async { Json(json!({"cell": "GREEN", "ok": true})) }));

    let blue_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let blue_addr = blue_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(blue_listener, blue_app).await;
    });

    let green_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let green_addr = green_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(green_listener, green_app).await;
    });

    let ledger = Arc::new(ForensicLedger::in_memory(None));
    let state = Arc::new(ImmuneState::new(
        ProtectedNetworks::default(),
        ledger.clone(),
        CleanLaneSigner::random(),
    ));

    // Exercise a separate registry like the two-container installation.
    let decoy_router = build_decoy_router(
        Arc::new(ImmuneState::new(
            ProtectedNetworks::default(),
            Arc::new(ForensicLedger::in_memory(None)),
            CleanLaneSigner::random(),
        )),
        DecoyConfig {
            max_tarpit_slots: 8,
            tarpit_delay_ms: 10,
        },
    );
    let decoy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let decoy_addr = decoy_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(
            decoy_listener,
            decoy_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let engine = Arc::new(InspectEngine::new(
        state.clone(),
        InspectConfig {
            auto_split_distinct_ips: 3,
            max_distinct_paths_per_ip_window: 5,
            ..Default::default()
        },
    ));
    let proxy_router = build_immune_proxy_router(
        engine,
        ProxyUpstreams {
            blue_url: format!("http://{blue_addr}"),
            green_url: format!("http://{green_addr}"),
            decoy_url: format!("http://{decoy_addr}"),
            trust_forwarded_for: true,
            observe_only: false,
            standby_health_path: Some("/health".into()),
            expose_debug_headers: true,
            embedded_decoy_delay_ms: 0,
            ..Default::default()
        },
    );
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = proxy_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(
            proxy_listener,
            proxy_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let base = format!("http://{proxy_addr}");
    let client = reqwest::Client::builder().no_proxy().build()?;

    // STAGE 1: Clean baseline customer traffic
    let r1 = client
        .get(format!("{base}/api/orders"))
        .header("x-forwarded-for", "198.51.100.10")
        .send()
        .await?;
    let lane1 = r1
        .headers()
        .get("x-oir-lane")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    ensure!(
        lane1 == "CLEAN_BLUE",
        "Stage 1 expected CLEAN_BLUE, got {lane1}"
    );
    println!("[PASS] Stage 1 (Baseline Continuity): Legitimate customer -> {lane1}");

    // STAGE 2: ARTEX Canary Probe (/.env) -> Shunted to Cognitive Mirage Decoy + Watermarked Honey-Token
    let r2 = client
        .get(format!("{base}/.env"))
        .header("x-forwarded-for", "203.0.113.5")
        .header("user-agent", "ARTEX-Offensive-Agent/2.4")
        .send()
        .await?;
    let lane2 = r2
        .headers()
        .get("x-oir-lane")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body2 = r2.text().await?;
    ensure!(
        lane2 == "DECOY_QUARANTINE",
        "Stage 2 expected DECOY_QUARANTINE"
    );
    let token = body2
        .lines()
        .find_map(|l| l.strip_prefix("VAULT_BOOTSTRAP_TOKEN="))
        .unwrap_or("")
        .trim()
        .to_string();
    ensure!(
        token.starts_with("sk_live_v2_"),
        "Stage 2 expected honey-token"
    );
    println!(
        "[PASS] Stage 2 (External decoy): synthetic request diverted -> minted {}",
        &token[..22]
    );

    // STAGE 3: Adversary rotates to brand-new IP & replays stolen honey-token on /api/orders
    let r3 = client
        .get(format!("{base}/api/orders"))
        .header("x-forwarded-for", "198.51.100.99")
        .header("authorization", format!("Bearer {token}"))
        .send()
        .await?;
    let lane3 = r3
        .headers()
        .get("x-oir-lane")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    ensure!(
        lane3 == "DECOY_QUARANTINE",
        "Stage 3 expected DECOY_QUARANTINE"
    );
    println!(
        "[PASS] Stage 3 (Cross-IP Honey-Token Tracking): Rotated IP 198.51.100.99 matched -> {lane3}"
    );

    // STAGE 4: Frontier AI Zero-Day Exploration Sweep (0 static exploit signatures!)
    let mut lane4 = String::new();
    for idx in 1..=5 {
        let resp = client
            .get(format!("{base}/api/v2/discover_endpoint_{idx}"))
            .header("x-forwarded-for", "203.0.113.77")
            .header("user-agent", "Frontier-Model-7-Agent")
            .send()
            .await?;
        lane4 = resp
            .headers()
            .get("x-oir-lane")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
    }
    ensure!(
        lane4 == "DECOY_QUARANTINE",
        "Stage 4 expected DECOY_QUARANTINE"
    );
    println!(
        "[PASS] Stage 4 (Route exploration signal): synthetic route burst detected -> {lane4}"
    );

    // STAGE 5: Distributed Botnet Swarm on /api/public/intake -> Surgical Route Split (Wall Off & Continue!)
    for bot in 1..=3 {
        let _ = client
            .get(format!("{base}/api/public/intake?file=../../etc/passwd"))
            .header("x-forwarded-for", format!("203.0.113.10{bot}"))
            .send()
            .await?;
    }
    // Unauthenticated new external IP on attacked route -> shunted!
    let r5_unauth = client
        .get(format!("{base}/api/public/intake"))
        .header("x-forwarded-for", "198.51.100.150")
        .send()
        .await?;
    ensure!(
        r5_unauth.headers().get("x-oir-lane").unwrap() == "DECOY_QUARANTINE",
        "Stage 5 unauth on split route must shunt"
    );
    // Authenticated Clean-Lane user on THE SAME attacked route -> responded as expected
    let clean_tok = state.clean_lane.issue("customer:verified", 300);
    let r5_clean = client
        .get(format!("{base}/api/public/intake"))
        .header("x-forwarded-for", "198.51.100.151")
        .header(CLEAN_LANE_HEADER, &clean_tok)
        .send()
        .await?;
    ensure!(
        r5_clean.headers().get("x-oir-lane").unwrap() == "CLEAN_BLUE",
        "Stage 5 verified clean-lane user must stay live"
    );
    // Unrelated route /api/orders for normal users -> responded as expected
    let r5_orders = client
        .get(format!("{base}/api/orders"))
        .header("x-forwarded-for", "198.51.100.152")
        .send()
        .await?;
    ensure!(
        r5_orders.headers().get("x-oir-lane").unwrap() == "CLEAN_BLUE",
        "Stage 5 expected orders on Blue"
    );
    println!(
        "[PASS] Stage 5 (Surgical Route Split): /api/public/intake walled off; Clean-Lane & /api/orders responded as expected"
    );

    // STAGE 6: Withhold a sample and time recovery on the next request.
    let started = std::time::Instant::now();
    let r6_exfil = client
        .get(format!("{base}/api/zeroday/leak"))
        .header("x-forwarded-for", "203.0.113.222")
        .send()
        .await?;
    let lane6 = r6_exfil
        .headers()
        .get("x-oir-lane")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body6 = r6_exfil.text().await?;
    ensure!(
        lane6 == "EXFIL_CIRCUIT_BREAKER_SEVERED" && !body6.contains("PRIVATE KEY"),
        "Stage 6 must sever private key exfiltration!"
    );
    ensure!(
        state.active_cell() == ActiveCell::Green,
        "Stage 6 must auto-failover from Blue to Green!"
    );

    // Check the next response from Green.
    let r6_green = client
        .get(format!("{base}/api/orders"))
        .header("x-forwarded-for", "198.51.100.10")
        .send()
        .await?;
    let recovery_ms = started.elapsed().as_secs_f64() * 1000.0;
    let lane6_green = r6_green
        .headers()
        .get("x-oir-lane")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    ensure!(
        lane6_green == "CLEAN_GREEN",
        "Stage 6 post-failover traffic must hit CLEAN_GREEN"
    );
    ensure!(
        r6_green.status().is_success() && r6_green.json::<Value>().await?["cell"] == "GREEN",
        "Expected a successful response from the actual Green backend"
    );
    println!(
        "[PASS] Stage 6: sample blocked, next Green response headers received in {recovery_ms:.2} ms including both requests"
    );

    // STAGE 7: Triple-Anchor Post-Quantum Forensic Ledger Verification
    let chain = ledger.verify_chain();
    ensure!(chain.valid, "Stage 7 PQC forensic chain must verify");
    println!(
        "[PASS] Stage 7 (Local ledger): {} events verified under {}",
        chain.event_count, chain.crypto_suite
    );
    println!("=========================================================================");
    println!("  RESULT: 7/7 LOCAL SCENARIOS PASSED");
    println!("=========================================================================");

    Ok(json!({
        "passed": true,
        "two_request_recovery_ms": recovery_ms,
        "stages_passed": 7,
        "metrics": state.metrics_snapshot(),
        "forensic_chain": chain,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn live_7_stage_demo_simulation_passes_end_to_end() {
        let res = run_live_demo().await.unwrap();
        assert_eq!(res["passed"], true);
        assert_eq!(res["stages_passed"], 7);
    }
}
