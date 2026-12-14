//! Local business-continuity rehearsal. No configurable target, feeds or real records.
use anyhow::{Result, ensure};
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use immune_core::{CleanLaneSigner, ForensicLedger, ImmuneState, ProtectedNetworks};
use immune_router::{InspectConfig, InspectEngine, ProxyUpstreams, build_immune_proxy_router};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

type Writes = Arc<Mutex<BTreeMap<String, usize>>>;
const SNAPSHOT: &str = "approved-synthetic-snapshot-v1";
const PATH: &str = "/work/save";

async fn start(app: Router) -> Result<String> {
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", socket.local_addr()?);
    tokio::spawn(async move {
        let _ = axum::serve(
            socket,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    Ok(url)
}

async fn save(State(writes): State<Writes>, headers: HeaderMap, body: String) -> StatusCode {
    // Origin authorization is independent of the rail's decision.
    if headers.contains_key("x-oir-clean-lane") {
        return StatusCode::BAD_GATEWAY;
    }
    if headers.get("authorization").and_then(|s| s.to_str().ok()) != Some("Bearer synthetic-user") {
        return StatusCode::UNAUTHORIZED;
    }
    *writes.lock().unwrap().entry(body).or_default() += 1;
    StatusCode::CREATED
}

async fn trial() -> Result<Value> {
    let writes = Writes::default();
    let origin = start(
        Router::new()
            .route(PATH, post(save))
            .route("/report", get(|| async { SNAPSHOT }))
            .with_state(writes.clone()),
    )
    .await?;
    let state = Arc::new(ImmuneState::new(
        ProtectedNetworks::default(),
        Arc::new(ForensicLedger::in_memory(None)),
        CleanLaneSigner::random(),
    ));
    let proxy = start(build_immune_proxy_router(
        Arc::new(InspectEngine::new(state.clone(), InspectConfig::default())),
        ProxyUpstreams {
            blue_url: origin.clone(),
            green_url: String::new(),
            decoy_url: "embedded".into(),
            trust_forwarded_for: true,
            standby_health_path: None,
            observe_only: false,
            expose_debug_headers: true,
            embedded_decoy_delay_ms: 0,
            ..Default::default()
        },
    ))
    .await?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()?;
    let lane = state.clean_lane.issue("synthetic-user", 300);
    let mut runs = vec![];
    let mut expected = BTreeMap::new();
    for stage in ["direct", "normal", "split", "restored"] {
        let base = if stage == "direct" { &origin } else { &proxy };
        let setup = Instant::now();
        if stage == "split" {
            state.split_route(PATH, "synthetic rehearsal", 300);
        }
        if stage == "restored" {
            ensure!(state.heal_route(PATH), "route restoration failed");
        }
        let setup_us = setup.elapsed().as_micros();
        let mut times = vec![];
        let mut diversions = 0;
        for i in 0..12 {
            let id = format!("{stage}-{i}");
            let mut customer = client
                .post(format!("{base}{PATH}"))
                .bearer_auth("synthetic-user")
                .header("x-forwarded-for", "192.0.2.55")
                .body(id.clone());
            if stage != "direct" {
                customer = customer.header("x-oir-clean-lane", &lane);
            }
            let other = client
                .get(format!("{base}/report"))
                .header("x-forwarded-for", "192.0.2.56");
            // Same apparent network as the authorized caller. No lane credential.
            let guest = client
                .post(format!("{base}{PATH}"))
                .header("x-forwarded-for", "192.0.2.55")
                .body("guest-must-never-be-written");
            let started = Instant::now();
            let (ack, report, visitor) =
                tokio::try_join!(customer.send(), other.send(), guest.send())?;
            ensure!(
                ack.status() == StatusCode::CREATED,
                "customer failed during {stage}"
            );
            ensure!(
                report.status().is_success() && report.text().await? == SNAPSHOT,
                "report mismatch"
            );
            if stage == "split" {
                ensure!(
                    visitor
                        .headers()
                        .get("x-oir-lane")
                        .and_then(|v| v.to_str().ok())
                        == Some("DECOY_EMBEDDED"),
                    "visitor missed diversion"
                );
                diversions += 1;
            } else {
                ensure!(
                    visitor.status() == StatusCode::UNAUTHORIZED,
                    "origin authentication changed"
                );
            }
            visitor.bytes().await?;
            times.push(started.elapsed().as_micros());
            expected.insert(id, 1usize);
            ensure!(
                *writes.lock().unwrap() == expected,
                "origin write missing, duplicated or unauthorized"
            );
        }
        times.sort_unstable();
        runs.push(
            json!({"stage":stage,"rounds":times.len(),"diversions":diversions,
            "three_request_round_us":times,"transition_us":setup_us}),
        );
    }
    let chain = state.ledger.verify_chain();
    ensure!(
        chain.valid && chain.event_count >= 2,
        "missing or invalid local audit chain"
    );
    Ok(
        json!({"schema":"oir.continuity.v1","environment":"synthetic loopback only",
        "observed_once":expected.len(),"unchanged_reads":48,"unauthorized_writes":0,
        "forensic_events":chain.event_count,"head_hash":chain.head_hash,"stages":runs}),
    )
}

#[tokio::main]
async fn main() -> Result<()> {
    println!("{}", serde_json::to_string_pretty(&trial().await?)?);
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn preserves_work_through_split_and_restore() {
    assert_eq!(trial().await.unwrap()["observed_once"], 48);
}
