//! Unified 17-tool registry powering CLI, localhost Axum REST (:8797), and MCP stdio (`open-immune-rail`).

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use immune_av::sockets::DEFAULT_SENSITIVE_PORTS;
use immune_av::{
    FileBaseline, YaraAvEngine, audit_listening_sockets, create_baseline, verify_baseline,
};
use immune_core::{ImmuneState, QuarantineAction, Severity};
use immune_intel::ThreatIntelClient;
use immune_router::{InspectConfig, InspectEngine, RequestContext};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDescriptor {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

pub struct ImmuneCommandRegistry {
    pub state: Arc<ImmuneState>,
    pub av: Arc<YaraAvEngine>,
    pub router: Arc<InspectEngine>,
    pub intel: Arc<ThreatIntelClient>,
}

impl ImmuneCommandRegistry {
    pub fn new(state: Arc<ImmuneState>, av: Arc<YaraAvEngine>) -> Self {
        let router = Arc::new(InspectEngine::new(state.clone(), InspectConfig::default()));
        let intel = Arc::new(ThreatIntelClient::new());
        Self {
            state,
            av,
            router,
            intel,
        }
    }

    pub fn descriptors(&self) -> Vec<ToolDescriptor> {
        vec![
            ToolDescriptor {
                name: "immune.status".into(),
                description: "Return live immune system status: active Blue/Green cell, real-time metrics, YARA-X rule count, quarantined IPs, dynamic antigens, split routes, honey-tokens, and local ledger verification.".into(),
                input_schema: json!({"type": "object", "properties": {}}),
            },
            ToolDescriptor {
                name: "immune.sync_intel".into(),
                description: "Pull live zero-API-key threat feeds right now (CISA KEV, Spamhaus DROP, abuse.ch Feodo C2, SANS ISC DShield) and auto-synthesize dynamic runtime antigens & CIDR blocks.".into(),
                input_schema: json!({"type": "object", "properties": {}}),
            },
            ToolDescriptor {
                name: "immune.audit_deps".into(),
                description: "Audit local Cargo.lock, package-lock.json, and requirements.txt under `root` live against Google OSV.dev (zero API key) and auto-synthesize HTTP antigens from matching advisories.".into(),
                input_schema: json!({
                    "type": "object",
                    "required": ["root"],
                    "properties": {"root": {"type": "string"}}
                }),
            },
            ToolDescriptor {
                name: "immune.upsert_antigen".into(),
                description: "Inject a custom live HTTP runtime antigen pattern into `immune-router` without a process restart.".into(),
                input_schema: json!({
                    "type": "object",
                    "required": ["id", "pattern"],
                    "properties": {
                        "id": {"type": "string"},
                        "cve_or_ref": {"type": "string"},
                        "pattern": {"type": "string"},
                        "score": {"type": "integer"}
                    }
                }),
            },
            ToolDescriptor {
                name: "immune.inspect_request".into(),
                description: "Evaluate a request and update the live detector state. Can trigger quarantine.".into(),
                input_schema: json!({
                    "type": "object",
                    "required": ["source_ip", "method", "path"],
                    "properties": {
                        "source_ip": {"type": "string"},
                        "method": {"type": "string"},
                        "path": {"type": "string"},
                        "query": {"type": "string"},
                        "user_agent": {"type": "string"},
                        "ja4": {"type": "string"},
                        "authorization": {"type": "string"},
                        "clean_lane_token": {"type": "string"},
                        "body_preview": {"type": "string"}
                    }
                }),
            },
            ToolDescriptor {
                name: "immune.scan_bytes".into(),
                description: "Scan raw UTF-8 text or payload bytes against the live VirusTotal YARA-X ruleset.".into(),
                input_schema: json!({
                    "type": "object",
                    "required": ["content"],
                    "properties": {
                        "label": {"type": "string"},
                        "content": {"type": "string"}
                    }
                }),
            },
            ToolDescriptor {
                name: "immune.scan_path".into(),
                description: "Scan a file or directory recursively with VirusTotal YARA-X rules (default max 8 MiB per file).".into(),
                input_schema: json!({
                    "type": "object",
                    "required": ["path"],
                    "properties": {
                        "path": {"type": "string"},
                        "max_file_bytes": {"type": "integer"}
                    }
                }),
            },
            ToolDescriptor {
                name: "immune.baseline_create".into(),
                description: "Create a signed SHA-256 integrity baseline manifest for a directory (e.g. Python site-packages/*.pth or backend source).".into(),
                input_schema: json!({
                    "type": "object",
                    "required": ["root"],
                    "properties": {
                        "root": {"type": "string"},
                        "extensions": {"type": "array", "items": {"type": "string"}}
                    }
                }),
            },
            ToolDescriptor {
                name: "immune.baseline_verify".into(),
                description: "Verify current filesystem state against a previously created FileBaseline JSON object.".into(),
                input_schema: json!({
                    "type": "object",
                    "required": ["baseline"],
                    "properties": {"baseline": {"type": "object"}}
                }),
            },
            ToolDescriptor {
                name: "immune.audit_sockets".into(),
                description: "Audit live host listening TCP sockets and flag sensitive ports bound to wildcard 0.0.0.0 or ::.".into(),
                input_schema: json!({"type": "object", "properties": {}}),
            },
            ToolDescriptor {
                name: "immune.quarantine_ip".into(),
                description: "Quarantine a hostile IP to SHUNT_TO_DECOY or DROP_EDGE (refuses protected loopback/Tailscale IPs under local policy).".into(),
                input_schema: json!({
                    "type": "object",
                    "required": ["ip", "reason"],
                    "properties": {
                        "ip": {"type": "string"},
                        "action": {"type": "string", "enum": ["SHUNT_TO_DECOY", "DROP_EDGE"]},
                        "reason": {"type": "string"},
                        "ttl_seconds": {"type": "integer"}
                    }
                }),
            },
            ToolDescriptor {
                name: "immune.unblock_ip".into(),
                description: "Remove an IP address from the live quarantine table.".into(),
                input_schema: json!({
                    "type": "object",
                    "required": ["ip"],
                    "properties": {"ip": {"type": "string"}}
                }),
            },
            ToolDescriptor {
                name: "immune.split_route".into(),
                description: "Divert guest traffic for a route prefix. Signed lane credentials and protected networks receive separate treatment.".into(),
                input_schema: json!({
                    "type": "object",
                    "required": ["route_prefix", "reason"],
                    "properties": {
                        "route_prefix": {"type": "string"},
                        "reason": {"type": "string"},
                        "ttl_seconds": {"type": "integer"}
                    }
                }),
            },
            ToolDescriptor {
                name: "immune.heal_route".into(),
                description: "Restore a previously split-isolated route back to normal clean routing.".into(),
                input_schema: json!({
                    "type": "object",
                    "required": ["route_prefix"],
                    "properties": {"route_prefix": {"type": "string"}}
                }),
            },
            ToolDescriptor {
                name: "immune.failover_cell".into(),
                description: "Privileged override. Select a verified destination explicitly. This skips readiness checks. Repeating the same target leaves it active.".into(),
                input_schema: json!({
                    "type": "object",
                    "required": ["target", "reason"],
                    "properties": {"target": {"type": "string", "enum":["BLUE","GREEN"]}, "reason": {"type": "string","minLength":1}}
                }),
            },
            ToolDescriptor {
                name: "immune.issue_clean_lane_token".into(),
                description: "Mint a time-bounded HMAC X-OIR-Clean-Lane bypass token for a verified operator or authenticated session.".into(),
                input_schema: json!({
                    "type": "object",
                    "required": ["subject"],
                    "properties": {
                        "subject": {"type": "string"},
                        "ttl_seconds": {"type": "integer"}
                    }
                }),
            },
            ToolDescriptor {
                name: "immune.verify_chain".into(),
                description: "Cryptographically verify every SHA-256 hash link and three signatures (Ed25519 + ML-DSA-65 FIPS 204 + SLH-DSA-SHA2-128f FIPS 205) in the forensic ledger.".into(),
                input_schema: json!({"type": "object", "properties": {}}),
            },
        ]
    }

    pub fn execute(&self, name: &str, args: &Value) -> Result<Value> {
        match name {
            "immune.status" => {
                let chain = self.state.ledger.verify_chain();
                Ok(json!({
                    "active_cell": self.state.active_cell(),
                    "metrics": self.state.metrics_snapshot(),
                    "yara_rule_count": self.av.rule_count(),
                    "quarantined_ips": self.state.list_quarantined_ips(),
                    "dynamic_antigens": self.state.list_dynamic_antigens(),
                    "split_routes": self.state.list_split_routes(),
                    "honeytokens_active": self.state.list_honeytokens().len(),
                    "forensic_chain": chain,
                    "recent_events": self.state.ledger.recent(15),
                }))
            }
            "immune.sync_intel" => {
                let intel = self.intel.clone();
                let state = self.state.clone();
                let report =
                    run_async_blocking(async move { intel.sync_all_live_feeds(&state).await })?;
                Ok(serde_json::to_value(report)?)
            }
            "immune.audit_deps" => {
                let root = args
                    .get("root")
                    .and_then(Value::as_str)
                    .context("missing required string 'root'")?
                    .to_string();
                let intel = self.intel.clone();
                let state = self.state.clone();
                let report = run_async_blocking(async move {
                    intel
                        .audit_dependencies_live(Path::new(&root), Some(&state))
                        .await
                })??;
                Ok(serde_json::to_value(report)?)
            }
            "immune.upsert_antigen" => {
                let id = args
                    .get("id")
                    .and_then(Value::as_str)
                    .context("missing required string 'id'")?;
                let pattern = args
                    .get("pattern")
                    .and_then(Value::as_str)
                    .context("missing required string 'pattern'")?;
                let cve = args
                    .get("cve_or_ref")
                    .and_then(Value::as_str)
                    .unwrap_or("operator_custom");
                let score = args.get("score").and_then(Value::as_u64).unwrap_or(95) as u32;
                let inserted = self
                    .state
                    .upsert_antigen(id, "operator", cve, pattern, score);
                Ok(json!({ "id": id, "inserted": inserted, "pattern": pattern }))
            }
            "immune.inspect_request" => {
                let req: RequestContext =
                    serde_json::from_value(args.clone()).context("invalid RequestContext")?;
                let verdict = self.router.evaluate(&req);
                Ok(serde_json::to_value(verdict)?)
            }
            "immune.scan_bytes" => {
                let label = args
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or("inline_payload");
                let content = args
                    .get("content")
                    .and_then(Value::as_str)
                    .context("missing required string 'content'")?;
                let findings = self.av.scan_bytes(label, content.as_bytes())?;
                if !findings.is_empty() {
                    let _ = self.state.ledger.append(
                        "YARA_AV_HIT",
                        Severity::Critical,
                        None,
                        None,
                        "DETECTION_LOGGED",
                        json!({ "label": label, "findings": findings }),
                    );
                }
                Ok(json!({
                    "clean": findings.is_empty(),
                    "findings": findings,
                }))
            }
            "immune.scan_path" => {
                let path = args
                    .get("path")
                    .and_then(Value::as_str)
                    .context("missing required string 'path'")?;
                let max_bytes = args
                    .get("max_file_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(8 * 1024 * 1024);
                let summary = self.av.scan_path(Path::new(path), max_bytes)?;
                if !summary.clean {
                    let _ = self.state.ledger.append(
                        "YARA_AV_PATH_HIT",
                        Severity::Critical,
                        None,
                        None,
                        "DETECTION_LOGGED",
                        serde_json::to_value(&summary)?,
                    );
                }
                Ok(serde_json::to_value(summary)?)
            }
            "immune.baseline_create" => {
                let root = args
                    .get("root")
                    .and_then(Value::as_str)
                    .context("missing required string 'root'")?;
                let exts: Vec<String> = args
                    .get("extensions")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                let baseline = create_baseline(Path::new(root), &exts)?;
                Ok(serde_json::to_value(baseline)?)
            }
            "immune.baseline_verify" => {
                let raw = args
                    .get("baseline")
                    .context("missing required object 'baseline'")?;
                let baseline: FileBaseline = serde_json::from_value(raw.clone())?;
                let diff = verify_baseline(&baseline)?;
                if !diff.intact {
                    let _ = self.state.ledger.append(
                        "FILE_INTEGRITY_VIOLATION",
                        Severity::Critical,
                        None,
                        None,
                        "INTEGRITY_DRIFT_DETECTED",
                        serde_json::to_value(&diff)?,
                    );
                }
                Ok(serde_json::to_value(diff)?)
            }
            "immune.audit_sockets" => {
                let report = audit_listening_sockets(DEFAULT_SENSITIVE_PORTS)?;
                Ok(serde_json::to_value(report)?)
            }
            "immune.quarantine_ip" => {
                let ip = args
                    .get("ip")
                    .and_then(Value::as_str)
                    .context("missing required string 'ip'")?;
                let reason = args
                    .get("reason")
                    .and_then(Value::as_str)
                    .context("missing required string 'reason'")?;
                let action = match args
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or("SHUNT_TO_DECOY")
                {
                    "DROP_EDGE" => QuarantineAction::DropEdge,
                    _ => QuarantineAction::ShuntToDecoy,
                };
                let ttl = args
                    .get("ttl_seconds")
                    .and_then(Value::as_i64)
                    .unwrap_or(1800);
                let applied = self.state.quarantine_ip(ip, action, reason, 100, ttl);
                Ok(json!({
                    "ip": ip,
                    "applied": applied,
                    "protected_immune": !applied,
                    "action": action,
                }))
            }
            "immune.unblock_ip" => {
                let ip = args
                    .get("ip")
                    .and_then(Value::as_str)
                    .context("missing required string 'ip'")?;
                Ok(json!({ "ip": ip, "removed": self.state.unblock_ip(ip) }))
            }
            "immune.split_route" => {
                let prefix = args
                    .get("route_prefix")
                    .and_then(Value::as_str)
                    .context("missing required string 'route_prefix'")?;
                let reason = args
                    .get("reason")
                    .and_then(Value::as_str)
                    .context("missing required string 'reason'")?;
                let ttl = args
                    .get("ttl_seconds")
                    .and_then(Value::as_i64)
                    .unwrap_or(600);
                let entry = self.state.split_route(prefix, reason, ttl);
                Ok(serde_json::to_value(entry)?)
            }
            "immune.heal_route" => {
                let prefix = args
                    .get("route_prefix")
                    .and_then(Value::as_str)
                    .context("missing required string 'route_prefix'")?;
                Ok(json!({
                    "route_prefix": prefix,
                    "healed": self.state.heal_route(prefix),
                }))
            }
            "immune.failover_cell" => {
                let reason = args
                    .get("reason")
                    .and_then(Value::as_str)
                    .context("missing required string 'reason'")?;
                anyhow::ensure!(!reason.trim().is_empty(), "provide a reason");
                let target: immune_core::ActiveCell =
                    serde_json::from_value(args["target"].clone())
                        .context("explicit target BLUE or GREEN required")?;
                let changed = self.state.select_cell(target, reason);
                Ok(
                    json!({ "active_cell": self.state.active_cell(), "target":target, "changed":changed, "reason": reason }),
                )
            }
            "immune.issue_clean_lane_token" => {
                let subject = args
                    .get("subject")
                    .and_then(Value::as_str)
                    .context("missing required string 'subject'")?;
                let ttl = args
                    .get("ttl_seconds")
                    .and_then(Value::as_i64)
                    .unwrap_or(3600);
                let token = self.state.clean_lane.issue(subject, ttl);
                Ok(json!({
                    "header": immune_core::state::CLEAN_LANE_HEADER,
                    "token": token,
                    "ttl_seconds": ttl,
                }))
            }
            "immune.verify_chain" => {
                let report = self.state.ledger.verify_chain();
                Ok(serde_json::to_value(report)?)
            }
            other => bail!("unknown tool: {other}"),
        }
    }
}

fn run_async_blocking<F, T>(fut: F) -> Result<T>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        std::thread::spawn(move || handle.block_on(fut))
            .join()
            .map_err(|_| anyhow::anyhow!("async bridge thread panicked"))
    } else {
        let rt = tokio::runtime::Runtime::new()?;
        Ok(rt.block_on(fut))
    }
}
