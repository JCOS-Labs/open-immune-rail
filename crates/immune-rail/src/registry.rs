//! Unified 14-tool registry powering CLI, localhost Axum REST (:8797), and MCP stdio (`open-immune-rail`).

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use immune_av::{
    FileBaseline, YaraAvEngine, audit_listening_sockets, create_baseline, verify_baseline,
};
use immune_av::sockets::DEFAULT_SENSITIVE_PORTS;
use immune_core::{ImmuneState, QuarantineAction, Severity};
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
}

impl ImmuneCommandRegistry {
    pub fn new(state: Arc<ImmuneState>, av: Arc<YaraAvEngine>) -> Self {
        let router = Arc::new(InspectEngine::new(state.clone(), InspectConfig::default()));
        Self { state, av, router }
    }

    pub fn descriptors(&self) -> Vec<ToolDescriptor> {
        vec![
            ToolDescriptor {
                name: "immune.status".into(),
                description: "Return live immune system status: active Blue/Green cell, YARA-X rule count, quarantined IPs, split-isolated routes, honey-tokens, and forensic ledger chain validity.".into(),
                input_schema: json!({"type": "object", "properties": {}}),
            },
            ToolDescriptor {
                name: "immune.inspect_request".into(),
                description: "Run <50 us inline RASP inspection on a request context (source_ip, method, path, query, user_agent, authorization, clean_lane_token, body_preview) and return zero-downtime routing verdict.".into(),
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
                description: "Verify current filesystem state against a previously created FileBaseline JSON object to detect unauthorized .pth drops or code tampering.".into(),
                input_schema: json!({
                    "type": "object",
                    "required": ["baseline"],
                    "properties": {
                        "baseline": {"type": "object"}
                    }
                }),
            },
            ToolDescriptor {
                name: "immune.audit_sockets".into(),
                description: "Audit live host listening TCP sockets and flag sensitive ports (Redis 6379, Vite 5173, Postgres 5432, LLM 8081/11434) bound to wildcard 0.0.0.0 or ::.".into(),
                input_schema: json!({"type": "object", "properties": {}}),
            },
            ToolDescriptor {
                name: "immune.quarantine_ip".into(),
                description: "Quarantine a hostile IP to SHUNT_TO_DECOY or DROP_EDGE (refuses protected loopback/Tailscale IPs via hard self-lockout immunity).".into(),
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
                description: "Surgically isolate ONLY an attacked public route prefix into decoy shunting while keeping authenticated clean-lane callers, Tailscale operators, and all other routes 100% live.".into(),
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
                description: "Atomically switch the active clean production cell between BLUE and GREEN (<1 ms cutover) for zero-downtime wall-off & rebirth.".into(),
                input_schema: json!({
                    "type": "object",
                    "required": ["reason"],
                    "properties": {"reason": {"type": "string"}}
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
                description: "Cryptographically verify every SHA-256 hash link and Ed25519 signature in the append-only forensic ledger.".into(),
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
                    "yara_rule_count": self.av.rule_count(),
                    "quarantined_ips": self.state.list_quarantined_ips(),
                    "split_routes": self.state.list_split_routes(),
                    "honeytokens_active": self.state.list_honeytokens().len(),
                    "forensic_chain": chain,
                    "recent_events": self.state.ledger.recent(10),
                }))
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
                let active = self.state.failover_cell(reason);
                Ok(json!({ "active_cell": active, "reason": reason }))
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
