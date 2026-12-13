//! Live listening-socket exposure auditor.
//!
//! Flags sensitive internal services (Redis :6379, Postgres :5432, Vite dev :5173,
//! local LLM inference :8081/:8082/:11434, internal Rust rails :8795/:8796)
//! if they ever bind to wildcard `0.0.0.0` or `::` instead of `127.0.0.1` / Tailscale.

use std::process::Command;

use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListeningSocket {
    pub local_address: String,
    pub local_port: u16,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketAuditFinding {
    pub severity: String,
    pub local_address: String,
    pub local_port: u16,
    pub pid: Option<u32>,
    pub service_hint: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketAuditReport {
    pub total_listening: usize,
    pub exposed_count: usize,
    pub findings: Vec<SocketAuditFinding>,
}

/// Inspect live host listening TCP sockets and report dangerous wildcard exposures.
pub fn audit_listening_sockets(sensitive_ports: &[(u16, &str)]) -> Result<SocketAuditReport> {
    let sockets = enumerate_listening_sockets()?;
    Ok(evaluate_sockets(&sockets, sensitive_ports))
}

/// Default high-value internal ports that must NEVER listen on wildcard `0.0.0.0` / `::`.
pub const DEFAULT_SENSITIVE_PORTS: &[(u16, &str)] = &[
    (5000, "App / API Dev Server (must bind 127.0.0.1 or Tailscale IP)"),
    (5173, "Vite Dev Server (CVE-2026-140097 CISA KEV RCE exposure)"),
    (5432, "PostgreSQL Database"),
    (6379, "Redis Broker / Celery Queue (unauthenticated RCE risk)"),
    (8081, "Local LLM Inference Server (ARTEX self-funding target)"),
    (8082, "Local Embedding Server"),
    (8795, "open-mismo-rail Internal Rust Sidecar"),
    (8796, "jcos-node-amc Internal Rust Sidecar"),
    (8797, "open-immune-rail Control Plane"),
    (11434, "Ollama Local Inference Server (ARTEX self-funding target)"),
];

pub fn evaluate_sockets(
    sockets: &[ListeningSocket],
    sensitive_ports: &[(u16, &str)],
) -> SocketAuditReport {
    let mut findings = Vec::new();
    for sock in sockets {
        let is_wildcard = matches!(
            sock.local_address.as_str(),
            "0.0.0.0" | "::" | "*" | "[::]"
        );
        if !is_wildcard {
            continue;
        }
        if let Some((_, hint)) = sensitive_ports.iter().find(|(p, _)| *p == sock.local_port) {
            let severity = match sock.local_port {
                6379 | 5432 | 5173 | 11434 | 8081 => "CRITICAL",
                _ => "HIGH",
            };
            findings.push(SocketAuditFinding {
                severity: severity.to_string(),
                local_address: sock.local_address.clone(),
                local_port: sock.local_port,
                pid: sock.pid,
                service_hint: (*hint).to_string(),
                remediation: format!(
                    "Rebind port {} strictly to 127.0.0.1 or a private Tailscale 100.x interface.",
                    sock.local_port
                ),
            });
        }
    }
    SocketAuditReport {
        total_listening: sockets.len(),
        exposed_count: findings.len(),
        findings,
    }
}

fn enumerate_listening_sockets() -> Result<Vec<ListeningSocket>> {
    #[cfg(target_os = "windows")]
    {
        let out = Command::new("netstat").args(["-ano", "-p", "TCP"]).output()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let mut results = Vec::new();
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 5 && cols[0].eq_ignore_ascii_case("TCP") && cols[3] == "LISTENING" {
                if let Some((addr, port)) = split_host_port(cols[1]) {
                    let pid = cols[4].parse::<u32>().ok();
                    results.push(ListeningSocket {
                        local_address: addr,
                        local_port: port,
                        pid,
                    });
                }
            }
        }
        Ok(results)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let out = Command::new("ss").args(["-tln"]).output()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let mut results = Vec::new();
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 4 {
                if let Some((addr, port)) = split_host_port(cols[3]) {
                    results.push(ListeningSocket {
                        local_address: addr,
                        local_port: port,
                        pid: None,
                    });
                }
            }
        }
        Ok(results)
    }
}

fn split_host_port(raw: &str) -> Option<(String, u16)> {
    let idx = raw.rfind(':')?;
    let port: u16 = raw[idx + 1..].parse().ok()?;
    let addr = raw[..idx].trim_matches(|c| c == '[' || c == ']').to_string();
    Some((addr, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_wildcard_redis_and_vite_but_allows_loopback() {
        let sockets = vec![
            ListeningSocket { local_address: "0.0.0.0".into(), local_port: 6379, pid: Some(5848) },
            ListeningSocket { local_address: "127.0.0.1".into(), local_port: 8081, pid: Some(1234) },
            ListeningSocket { local_address: "::".into(), local_port: 5173, pid: Some(9999) },
        ];
        let report = evaluate_sockets(&sockets, DEFAULT_SENSITIVE_PORTS);
        assert_eq!(report.exposed_count, 2);
        assert!(report.findings.iter().any(|f| f.local_port == 6379 && f.severity == "CRITICAL"));
        assert!(report.findings.iter().any(|f| f.local_port == 5173 && f.severity == "CRITICAL"));
    }
}
