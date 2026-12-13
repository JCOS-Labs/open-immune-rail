//! Always-on real-time OS filesystem & listening-socket antivirus watchdog.
//!
//! Uses `notify` native OS events (ReadDirectoryChangesW on Windows, inotify on Linux,
//! FSEvents on macOS) to immediately scan any newly created or modified file with
//! VirusTotal `yara-x` — and automatically triggers `<1 ms` Blue/Green cell failover
//! when a critical runtime compromise (`.pth` drop, webshell, reverse shell) is detected!

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde_json::json;
use tokio::sync::mpsc;

use immune_core::{ImmuneState, Severity};

use crate::scanner::YaraAvEngine;
use crate::sockets::{DEFAULT_SENSITIVE_PORTS, audit_listening_sockets};

#[derive(Debug, Clone)]
pub struct WatchdogConfig {
    pub watched_dirs: Vec<PathBuf>,
    pub socket_poll_secs: u64,
    pub auto_failover_on_yara_hit: bool,
    pub max_scan_file_bytes: u64,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            watched_dirs: Vec::new(),
            socket_poll_secs: 30,
            auto_failover_on_yara_hit: true,
            max_scan_file_bytes: 4 * 1024 * 1024,
        }
    }
}

/// Spawn the continuous background host antivirus & socket patrol tasks.
/// Keeps the `RecommendedWatcher` alive for the lifetime of the spawned task.
pub fn spawn_realtime_watchdog(
    state: Arc<ImmuneState>,
    av: Arc<YaraAvEngine>,
    cfg: WatchdogConfig,
) -> Result<tokio::task::JoinHandle<()>> {
    let (tx, mut rx) = mpsc::unbounded_channel::<Event>();

    let mut watcher: RecommendedWatcher = notify::recommended_watcher(move |res| {
        if let Ok(event) = res {
            let _ = tx.send(event);
        }
    })?;

    for dir in &cfg.watched_dirs {
        if dir.exists() {
            watcher.watch(dir, RecursiveMode::Recursive)?;
        }
    }

    // Periodic socket patrol loop
    let sock_state = state.clone();
    let sock_interval = Duration::from_secs(cfg.socket_poll_secs.max(10));
    tokio::spawn(async move {
        loop {
            if let Ok(report) = audit_listening_sockets(DEFAULT_SENSITIVE_PORTS)
                && report.exposed_count > 0
            {
                let _ = sock_state.ledger.append(
                    "WATCHDOG_WILDCARD_SOCKET_EXPOSURE",
                    Severity::High,
                    None,
                    None,
                    "ALERT_EXPOSED_INTERNAL_SOCKET",
                    serde_json::to_value(&report).unwrap_or_else(|_| json!({})),
                );
            }
            tokio::time::sleep(sock_interval).await;
        }
    });

    // Real-time filesystem YARA-X scan + automatic cell failover loop
    let handle = tokio::spawn(async move {
        let _keep_watcher_alive = watcher;
        while let Some(event) = rx.recv().await {
            if !matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                continue;
            }
            for path in event.paths {
                if !path.is_file() {
                    continue;
                }
                let Ok(meta) = std::fs::metadata(&path) else {
                    continue;
                };
                if meta.len() == 0 || meta.len() > cfg.max_scan_file_bytes {
                    continue;
                }
                let Ok(bytes) = std::fs::read(&path) else {
                    continue;
                };
                let label = path.display().to_string();
                if let Ok(findings) = av.scan_bytes(&label, &bytes)
                    && !findings.is_empty()
                {
                    let _ = state.ledger.append(
                        "REALTIME_WATCHDOG_YARA_HIT",
                        Severity::Critical,
                        None,
                        None,
                        "MALICIOUS_ARTIFACT_DETECTED",
                        json!({
                            "path": label,
                            "findings": findings,
                        }),
                    );
                    if cfg.auto_failover_on_yara_hit {
                        state.failover_cell(&format!("realtime_yara_hit:{label}"));
                    }
                }
            }
        }
    });

    Ok(handle)
}
