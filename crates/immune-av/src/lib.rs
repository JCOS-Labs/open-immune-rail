//! Real-time host & supply-chain antivirus engine powered by VirusTotal `yara-x`,
//! SHA-256 `.pth` / code integrity baselines, listening-socket exposure audits,
//! and an always-on real-time OS filesystem & socket watchdog daemon.

pub mod baseline;
pub mod scanner;
pub mod sockets;
pub mod watcher;

pub use baseline::{BaselineDiff, FileBaseline, create_baseline, verify_baseline};
pub use scanner::{DEFAULT_STARTER_RULES, ScanFinding, ScanSummary, YaraAvEngine};
pub use sockets::{ListeningSocket, SocketAuditFinding, SocketAuditReport, audit_listening_sockets};
pub use watcher::{WatchdogConfig, spawn_realtime_watchdog};
