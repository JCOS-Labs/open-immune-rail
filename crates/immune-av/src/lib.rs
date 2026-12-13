//! Real-time host & supply-chain antivirus engine powered by VirusTotal `yara-x`,
//! SHA-256 `.pth` / code integrity baselines, listening-socket exposure audits,
//! and process/egress anomaly matching.

pub mod baseline;
pub mod scanner;
pub mod sockets;

pub use baseline::{BaselineDiff, FileBaseline, create_baseline, verify_baseline};
pub use scanner::{ScanFinding, ScanSummary, YaraAvEngine, DEFAULT_STARTER_RULES};
pub use sockets::{ListeningSocket, SocketAuditFinding, SocketAuditReport, audit_listening_sockets};
