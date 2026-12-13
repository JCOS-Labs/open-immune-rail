//! Core types, self-lockout immunity, prompt-injection sanitizer,
//! Ed25519 hash-chained forensic ledger, and zero-downtime route/cell state.

pub mod ledger;
pub mod protected;
pub mod sanitizer;
pub mod state;

pub use ledger::{ChainVerificationReport, ForensicEvent, ForensicLedger, Severity};
pub use protected::ProtectedNetworks;
pub use sanitizer::{UntrustedEnvelope, sanitize_untrusted_text};
pub use state::{
    ActiveCell, CleanLaneSigner, HoneyTokenRecord, ImmuneState, QuarantineAction,
    QuarantineEntry, RouteIsolationEntry, ThreatVerdict,
};
