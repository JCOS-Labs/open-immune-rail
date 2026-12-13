//! Core types, self-lockout immunity, prompt-injection sanitizer,
//! Triple-Anchor Post-Quantum (`Ed25519 + ML-DSA-65 + SLH-DSA-SHA2-128f`) forensic ledger,
//! and zero-downtime route/cell/antigen state.

pub mod ledger;
pub mod pqc;
pub mod protected;
pub mod sanitizer;
pub mod state;

pub use ledger::{ChainVerificationReport, ForensicEvent, ForensicLedger, Severity};
pub use pqc::{TripleKeyring, TriplePublicKeys, TripleSignature, verify_triple_signature};
pub use protected::ProtectedNetworks;
pub use sanitizer::{UntrustedEnvelope, sanitize_untrusted_text};
pub use state::{
    ActiveCell, CleanLaneSigner, DynamicAntigen, HoneyTokenRecord, ImmuneMetricsSnapshot,
    ImmuneState, QuarantineAction, QuarantineEntry, RouteIsolationEntry, ThreatVerdict,
};
