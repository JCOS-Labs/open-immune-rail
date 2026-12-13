//! Append-only SHA-256 hash-chained & Triple-Signed Post-Quantum Forensic Ledger.
//!
//! Every forensic event is simultaneously signed by THREE independent cryptographic
//! families: Classical `Ed25519` + NIST FIPS 204 `ML-DSA-65` (lattice) +
//! NIST FIPS 205 `SLH-DSA-SHA2-128f` (stateless SHA-256 hash-based).

use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};
use chrono::Utc;
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::pqc::{TripleKeyring, TriplePublicKeys, TripleSignature, verify_triple_signature};

const EVENTS_TABLE: TableDefinition<u64, &str> = TableDefinition::new("forensic_events_v1");
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForensicEvent {
    pub seq: u64,
    pub timestamp_utc: String,
    pub category: String,
    pub severity: Severity,
    pub source_ip: Option<String>,
    pub route: Option<String>,
    pub action_taken: String,
    pub details: Value,
    pub prev_hash: String,
    pub event_hash: String,
    pub signatures: TripleSignature,
    pub signers: TriplePublicKeys,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainVerificationReport {
    pub valid: bool,
    pub crypto_suite: String,
    pub event_count: usize,
    pub head_hash: String,
    pub ed25519_pub_hex: String,
    pub failure_reason: Option<String>,
}

/// Retain this on an independent trusted system. It authenticates a prefix,
/// including the expected signer set, even as newer events are appended.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerCheckpoint {
    pub signers: TriplePublicKeys,
    pub event_count: usize,
    pub head_hash: String,
}

struct LedgerInner {
    db: Option<Database>,
    memory: Vec<ForensicEvent>,
    keyring: TripleKeyring,
}

pub struct ForensicLedger {
    inner: Mutex<LedgerInner>,
}

impl ForensicLedger {
    /// Open or create a durable `redb`-backed PQC forensic ledger (with sibling `.keyring.json`).
    pub fn open(path: &Path, keyring: Option<TripleKeyring>) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let db = Database::create(path).with_context(|| {
            format!("failed to open redb forensic ledger at {}", path.display())
        })?;

        let mut memory = Vec::new();
        {
            let write_txn = db.begin_write()?;
            {
                let _ = write_txn.open_table(EVENTS_TABLE)?;
            }
            write_txn.commit()?;

            let read_txn = db.begin_read()?;
            let table = read_txn.open_table(EVENTS_TABLE)?;
            for item in table.iter()? {
                let (key, v) = item?;
                let ev: ForensicEvent = serde_json::from_str(v.value())?;
                anyhow::ensure!(
                    key.value() == ev.seq,
                    "ledger storage index disagrees with event"
                );
                memory.push(ev);
            }
        }

        let kr = match keyring {
            Some(k) => k,
            None => {
                let kr_path = path.with_extension("keyring.json");
                anyhow::ensure!(
                    memory.is_empty() || kr_path.is_file(),
                    "ledger contains events but the signing keys are missing"
                );
                TripleKeyring::load_or_create(&kr_path)?
            }
        };

        let report = verify_events(&memory, &kr.public_keys());
        anyhow::ensure!(
            report.valid,
            "ledger integrity failure: {:?}",
            report.failure_reason
        );
        Ok(Self {
            inner: Mutex::new(LedgerInner {
                db: Some(db),
                memory,
                keyring: kr,
            }),
        })
    }

    /// Create an in-memory PQC triple-signed forensic ledger.
    pub fn in_memory(keyring: Option<TripleKeyring>) -> Self {
        let kr = keyring.unwrap_or_else(|| TripleKeyring::generate().expect("PQC keygen"));
        Self {
            inner: Mutex::new(LedgerInner {
                db: None,
                memory: Vec::new(),
                keyring: kr,
            }),
        }
    }

    pub fn public_keys(&self) -> TriplePublicKeys {
        self.inner
            .lock()
            .expect("ledger lock poisoned")
            .keyring
            .public_keys()
    }

    /// Append a new SHA-256 hash-chained and Triple-Signed (`Ed25519 + ML-DSA-65 + SLH-DSA-128f`) event.
    pub fn append(
        &self,
        category: impl Into<String>,
        severity: Severity,
        source_ip: Option<String>,
        route: Option<String>,
        action_taken: impl Into<String>,
        details: Value,
    ) -> Result<ForensicEvent> {
        let mut guard = self.inner.lock().expect("ledger lock poisoned");
        let seq = guard.memory.last().map(|e| e.seq + 1).unwrap_or(1);
        let prev_hash = guard
            .memory
            .last()
            .map(|e| e.event_hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        let timestamp_utc = Utc::now().to_rfc3339();
        let category = category.into();
        let action_taken = action_taken.into();

        let event_hash = compute_event_hash(
            seq,
            &timestamp_utc,
            &category,
            severity,
            source_ip.as_deref(),
            route.as_deref(),
            &action_taken,
            &details,
            &prev_hash,
        )?;

        let signatures = guard.keyring.sign(event_hash.as_bytes())?;
        let signers = guard.keyring.public_keys();

        let ev = ForensicEvent {
            seq,
            timestamp_utc,
            category,
            severity,
            source_ip,
            route,
            action_taken,
            details,
            prev_hash,
            event_hash,
            signatures,
            signers,
        };

        if let Some(db) = &guard.db {
            let serialized = serde_json::to_string(&ev)?;
            let write_txn = db.begin_write()?;
            {
                let mut table = write_txn.open_table(EVENTS_TABLE)?;
                table.insert(ev.seq, serialized.as_str())?;
            }
            write_txn.commit()?;
        }

        guard.memory.push(ev.clone());
        Ok(ev)
    }

    pub fn recent(&self, limit: usize) -> Vec<ForensicEvent> {
        let guard = self.inner.lock().expect("ledger lock poisoned");
        guard.memory.iter().rev().take(limit).cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .expect("ledger lock poisoned")
            .memory
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn checkpoint(&self) -> LedgerCheckpoint {
        let g = self.inner.lock().expect("ledger lock poisoned");
        LedgerCheckpoint {
            signers: g.keyring.public_keys(),
            event_count: g.memory.len(),
            head_hash: g
                .memory
                .last()
                .map(|ev| ev.event_hash.clone())
                .unwrap_or_else(|| GENESIS_HASH.into()),
        }
    }

    /// Opening a durable ledger already verifies signatures and link continuity.
    /// This independent reference also detects a valid but shorter replacement.
    pub fn require_checkpoint(&self, pin: &LedgerCheckpoint) -> Result<()> {
        let g = self.inner.lock().expect("ledger lock poisoned");
        anyhow::ensure!(
            pin.signers == g.keyring.public_keys(),
            "ledger signer set differs from checkpoint"
        );
        anyhow::ensure!(
            g.memory.len() >= pin.event_count,
            "ledger shorter than trusted checkpoint"
        );
        let actual = if pin.event_count == 0 {
            GENESIS_HASH
        } else {
            g.memory[pin.event_count - 1].event_hash.as_str()
        };
        anyhow::ensure!(
            actual == pin.head_hash,
            "ledger history differs from checkpoint"
        );
        Ok(())
    }

    /// Verify every SHA-256 hash link AND all three cryptographic signatures on every event.
    pub fn verify_chain(&self) -> ChainVerificationReport {
        let guard = self.inner.lock().expect("ledger lock poisoned");
        verify_events(&guard.memory, &guard.keyring.public_keys())
    }
}

pub fn verify_events(
    events: &[ForensicEvent],
    trusted: &TriplePublicKeys,
) -> ChainVerificationReport {
    let default_ed_pub = trusted.ed25519_pub_hex.as_str();
    const SUITE: &str = "Ed25519+ML-DSA-65(FIPS204)+SLH-DSA-SHA2-128f(FIPS205)";
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut expected_seq = 1u64;

    for ev in events {
        if ev.signers != *trusted {
            return ChainVerificationReport {
                valid: false,
                crypto_suite: SUITE.into(),
                event_count: events.len(),
                head_hash: expected_prev,
                ed25519_pub_hex: default_ed_pub.into(),
                failure_reason: Some(format!("untrusted signer set at seq {}", ev.seq)),
            };
        }
        if ev.seq != expected_seq {
            return ChainVerificationReport {
                valid: false,
                crypto_suite: SUITE.into(),
                event_count: events.len(),
                head_hash: expected_prev,
                ed25519_pub_hex: default_ed_pub.into(),
                failure_reason: Some(format!(
                    "sequence gap: expected {}, got {}",
                    expected_seq, ev.seq
                )),
            };
        }
        if ev.prev_hash != expected_prev {
            return ChainVerificationReport {
                valid: false,
                crypto_suite: SUITE.into(),
                event_count: events.len(),
                head_hash: expected_prev.clone(),
                ed25519_pub_hex: default_ed_pub.into(),
                failure_reason: Some(format!(
                    "prev_hash mismatch at seq {}: expected {}, got {}",
                    ev.seq, expected_prev, ev.prev_hash
                )),
            };
        }
        let recomputed = match compute_event_hash(
            ev.seq,
            &ev.timestamp_utc,
            &ev.category,
            ev.severity,
            ev.source_ip.as_deref(),
            ev.route.as_deref(),
            &ev.action_taken,
            &ev.details,
            &ev.prev_hash,
        ) {
            Ok(h) => h,
            Err(err) => {
                return ChainVerificationReport {
                    valid: false,
                    crypto_suite: SUITE.into(),
                    event_count: events.len(),
                    head_hash: expected_prev,
                    ed25519_pub_hex: default_ed_pub.into(),
                    failure_reason: Some(format!("hash error at seq {}: {err}", ev.seq)),
                };
            }
        };
        if recomputed != ev.event_hash {
            return ChainVerificationReport {
                valid: false,
                crypto_suite: SUITE.into(),
                event_count: events.len(),
                head_hash: expected_prev,
                ed25519_pub_hex: default_ed_pub.into(),
                failure_reason: Some(format!("event_hash tampered at seq {}", ev.seq)),
            };
        }
        if let Err(err) = verify_triple_signature(ev.event_hash.as_bytes(), &ev.signatures, trusted)
        {
            return ChainVerificationReport {
                valid: false,
                crypto_suite: SUITE.into(),
                event_count: events.len(),
                head_hash: expected_prev,
                ed25519_pub_hex: default_ed_pub.into(),
                failure_reason: Some(format!(
                    "triple PQC signature failure at seq {}: {err}",
                    ev.seq
                )),
            };
        }

        expected_prev = ev.event_hash.clone();
        expected_seq += 1;
    }

    ChainVerificationReport {
        valid: true,
        crypto_suite: SUITE.into(),
        event_count: events.len(),
        head_hash: expected_prev,
        ed25519_pub_hex: default_ed_pub.into(),
        failure_reason: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_event_hash(
    seq: u64,
    timestamp_utc: &str,
    category: &str,
    severity: Severity,
    source_ip: Option<&str>,
    route: Option<&str>,
    action_taken: &str,
    details: &Value,
    prev_hash: &str,
) -> Result<String> {
    let canonical = serde_json::json!({
        "seq": seq,
        "timestamp_utc": timestamp_utc,
        "category": category,
        "severity": severity,
        "source_ip": source_ip,
        "route": route,
        "action_taken": action_taken,
        "details": details,
        "prev_hash": prev_hash,
    });
    let bytes = serde_json::to_vec(&canonical)?;
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn persistent_reopen_preserves_checkpoint_and_rejects_missing_keys() {
        let dir = std::env::temp_dir().join(format!(
            "oir-ledger-test-{}-{}",
            std::process::id(),
            Utc::now().timestamp_micros()
        ));
        std::fs::create_dir(&dir).unwrap();
        let db = dir.join("events.redb");
        let key = db.with_extension("keyring.json");
        let first = {
            let ledger = ForensicLedger::open(&db, None).unwrap();
            ledger
                .append("A", Severity::Info, None, None, "first", json!({}))
                .unwrap();
            ledger.checkpoint()
        };
        {
            let ledger = ForensicLedger::open(&db, None).unwrap();
            ledger
                .append("B", Severity::Info, None, None, "second", json!({}))
                .unwrap();
            ledger.require_checkpoint(&first).unwrap();
            assert_eq!(ledger.checkpoint().event_count, 2);
        }
        std::fs::remove_file(&key).unwrap();
        assert!(ForensicLedger::open(&db, None).is_err());
        assert!(!key.exists());
        std::fs::remove_file(db).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn hash_chain_verifies_triple_pqc_and_detects_tampering() {
        let ledger = ForensicLedger::in_memory(None);
        ledger
            .append(
                "CANARY_TRAP",
                Severity::Critical,
                Some("203.0.113.10".into()),
                Some("/.env".into()),
                "SHUNT_TO_DECOY",
                json!({"rule": "canary_dotenv"}),
            )
            .unwrap();
        ledger
            .append(
                "ROUTE_SPLIT",
                Severity::High,
                None,
                Some("/api/public/intake".into()),
                "ROUTE_SPLIT_ISOLATED",
                json!({"distinct_hostile_ips": 14}),
            )
            .unwrap();

        let report = ledger.verify_chain();
        assert!(report.valid);
        assert!(report.crypto_suite.contains("FIPS204"));
        assert!(report.crypto_suite.contains("FIPS205"));
        assert_eq!(report.event_count, 2);

        let mut pin = ledger.checkpoint();
        ledger.require_checkpoint(&pin).unwrap();
        pin.event_count += 1;
        assert!(ledger.require_checkpoint(&pin).is_err());
        pin.event_count -= 1;
        pin.head_hash.clear();
        assert!(ledger.require_checkpoint(&pin).is_err());
        pin = ledger.checkpoint();
        pin.signers.ed25519_pub_hex.clear();
        assert!(ledger.require_checkpoint(&pin).is_err());

        let mut events = ledger.recent(10);
        events.reverse();
        let mut wrong = ledger.public_keys();
        wrong.ml_dsa_65_pub_b64.clear();
        assert!(!verify_events(&events, &wrong).valid);
        let mut wrong = ledger.public_keys();
        wrong.slh_dsa_128f_pub_b64.clear();
        assert!(!verify_events(&events, &wrong).valid);
        events[0].action_taken = "ALLOW".into();
        let bad = verify_events(&events, &ledger.public_keys());
        assert!(!bad.valid);
        assert!(bad.failure_reason.unwrap().contains("tampered"));
    }
}
