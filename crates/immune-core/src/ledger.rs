//! Append-only SHA-256 hash-chained & Ed25519-signed forensic ledger.
//!
//! Persists events durably in `redb` (when a path is supplied) or in-memory
//! for fast ephemeral testing, and provides full cryptographic chain auditing.

use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

const EVENTS_TABLE: TableDefinition<u64, &str> = TableDefinition::new("forensic_events");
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
    pub ed25519_sig_hex: String,
    pub signer_pub_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainVerificationReport {
    pub valid: bool,
    pub event_count: usize,
    pub head_hash: String,
    pub signer_pub_hex: String,
    pub failure_reason: Option<String>,
}

struct LedgerInner {
    db: Option<Database>,
    memory: Vec<ForensicEvent>,
    signing_key: SigningKey,
}

pub struct ForensicLedger {
    inner: Mutex<LedgerInner>,
}

impl ForensicLedger {
    /// Open or create a durable `redb`-backed forensic ledger.
    pub fn open(path: &Path, signing_key: Option<SigningKey>) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let db = Database::create(path)
            .with_context(|| format!("failed to open redb forensic ledger at {}", path.display()))?;

        // Hydrate existing events so sequence/head hash continue seamlessly across restarts.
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
                let (_k, v) = item?;
                let ev: ForensicEvent = serde_json::from_str(v.value())?;
                memory.push(ev);
            }
        }

        let key = signing_key.unwrap_or_else(|| SigningKey::generate(&mut OsRng));
        Ok(Self {
            inner: Mutex::new(LedgerInner {
                db: Some(db),
                memory,
                signing_key: key,
            }),
        })
    }

    /// Create an in-memory forensic ledger (ideal for tests or air-gapped read-only decoys).
    pub fn in_memory(signing_key: Option<SigningKey>) -> Self {
        let key = signing_key.unwrap_or_else(|| SigningKey::generate(&mut OsRng));
        Self {
            inner: Mutex::new(LedgerInner {
                db: None,
                memory: Vec::new(),
                signing_key: key,
            }),
        }
    }

    pub fn verifying_key_hex(&self) -> String {
        let guard = self.inner.lock().expect("ledger lock poisoned");
        hex::encode(guard.signing_key.verifying_key().to_bytes())
    }

    /// Append a new hash-chained and Ed25519-signed forensic event.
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
        let signer_pub_hex = hex::encode(guard.signing_key.verifying_key().to_bytes());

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

        let sig = guard.signing_key.sign(event_hash.as_bytes());
        let ed25519_sig_hex = hex::encode(sig.to_bytes());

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
            ed25519_sig_hex,
            signer_pub_hex,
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

    /// Return the most recent `limit` forensic events (newest first).
    pub fn recent(&self, limit: usize) -> Vec<ForensicEvent> {
        let guard = self.inner.lock().expect("ledger lock poisoned");
        guard
            .memory
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().expect("ledger lock poisoned").memory.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Verify every hash link AND every Ed25519 signature across the entire ledger.
    pub fn verify_chain(&self) -> ChainVerificationReport {
        let guard = self.inner.lock().expect("ledger lock poisoned");
        let signer_pub_hex = hex::encode(guard.signing_key.verifying_key().to_bytes());
        verify_events(&guard.memory, &signer_pub_hex)
    }
}

pub fn verify_events(events: &[ForensicEvent], default_pub_hex: &str) -> ChainVerificationReport {
    let mut expected_prev = GENESIS_HASH.to_string();
    let mut expected_seq = 1u64;

    for ev in events {
        if ev.seq != expected_seq {
            return ChainVerificationReport {
                valid: false,
                event_count: events.len(),
                head_hash: expected_prev,
                signer_pub_hex: default_pub_hex.to_string(),
                failure_reason: Some(format!(
                    "sequence gap: expected {}, got {}",
                    expected_seq, ev.seq
                )),
            };
        }
        if ev.prev_hash != expected_prev {
            return ChainVerificationReport {
                valid: false,
                event_count: events.len(),
                head_hash: expected_prev.clone(),
                signer_pub_hex: default_pub_hex.to_string(),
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
                    event_count: events.len(),
                    head_hash: expected_prev,
                    signer_pub_hex: default_pub_hex.to_string(),
                    failure_reason: Some(format!("hash error at seq {}: {err}", ev.seq)),
                };
            }
        };
        if recomputed != ev.event_hash {
            return ChainVerificationReport {
                valid: false,
                event_count: events.len(),
                head_hash: expected_prev,
                signer_pub_hex: default_pub_hex.to_string(),
                failure_reason: Some(format!("event_hash tampered at seq {}", ev.seq)),
            };
        }

        // Verify Ed25519 signature over event_hash
        let pub_bytes = match hex::decode(&ev.signer_pub_hex) {
            Ok(b) if b.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&b);
                arr
            }
            _ => {
                return ChainVerificationReport {
                    valid: false,
                    event_count: events.len(),
                    head_hash: expected_prev,
                    signer_pub_hex: default_pub_hex.to_string(),
                    failure_reason: Some(format!("invalid signer_pub_hex at seq {}", ev.seq)),
                };
            }
        };
        let sig_bytes = match hex::decode(&ev.ed25519_sig_hex) {
            Ok(b) if b.len() == 64 => {
                let mut arr = [0u8; 64];
                arr.copy_from_slice(&b);
                arr
            }
            _ => {
                return ChainVerificationReport {
                    valid: false,
                    event_count: events.len(),
                    head_hash: expected_prev,
                    signer_pub_hex: default_pub_hex.to_string(),
                    failure_reason: Some(format!("invalid ed25519_sig_hex at seq {}", ev.seq)),
                };
            }
        };
        let vk = match VerifyingKey::from_bytes(&pub_bytes) {
            Ok(k) => k,
            Err(e) => {
                return ChainVerificationReport {
                    valid: false,
                    event_count: events.len(),
                    head_hash: expected_prev,
                    signer_pub_hex: default_pub_hex.to_string(),
                    failure_reason: Some(format!("invalid verifying key at seq {}: {e}", ev.seq)),
                };
            }
        };
        let sig = Signature::from_bytes(&sig_bytes);
        if vk.verify(ev.event_hash.as_bytes(), &sig).is_err() {
            return ChainVerificationReport {
                valid: false,
                event_count: events.len(),
                head_hash: expected_prev,
                signer_pub_hex: default_pub_hex.to_string(),
                failure_reason: Some(format!("Ed25519 signature invalid at seq {}", ev.seq)),
            };
        }

        expected_prev = ev.event_hash.clone();
        expected_seq += 1;
    }

    ChainVerificationReport {
        valid: true,
        event_count: events.len(),
        head_hash: expected_prev,
        signer_pub_hex: default_pub_hex.to_string(),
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
    fn hash_chain_verifies_and_detects_tampering() {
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
        assert_eq!(report.event_count, 2);

        // Tamper with an event and prove verification fails
        let mut events = ledger.recent(10);
        events.reverse();
        events[0].action_taken = "ALLOW".into();
        let bad = verify_events(&events, &ledger.verifying_key_hex());
        assert!(!bad.valid);
        assert!(bad.failure_reason.unwrap().contains("tampered"));
    }
}
