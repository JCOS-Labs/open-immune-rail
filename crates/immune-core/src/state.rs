//! Live in-memory immune state: IP/JA4 quarantine, surgical per-route splitting,
//! Blue/Green clean-cell selector, watermarked honey-tokens, and clean-lane HMAC.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::ledger::{ForensicLedger, Severity};
use crate::protected::ProtectedNetworks;

type HmacSha256 = Hmac<Sha256>;

/// Header name carrying an authenticated clean-lane HMAC token so legitimate
/// callers continue accessing a route even while that public route is split-isolated.
pub const CLEAN_LANE_HEADER: &str = "x-oir-clean-lane";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QuarantineAction {
    ShuntToDecoy,
    DropEdge,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub key: String,
    pub action: QuarantineAction,
    pub reason: String,
    pub score: u32,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteIsolationEntry {
    pub route_prefix: String,
    pub reason: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub hostile_hit_count: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ActiveCell {
    Blue,
    Green,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "verdict", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ThreatVerdict {
    Allow {
        cell: ActiveCell,
        protected: bool,
        clean_lane_verified: bool,
    },
    ShuntToDecoy {
        reason: String,
        score: u32,
        route_split: bool,
    },
    DropEdge {
        reason: String,
        score: u32,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoneyTokenRecord {
    pub token: String,
    pub issued_to_ip: String,
    pub issued_on_route: String,
    pub issued_at: DateTime<Utc>,
    pub replay_hits: u64,
}

/// HMAC-SHA256 signer for `X-OIR-Clean-Lane` session bypass tokens.
#[derive(Clone)]
pub struct CleanLaneSigner {
    secret: Vec<u8>,
}

impl CleanLaneSigner {
    pub fn from_secret(secret: impl Into<Vec<u8>>) -> Self {
        Self {
            secret: secret.into(),
        }
    }

    pub fn random() -> Self {
        let mut buf = vec![0u8; 32];
        OsRng.fill_bytes(&mut buf);
        Self { secret: buf }
    }

    /// Issue a time-bounded clean-lane token: `<subject>.<exp_unix>.<hex_hmac>`.
    pub fn issue(&self, subject: &str, ttl_seconds: i64) -> String {
        let exp = (Utc::now() + Duration::seconds(ttl_seconds.max(10))).timestamp();
        let payload = format!("{subject}.{exp}");
        let mut mac = HmacSha256::new_from_slice(&self.secret).expect("HMAC key valid");
        mac.update(payload.as_bytes());
        let tag = hex::encode(mac.finalize().into_bytes());
        format!("{payload}.{tag}")
    }

    /// Verify a `X-OIR-Clean-Lane` token in constant time and check expiration.
    pub fn verify(&self, token: &str) -> bool {
        let parts: Vec<&str> = token.trim().split('.').collect();
        if parts.len() != 3 {
            return false;
        }
        let exp: i64 = match parts[1].parse() {
            Ok(v) => v,
            Err(_) => return false,
        };
        if Utc::now().timestamp() > exp {
            return false;
        }
        let Ok(tag_bytes) = hex::decode(parts[2]) else {
            return false;
        };
        let payload = format!("{}.{}", parts[0], parts[1]);
        let mut mac = HmacSha256::new_from_slice(&self.secret).expect("HMAC key valid");
        mac.update(payload.as_bytes());
        mac.verify_slice(&tag_bytes).is_ok()
    }
}

/// Shared zero-downtime state plane used across `immune-router`, `immune-av`,
/// `immune-decoy`, and `immune-rail`.
pub struct ImmuneState {
    pub protected: ProtectedNetworks,
    pub ledger: Arc<ForensicLedger>,
    pub clean_lane: CleanLaneSigner,
    ip_quarantine: DashMap<String, QuarantineEntry>,
    ja4_quarantine: DashMap<String, QuarantineEntry>,
    split_routes: DashMap<String, RouteIsolationEntry>,
    honey_tokens: DashMap<String, HoneyTokenRecord>,
    active_cell: AtomicU8, // 0 = Blue, 1 = Green
}

impl ImmuneState {
    pub fn new(
        protected: ProtectedNetworks,
        ledger: Arc<ForensicLedger>,
        clean_lane: CleanLaneSigner,
    ) -> Self {
        Self {
            protected,
            ledger,
            clean_lane,
            ip_quarantine: DashMap::new(),
            ja4_quarantine: DashMap::new(),
            split_routes: DashMap::new(),
            honey_tokens: DashMap::new(),
            active_cell: AtomicU8::new(0),
        }
    }

    pub fn active_cell(&self) -> ActiveCell {
        if self.active_cell.load(Ordering::Acquire) == 0 {
            ActiveCell::Blue
        } else {
            ActiveCell::Green
        }
    }

    /// Atomic `<1 ms` Blue/Green failover when runtime AV detects a cell compromise.
    pub fn failover_cell(&self, reason: &str) -> ActiveCell {
        let prev = self.active_cell();
        let next = match prev {
            ActiveCell::Blue => ActiveCell::Green,
            ActiveCell::Green => ActiveCell::Blue,
        };
        self.active_cell.store(
            match next {
                ActiveCell::Blue => 0,
                ActiveCell::Green => 1,
            },
            Ordering::Release,
        );
        let _ = self.ledger.append(
            "CELL_FAILOVER",
            Severity::Critical,
            None,
            None,
            format!("FAILOVER_{prev:?}_TO_{next:?}"),
            serde_json::json!({ "previous": prev, "active": next, "reason": reason }),
        );
        next
    }

    /// Quarantine an IP unless it belongs to `ProtectedNetworks` (hard self-lockout immunity).
    /// Returns `Ok(true)` if quarantined, `Ok(false)` if blocked by self-lockout immunity.
    pub fn quarantine_ip(
        &self,
        ip: &str,
        action: QuarantineAction,
        reason: &str,
        score: u32,
        ttl_seconds: i64,
    ) -> bool {
        if self.protected.is_protected_str(ip) {
            let _ = self.ledger.append(
                "PROTECTED_RANGE_ANOMALY",
                Severity::High,
                Some(ip.to_string()),
                None,
                "ALERT_ONLY_IMMUNE_SELF_LOCKOUT",
                serde_json::json!({ "reason": reason, "score": score }),
            );
            return false;
        }
        let now = Utc::now();
        let entry = QuarantineEntry {
            key: ip.to_string(),
            action,
            reason: reason.to_string(),
            score,
            created_at: now,
            expires_at: now + Duration::seconds(ttl_seconds.max(30)),
        };
        self.ip_quarantine.insert(ip.to_string(), entry);
        let _ = self.ledger.append(
            "IP_QUARANTINE",
            Severity::High,
            Some(ip.to_string()),
            None,
            format!("{action:?}"),
            serde_json::json!({ "reason": reason, "score": score, "ttl_seconds": ttl_seconds }),
        );
        true
    }

    pub fn unblock_ip(&self, ip: &str) -> bool {
        let removed = self.ip_quarantine.remove(ip).is_some();
        if removed {
            let _ = self.ledger.append(
                "IP_UNBLOCK",
                Severity::Info,
                Some(ip.to_string()),
                None,
                "OPERATOR_UNBLOCK",
                serde_json::json!({}),
            );
        }
        removed
    }

    pub fn check_ip_quarantine(&self, ip: &str) -> Option<QuarantineEntry> {
        if self.protected.is_protected_str(ip) {
            return None;
        }
        let now = Utc::now();
        if let Some(entry) = self.ip_quarantine.get(ip) {
            if entry.expires_at > now {
                return Some(entry.clone());
            }
        }
        self.ip_quarantine.remove(ip);
        None
    }

    pub fn quarantine_ja4(
        &self,
        ja4: &str,
        action: QuarantineAction,
        reason: &str,
        score: u32,
        ttl_seconds: i64,
    ) {
        let now = Utc::now();
        self.ja4_quarantine.insert(
            ja4.to_string(),
            QuarantineEntry {
                key: ja4.to_string(),
                action,
                reason: reason.to_string(),
                score,
                created_at: now,
                expires_at: now + Duration::seconds(ttl_seconds.max(30)),
            },
        );
    }

    pub fn check_ja4_quarantine(&self, ja4: &str) -> Option<QuarantineEntry> {
        let now = Utc::now();
        if let Some(entry) = self.ja4_quarantine.get(ja4) {
            if entry.expires_at > now {
                return Some(entry.clone());
            }
        }
        self.ja4_quarantine.remove(ja4);
        None
    }

    /// Surgically split ONLY `route_prefix` into isolated decoy shunting for unverified callers.
    /// All other routes + Tailscale + valid `X-OIR-Clean-Lane` callers stay 100% live!
    pub fn split_route(&self, route_prefix: &str, reason: &str, ttl_seconds: i64) -> RouteIsolationEntry {
        let normalized = normalize_route_prefix(route_prefix);
        let now = Utc::now();
        let entry = RouteIsolationEntry {
            route_prefix: normalized.clone(),
            reason: reason.to_string(),
            created_at: now,
            expires_at: now + Duration::seconds(ttl_seconds.max(60)),
            hostile_hit_count: 1,
        };
        self.split_routes.insert(normalized.clone(), entry.clone());
        let _ = self.ledger.append(
            "ROUTE_SPLIT_ISOLATED",
            Severity::High,
            None,
            Some(normalized),
            "SURGICAL_ROUTE_SPLIT",
            serde_json::json!({ "reason": reason, "ttl_seconds": ttl_seconds }),
        );
        entry
    }

    pub fn heal_route(&self, route_prefix: &str) -> bool {
        let normalized = normalize_route_prefix(route_prefix);
        let removed = self.split_routes.remove(&normalized).is_some();
        if removed {
            let _ = self.ledger.append(
                "ROUTE_HEALED",
                Severity::Info,
                None,
                Some(normalized),
                "RESTORE_ROUTE_CLEAN",
                serde_json::json!({}),
            );
        }
        removed
    }

    pub fn matching_split_route(&self, path: &str) -> Option<RouteIsolationEntry> {
        let now = Utc::now();
        let norm_path = normalize_route_prefix(path);
        let mut expired = Vec::new();
        let mut matched = None;
        for entry in self.split_routes.iter() {
            if entry.expires_at <= now {
                expired.push(entry.key().clone());
                continue;
            }
            if norm_path == entry.route_prefix
                || norm_path.starts_with(&format!("{}/", entry.route_prefix))
            {
                matched = Some(entry.value().clone());
                break;
            }
        }
        for k in expired {
            self.split_routes.remove(&k);
        }
        matched
    }

    /// Mint a watermarked honey-token uniquely tied to `(source_ip, route)`.
    pub fn mint_honeytoken(&self, source_ip: &str, route: &str) -> HoneyTokenRecord {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let token = format!("oir_canary_sk_{}", hex::encode(nonce));
        let rec = HoneyTokenRecord {
            token: token.clone(),
            issued_to_ip: source_ip.to_string(),
            issued_on_route: route.to_string(),
            issued_at: Utc::now(),
            replay_hits: 0,
        };
        self.honey_tokens.insert(token, rec.clone());
        rec
    }

    /// Check whether a presented credential/header contains any planted honey-token.
    pub fn detect_honeytoken_replay(&self, candidate: &str) -> Option<HoneyTokenRecord> {
        for mut entry in self.honey_tokens.iter_mut() {
            if candidate.contains(entry.key().as_str()) {
                entry.value_mut().replay_hits += 1;
                return Some(entry.value().clone());
            }
        }
        None
    }

    pub fn list_quarantined_ips(&self) -> Vec<QuarantineEntry> {
        let now = Utc::now();
        self.ip_quarantine
            .iter()
            .filter(|e| e.expires_at > now)
            .map(|e| e.value().clone())
            .collect()
    }

    pub fn list_split_routes(&self) -> Vec<RouteIsolationEntry> {
        let now = Utc::now();
        self.split_routes
            .iter()
            .filter(|e| e.expires_at > now)
            .map(|e| e.value().clone())
            .collect()
    }

    pub fn list_honeytokens(&self) -> Vec<HoneyTokenRecord> {
        self.honey_tokens
            .iter()
            .map(|e| e.value().clone())
            .collect()
    }
}

pub fn normalize_route_prefix(raw: &str) -> String {
    let trimmed = raw.trim().split('?').next().unwrap_or("/");
    let with_slash = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    if with_slash.len() > 1 {
        with_slash.trim_end_matches('/').to_string()
    } else {
        with_slash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_lockout_immunity_refuses_loopback_and_tailscale_bans() {
        let ledger = Arc::new(ForensicLedger::in_memory(None));
        let state = ImmuneState::new(ProtectedNetworks::default(), ledger, CleanLaneSigner::random());

        assert!(!state.quarantine_ip("127.0.0.1", QuarantineAction::DropEdge, "test", 100, 600));
        assert!(!state.quarantine_ip("100.72.14.8", QuarantineAction::ShuntToDecoy, "test", 100, 600));
        assert!(state.check_ip_quarantine("127.0.0.1").is_none());
        assert!(state.check_ip_quarantine("100.72.14.8").is_none());

        assert!(state.quarantine_ip("198.51.100.7", QuarantineAction::ShuntToDecoy, "canary", 100, 600));
        assert!(state.check_ip_quarantine("198.51.100.7").is_some());
    }

    #[test]
    fn surgical_route_split_and_clean_lane_hmac() {
        let ledger = Arc::new(ForensicLedger::in_memory(None));
        let state = ImmuneState::new(ProtectedNetworks::default(), ledger, CleanLaneSigner::random());

        state.split_route("/api/public/intake", "distributed_flood", 600);
        assert!(state.matching_split_route("/api/public/intake/submit").is_some());
        assert!(state.matching_split_route("/api/spine/run").is_none());

        let token = state.clean_lane.issue("operator:jim", 300);
        assert!(state.clean_lane.verify(&token));
        assert!(!state.clean_lane.verify(&format!("{token}tamper")));

        assert_eq!(state.active_cell(), ActiveCell::Blue);
        assert_eq!(state.failover_cell("runtime_av_pth_tamper"), ActiveCell::Green);
        assert_eq!(state.active_cell(), ActiveCell::Green);
    }
}
