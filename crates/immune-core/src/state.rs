//! Live in-memory immune state: IP/CIDR/JA4 quarantine, surgical per-route splitting,
//! Blue/Green clean-cell selector, dynamic live antigens, watermarked honey-tokens,
//! clean-lane HMAC, and real-time metrics for `immune-rail top`.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Duration, Utc};
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use ipnet::IpNet;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::ledger::{ForensicLedger, Severity};
use crate::protected::ProtectedNetworks;

type HmacSha256 = Hmac<Sha256>;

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

/// Live runtime antigen rule synthesized automatically from CISA KEV / OSV.dev feeds
/// or operator telemetry without restarting the proxy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicAntigen {
    pub id: String,
    pub source_feed: String,
    pub cve_or_ref: String,
    pub substring_lower: String,
    pub score: u32,
    pub created_at: DateTime<Utc>,
    pub hits: u64,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImmuneMetricsSnapshot {
    pub total_requests: u64,
    pub clean_allowed: u64,
    pub shunted_to_decoy: u64,
    pub dropped_edge: u64,
    pub outbound_exfil_blocked: u64,
    pub cell_failovers: u64,
    pub active_cell: ActiveCell,
    pub quarantined_ip_count: usize,
    pub blocked_cidr_count: usize,
    pub dynamic_antigen_count: usize,
    pub split_route_count: usize,
    pub honeytoken_count: usize,
}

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

    pub fn issue(&self, subject: &str, ttl_seconds: i64) -> String {
        let exp = (Utc::now() + Duration::seconds(ttl_seconds.max(10))).timestamp();
        let payload = format!("{subject}.{exp}");
        let mut mac = HmacSha256::new_from_slice(&self.secret).expect("HMAC key valid");
        mac.update(payload.as_bytes());
        let tag = hex::encode(mac.finalize().into_bytes());
        format!("{payload}.{tag}")
    }

    pub fn verify(&self, token: &str) -> bool {
        let parts: Vec<&str> = token.trim().split('.').collect();
        if parts.len() != 3 {
            return false;
        }
        let Ok(exp) = parts[1].parse::<i64>() else {
            return false;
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

pub struct ImmuneState {
    pub protected: ProtectedNetworks,
    pub ledger: Arc<ForensicLedger>,
    pub clean_lane: CleanLaneSigner,
    ip_quarantine: DashMap<String, QuarantineEntry>,
    ja4_quarantine: DashMap<String, QuarantineEntry>,
    blocked_cidrs: RwLock<Vec<(IpNet, String)>>,
    dynamic_antigens: DashMap<String, DynamicAntigen>,
    split_routes: DashMap<String, RouteIsolationEntry>,
    honey_tokens: DashMap<String, HoneyTokenRecord>,
    active_cell: AtomicU8,
    total_requests: AtomicU64,
    clean_allowed: AtomicU64,
    shunted_to_decoy: AtomicU64,
    dropped_edge: AtomicU64,
    outbound_exfil_blocked: AtomicU64,
    cell_failovers: AtomicU64,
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
            blocked_cidrs: RwLock::new(Vec::new()),
            dynamic_antigens: DashMap::new(),
            split_routes: DashMap::new(),
            honey_tokens: DashMap::new(),
            active_cell: AtomicU8::new(0),
            total_requests: AtomicU64::new(0),
            clean_allowed: AtomicU64::new(0),
            shunted_to_decoy: AtomicU64::new(0),
            dropped_edge: AtomicU64::new(0),
            outbound_exfil_blocked: AtomicU64::new(0),
            cell_failovers: AtomicU64::new(0),
        }
    }

    pub fn record_verdict_metric(&self, verdict: &ThreatVerdict) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        match verdict {
            ThreatVerdict::Allow { .. } => {
                self.clean_allowed.fetch_add(1, Ordering::Relaxed);
            }
            ThreatVerdict::ShuntToDecoy { .. } => {
                self.shunted_to_decoy.fetch_add(1, Ordering::Relaxed);
            }
            ThreatVerdict::DropEdge { .. } => {
                self.dropped_edge.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn record_outbound_exfil_block(&self) {
        self.outbound_exfil_blocked.fetch_add(1, Ordering::Relaxed);
    }

    pub fn metrics_snapshot(&self) -> ImmuneMetricsSnapshot {
        let cidr_len = self.blocked_cidrs.read().map(|g| g.len()).unwrap_or(0);
        ImmuneMetricsSnapshot {
            total_requests: self.total_requests.load(Ordering::Relaxed),
            clean_allowed: self.clean_allowed.load(Ordering::Relaxed),
            shunted_to_decoy: self.shunted_to_decoy.load(Ordering::Relaxed),
            dropped_edge: self.dropped_edge.load(Ordering::Relaxed),
            outbound_exfil_blocked: self.outbound_exfil_blocked.load(Ordering::Relaxed),
            cell_failovers: self.cell_failovers.load(Ordering::Relaxed),
            active_cell: self.active_cell(),
            quarantined_ip_count: self.list_quarantined_ips().len(),
            blocked_cidr_count: cidr_len,
            dynamic_antigen_count: self.dynamic_antigens.len(),
            split_route_count: self.list_split_routes().len(),
            honeytoken_count: self.honey_tokens.len(),
        }
    }

    pub fn active_cell(&self) -> ActiveCell {
        if self.active_cell.load(Ordering::Acquire) == 0 {
            ActiveCell::Blue
        } else {
            ActiveCell::Green
        }
    }

    /// Automatic containment is one way. Only an operator can send traffic
    /// back to Blue. Competing alerts must not toggle a cell back into use.
    pub fn promote_ready_green(&self, reason: &str) -> bool {
        if self
            .active_cell
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        self.cell_failovers.fetch_add(1, Ordering::Relaxed);
        if let Err(e) = self.ledger.append(
            "CELL_FAILOVER",
            Severity::Critical,
            None,
            None,
            "AUTO_BLUE_TO_GREEN",
            serde_json::json!({"reason":reason}),
        ) {
            eprintln!("Unable to record automatic cell change: {e}");
        }
        true
    }

    /// A retry names the same destination and leaves that cell active.
    /// This is a privileged operator override without an automatic readiness check.
    pub fn select_cell(&self, target: ActiveCell, reason: &str) -> bool {
        let (from, to, action) = match target {
            ActiveCell::Green => (0, 1, "MANUAL_BLUE_TO_GREEN"),
            ActiveCell::Blue => (1, 0, "MANUAL_GREEN_TO_BLUE"),
        };
        if self
            .active_cell
            .compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        self.cell_failovers.fetch_add(1, Ordering::Relaxed);
        if let Err(e) = self.ledger.append(
            "CELL_FAILOVER",
            Severity::Critical,
            None,
            None,
            action,
            serde_json::json!({ "active": target, "reason": reason }),
        ) {
            eprintln!("Unable to record manual cell change: {e}");
        }
        true
    }

    /// Replace or merge blocked CIDR netblocks from live threat feeds (Spamhaus DROP / Feodo),
    /// skipping any CIDR that overlaps our protected loopback/Tailscale networks.
    pub fn load_blocked_cidrs(&self, entries: Vec<(IpNet, String)>) -> usize {
        let mut accepted = Vec::with_capacity(entries.len());
        for (net, label) in entries {
            // Never accept a CIDR containing 127.0.0.1 or Tailscale 100.64.0.1
            if net.contains(&IpAddr::from([127, 0, 0, 1]))
                || net.contains(&IpAddr::from([100, 64, 0, 1]))
            {
                continue;
            }
            accepted.push((net, label));
        }
        let count = accepted.len();
        if let Ok(mut guard) = self.blocked_cidrs.write() {
            *guard = accepted;
        }
        count
    }

    pub fn check_cidr_block(&self, raw_ip: &str) -> Option<String> {
        if self.protected.is_protected_str(raw_ip) {
            return None;
        }
        let Ok(ip) = raw_ip.trim().parse::<IpAddr>() else {
            return None;
        };
        let guard = self.blocked_cidrs.read().ok()?;
        for (net, label) in guard.iter() {
            if net.contains(&ip) {
                return Some(label.clone());
            }
        }
        None
    }

    /// Inject or update a dynamic runtime antigen synthesized from live threat feeds.
    pub fn upsert_antigen(
        &self,
        id: impl Into<String>,
        source_feed: impl Into<String>,
        cve_or_ref: impl Into<String>,
        pattern: &str,
        score: u32,
    ) -> bool {
        let needle = pattern.trim().to_ascii_lowercase();
        // Refuse overly short patterns (< 5 chars) to prevent false positives on benign paths.
        if needle.len() < 5 {
            return false;
        }
        let id = id.into();
        self.dynamic_antigens.insert(
            id.clone(),
            DynamicAntigen {
                id,
                source_feed: source_feed.into(),
                cve_or_ref: cve_or_ref.into(),
                substring_lower: needle,
                score,
                created_at: Utc::now(),
                hits: 0,
            },
        );
        true
    }

    pub fn match_dynamic_antigen(&self, combined_lower: &str) -> Option<DynamicAntigen> {
        for mut entry in self.dynamic_antigens.iter_mut() {
            if combined_lower.contains(&entry.substring_lower) {
                entry.value_mut().hits += 1;
                return Some(entry.value().clone());
            }
        }
        None
    }

    pub fn list_dynamic_antigens(&self) -> Vec<DynamicAntigen> {
        self.dynamic_antigens
            .iter()
            .map(|e| e.value().clone())
            .collect()
    }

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
        if self.ip_quarantine.len() >= 16_384 {
            self.ip_quarantine.retain(|_, v| v.expires_at > now);
            if self.ip_quarantine.len() >= 16_384
                && let Some(oldest) = self
                    .ip_quarantine
                    .iter()
                    .min_by_key(|e| e.created_at)
                    .map(|e| e.key().clone())
            {
                self.ip_quarantine.remove(&oldest);
            }
        }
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
                return Some(entry.value().clone());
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
        if self.ja4_quarantine.len() >= 16_384 {
            self.ja4_quarantine.retain(|_, v| v.expires_at > now);
            if self.ja4_quarantine.len() >= 16_384
                && let Some(oldest) = self
                    .ja4_quarantine
                    .iter()
                    .min_by_key(|e| e.created_at)
                    .map(|e| e.key().clone())
            {
                self.ja4_quarantine.remove(&oldest);
            }
        }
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
                return Some(entry.value().clone());
            }
        }
        self.ja4_quarantine.remove(ja4);
        None
    }

    pub fn split_route(
        &self,
        route_prefix: &str,
        reason: &str,
        ttl_seconds: i64,
    ) -> RouteIsolationEntry {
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

    pub fn mint_honeytoken(&self, source_ip: &str, route: &str) -> HoneyTokenRecord {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        // Realistic API secret prefix (no "canary" or "oir" tell for LLM attackers).
        let token = format!("sk_live_v2_{}", hex::encode(nonce));
        let rec = HoneyTokenRecord {
            token: token.clone(),
            issued_to_ip: source_ip.to_string(),
            issued_on_route: route.to_string(),
            issued_at: Utc::now(),
            replay_hits: 0,
        };
        if self.honey_tokens.len() >= 4096 {
            let cutoff = Utc::now() - Duration::hours(24);
            self.honey_tokens.retain(|_, v| v.issued_at >= cutoff);
            if self.honey_tokens.len() >= 4096 {
                let oldest = self
                    .honey_tokens
                    .iter()
                    .min_by_key(|e| e.issued_at)
                    .map(|e| e.key().clone());
                if let Some(key) = oldest {
                    self.honey_tokens.remove(&key);
                }
            }
        }
        self.honey_tokens.insert(token, rec.clone());
        rec
    }

    pub fn detect_honeytoken_replay(&self, candidate: &str) -> Option<HoneyTokenRecord> {
        // Look up tokens in the candidate rather than scanning every token
        // ever issued for every normal customer request.
        for prefix in ["sk_live_v2_", "oir_canary_sk_"] {
            for (offset, _) in candidate.match_indices(prefix) {
                if let Some(token) = candidate.get(offset..offset + prefix.len() + 32)
                    && let Some(mut entry) = self.honey_tokens.get_mut(token)
                {
                    entry.replay_hits += 1;
                    return Some(entry.value().clone());
                }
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
    fn explicit_destination_survives_repeated_recovery_commands() {
        let state = ImmuneState::new(
            ProtectedNetworks::default(),
            Arc::new(ForensicLedger::in_memory(None)),
            CleanLaneSigner::random(),
        );
        assert!(state.select_cell(ActiveCell::Green, "verified standby"));
        assert!(!state.select_cell(ActiveCell::Green, "repeat"));
        assert!(!state.promote_ready_green("concurrent signal"));
        assert_eq!(state.active_cell(), ActiveCell::Green);
        assert!(state.select_cell(ActiveCell::Blue, "verified restoration"));
        assert!(!state.select_cell(ActiveCell::Blue, "repeat"));
        assert_eq!(state.active_cell(), ActiveCell::Blue);
        assert_eq!(state.ledger.len(), 2);
        assert!(state.ledger.verify_chain().valid);
    }

    #[test]
    fn self_lockout_immunity_refuses_loopback_and_tailscale_bans_and_cidrs() {
        let ledger = Arc::new(ForensicLedger::in_memory(None));
        let state = ImmuneState::new(
            ProtectedNetworks::default(),
            ledger,
            CleanLaneSigner::random(),
        );

        assert!(!state.quarantine_ip("127.0.0.1", QuarantineAction::DropEdge, "test", 100, 600));
        assert!(!state.quarantine_ip(
            "100.72.14.8",
            QuarantineAction::ShuntToDecoy,
            "test",
            100,
            600
        ));

        // Poisoned CIDR feed trying to block 0.0.0.0/0 or 100.64.0.0/10 is rejected automatically!
        let loaded = state.load_blocked_cidrs(vec![
            ("0.0.0.0/0".parse().unwrap(), "poison_all".into()),
            ("100.64.0.0/10".parse().unwrap(), "poison_tailscale".into()),
            ("198.51.100.0/24".parse().unwrap(), "spamhaus:SBL999".into()),
        ]);
        assert_eq!(loaded, 1);
        assert!(state.check_cidr_block("127.0.0.1").is_none());
        assert_eq!(
            state.check_cidr_block("198.51.100.42").as_deref(),
            Some("spamhaus:SBL999")
        );
    }

    #[test]
    fn dynamic_antigens_match_and_count_hits() {
        let ledger = Arc::new(ForensicLedger::in_memory(None));
        let state = ImmuneState::new(
            ProtectedNetworks::default(),
            ledger,
            CleanLaneSigner::random(),
        );
        assert!(state.upsert_antigen(
            "kev-monai",
            "cisa_kev",
            "CVE-2026-133968",
            "/datastore/image",
            95
        ));
        let hit = state
            .match_dynamic_antigen("put /datastore/image?image=../../shell.py")
            .unwrap();
        assert_eq!(hit.cve_or_ref, "CVE-2026-133968");
        assert_eq!(hit.hits, 1);
    }
}
