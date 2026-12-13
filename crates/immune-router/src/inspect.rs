//! Sub-50-microsecond inline request analyzer & surgical per-route splitter.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::json;

use immune_core::{
    sanitize_untrusted_text, ImmuneState, QuarantineAction, Severity, ThreatVerdict,
};
use immune_core::state::normalize_route_prefix;

/// High-confidence canary endpoints that legitimate users never touch.
pub const DEFAULT_CANARY_PATHS: &[&str] = &[
    "/.env",
    "/.env.local",
    "/.env.production",
    "/.git/config",
    "/.git/HEAD",
    "/actuator/env",
    "/actuator/heapdump",
    "/wp-login.php",
    "/xmlrpc.php",
    "/phpinfo.php",
    "/debug/console",
    "/api/internal/vault/keys",
    "/api/internal/admin/dump",
];

#[derive(Debug, Clone)]
pub struct InspectConfig {
    /// Number of distinct hostile IPs hammering a single route within `route_window_secs`
    /// that triggers automatic `ROUTE_SPLIT_ISOLATED` on ONLY that route.
    pub auto_split_distinct_ips: usize,
    pub route_window_secs: u64,
    pub auto_split_ttl_secs: i64,
    pub default_quarantine_ttl_secs: i64,
}

impl Default for InspectConfig {
    fn default() -> Self {
        Self {
            auto_split_distinct_ips: 5,
            route_window_secs: 60,
            auto_split_ttl_secs: 600,
            default_quarantine_ttl_secs: 1800,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestContext {
    pub source_ip: String,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub user_agent: String,
    #[serde(default)]
    pub ja4: Option<String>,
    #[serde(default)]
    pub authorization: Option<String>,
    #[serde(default)]
    pub clean_lane_token: Option<String>,
    #[serde(default)]
    pub body_preview: String,
}

struct RouteBurstWindow {
    started_at: Instant,
    hostile_ips: HashSet<String>,
}

pub struct InspectEngine {
    pub state: Arc<ImmuneState>,
    pub config: InspectConfig,
    route_bursts: DashMap<String, RouteBurstWindow>,
}

impl InspectEngine {
    pub fn new(state: Arc<ImmuneState>, config: InspectConfig) -> Self {
        Self {
            state,
            config,
            route_bursts: DashMap::new(),
        }
    }

    /// Inspect an inbound HTTP request and produce a deterministic zero-downtime routing verdict.
    pub fn evaluate(&self, req: &RequestContext) -> ThreatVerdict {
        let protected = self.state.protected.is_protected_str(&req.source_ip);
        let clean_lane_verified = req
            .clean_lane_token
            .as_deref()
            .map(|t| self.state.clean_lane.verify(t))
            .unwrap_or(false);

        // 1. Check honey-token replay across Authorization / query / body (tracks IP rotations!)
        let combined_creds = format!(
            "{} {} {}",
            req.authorization.as_deref().unwrap_or(""),
            req.query,
            req.body_preview
        );
        if let Some(honey) = self.state.detect_honeytoken_replay(&combined_creds) {
            let reason = format!(
                "honeytoken_replay_from_original_ip:{}",
                honey.issued_to_ip
            );
            let _ = self.state.ledger.append(
                "HONEYTOKEN_REPLAY",
                Severity::Critical,
                Some(req.source_ip.clone()),
                Some(req.path.clone()),
                if protected {
                    "PROTECTED_ALERT_ONLY"
                } else {
                    "SHUNT_TO_DECOY"
                },
                json!({
                    "original_ip": honey.issued_to_ip,
                    "original_route": honey.issued_on_route,
                    "replay_hits": honey.replay_hits,
                    "ua": sanitize_untrusted_text(&req.user_agent, 128),
                }),
            );
            if !protected {
                self.state.quarantine_ip(
                    &req.source_ip,
                    QuarantineAction::ShuntToDecoy,
                    &reason,
                    100,
                    self.config.default_quarantine_ttl_secs,
                );
                if let Some(ja4) = req.ja4.as_deref() {
                    self.state.quarantine_ja4(
                        ja4,
                        QuarantineAction::ShuntToDecoy,
                        &reason,
                        100,
                        self.config.default_quarantine_ttl_secs,
                    );
                }
                return ThreatVerdict::ShuntToDecoy {
                    reason,
                    score: 100,
                    route_split: false,
                };
            }
        }

        // 2. Hard self-lockout immunity: loopback & Tailscale NEVER get dropped or shunted.
        if protected {
            if let Some(sig) = detect_hostile_signature(req) {
                let _ = self.state.ledger.append(
                    "PROTECTED_RANGE_ANOMALY",
                    Severity::Medium,
                    Some(req.source_ip.clone()),
                    Some(req.path.clone()),
                    "ALLOW_PROTECTED_IMMUNE",
                    json!({
                        "signature": sig,
                        "path": sanitize_untrusted_text(&req.path, 160),
                    }),
                );
            }
            return ThreatVerdict::Allow {
                cell: self.state.active_cell(),
                protected: true,
                clean_lane_verified,
            };
        }

        // 3. Existing IP or JA4 quarantine check
        if let Some(q) = self.state.check_ip_quarantine(&req.source_ip) {
            return match q.action {
                QuarantineAction::ShuntToDecoy => ThreatVerdict::ShuntToDecoy {
                    reason: q.reason,
                    score: q.score,
                    route_split: false,
                },
                QuarantineAction::DropEdge => ThreatVerdict::DropEdge {
                    reason: q.reason,
                    score: q.score,
                },
            };
        }
        if let Some(ja4) = req.ja4.as_deref()
            && let Some(q) = self.state.check_ja4_quarantine(ja4)
        {
            return match q.action {
                QuarantineAction::ShuntToDecoy => ThreatVerdict::ShuntToDecoy {
                    reason: format!("ja4_quarantine:{}", q.reason),
                    score: q.score,
                    route_split: false,
                },
                QuarantineAction::DropEdge => ThreatVerdict::DropEdge {
                    reason: format!("ja4_quarantine:{}", q.reason),
                    score: q.score,
                },
            };
        }

        // 4. Inline canary & late-2026 exploit signature detection
        if let Some((sig_name, score)) = detect_hostile_signature(req) {
            self.record_hostile_route_hit(&req.path, &req.source_ip);
            self.state.quarantine_ip(
                &req.source_ip,
                QuarantineAction::ShuntToDecoy,
                &sig_name,
                score,
                self.config.default_quarantine_ttl_secs,
            );
            let _ = self.state.ledger.append(
                "ACTIVE_INTRUSION_DETECTED",
                Severity::Critical,
                Some(req.source_ip.clone()),
                Some(req.path.clone()),
                "SHUNT_TO_DECOY",
                json!({
                    "signature": sig_name,
                    "score": score,
                    "method": req.method,
                    "path": sanitize_untrusted_text(&req.path, 160),
                    "ua": sanitize_untrusted_text(&req.user_agent, 128),
                }),
            );
            return ThreatVerdict::ShuntToDecoy {
                reason: sig_name,
                score,
                route_split: false,
            };
        }

        // 5. Surgical per-route split check: ONLY this route is isolated; valid clean-lane callers pass!
        if let Some(split) = self.state.matching_split_route(&req.path) {
            if clean_lane_verified {
                return ThreatVerdict::Allow {
                    cell: self.state.active_cell(),
                    protected: false,
                    clean_lane_verified: true,
                };
            }
            return ThreatVerdict::ShuntToDecoy {
                reason: format!("route_split_isolated:{}", split.reason),
                score: 85,
                route_split: true,
            };
        }

        // 6. Clean traffic -> route directly to active Blue/Green production cell
        ThreatVerdict::Allow {
            cell: self.state.active_cell(),
            protected: false,
            clean_lane_verified,
        }
    }

    fn record_hostile_route_hit(&self, path: &str, source_ip: &str) {
        let route_key = normalize_route_prefix(path);
        let window = Duration::from_secs(self.config.route_window_secs.max(10));
        let now = Instant::now();

        let should_split = {
            let mut entry = self
                .route_bursts
                .entry(route_key.clone())
                .or_insert_with(|| RouteBurstWindow {
                    started_at: now,
                    hostile_ips: HashSet::new(),
                });
            if now.duration_since(entry.started_at) > window {
                entry.started_at = now;
                entry.hostile_ips.clear();
            }
            entry.hostile_ips.insert(source_ip.to_string());
            entry.hostile_ips.len() >= self.config.auto_split_distinct_ips
        };

        if should_split && self.state.matching_split_route(&route_key).is_none() {
            self.state.split_route(
                &route_key,
                "auto_distributed_attack_threshold_exceeded",
                self.config.auto_split_ttl_secs,
            );
        }
    }

    pub fn burst_telemetry(&self) -> HashMap<String, usize> {
        self.route_bursts
            .iter()
            .map(|e| (e.key().clone(), e.value().hostile_ips.len()))
            .collect()
    }
}

/// Detect canary hits and high-confidence Nov–Dec 2026 exploit signatures.
fn detect_hostile_signature(req: &RequestContext) -> Option<(String, u32)> {
    let norm_path = normalize_route_prefix(&req.path).to_ascii_lowercase();

    // A. Zero-false-positive canary trap paths
    if DEFAULT_CANARY_PATHS
        .iter()
        .any(|c| norm_path == *c || norm_path.ends_with(c))
    {
        return Some((format!("canary_trap:{norm_path}"), 100));
    }

    let combined = format!("{}?{} {}", req.path, req.query, req.body_preview).to_ascii_lowercase();

    // B. Vite CVE-2026-140097 virtual-module RCE probes
    if combined.contains("__vite-browser-external:")
        || combined.contains("__vite-optional-peer-dep:")
        || combined.contains("/@fs/")
    {
        return Some(("exploit_vite_cve_2026_140097".into(), 100));
    }

    // C. Path-equivalence / directory traversal (CVE-2026-105519 / CVE-2026-133968)
    if combined.contains("../")
        || combined.contains("..\\")
        || combined.contains("..%2f")
        || combined.contains("%2e%2e")
        || combined.contains("/..;")
    {
        return Some(("exploit_path_traversal_equivalence".into(), 95));
    }

    // D. SSRF probing internal metadata / loopback / Redis / local LLM ports
    if combined.contains("169.254.169.254")
        || combined.contains("127.0.0.1:6379")
        || combined.contains("127.0.0.1:8081")
        || combined.contains("127.0.0.1:11434")
        || combined.contains("localhost:6379")
    {
        return Some(("exploit_ssrf_internal_pivot".into(), 95));
    }

    // E. React Server Components Flight smuggling (CVE-2026-126187)
    if combined.contains("$$id") && combined.contains("__proto__") {
        return Some(("exploit_rsc_flight_cve_2026_126187".into(), 95));
    }

    // F. Command injection / webshell stagers
    if combined.contains("/dev/tcp/")
        || combined.contains("net.sockets.tcpclient")
        || combined.contains("union select ")
    {
        return Some(("exploit_injection_stager".into(), 90));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use immune_core::{ActiveCell, CleanLaneSigner, ForensicLedger, ProtectedNetworks};

    #[test]
    fn canary_shunts_attacker_and_honeytoken_catches_ip_rotation() {
        let ledger = Arc::new(ForensicLedger::in_memory(None));
        let state = Arc::new(ImmuneState::new(
            ProtectedNetworks::default(),
            ledger,
            CleanLaneSigner::random(),
        ));
        let engine = InspectEngine::new(state.clone(), InspectConfig::default());

        // Attacker IP #1 touches /.env canary -> shunted to decoy
        let v1 = engine.evaluate(&RequestContext {
            source_ip: "203.0.113.5".into(),
            method: "GET".into(),
            path: "/.env".into(),
            query: String::new(),
            user_agent: "ARTEX/1.0".into(),
            ja4: None,
            authorization: None,
            clean_lane_token: None,
            body_preview: String::new(),
        });
        assert!(matches!(v1, ThreatVerdict::ShuntToDecoy { .. }));

        // Decoy mints watermarked token for IP #1; attacker rotates to IP #2 and replays it on /api/orders
        let honey = state.mint_honeytoken("203.0.113.5", "/.env");
        let v2 = engine.evaluate(&RequestContext {
            source_ip: "198.51.100.88".into(),
            method: "GET".into(),
            path: "/api/orders".into(),
            query: String::new(),
            user_agent: "curl/8.0".into(),
            ja4: None,
            authorization: Some(format!("Bearer {}", honey.token)),
            clean_lane_token: None,
            body_preview: String::new(),
        });
        assert!(matches!(v2, ThreatVerdict::ShuntToDecoy { score: 100, .. }));
    }

    #[test]
    fn surgical_route_split_isolates_only_attacked_route_while_business_continues() {
        let ledger = Arc::new(ForensicLedger::in_memory(None));
        let state = Arc::new(ImmuneState::new(
            ProtectedNetworks::default(),
            ledger,
            CleanLaneSigner::random(),
        ));
        let engine = InspectEngine::new(
            state.clone(),
            InspectConfig {
                auto_split_distinct_ips: 3,
                ..Default::default()
            },
        );

        // 3 distinct botnet IPs send traversal probes against /api/public/intake
        for i in 1..=3 {
            let _ = engine.evaluate(&RequestContext {
                source_ip: format!("203.0.113.{i}"),
                method: "POST".into(),
                path: "/api/public/intake".into(),
                query: "file=../../etc/passwd".into(),
                user_agent: "bot".into(),
                ja4: None,
                authorization: None,
                clean_lane_token: None,
                body_preview: String::new(),
            });
        }

        // Route /api/public/intake is now automatically SPLIT_ISOLATED!
        assert!(state.matching_split_route("/api/public/intake").is_some());

        // Brand-new unauthenticated external IP hitting attacked route -> shunted to decoy
        let unauth_attacked = engine.evaluate(&RequestContext {
            source_ip: "198.51.100.200".into(),
            method: "GET".into(),
            path: "/api/public/intake".into(),
            query: String::new(),
            user_agent: "Mozilla/5.0".into(),
            ja4: None,
            authorization: None,
            clean_lane_token: None,
            body_preview: String::new(),
        });
        assert!(matches!(
            unauth_attacked,
            ThreatVerdict::ShuntToDecoy { route_split: true, .. }
        ));

        // Legitimate user with X-OIR-Clean-Lane token STILL passes on /api/public/intake!
        let clean_tok = state.clean_lane.issue("appraiser:jim", 300);
        let auth_clean = engine.evaluate(&RequestContext {
            source_ip: "198.51.100.201".into(),
            method: "GET".into(),
            path: "/api/public/intake".into(),
            query: String::new(),
            user_agent: "Mozilla/5.0".into(),
            ja4: None,
            authorization: None,
            clean_lane_token: Some(clean_tok),
            body_preview: String::new(),
        });
        assert_eq!(
            auth_clean,
            ThreatVerdict::Allow {
                cell: ActiveCell::Blue,
                protected: false,
                clean_lane_verified: true,
            }
        );

        // Unrelated business route /api/spine/status stays 100% LIVE for everyone!
        let other_route = engine.evaluate(&RequestContext {
            source_ip: "198.51.100.202".into(),
            method: "GET".into(),
            path: "/api/spine/status".into(),
            query: String::new(),
            user_agent: "Mozilla/5.0".into(),
            ja4: None,
            authorization: None,
            clean_lane_token: None,
            body_preview: String::new(),
        });
        assert_eq!(
            other_route,
            ThreatVerdict::Allow {
                cell: ActiveCell::Blue,
                protected: false,
                clean_lane_verified: false,
            }
        );
    }
}
