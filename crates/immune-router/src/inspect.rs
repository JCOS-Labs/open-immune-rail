//! Sub-50-microsecond inline request analyzer, zero-day exploration-graph velocity
//! detector, live threat-feed antigen matcher, outbound exfiltration circuit breaker,
//! and surgical per-route splitter.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::json;

use immune_core::state::normalize_route_prefix;
use immune_core::{
    ImmuneState, QuarantineAction, Severity, ThreatVerdict, sanitize_untrusted_text,
};

pub const DEFAULT_CANARY_PATHS: &[&str] = &[
    "/.env",
    "/.env.local",
    "/.env.production",
    "/.git/config",
    "/.git/head",
    "/actuator/env",
    "/actuator/heapdump",
    "/wp-login.php",
    "/xmlrpc.php",
    "/phpinfo.php",
    "/debug/console",
    "/api/internal/vault/keys",
    "/api/internal/admin/dump",
];

/// High-confidence secret markers that MUST NEVER leave an upstream production cell
/// in an outbound HTTP response to an unverified external caller.
pub const OUTBOUND_SECRET_MARKERS: &[(&str, &str)] = &[
    ("-----begin private key-----", "pem_pkcs8_private_key"),
    ("-----begin rsa private key-----", "pem_rsa_private_key"),
    ("-----begin ec private key-----", "pem_ec_private_key"),
    ("-----begin openssh private key-----", "openssh_private_key"),
    ("-----begin pgp private key block-----", "pgp_private_key"),
    ("ls0tls1crudjti", "base64_encoded_pem_header"),
    ("database_url=postgres", "env_database_dsn"),
    ("jwt_secret=", "env_jwt_secret"),
    ("aws_secret_access_key", "aws_secret_key"),
    ("x-amz-security-token", "aws_sts_token_dump"),
];

#[derive(Debug, Clone)]
pub struct InspectConfig {
    pub auto_split_distinct_ips: usize,
    pub route_window_secs: u64,
    pub auto_split_ttl_secs: i64,
    pub default_quarantine_ttl_secs: i64,
    /// Zero-day behavioral detector: max distinct endpoint paths one external IP
    /// may sweep within `ip_exploration_window_secs` before shunting to decoy.
    pub max_distinct_paths_per_ip_window: usize,
    pub ip_exploration_window_secs: u64,
}

impl Default for InspectConfig {
    fn default() -> Self {
        Self {
            auto_split_distinct_ips: 5,
            route_window_secs: 60,
            auto_split_ttl_secs: 600,
            default_quarantine_ttl_secs: 1800,
            max_distinct_paths_per_ip_window: 18,
            ip_exploration_window_secs: 20,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundVerdict {
    Clean,
    SeverExfiltration { marker_label: String },
}

struct RouteBurstWindow {
    started_at: Instant,
    hostile_ips: HashSet<String>,
}

struct IpExplorationWindow {
    started_at: Instant,
    distinct_paths: HashSet<String>,
}

pub struct InspectEngine {
    pub state: Arc<ImmuneState>,
    pub config: InspectConfig,
    route_bursts: DashMap<String, RouteBurstWindow>,
    ip_exploration: DashMap<String, IpExplorationWindow>,
}

impl InspectEngine {
    pub fn new(state: Arc<ImmuneState>, config: InspectConfig) -> Self {
        Self {
            state,
            config,
            route_bursts: DashMap::new(),
            ip_exploration: DashMap::new(),
        }
    }

    pub fn evaluate(&self, req: &RequestContext) -> ThreatVerdict {
        let verdict = self.evaluate_inner(req);
        self.state.record_verdict_metric(&verdict);
        verdict
    }

    fn evaluate_inner(&self, req: &RequestContext) -> ThreatVerdict {
        let protected = self.state.protected.is_protected_str(&req.source_ip);
        let clean_lane_verified = req
            .clean_lane_token
            .as_deref()
            .map(|t| self.state.clean_lane.verify(t))
            .unwrap_or(false);

        // 1. Honey-token replay check across IP rotations
        let combined_creds = format!(
            "{} {} {}",
            req.authorization.as_deref().unwrap_or(""),
            req.query,
            req.body_preview
        );
        if let Some(honey) = self.state.detect_honeytoken_replay(&combined_creds) {
            let reason = format!("honeytoken_replay_from_original_ip:{}", honey.issued_to_ip);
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

        // 3. Existing IP / JA4 quarantine or live Spamhaus DROP CIDR feed block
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
        if let Some(cidr_label) = self.state.check_cidr_block(&req.source_ip) {
            return ThreatVerdict::DropEdge {
                reason: cidr_label,
                score: 98,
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

        // 4. Inline canary, static exploit, OR live-synthesized CISA KEV / OSV antigen match
        let combined_lower =
            format!("{}?{} {}", req.path, req.query, req.body_preview).to_ascii_lowercase();
        let matched_sig = detect_hostile_signature(req).or_else(|| {
            self.state.match_dynamic_antigen(&combined_lower).map(|ag| {
                (
                    format!("live_antigen:{}:{}", ag.source_feed, ag.cve_or_ref),
                    ag.score,
                )
            })
        });

        if let Some((sig_name, score)) = matched_sig {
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

        // 5. Zero-Day Behavioral Exploration-Graph Velocity Detector:
        // Catches autonomous AI agents enumerating many distinct routes rapidly even with 0 known signatures!
        if !clean_lane_verified && self.record_ip_exploration(&req.source_ip, &req.path) {
            let reason = "zeroday_exploration_graph_velocity".to_string();
            self.state.quarantine_ip(
                &req.source_ip,
                QuarantineAction::ShuntToDecoy,
                &reason,
                92,
                self.config.default_quarantine_ttl_secs,
            );
            let _ = self.state.ledger.append(
                "ZERODAY_BEHAVIORAL_VELOCITY",
                Severity::High,
                Some(req.source_ip.clone()),
                Some(req.path.clone()),
                "SHUNT_TO_DECOY",
                json!({
                    "max_distinct_paths": self.config.max_distinct_paths_per_ip_window,
                    "window_secs": self.config.ip_exploration_window_secs,
                    "ua": sanitize_untrusted_text(&req.user_agent, 128),
                }),
            );
            return ThreatVerdict::ShuntToDecoy {
                reason,
                score: 92,
                route_split: false,
            };
        }

        // 6. Surgical per-route split check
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

        ThreatVerdict::Allow {
            cell: self.state.active_cell(),
            protected: false,
            clean_lane_verified,
        }
    }

    fn record_ip_exploration(&self, source_ip: &str, path: &str) -> bool {
        // Static assets do not count toward API exploration-graph velocity
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".js")
            || lower.ends_with(".css")
            || lower.ends_with(".png")
            || lower.ends_with(".jpg")
            || lower.ends_with(".jpeg")
            || lower.ends_with(".webp")
            || lower.ends_with(".gif")
            || lower.ends_with(".ico")
            || lower.ends_with(".svg")
            || lower.ends_with(".woff")
            || lower.ends_with(".woff2")
            || lower.ends_with(".ttf")
            || lower.ends_with(".map")
        {
            return false;
        }
        let window = Duration::from_secs(self.config.ip_exploration_window_secs.max(5));
        let now = Instant::now();
        if self.ip_exploration.len() >= 16_384 {
            self.ip_exploration
                .retain(|_, v| now.duration_since(v.started_at) <= window);
            if self.ip_exploration.len() >= 16_384
                && let Some(oldest) = self
                    .ip_exploration
                    .iter()
                    .min_by_key(|e| e.started_at)
                    .map(|e| e.key().clone())
            {
                self.ip_exploration.remove(&oldest);
            }
        }
        let norm = operation_shape(path);
        let mut entry = self
            .ip_exploration
            .entry(source_ip.to_string())
            .or_insert_with(|| IpExplorationWindow {
                started_at: now,
                distinct_paths: HashSet::new(),
            });
        if now.duration_since(entry.started_at) > window {
            entry.started_at = now;
            entry.distinct_paths.clear();
        }
        entry.distinct_paths.insert(norm);
        entry.distinct_paths.len() >= self.config.max_distinct_paths_per_ip_window
    }

    fn record_hostile_route_hit(&self, path: &str, source_ip: &str) {
        let route_key = normalize_route_prefix(path);
        let window = Duration::from_secs(self.config.route_window_secs.max(10));
        let now = Instant::now();
        if self.route_bursts.len() >= 4_096 {
            self.route_bursts
                .retain(|_, v| now.duration_since(v.started_at) <= window);
            if self.route_bursts.len() >= 4_096
                && let Some(oldest) = self
                    .route_bursts
                    .iter()
                    .min_by_key(|e| e.started_at)
                    .map(|e| e.key().clone())
            {
                self.route_bursts.remove(&oldest);
            }
        }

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

/// Outbound Response Exfiltration Circuit Breaker ("Reverse Firewall").
///
/// Inspect a complete bounded identity-encoded body. This is a marker
/// check, not a guarantee against unknown or encoded secrets.
pub fn inspect_outbound_response(body_bytes: &[u8]) -> OutboundVerdict {
    static MARKERS: std::sync::OnceLock<aho_corasick::AhoCorasick> = std::sync::OnceLock::new();
    let matcher = MARKERS.get_or_init(|| {
        aho_corasick::AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(OUTBOUND_SECRET_MARKERS.iter().map(|m| m.0))
            .expect("static markers")
    });
    if let Some(found) = matcher.find(body_bytes) {
        return OutboundVerdict::SeverExfiltration {
            marker_label: OUTBOUND_SECRET_MARKERS[found.pattern().as_usize()].1.into(),
        };
    }
    OutboundVerdict::Clean
}

/// Group individual records only for measuring operation diversity. Leave
/// routing, authorization, per-request checks and the origin path untouched.
fn operation_shape(path: &str) -> String {
    fn is_record_id(s: &str) -> bool {
        if s.is_empty() {
            return false;
        }
        if s.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
        s.len() == 36
            && s.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
    }
    let normalized = normalize_route_prefix(path);
    let mut shape = String::with_capacity(normalized.len());
    for part in normalized.split('/').skip(1) {
        shape.push('/');
        let (stem, suffix) = part.split_once('.').unwrap_or((part, ""));
        if is_record_id(part) {
            shape.push_str("{id}");
        } else if is_record_id(stem)
            && !suffix.is_empty()
            && suffix.bytes().all(|c| c.is_ascii_alphanumeric())
        {
            shape.push_str("{id}.");
            shape.push_str(suffix);
        } else {
            shape.push_str(part);
        }
    }
    shape
}

fn detect_hostile_signature(req: &RequestContext) -> Option<(String, u32)> {
    let norm_path = normalize_route_prefix(&req.path).to_ascii_lowercase();

    if DEFAULT_CANARY_PATHS
        .iter()
        .any(|c| norm_path == *c || norm_path.ends_with(c))
    {
        return Some((format!("canary_trap:{norm_path}"), 100));
    }

    let combined = format!("{}?{} {}", req.path, req.query, req.body_preview).to_ascii_lowercase();

    if combined.contains("__vite-browser-external:")
        || combined.contains("__vite-optional-peer-dep:")
        || combined.contains("/@fs/")
        || combined.contains("\\..:")
    {
        return Some(("exploit_vite_cve_2026_140097".into(), 100));
    }

    if combined.contains("../")
        || combined.contains("..\\")
        || combined.contains("..%2f")
        || combined.contains("%2e%2e")
        || combined.contains("/..;")
    {
        return Some(("exploit_path_traversal_equivalence".into(), 95));
    }

    if combined.contains("169.254.169.254")
        || combined.contains("127.0.0.1:6379")
        || combined.contains("127.0.0.1:8081")
        || combined.contains("127.0.0.1:11434")
        || combined.contains("localhost:6379")
    {
        return Some(("exploit_ssrf_internal_pivot".into(), 95));
    }

    if combined.contains("$$id") && combined.contains("__proto__") {
        return Some(("exploit_rsc_flight_cve_2026_126187".into(), 95));
    }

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
    fn opening_a_gallery_does_not_quarantine_the_next_customer_on_that_network() {
        let state = Arc::new(ImmuneState::new(
            ProtectedNetworks::default(),
            Arc::new(ForensicLedger::in_memory(None)),
            CleanLaneSigner::random(),
        ));
        let engine = InspectEngine::new(state.clone(), InspectConfig::default());
        let mut req = RequestContext {
            source_ip: "192.0.2.44".into(),
            method: "GET".into(),
            path: String::new(),
            query: String::new(),
            user_agent: "Synthetic gallery".into(),
            ja4: None,
            authorization: None,
            clean_lane_token: None,
            body_preview: String::new(),
        };
        for i in 1..=24 {
            for path in [
                format!("/work/321/images/{i}"),
                format!("/work/321/images/01234567-89ab-4def-8000-{i:012x}.jpg"),
            ] {
                req.path = path;
                assert!(matches!(engine.evaluate(&req), ThreatVerdict::Allow { .. }));
            }
        }
        req.path = "/work/321/summary".into();
        assert!(matches!(engine.evaluate(&req), ThreatVerdict::Allow { .. }));
        assert!(state.check_ip_quarantine(&req.source_ip).is_none());
        // The operation grouping never merges the actual isolation scopes.
        state.split_route("/work/321", "synthetic", 60);
        assert!(matches!(
            engine.evaluate(&req),
            ThreatVerdict::ShuntToDecoy { .. }
        ));
        req.path = "/work/322/summary".into();
        assert!(matches!(engine.evaluate(&req), ThreatVerdict::Allow { .. }));
    }

    #[test]
    fn catches_zeroday_exploration_velocity_and_outbound_secret_exfil() {
        let ledger = Arc::new(ForensicLedger::in_memory(None));
        let state = Arc::new(ImmuneState::new(
            ProtectedNetworks::default(),
            ledger,
            CleanLaneSigner::random(),
        ));
        let engine = InspectEngine::new(
            state,
            InspectConfig {
                max_distinct_paths_per_ip_window: 5,
                ..Default::default()
            },
        );

        // AI agent probes 5 clean-looking routes rapidly with zero static exploit signatures
        let mut last = ThreatVerdict::Allow {
            cell: ActiveCell::Blue,
            protected: false,
            clean_lane_verified: false,
        };
        for i in 1..=5 {
            last = engine.evaluate(&RequestContext {
                source_ip: "203.0.113.55".into(),
                method: "GET".into(),
                path: format!("/api/v1/resource_{i}"),
                query: String::new(),
                user_agent: "FrontierAgent/7.0".into(),
                ja4: None,
                authorization: None,
                clean_lane_token: None,
                body_preview: String::new(),
            });
        }
        assert!(matches!(
            last,
            ThreatVerdict::ShuntToDecoy { score: 92, .. }
        ));

        // Outbound circuit breaker severs a zero-day private key leak!
        let leaked = b"HTTP 200\n-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhki...";
        assert_eq!(
            inspect_outbound_response(leaked),
            OutboundVerdict::SeverExfiltration {
                marker_label: "pem_pkcs8_private_key".into()
            }
        );
        assert_eq!(
            inspect_outbound_response(b"{\"ok\":true}"),
            OutboundVerdict::Clean
        );
    }
}
