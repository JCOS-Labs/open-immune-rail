//! Zero-API-Key Real-Time Threat Intelligence & Autonomous Antigen Synthesizer.
//!
//! Pulls live threat vectors from authoritative, 100% free public JSON APIs:
//! 1. **CISA KEV** (`known_exploited_vulnerabilities.json`) — actively exploited zero-days & ransomware CVEs.
//! 2. **Google OSV.dev** (`POST https://api.osv.dev/v1/querybatch`) — live dependency vulnerability audit
//!    across local `Cargo.lock`, `package-lock.json` (npm), and `requirements.txt` (PyPI).
//! 3. **Spamhaus DROP** (`drop_v4.json`) — hijacked cybercrime & botnet CIDR netblocks.
//! 4. **abuse.ch Feodo Tracker** (`ipblocklist_recommended.json`) — active botnet C2 server IPs.
//! 5. **SANS ISC DShield** (`https://isc.sans.edu/api/intelfeed?json`) — global honeypot top scanner IPs.
//!
//! Includes an **Autonomous Antigen Extractor** that harvests URI exploit paths (e.g., `/datastore/image`,
//! `/__vite-browser-external:`) directly out of live advisory notes and injects them into `ImmuneState`
//! without restarting the proxy!

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use walkdir::WalkDir;

use immune_core::{ImmuneState, QuarantineAction, Severity};

pub const CISA_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
pub const OSV_QUERYBATCH_URL: &str = "https://api.osv.dev/v1/querybatch";
pub const SPAMHAUS_DROP_V4_URL: &str = "https://www.spamhaus.org/drop/drop_v4.json";
pub const FEODO_C2_JSON_URL: &str =
    "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json";
pub const SANS_ISC_INTEL_URL: &str = "https://isc.sans.edu/api/intelfeed?json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KevEntrySummary {
    pub cve_id: String,
    pub vendor: String,
    pub product: String,
    pub date_added: String,
    pub ransomware_use: String,
    pub short_description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatFeedSyncReport {
    pub kev_total: usize,
    pub kev_recent: Vec<KevEntrySummary>,
    pub spamhaus_cidrs_loaded: usize,
    pub feodo_c2_ips_quarantined: usize,
    pub sans_isc_ips_quarantined: usize,
    pub antigens_synthesized: usize,
    pub feed_errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageRef {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnerablePackageFinding {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub advisory_ids: Vec<String>,
    pub synthesized_antigens: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyAuditReport {
    pub packages_checked: usize,
    pub vulnerable_count: usize,
    pub findings: Vec<VulnerablePackageFinding>,
}

pub struct ThreatIntelClient {
    http: reqwest::Client,
}

impl Default for ThreatIntelClient {
    fn default() -> Self {
        Self::new()
    }
}

impl ThreatIntelClient {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .user_agent("open-immune-rail/1.0 (+https://github.com/JCOS-Labs/open-immune-rail)")
            .timeout(Duration::from_secs(15))
            .build()
            .expect("reqwest client builds");
        Self { http }
    }

    /// Pull CISA KEV, Spamhaus DROP, Feodo C2, and SANS ISC feeds in real time and
    /// update `ImmuneState`'s live CIDR blocklist, IP quarantine, and dynamic antigens.
    pub async fn sync_all_live_feeds(&self, state: &ImmuneState) -> ThreatFeedSyncReport {
        let mut report = ThreatFeedSyncReport {
            kev_total: 0,
            kev_recent: Vec::new(),
            spamhaus_cidrs_loaded: 0,
            feodo_c2_ips_quarantined: 0,
            sans_isc_ips_quarantined: 0,
            antigens_synthesized: 0,
            feed_errors: Vec::new(),
        };

        // 1. CISA Known Exploited Vulnerabilities (KEV)
        match self.fetch_text(CISA_KEV_URL).await {
            Ok(raw) => match parse_cisa_kev(&raw) {
                Ok((total, recent, antigens)) => {
                    report.kev_total = total;
                    report.kev_recent = recent;
                    for (cve, pattern) in antigens {
                        if state.upsert_antigen(
                            format!("kev:{cve}:{pattern}"),
                            "cisa_kev",
                            &cve,
                            &pattern,
                            95,
                        ) {
                            report.antigens_synthesized += 1;
                        }
                    }
                }
                Err(e) => report.feed_errors.push(format!("cisa_kev parse: {e}")),
            },
            Err(e) => report.feed_errors.push(format!("cisa_kev fetch: {e}")),
        }

        // 2. Spamhaus DROP v4 (JSON-Lines of hijacked cybercrime CIDRs)
        match self.fetch_text(SPAMHAUS_DROP_V4_URL).await {
            Ok(raw) => {
                let cidrs = parse_spamhaus_drop_jsonl(&raw);
                report.spamhaus_cidrs_loaded = state.load_blocked_cidrs(cidrs);
            }
            Err(e) => report.feed_errors.push(format!("spamhaus_drop fetch: {e}")),
        }

        // 3. abuse.ch Feodo Tracker Recommended C2 IP Blocklist
        match self.fetch_text(FEODO_C2_JSON_URL).await {
            Ok(raw) => {
                for (ip, malware) in parse_feodo_c2_json(&raw) {
                    if state.quarantine_ip(
                        &ip,
                        QuarantineAction::DropEdge,
                        &format!("feodo_c2:{malware}"),
                        100,
                        86_400,
                    ) {
                        report.feodo_c2_ips_quarantined += 1;
                    }
                }
            }
            Err(e) => report.feed_errors.push(format!("feodo_c2 fetch: {e}")),
        }

        // 4. SANS ISC DShield Intel Feed (cap to top 250 active scanner/attacker IPs)
        match self.fetch_text(SANS_ISC_INTEL_URL).await {
            Ok(raw) => {
                for (ip, desc) in parse_sans_isc_json(&raw).into_iter().take(250) {
                    if state.quarantine_ip(
                        &ip,
                        QuarantineAction::ShuntToDecoy,
                        &format!("sans_isc:{desc}"),
                        85,
                        14_400,
                    ) {
                        report.sans_isc_ips_quarantined += 1;
                    }
                }
            }
            Err(e) => report.feed_errors.push(format!("sans_isc fetch: {e}")),
        }

        let _ = state.ledger.append(
            "THREAT_INTEL_LIVE_SYNC",
            Severity::Info,
            None,
            None,
            "LIVE_FEEDS_INGESTED",
            json!({
                "kev_total": report.kev_total,
                "spamhaus_cidrs": report.spamhaus_cidrs_loaded,
                "feodo_c2_ips": report.feodo_c2_ips_quarantined,
                "sans_isc_ips": report.sans_isc_ips_quarantined,
                "antigens_synthesized": report.antigens_synthesized,
                "errors": report.feed_errors,
            }),
        );

        report
    }

    /// Scan local lockfiles (`Cargo.lock`, `package-lock.json`, `requirements.txt`) under `root`
    /// against Google's free real-time `api.osv.dev/v1/querybatch` endpoint (zero API key!).
    pub async fn audit_dependencies_live(
        &self,
        root: &Path,
        state: Option<&ImmuneState>,
    ) -> Result<DependencyAuditReport> {
        let packages = discover_local_packages(root);
        if packages.is_empty() {
            return Ok(DependencyAuditReport {
                packages_checked: 0,
                vulnerable_count: 0,
                findings: Vec::new(),
            });
        }

        let mut findings = Vec::new();
        // OSV querybatch accepts up to 1000 queries per request; chunk at 250 for low latency.
        for chunk in packages.chunks(250) {
            let queries: Vec<Value> = chunk
                .iter()
                .map(|p| {
                    json!({
                        "version": p.version,
                        "package": {
                            "name": p.name,
                            "ecosystem": p.ecosystem,
                        }
                    })
                })
                .collect();

            let resp: Value = self
                .http
                .post(OSV_QUERYBATCH_URL)
                .json(&json!({ "queries": queries }))
                .send()
                .await
                .context("OSV querybatch HTTP request failed")?
                .json()
                .await
                .context("OSV querybatch JSON decode failed")?;

            if let Some(results) = resp.get("results").and_then(Value::as_array) {
                for (pkg, res) in chunk.iter().zip(results.iter()) {
                    let Some(vulns) = res.get("vulns").and_then(Value::as_array) else {
                        continue;
                    };
                    if vulns.is_empty() {
                        continue;
                    }
                    let ids: Vec<String> = vulns
                        .iter()
                        .filter_map(|v| v.get("id").and_then(Value::as_str).map(str::to_string))
                        .collect();

                    // Fetch full details on the first advisory to extract live HTTP exploit antigens!
                    let mut synthesized = Vec::new();
                    if let Some(first_id) = ids.first()
                        && let Ok(detail_txt) = self
                            .fetch_text(&format!("https://api.osv.dev/v1/vulns/{first_id}"))
                            .await
                    {
                        for pat in extract_exploit_uri_antigens(&detail_txt) {
                            if let Some(st) = state {
                                st.upsert_antigen(
                                    format!("osv:{first_id}:{pat}"),
                                    "osv_dev",
                                    first_id,
                                    &pat,
                                    90,
                                );
                            }
                            synthesized.push(pat);
                        }
                    }

                    findings.push(VulnerablePackageFinding {
                        ecosystem: pkg.ecosystem.clone(),
                        name: pkg.name.clone(),
                        version: pkg.version.clone(),
                        advisory_ids: ids,
                        synthesized_antigens: synthesized,
                    });
                }
            }
        }

        if let Some(st) = state
            && !findings.is_empty()
        {
            let _ = st.ledger.append(
                "LIVE_OSV_DEPENDENCY_VULNS",
                Severity::High,
                None,
                None,
                "VULNERABLE_PACKAGES_DETECTED",
                json!({
                    "root": root.display().to_string(),
                    "vulnerable_count": findings.len(),
                    "findings": findings,
                }),
            );
        }

        Ok(DependencyAuditReport {
            packages_checked: packages.len(),
            vulnerable_count: findings.len(),
            findings,
        })
    }

    /// Spawn a background Tokio task that refreshes live threat feeds every `interval_secs`.
    pub fn spawn_auto_refresh_loop(
        self: Arc<Self>,
        state: Arc<ImmuneState>,
        interval_secs: u64,
    ) -> tokio::task::JoinHandle<()> {
        let period = Duration::from_secs(interval_secs.max(300));
        tokio::spawn(async move {
            loop {
                let _ = self.sync_all_live_feeds(&state).await;
                tokio::time::sleep(period).await;
            }
        })
    }

    async fn fetch_text(&self, url: &str) -> Result<String> {
        let resp = self.http.get(url).send().await?;
        let status = resp.status();
        if !status.is_success() {
            anyhow::bail!("HTTP {status} from {url}");
        }
        Ok(resp.text().await?)
    }
}

/// Parse CISA KEV JSON catalog, returning `(total, newest_15, extracted_uri_antigens)`.
pub fn parse_cisa_kev(raw: &str) -> Result<(usize, Vec<KevEntrySummary>, Vec<(String, String)>)> {
    let doc: Value = serde_json::from_str(raw)?;
    let arr = doc
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .context("missing vulnerabilities array in CISA KEV")?;

    let total = arr.len();
    let mut summaries: Vec<KevEntrySummary> = arr
        .iter()
        .map(|v| KevEntrySummary {
            cve_id: v
                .get("cveID")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            vendor: v
                .get("vendorProject")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            product: v
                .get("product")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            date_added: v
                .get("dateAdded")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            ransomware_use: v
                .get("knownRansomwareCampaignUse")
                .and_then(Value::as_str)
                .unwrap_or("Unknown")
                .to_string(),
            short_description: v
                .get("shortDescription")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        })
        .collect();

    summaries.sort_by(|a, b| b.date_added.cmp(&a.date_added));

    let mut antigens = Vec::new();
    for item in summaries.iter().take(100) {
        for pat in extract_exploit_uri_antigens(&item.short_description) {
            antigens.push((item.cve_id.clone(), pat));
        }
    }

    summaries.truncate(15);
    Ok((total, summaries, antigens))
}

/// Parse Spamhaus `drop_v4.json` (JSON-Lines format: `{"cidr":"1.10.16.0/20","sblid":"SBL256894"}`).
pub fn parse_spamhaus_drop_jsonl(raw: &str) -> Vec<(IpNet, String)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(cidr_str) = v.get("cidr").and_then(Value::as_str) else {
            continue;
        };
        if let Ok(net) = cidr_str.parse::<IpNet>() {
            let sbl = v.get("sblid").and_then(Value::as_str).unwrap_or("DROP");
            out.push((net, format!("spamhaus:{sbl}")));
        }
    }
    out
}

/// Parse abuse.ch Feodo Tracker JSON array (`[{"ip_address":"...","malware":"QakBot"}]`).
pub fn parse_feodo_c2_json(raw: &str) -> Vec<(String, String)> {
    let Ok(arr) = serde_json::from_str::<Vec<Value>>(raw) else {
        return Vec::new();
    };
    arr.into_iter()
        .filter_map(|v| {
            let ip = v.get("ip_address")?.as_str()?.trim().to_string();
            let malware = v
                .get("malware")
                .and_then(Value::as_str)
                .unwrap_or("botnet_c2")
                .to_string();
            Some((ip, malware))
        })
        .collect()
}

/// Parse SANS ISC `intelfeed?json` (`[{"ip":"...","description":"..."}]`).
pub fn parse_sans_isc_json(raw: &str) -> Vec<(String, String)> {
    let Ok(arr) = serde_json::from_str::<Vec<Value>>(raw) else {
        return Vec::new();
    };
    arr.into_iter()
        .filter_map(|v| {
            let ip = v.get("ip")?.as_str()?.trim().to_string();
            let desc = v
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("scanner")
                .to_string();
            Some((ip, desc))
        })
        .collect()
}

/// Autonomous Antigen Extractor: harvests concrete HTTP endpoint paths and exploit
/// virtual-module prefixes out of live CVE/OSV advisory prose (strictly filtering out
/// generic URLs or overly broad single-segment paths like `/api` or `/login`).
pub fn extract_exploit_uri_antigens(prose: &str) -> Vec<String> {
    let re = Regex::new(r"(?i)(/[a-z0-9_@.-]+/[a-z0-9_@./:-]{3,64}|__vite-[a-z0-9_-]+:)").unwrap();
    let mut out = Vec::new();
    for cap in re.captures_iter(prose) {
        let token = cap[1]
            .trim_end_matches(|c: char| matches!(c, '.' | ',' | ')' | '\'' | '"' | '`'))
            .to_ascii_lowercase();
        // Exclude benign doc/reference URL fragments
        if token.starts_with("//")
            || token.contains("github.com")
            || token.contains("nvd.nist")
            || token.contains("cisa.gov")
            || token.contains("vite.dev")
            || token.starts_with("/detail/")
            || token.starts_with("/advisories/")
            || token.starts_with("/pull/")
            || token.starts_with("/commit/")
        {
            continue;
        }
        if token.len() >= 8 && !out.contains(&token) {
            out.push(token);
        }
    }
    out
}

/// Discover local packages from `Cargo.lock`, `package-lock.json`, and `requirements.txt`.
pub fn discover_local_packages(root: &Path) -> Vec<PackageRef> {
    let mut out = Vec::new();
    if !root.exists() {
        return out;
    }
    for entry in WalkDir::new(root).max_depth(3).into_iter().flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        if p.components().any(|c| {
            matches!(
                c.as_os_str().to_str(),
                Some("node_modules") | Some("target") | Some(".git")
            )
        }) {
            continue;
        }
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Ok(raw) = fs::read_to_string(p) else {
            continue;
        };
        match fname {
            "package-lock.json" => parse_npm_lock(&raw, &mut out),
            "Cargo.lock" => parse_cargo_lock(&raw, &mut out),
            "requirements.txt" => parse_pip_requirements(&raw, &mut out),
            _ => {}
        }
    }
    out
}

fn parse_npm_lock(raw: &str, out: &mut Vec<PackageRef>) {
    let Ok(doc) = serde_json::from_str::<Value>(raw) else {
        return;
    };
    if let Some(pkgs) = doc.get("packages").and_then(Value::as_object) {
        for (key, val) in pkgs {
            if key.is_empty() {
                continue;
            }
            let name = key.rsplit("node_modules/").next().unwrap_or(key);
            if let Some(ver) = val.get("version").and_then(Value::as_str) {
                out.push(PackageRef {
                    ecosystem: "npm".into(),
                    name: name.to_string(),
                    version: ver.to_string(),
                });
            }
        }
    }
}

fn parse_cargo_lock(raw: &str, out: &mut Vec<PackageRef>) {
    let mut cur_name: Option<String> = None;
    let mut cur_ver: Option<String> = None;
    for line in raw.lines() {
        let t = line.trim();
        if t == "[[package]]" {
            if let (Some(n), Some(v)) = (cur_name.take(), cur_ver.take()) {
                out.push(PackageRef {
                    ecosystem: "crates.io".into(),
                    name: n,
                    version: v,
                });
            }
        } else if let Some(rest) = t.strip_prefix("name = \"") {
            cur_name = rest.strip_suffix('"').map(str::to_string);
        } else if let Some(rest) = t.strip_prefix("version = \"") {
            cur_ver = rest.strip_suffix('"').map(str::to_string);
        }
    }
    if let (Some(n), Some(v)) = (cur_name, cur_ver) {
        out.push(PackageRef {
            ecosystem: "crates.io".into(),
            name: n,
            version: v,
        });
    }
}

fn parse_pip_requirements(raw: &str, out: &mut Vec<PackageRef>) {
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some((name, ver)) = t.split_once("==") {
            let clean_ver = ver.split_whitespace().next().unwrap_or(ver).split(';').next().unwrap_or(ver);
            out.push(PackageRef {
                ecosystem: "PyPI".into(),
                name: name.trim().to_string(),
                version: clean_ver.trim().to_string(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cisa_kev_spamhaus_feodo_and_synthesizes_antigens() {
        let kev_sample = r#"{
            "vulnerabilities": [{
                "cveID": "CVE-2026-133968",
                "vendorProject": "MONAI",
                "product": "MONAI Label",
                "dateAdded": "2026-11-28",
                "knownRansomwareCampaignUse": "Unknown",
                "shortDescription": "Path traversal via PUT /datastore/image endpoint allows arbitrary file write."
            }, {
                "cveID": "CVE-2026-140097",
                "vendorProject": "Vite",
                "product": "Vite",
                "dateAdded": "2026-12-04",
                "knownRansomwareCampaignUse": "Unknown",
                "shortDescription": "Unescaped virtual module __vite-browser-external: allows RCE."
            }]
        }"#;
        let (total, recent, antigens) = parse_cisa_kev(kev_sample).unwrap();
        assert_eq!(total, 2);
        assert_eq!(recent[0].cve_id, "CVE-2026-140097");
        assert!(antigens.iter().any(|(_, p)| p == "/datastore/image"));
        assert!(antigens.iter().any(|(_, p)| p == "__vite-browser-external:"));

        let spamhaus = "{\"cidr\":\"198.51.100.0/24\",\"sblid\":\"SBL12345\"}\n{\"type\":\"metadata\"}\n";
        let cidrs = parse_spamhaus_drop_jsonl(spamhaus);
        assert_eq!(cidrs.len(), 1);
        assert_eq!(cidrs[0].1, "spamhaus:SBL12345");

        let feodo = r#"[{"ip_address":"203.0.113.77","malware":"QakBot"}]"#;
        assert_eq!(
            parse_feodo_c2_json(feodo),
            vec![("203.0.113.77".into(), "QakBot".into())]
        );
    }
}
