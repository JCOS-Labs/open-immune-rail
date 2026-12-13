# 🛡️ `open-immune-rail`

**The Zero-Downtime Rust Cyber Immune System for the Autonomous AI Agent & Post-Quantum Era.**  
*Wall off the attack. Trap the attacker's AI in a cognitive labyrinth. Keep your business running at 100% uptime.*

[![License: MIT](https://img.shields.io/badge/License-MIT-cyan.svg)](./LICENSE)
[![Rust 2024](https://img.shields.io/badge/Rust-Edition%202024-orange.svg)](./Cargo.toml)
[![PQC: FIPS 204 + FIPS 205](https://img.shields.io/badge/Crypto-Ed25519%20%2B%20ML--DSA--65%20%2B%20SLH--DSA-brightgreen.svg)](./crates/immune-core/src/pqc.rs)
[![Scanner: VirusTotal YARA-X](https://img.shields.io/badge/Antivirus-VirusTotal%20YARA--X-blue.svg)](./crates/immune-av)
[![MCP Ready](https://img.shields.io/badge/MCP-17%20Native%20Tools-purple.svg)](./crates/immune-rail/src/registry.rs)

---

## Why `open-immune-rail` Exists

Traditional security tools were built for human attackers and static infrastructure — and they fail in two catastrophic ways against **autonomous offensive AI frameworks (`ARTEX`, `PentAGI`, `Cairn`, frontier reasoning agents)** and **AI-accelerated cryptanalysis**:

1. **Siloed Blindness & Self-Inflicted Downtime:** WAFs only see HTTP headers; EDRs only see host files; honeypots sit disconnected on the side; and blunt "kill switches" shut down *your own business* when an attack hits.
2. **Tip-Offs & Classical Crypto Fragility:** Returning a blunt `403 Forbidden` tells an offensive LLM planner *"WAF detected — rotate residential proxy IP and pivot."* Meanwhile, classical-only signatures (`RSA` / `ECDSA` / `Ed25519`) face long-horizon mathematical compression.

**`open-immune-rail` acts like a biological adaptive immune system in a single memory-safe Rust binary:**
- **Never shuts your business down:** Surgically splits *only* an attacked public route (`ROUTE_SPLIT_ISOLATED`) while verified sessions (`X-OIR-Clean-Lane`), private **Tailscale (`100.64.0.0/10`)** operators, and every other route continue at **100% uptime**.
- **Traps offensive AI agents across IP rotations:** Silently shunts attackers into an **air-gapped Mirage Cognitive Labyrinth** that exploits RL task-completion bias with multi-hop quorum challenges and **watermarked per-IP honey-tokens (`oir_canary_sk_...`)** — catching the same adversary instantly even after they rotate IPs.
- **Self-vaccinates in real time (Zero API Keys Required):** Automatically pulls live **CISA KEV**, **Google OSV.dev**, **Spamhaus DROP**, **abuse.ch Feodo C2**, and **SANS ISC DShield** feeds — synthesizing live HTTP runtime antigens and auditing your local `Cargo.lock` / `package-lock.json` / `requirements.txt` on the fly.
- **Stops zero-day data leaks mid-flight:** An **Outbound Exfiltration Circuit Breaker ("Reverse Firewall")** severs responses leaking private keys or `.env` secrets *before* a single byte leaves your server and atomically fails traffic over from `Blue` → `Green` in **`< 1 ms`**.
- **Post-Quantum & Post-Algebraic-Math Forensics:** Every forensic receipt is **Triple-Signed** using **Classical `Ed25519` + NIST FIPS 204 `ML-DSA-65` (lattice) + NIST FIPS 205 `SLH-DSA-SHA2-128f` (stateless SHA-256 hash-based — zero number-theoretic assumptions)**.

---

## See It Work in 10 Seconds (`immune-rail demo`)

Clone and run the self-contained 7-stage live cyber-warfare simulation over real localhost TCP sockets:

```bash
git clone https://github.com/JCOS-Labs/open-immune-rail.git
cd open-immune-rail
cargo run --bin immune-rail -- demo
```

What `immune-rail demo` executes and proves live:
1. **`[PASS]` Baseline Continuity:** Clean customer traffic flows to `CLEAN_BLUE`.
2. **`[PASS]` Cognitive Decoy Trap:** Simulated `ARTEX` probe on `/.env` is silently shunted to the Mirage Labyrinth and fed a watermarked `oir_canary_sk_...` honey-token.
3. **`[PASS]` Cross-IP Honey-Token Tracking:** Attacker rotates to a brand-new IP and replays the honey-token on `/api/orders` → caught and shunted instantly.
4. **`[PASS]` Zero-Day Exploration Velocity:** Signature-free multi-endpoint AI discovery sweep caught by behavioral exploration-graph velocity.
5. **`[PASS]` Surgical Route Split (`Wall Off & Continue`):** Distributed botnet floods `/api/public/intake` → *only* unverified traffic on `/api/public/intake` splits to the decoy while `X-OIR-Clean-Lane` customers and `/api/orders` stay **100% live**.
6. **`[PASS]` Outbound Exfiltration Circuit Breaker + `<1 ms` Cell Rebirth:** Simulated zero-day private-key leak on `Blue` is **severed mid-flight (`0` secret bytes leaked)** and clean traffic atomically fails over to `CLEAN_GREEN`.
7. **`[PASS]` Post-Math Forensic Chain:** Cryptographically verifies all events under `Ed25519 + ML-DSA-65 (FIPS 204) + SLH-DSA-SHA2-128f (FIPS 205)`.

---

## Architecture ("Wall Off & Continue")

```mermaid
flowchart TD
    IN["Inbound Traffic"] --> PROXY["immune-router (<50 us Inline RASP + Zero-Day Velocity + Live Antigens)"]

    PROXY -->|"Loopback / Tailscale (100.64.0.0/10) / Verified X-OIR-Clean-Lane"| CLEAN["Active Clean Cell (BLUE or Hot-Standby GREEN)"]
    PROXY -->|"Spamhaus DROP / Feodo Botnet C2"| DROP["Instant Edge Drop (403)"]
    PROXY -->|"Canary Hit / Honey-Token Replay / Zero-Day Sweep / Split-Isolated Public Route"| DECOY["Air-Gapped Mirage Cognitive Labyrinth (immune-decoy)"]

    CLEAN --> EXFIL{"Outbound Exfiltration Circuit Breaker"}
    EXFIL -->|"Clean Response"| OUT["Client (100% Uptime)"]
    EXFIL -->|"Private Key / .env Leak Detected!"| SEVER["Sever Response Mid-Flight + Quarantine Caller + <1ms Failover BLUE -> GREEN"]

    subgraph HOST["Always-On Host & Supply-Chain Sentinel (immune-av + immune-intel)"]
        YARA["Real-Time OS File Watcher + VirusTotal YARA-X (.pth / Webshell / Reverse-Shell Guard)"]
        SOCK["Live Wildcard Socket Auditor (Redis :6379 / Vite :5173 / LLM :8081)"]
        INTEL["Zero-Key Live Feeds: CISA KEV + Google OSV.dev + Spamhaus DROP + Feodo C2 + SANS ISC"]
    end

    DECOY & SEVER & YARA & INTEL --> LEDGER["redb Append-Only Forensic Chain (SHA-256 + Ed25519 + FIPS 204 ML-DSA-65 + FIPS 205 SLH-DSA)"]
    LEDGER --> WAR["immune-rail top (Live Ratatui Cyber War-Room) & 17-Tool MCP Server (:8797)"]
```

---

## Deploy Today in 60 Seconds (3 Ways)

### Option A: Single-Binary Zero-Config Reverse Proxy (Embedded Decoy + Live Feeds)
Protects any existing web app on `:5010` (with optional hot-standby on `:5011`), watches your code/Python `site-packages` directory in real time with **VirusTotal `yara-x`**, and auto-syncs free live threat feeds every 30 minutes:

```bash
cargo build --release --bin immune-rail

./target/release/immune-rail proxy \
  --listen 0.0.0.0:8080 \
  --blue http://127.0.0.1:5010 \
  --green http://127.0.0.1:5011 \
  --decoy embedded \
  --control-bind 127.0.0.1:8797 \
  --watch-dir /path/to/your/app \
  --ledger-db ./data/forensics.redb
```

Open a second terminal to watch the live **Cyber War-Room TUI**:
```bash
./target/release/immune-rail top
```

### Option B: Air-Gapped Docker Compose Stack (`internal: true` Quarantine Network)
Runs `immune-decoy` inside a dedicated container with **zero internet egress, zero database access, read-only rootfs, all Linux capabilities dropped, and 0.25 CPU / 128 MB cap**:

```bash
docker compose -f docker-compose.quickstart.yml up --build -d

# Test clean traffic -> hits BLUE cell:
curl -i http://localhost:8080/api/orders

# Test attacker canary probe -> silently shunted into air-gapped Mirage Labyrinth:
curl -i http://localhost:8080/.env
```

### Option C: 3-Line Drop-In for Existing Caddy / Traefik / Nginx Servers
Already terminate TLS with Caddy or Nginx? Keep your proxy and add `forward_auth` pointing at `/_oir/authz` (see [`examples/Caddyfile.forward-auth`](./examples/Caddyfile.forward-auth)):

```caddyfile
app.example.com {
    forward_auth 127.0.0.1:8798 {
        uri /_oir/authz
    }
    reverse_proxy 127.0.0.1:5000
}
```

---

## Real-Time Self-Vaccinating Threat Feeds (100% Free, Zero API Keys)

Run `immune-rail sync-intel` or `immune-rail audit-deps .` anytime (or let `proxy`/`serve` refresh automatically):

| Live Feed | Auth Key? | What `open-immune-rail` Does With It Automatically |
|---|---|---|
| **CISA KEV** (`known_exploited_vulnerabilities.json`) | **None** | Ingests actively exploited zero-days & synthesizes live URI exploit antigens into `immune-router` with zero restart. |
| **Google OSV.dev** (`api.osv.dev/v1/querybatch`) | **None** | Audits your local `Cargo.lock`, `package-lock.json` (npm), and `requirements.txt` (PyPI) for compromised/vulnerable packages. |
| **Spamhaus DROP** (`drop_v4.json`) | **None** | Loads hijacked cybercrime CIDR netblocks straight into edge drop tables (with hard self-lockout immunity for loopback & Tailscale). |
| **abuse.ch Feodo Tracker** (`ipblocklist_recommended.json`) | **None** | Quarantines active botnet Command & Control (C2) server IPs. |
| **SANS ISC DShield** (`isc.sans.edu/api/intelfeed?json`) | **None** | Pre-shunts top active global scanner IPs straight into the Mirage Decoy Labyrinth. |

---

## Instant Host Security Audits (CLI)

```bash
# 1. Audit live listening TCP sockets for dangerous wildcard exposures (0.0.0.0:6379 Redis, :5173 Vite, :8081 LLM)
immune-rail audit-sockets

# 2. Scan any file or directory (e.g. Python site-packages/*.pth) with VirusTotal YARA-X
immune-rail scan /path/to/dir

# 3. Audit all npm / PyPI / Rust dependencies in a repo live against Google OSV.dev
immune-rail audit-deps /path/to/repo

# 4. Pull live CISA KEV + Spamhaus + Feodo + SANS ISC feeds right now
immune-rail sync-intel
```

---

## Native MCP Server (Claude Code, Cursor, Codex, Antigravity, JARVIS)

`open-immune-rail` speaks JSON-RPC 2.0 **Model Context Protocol (MCP)** over `stdio` natively (`17` defensive tools, with every attacker string wrapped inside `untrusted_input: true` envelopes to prevent indirect prompt injection into your AI agent):

```json
{
  "mcpServers": {
    "open-immune-rail": {
      "command": "/path/to/immune-rail",
      "args": ["--ledger-db", "/path/to/forensics.redb", "mcp"]
    }
  }
}
```

**Exposed MCP & REST (`127.0.0.1:8797/tools/{name}`) Tools:**
`immune_status` · `immune_sync_intel` · `immune_audit_deps` · `immune_upsert_antigen` · `immune_inspect_request` · `immune_scan_bytes` · `immune_scan_path` · `immune_baseline_create` · `immune_baseline_verify` · `immune_audit_sockets` · `immune_quarantine_ip` · `immune_unblock_ip` · `immune_split_route` · `immune_heal_route` · `immune_failover_cell` · `immune_issue_clean_lane_token` · `immune_verify_chain`

---

## Strict Defensive Rules of Engagement

`open-immune-rail` is **100% defensive**:
- Zero external port scanning, zero offensive counter-exploitation ("hack-back"), and zero code execution targeting external hosts.
- All active measures (canary endpoints, watermarked honey-tokens, cognitive Mirage VFS challenges, bounded tarpits, surgical route splitting, and outbound exfiltration severing) execute strictly inside your own perimeter.

## Workspace Crates

- [`crates/immune-core`](./crates/immune-core) — Self-lockout immunity (`127.0.0.0/8`, `::1`, Tailscale `100.64.0.0/10`), prompt-injection sanitizer, Triple-PQC (`Ed25519 + ML-DSA-65 + SLH-DSA-SHA2-128f`) `redb` forensic ledger, and live state plane.
- [`crates/immune-av`](./crates/immune-av) — Embedded VirusTotal `yara-x` scanner, SHA-256 `.pth`/file-integrity baselines, wildcard socket auditor, and real-time `notify` filesystem watchdog.
- [`crates/immune-intel`](./crates/immune-intel) — Zero-API-key live threat intelligence client & autonomous antigen synthesizer.
- [`crates/immune-decoy`](./crates/immune-decoy) — Air-gapped Mirage Virtual Filesystem & Cognitive Quorum Sinkhole with bounded semaphore tarpit.
- [`crates/immune-router`](./crates/immune-router) — `<50 µs` inline RASP, zero-day exploration velocity detector, outbound secret-exfiltration circuit breaker, `/_oir/authz` forward-auth, and Blue/Green + Decoy reverse proxy.
- [`crates/immune-rail`](./crates/immune-rail) — Unified CLI, `ratatui` Cyber War-Room TUI (`top`), 7-stage live simulator (`demo`), REST control plane (`:8797`), and 17-tool MCP server.

## License

MIT License — Copyright (c) 2026 [JCOS Labs](https://github.com/JCOS-Labs).
