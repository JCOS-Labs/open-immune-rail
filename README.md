# open-immune-rail

**Zero-downtime adaptive cyber immune system written in Rust (MIT License — JCOS Labs).**

`open-immune-rail` unifies four defensive layers that normally live in disconnected silos into one memory-safe, sub-millisecond Rust engine:

1. **Real-Time Host & Supply-Chain Antivirus (`immune-av`):**
   - Embeds VirusTotal's pure-Rust **`yara-x`** scanner with starter rules for Python `.pth` startup credential stealers, webshells, Vite `CVE-2026-140097` virtual-module RCE payloads, Telegram `.env` exfiltrators, and reverse shells.
   - Maintains signed SHA-256 integrity baselines of `site-packages/*.pth` and code trees.
   - Audits live listening sockets against an explicit exposure allowlist (immediately flags wildcard `0.0.0.0:6379` Redis or `0.0.0.0:5173` Vite dev servers).
2. **Zero-Downtime Active Reverse Proxy & Dynamic Route Splitter (`immune-router`):**
   - `<50 µs` inline behavioral & payload RASP (ARTEX multi-path recon bursts, canary hits, honey-token replays, Vite `CVE-2026-140097`, React Flight `CVE-2026-126187`, path-equivalence `CVE-2026-105519`, SSRF to loopback/LLM ports).
   - **Hard Self-Lockout Immunity:** `127.0.0.0/8`, `::1`, and Tailscale CGNAT `100.64.0.0/10` can never be banned or shunted.
   - **Surgical Per-Route Splitting (`ROUTE_SPLIT_ISOLATED`):** Walls off *only* an actively attacked public route by shunting unauthenticated external traffic to an isolated decoy node, while valid HMAC `X-OIR-Clean-Lane` sessions, Tailscale operators, and all other routes continue at **100% uptime**.
   - **Blue/Green Cell Failover:** Atomic `<1 ms` cutover between `blue` and hot-standby `green` clean cells when runtime integrity alerts fire.
3. **Strictly Defensive Air-Gapped Decoy & AI Labyrinth (`immune-decoy`):**
   - **Zero hack-back:** 100% defensive containment on your own perimeter.
   - Issues watermarked per-IP honey-tokens (`oir_canary_sk_...`) to track adversaries across IP rotations.
   - Bounded-concurrency AI Labyrinth tarpit (semaphore-capped slots so attackers can never cause worker-thread exhaustion).
4. **Cryptographic Forensics & MCP/REST Control Plane (`immune-core` + `immune-rail`):**
   - Append-only SHA-256 hash-chained & Ed25519-signed forensic ledger persisted in `redb`.
   - Prompt-injection sanitizer (`UntrustedEnvelope`) so attacker HTTP strings can never hijack downstream AI copilots.
   - Native JSON-RPC 2.0 **MCP Server** (`immune-rail mcp`) + localhost Axum REST bridge (`immune-rail serve --bind 127.0.0.1:8797`).

## Quick Start

```bash
# Run full workspace test suite
cargo test --workspace

# Start localhost HTTP control plane (:8797)
cargo run --bin immune-rail -- serve --bind 127.0.0.1:8797

# Start JSON-RPC 2.0 stdio MCP server
cargo run --bin immune-rail -- mcp

# Start standalone air-gapped decoy node (:8799)
cargo run --bin immune-rail -- decoy --listen 127.0.0.1:8799

# Start zero-downtime immune reverse proxy (:8798)
cargo run --bin immune-rail -- proxy \
  --listen 127.0.0.1:8798 \
  --blue http://127.0.0.1:5010 \
  --green http://127.0.0.1:5011 \
  --decoy http://127.0.0.1:8799
```

## License

MIT — Copyright (c) 2026 JCOS Labs.
