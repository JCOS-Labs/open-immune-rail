# Running open-immune-rail locally

Build with `cargo build --locked --release --bin immune-rail`. The commands below assume the executable is on your PATH. You can also use `./target/release/immune-rail` on Linux or macOS, or `.\target\release\immune-rail.exe` on Windows.

## Request handling

**Observe copies first.** Use a separate process on a controlled host. Send sanitized metadata asynchronously and keep the process outside the application's request path.

```sh
immune-rail proxy --listen 127.0.0.1:8798 --observe-only --trust-forwarded-for --auto-sync-intel-secs 0
```

GET or POST to `/_oir/authz` with one canonical IP in `X-Forwarded-For`, a method in `X-Forwarded-Method` and a sanitized path in `X-Forwarded-Uri`. Strip identifying path components, query strings, cookies, credentials and real payloads before copying. Valid assessments return HTTP 200 with `X-OIR-Verdict` set to `WOULD_ALLOW`, `WOULD_DIVERT` or `WOULD_DROP`. Invalid inputs can fail. Assessments update this process's detector state and may log events. It does not forward requests. Use separate state and storage for experiments.

**Forward authorization.** The [Caddy example](examples/Caddyfile.forward-auth) is a synchronous local illustration. Diversion and drop both return HTTP 403 to the gateway in enforcement mode. Caddy handles the original request and its response. This mode cannot serve a decoy page, inspect an origin response or switch origins. A failed authorization service can interrupt traffic even in observation mode.

**Full proxy.** Start two test HTTP servers on ports 18081 and 18082 first. Stop the observer before reusing port 8798.

```sh
immune-rail proxy --listen 127.0.0.1:8798 --blue http://127.0.0.1:18081 --green http://127.0.0.1:18082 --auto-sync-intel-secs 0
```

* By default the TCP peer supplies the client address. Enable `--trust-forwarded-for` only on a loopback listener exclusively reachable by a gateway that overwrites the header with one validated address. A loopback bind alone cannot identify a trusted local process.
* The current protected-network defaults exempt loopback and shared address space used by Tailscale from many inbound decisions. An address range cannot establish device or user identity. Preserve application authentication, network restrictions and a separately verified recovery channel.
* A time-limited signed `X-OIR-Clean-Lane` credential can permit passage during a route split. The application must still verify the user's session. A login alone does not issue this credential. Set a distinct, high-entropy `OIR_CLEAN_LANE_SECRET` for stable signing or let the process generate an ephemeral key. Quarantine can still affect authorized users.
* The detector groups numeric and UUID-shaped record identifiers for route diversity calculations. Separate records in one gallery can represent a single operation. This can undercount unusual activity across records and other identifier formats can still create false positives. Application authorization and isolation paths retain the original identifiers.
* The embedded decoy runs inside the proxy. An external decoy receives a synthetic GET with an allowlisted page type and a new non-authorizing token. The proxy retains a bounded in-memory map of its tokens. A match indicates reuse of a token and cannot prove who used it.
* The proxy buffers up to 32 MiB per request and response, admits up to 256 simultaneous full-proxy requests, applies a 15-second limit to request-body collection (60 seconds for upstream work), and caps embedded decoy tarpit concurrency at 8 slots (default 1.2s delay). Saturation can yield 503. The inbound body preview is limited to 64 KiB, external responses omit `X-OIR-*` debug headers by default, and `X-JA4-Fingerprint` is only honored when `--trust-forwarded-for` is enabled. In-memory quarantine, exploration, and burst maps are bounded by eviction caps. Unsupported content encodings, incomplete reads and server-sent event responses can fail. Large uploads, WebSockets and streaming workflows need separate validation and support (or forward-auth mode).
* The proxy searches supported response bodies for known markers before releasing the body, including for protected clients. It cannot identify every secret or inspect all outbound traffic from the machine. On a match it withholds the response. The application may already have processed the request. The proxy does not replay it.
* Automatic Blue to Green switching is off by default. Set `--standby-health-path /ready` only for a controlled trial with a distinct Green origin. A successful HTTP readiness response allows one-way promotion after a marker match. It cannot establish data freshness, independence or freedom from compromise. Manual switch commands remain privileged.

## Local controls

The proxy has no HTTP control listener by default. To enable one on the same process, set `OIR_CONTROL_TOKEN` from a secret manager to a random value of at least 32 visible ASCII characters and add `--control-bind 127.0.0.1:8797`. HTTP control requires bearer authentication, including `/health`. The `top` client uses the same secret. A separate `serve` or `mcp` process has its own state. Only trusted operators should receive control access.

## Event history

Events default to memory. Use `--ledger-db` to persist the event history. A local unencrypted signing keyring lives beside the database. Restrict permissions on the entire directory before use. Retain a verified checkpoint independently of the monitored host. With the writer stopped and an existing ledger, export to a **new** file, then supply the trusted copy at the next start.

```sh
immune-rail --ledger-db ./data/events.redb checkpoint ./independent/one.json
immune-rail --ledger-db ./data/events.redb --trusted-checkpoint ./independent/one.json serve --auto-sync-intel-secs 0
```

The second command requires the control token. The paths illustrate the syntax. A directory on the same writable machine is insufficient for independent retention. The ledger checks chaining and Ed25519, ML-DSA-65 and SLH-DSA-SHA2-128f signatures. A trusted checkpoint checks signer continuity and the retained prefix. Local signatures cannot prevent deletion, guarantee every event was recorded or protect later events after theft of signing keys. Operational routing state is separate from event history.

## Host and feed coverage

Opt into directory and socket monitoring with `--watch-dir`. YARA-X needs appropriate rules, readable files and working OS notifications. Socket findings describe local bindings. Confirm network access separately. Monitor notification loss, resource use, detector growth and logging failures during testing.

`serve` and `proxy` schedule intelligence refresh every 1,800 seconds by default. Use `--auto-sync-intel-secs 0` for isolated trials. Feed availability, coverage and licensing vary. OSV dependency lookup is a separate `audit-deps` operation that sends package metadata externally. Treat new intelligence as input to validation. No automatic patching occurs.

## Switching servers manually

The privileged `immune_failover_cell` command now requires an explicit `target` of `GREEN` or `BLUE` and a nonempty `reason`. The earlier toggle command is refused. Repeating the same selection while that destination is active leaves it unchanged. The dashboard uses `f` followed by `y` for confirmation. An override skips readiness checks. Verify destination identity, availability, data freshness and write ownership independently first. Recheck the actual active cell if a response is lost. A stale command sent after a later transition can still change the destination.

## Operator tools

The stdio MCP interface runs with the process's privileges and can change policy and read local files. Restrict it to trusted clients.

* Status and evidence — `immune_status`, `immune_verify_chain`, `immune_baseline_create`, `immune_baseline_verify`
* Inspection — `immune_inspect_request`, `immune_scan_bytes`, `immune_scan_path`, `immune_audit_sockets`, `immune_audit_deps`
* Policy and recovery — `immune_sync_intel`, `immune_upsert_antigen`, `immune_quarantine_ip`, `immune_unblock_ip`, `immune_split_route`, `immune_heal_route`, `immune_failover_cell`, `immune_issue_clean_lane_token`
