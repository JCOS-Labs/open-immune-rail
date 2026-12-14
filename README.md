# open-immune-rail

open-immune-rail is a free, [MIT-licensed](LICENSE) HTTP reverse proxy written in Rust. You can use it to restrict one route while keeping the rest of a self-hosted application available. For example, you can divert guest traffic from a form while signed-in users with a separate, signed credential continue saving their work.

> **Work in Progress / Experimental:** This repository is an active, evolving open-source experiment shared in good faith to help self-hosters and developers explore route isolation, honeypots, and active defense. It is **not** a finished, polished, or drop-in commercial WAF, and it should not be treated as a complete security solution on its own. Start with the local demo or observe-only mode, test against your own traffic, and keep your existing application auth and firewall controls in place.

**Build note:** The published `v1.0.0` binary predates the hardening changes on `main`. Build from source to run the latest code below.

## Try it locally

Install Git and a current stable Rust toolchain with Cargo. Linux builds using OpenSSL also need `pkg-config` and the OpenSSL development headers.

```sh
git clone https://github.com/JCOS-Labs/open-immune-rail.git
cd open-immune-rail
cargo run --locked --bin immune-rail -- demo
```

The first build downloads dependencies. The demo starts temporary servers on your machine, runs seven checks and exits. It needs no account, API key or running application. A successful run ends with `7/7 LOCAL SCENARIOS PASSED`.

To see what happens to reads and writes when a route is restricted and restored, run the [continuity example](crates/immune-router/examples/continuity.rs).

```sh
cargo run --locked -p immune-router --example continuity
```

The example checks what the test server actually saved. Its JSON output includes completed writes, unauthorized writes, unchanged reads and timings.

## How it works

| Mode | What it does |
|---|---|
| Observe | Classifies copies of request metadata you send to a local endpoint. Your application handles the original requests. |
| Forward authorization | Answers an allow or deny request from a gateway such as [Caddy](examples/Caddyfile.forward-auth). The gateway waits for the answer. |
| Reverse proxy | Forwards requests to your server, rejects them or sends them to a decoy. It checks buffered responses for known secret patterns before returning them. |

The same executable includes optional file monitoring with YARA-X, checks for listening ports and a signed event log. See the [setup guide](OPERATIONS.md) for configuration, external feed requests, access controls and recovery.

## Before using it with your application

- Keep application authentication enabled. An IP address alone cannot identify a user. A normal login does not issue a proxy credential.
- The full proxy buffers up to 32 MiB per request and response, accepts up to 256 concurrent requests (with a 15-second request-body read timeout), and does not support WebSockets or server-sent events. For apps with large uploads or live streaming, prefer **Observe** or **Forward authorization** mode behind Caddy/Nginx.
- External proxy and decoy responses omit `X-OIR-*` debug headers and product banners by default (`expose_debug_headers = false`), and `X-JA4-Fingerprint` is only trusted when `--trust-forwarded-for` is enabled behind a local TLS edge.
- A blocked response can follow a successful write. Check the application before retrying.
- Automatic standby switching is off by default. A successful health check alone cannot tell you whether the standby has current data.
- The event log defaults to memory. For persistent logs, protect the signing keys and keep a trusted checkpoint on a separate system.

## Test and contribute

```sh
cargo test --workspace --all-targets --locked
```

See the [testing checklist](TESTING.md) and [recorded results](VERIFICATION.md). To report a bug, include your operating system, commit ID, a small example using synthetic data, and the expected and actual behavior. Leave out credentials, personal information and private logs.
