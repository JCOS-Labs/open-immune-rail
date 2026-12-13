# Testing with a local application

Use disposable data and test accounts. Keep an independent way to reach the application if the proxy stops responding.

## Run the checks

For an independent repeat of the CLI checks, run the following from this checkout with Python 3.10 or newer. The last command uses only the standard library, a temporary ledger, locally built binaries and mock services. It emits JSON with binary hashes, write checks, observed timings and rollback results. Use `--build-dir` if your optimized artifacts are outside `target/release`.

```sh
cargo build --locked --release --bin immune-rail
cargo build --locked --release -p immune-router --example continuity
python examples/verify_local.py
```

## Check your own setup

Compare the same actions directly against a test server and through the proxy. Record which requests succeeded, which were interrupted, and what actually reached storage. The [local example](crates/immune-router/examples/continuity.rs) illustrates this with a mock application.

| Scenario | What to check |
|---|---|
| Observation | Send sanitized copies of request metadata to a separate observer. Count false alarms and missed detections. The observer does not collect copies for you. |
| Shared network | Use two test accounts behind one address. Browse a gallery, save a change and verify that each account retains only its own permissions. |
| One restricted route | Check a request with a signed lane credential, a guest request to the same route and an independent read elsewhere. Verify all three outcomes at the application. |
| Network interruption | Interrupt a save and reconnect. Check for lost or duplicate writes before retrying. |
| Uploads and streams | Check sizes, hashes, ordering, cancellation and timeouts. Keep unsupported traffic off the buffered proxy. |
| Standby server | Reject an unhealthy standby. Before enabling automatic switching, make the readiness endpoint check data freshness and write ownership. |
| Restart or lost logs | Check an earlier copy of the ledger against an independently saved newer checkpoint. Confirm the mismatch is reported. |
| Detector failure | Stop the test observer or gateway and verify what the application does. Check that authorization still applies. |

When sharing results, include sample size, request sizes, latencies and errors. Remove account details, real paths, credentials and private records.

## Related projects and documentation

- [Armur Heramba](https://github.com/Armur-Ai/heramba)
- [SAP Cloud Active Defense](https://github.com/SAP/cloud-active-defense)
- [WebDecoy](https://docs.webdecoy.com/getting-started/introduction/)
- [Cloudflare AI Labyrinth](https://developers.cloudflare.com/bots/additional-configurations/ai-labyrinth/) and [AWS WAF Security Automations](https://docs.aws.amazon.com/solutions/latest/security-automations-for-aws-waf/embed-the-honeypot-link-in-your-web-application-optional.html)
- [CrowdSec AppSec](https://docs.crowdsec.net/docs/appsec/intro/) and [open-appsec](https://docs.openappsec.io/what-is-open-appsec)
- [Cloudflare Waiting Room](https://developers.cloudflare.com/waiting-room/additional-options/waiting-room-rules/bypass-rules/)
- [AWS Resilience Hub](https://docs.aws.amazon.com/resilience-hub/latest/userguide/resil-assessments.html)
- [Wazuh](https://documentation.wazuh.com/current/user-manual/capabilities/malware-detection/fim-yara.html)
