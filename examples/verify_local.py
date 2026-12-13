"""Exercise an optimized local build with mock origins and a temporary ledger.

Run after building immune-rail and the continuity example. Python 3.10+.
Only run binaries you built and trust. No service URL or live data is accepted.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import tempfile
from datetime import datetime, timezone


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def invoke(binary, cwd, *args, request=None, should_fail=False):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("OIR_")}
    messages = request if isinstance(request, list) else [request] if request else []
    result = subprocess.run(
        [binary, *args], cwd=cwd, env=env, timeout=90, capture_output=True,
        input="".join(json.dumps(msg) + "\n" for msg in messages).encode(),
    )
    require((result.returncode != 0) == should_fail, f"Unexpected {binary.name} exit {result.returncode}")
    if should_fail:
        return result.stderr
    return result.stdout


def check_operator_override(cli, tmp):
    # A single disposable process so all requests use the same in-memory state.
    cases = [
        {"reason": "obsolete toggle"},
        {"reason": "local test", "target": "GREEN"},
        {"reason": "retry", "target": "GREEN"},
        {"reason": "restoration", "target": "BLUE"},
    ]
    requests = [
        {"jsonrpc": "2.0", "id": i, "method": "tools/call",
         "params": {"name": "immune_failover_cell", "arguments": args}}
        for i, args in enumerate(cases)
    ]
    outputs = [json.loads(line)["result"] for line in
               invoke(cli, tmp, "mcp", request=requests).splitlines()]
    require(len(outputs) == 4 and outputs[0]["isError"], "Unexpected legacy toggle behavior")
    actual = [r["structuredContent"] for r in outputs[1:]]
    require([r["active_cell"] for r in actual] == ["GREEN", "GREEN", "BLUE"], "Wrong destination")
    require([r["changed"] for r in actual] == [True, False, True], "Retry changed destination")
    return {"ambiguous_request_refused": True, "retry_unchanged": True, "return_to_blue": True}


def check_persistence(cli, tmp):
    ledger = tmp / "synthetic.redb"
    args = ("--ledger-db", ledger)
    msg = {
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": "immune_split_route",
            "arguments": {"route_prefix": "/synthetic", "reason": "local rehearsal", "ttl_seconds": 60},
        },
    }

    def append(*extra):
        out = invoke(cli, tmp, *args, *extra, "mcp", request=msg)
        require(json.loads(out)["result"]["isError"] is False, "MCP operation failed")

    append()
    invoke(cli, tmp, *args, "checkpoint", "first.json")
    require(json.loads((tmp / "first.json").read_bytes())["event_count"] == 1, "Missing first event")
    backup = tmp / "old.redb"
    shutil.copyfile(ledger, backup)
    pin = ("--trusted-checkpoint", "first.json")
    append(*pin)
    invoke(cli, tmp, *args, *pin, "checkpoint", "second.json")
    second = (tmp / "second.json").read_bytes()
    require(json.loads(second)["event_count"] == 2, "Missing second event")
    pin = ("--trusted-checkpoint", "second.json")
    invoke(cli, tmp, *args, *pin, "checkpoint", "second.json", should_fail=True)
    require((tmp / "second.json").read_bytes() == second, "Checkpoint overwritten")
    shutil.copyfile(backup, ledger)
    error = invoke(cli, tmp, *args, *pin, "checkpoint", "invalid.json", should_fail=True)
    require(b"shorter" in error and not (tmp / "invalid.json").exists(), "Rollback went undetected")
    return {"prefix_accepted": True, "overwrite_refused": True, "rollback_refused": True}


def verify(folder, tmp):
    suffix = ".exe" if os.name == "nt" else ""
    cli = folder / ("immune-rail" + suffix)
    exercise = folder / "examples" / ("continuity" + suffix)
    hashes = {p.name: digest(p) for p in (cli, exercise)}
    override = check_operator_override(cli, tmp)
    ledger = check_persistence(cli, tmp)
    trial = json.loads(invoke(exercise, tmp))
    require(trial["schema"] == "oir.continuity.v1", "Unknown example output")
    require([s["stage"] for s in trial["stages"]] == ["direct", "normal", "split", "restored"], "Missing stage")
    require([s["diversions"] for s in trial["stages"]] == [0, 0, 12, 0], "Unexpected diversion count")
    require(trial["observed_once"] == trial["unchanged_reads"] == 48 and trial["unauthorized_writes"] == 0,
            "Business outcome changed")
    for stage in trial["stages"]:
        times = sorted(stage["three_request_round_us"])
        require(len(times) == stage["rounds"] == 12, "Missing timing sample")
        stage["round_us_nearest_rank"] = {
            f"p{q}": times[math.ceil(q * len(times) / 100) - 1] for q in (50, 95, 99)
        }
    timings = []
    for _ in range(10):
        output = invoke(cli, tmp, "demo")
        require(b"7/7 LOCAL SCENARIOS PASSED" in output, "Incomplete rehearsal")
        sample = re.search(rb"received in ([0-9.]+) ms", output)
        require(sample, "Missing recovery time")
        timings.append(float(sample[1]))
    require(hashes == {p.name: digest(p) for p in (cli, exercise)}, "Binary changed during rehearsal")
    return {
        "schema": "oir.local_checks.v1", "at_utc": datetime.now(timezone.utc).isoformat(),
        "sha256": hashes, "temporary_ledger": ledger, "operator_override": override, "continuity": trial,
        "two_request_recovery_ms": {"samples": timings, "median": statistics.median(timings)},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, default=Path("target/release"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="oir-local-") as work:
        print(json.dumps(verify(args.build_dir.resolve(), Path(work)), indent=2))
