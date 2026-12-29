"""Paired stdio count requests after synthetic edits. Linux, Python 3.9+."""
import argparse
from collections import Counter
from contextlib import ExitStack
import json
import os
from pathlib import Path
import signal
from statistics import median, pstdev
import subprocess
import tempfile
import time


def project(report):
    active, waived = report["findings"], report["waived_findings"]
    return {
        "schema": "arbiter.scan-summary.v1",
        "scripts_scanned": report["scripts_scanned"],
        "remotes_discovered": report["remotes_discovered"],
        "finding_count": len(active),
        "unverified_count": sum(not f["ast_verified"] for f in active),
        "by_severity": Counter(f["severity"] for f in active),
        "by_rule": Counter(f["rule_id"] for f in active),
        "waived_count": len(waived),
        "waived_by_rule": Counter(f["rule_id"] for f in waived),
        "coverage_ledger": {k: v for k, v in report["coverage_ledger"].items() if k != "entries"},
    }


def measure(proc, root, turn, summary):
    args = {"path": str(root)}
    if summary:
        args["summary"] = True
    req = dict(jsonrpc="2.0", id=turn, method="tools/call",
               params=dict(name="scan_place", arguments=args))
    line = json.dumps(req).encode() + b"\n"
    sched = Path(f"/proc/{proc.pid}/schedstat")
    server_cpu = int(sched.read_text().split()[0])
    signal.alarm(60)
    try:
        start = time.perf_counter_ns()
        client_cpu = time.process_time_ns()
        proc.stdin.write(line)
        proc.stdin.flush()
        response = proc.stdout.readline()
        arrived = time.perf_counter_ns()
        rpc = json.loads(response)
        if rpc["id"] != turn or "error" in rpc or rpc["result"].get("isError"):
            raise ValueError("MCP request failed")
        result = json.loads(rpc["result"]["content"][0]["text"])
        counts = result if summary else project(result)
        elapsed = time.perf_counter_ns() - start
        client_cpu = time.process_time_ns() - client_cpu
    finally:
        signal.alarm(0)
    server_cpu = int(sched.read_text().split()[0]) - server_cpu
    return counts, (len(response), elapsed / 1e6, (arrived-start) / 1e6,
                    server_cpu / 1e6, client_cpu / 1e6)


def compare(opts, root, case):
    changed = root / "saved.luau"
    if case == "handlers":
        for n in range(128):
            (root / f"Buy{n}.server.luau").write_text(
                f"Buy{n}.OnServerEvent:Connect(function(player, qty)\n"
                "    player.Coins.Value += qty\nend)\n")
    with ExitStack() as stack:
        servers = []
        for exe in (opts.before, opts.after):
            proc = stack.enter_context(subprocess.Popen(
                [exe.resolve(), "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                env=dict(os.environ, ARBITER_MCP_ROOT=str(root))))
            stack.callback(proc.kill)
            servers.append(proc)
        samples = [[], []]
        for turn in range(opts.runs + 1):
            source = "require(12345)\n" * 4000 if case == "dense" else ""
            if case != "clean" and turn % 2:
                source += "require(12345) -- arbiter-ignore ARB-005: reviewed\n"
            changed.write_text(source + f"return {turn}\n")
            counts = []
            for j in (turn % 2, 1-turn % 2):
                result, metrics = measure(servers[j], root, turn, bool(j))
                counts.append(result)
                if turn:
                    samples[j].append(metrics)
            if counts[0] != counts[1] or counts[0]["scripts_scanned"] != (129 if case == "handlers" else 1):
                raise ValueError(f"different or incomplete counts on {case} turn {turn}")
        for label, proc, rows in zip(("full", "summary"), servers, samples):
            size, total, pipe, cpu, client = zip(*rows)
            peak = next(line.split()[1] for line in Path(f"/proc/{proc.pid}/status")
                        .read_text().splitlines() if line.startswith("VmHWM:"))
            print(case, label, median(size), *(round(v, 3) for v in (
                median(total), pstdev(total), median(pipe), median(cpu), median(client))), peak)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--runs", type=int, default=21)
    opts = parser.parse_args()
    if opts.runs < 2:
        parser.error("need at least two pairs")
    print("fixture mode bytes counts_ms counts_sd_ms pipe_ms server_cpu_ms client_cpu_ms session_peak_KiB")
    for case in ("clean", "handlers", "dense"):
        with tempfile.TemporaryDirectory() as tmp:
            compare(opts, Path(tmp), case)
