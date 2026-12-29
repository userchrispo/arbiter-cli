"""Compare two release builds on synthetic Rojo saves. Linux, Python 3.9+."""
import argparse
from contextlib import ExitStack
import json
import math
import os
import signal
from pathlib import Path
from statistics import median, pstdev
import subprocess
import tempfile
import time


def script(i, rev, opts):
    if i % opts.handler_stride == 0:
        prices = ""
        price = str(100 + rev)
        if opts.handler_rows:
            prices = "local prices = {\n" + "".join(
                f'    ["Tier{k}"] = {k + i},\n'
                for k in range(opts.handler_rows)) + "}\n"
            price = f'(prices[player:GetAttribute("Tier")] or {100 + rev})'
        return prices + f"""local Verify = require(script.Parent.Verify)
Buy{i}.OnServerEvent:Connect(function(player, qty)
    if not Verify(player) then return end
    player.Coins.Value += qty * {price}
end)
"""
    if i % 4 == 1:
        return f"""local Players = game:GetService("Players")
local target = script.Parent.Label
local serial = {1000 + i}
Players.PlayerAdded:Connect(function(player)
    target.Text = string.format("Player %s (%d)", player.Name, serial + {rev})
end)
"""
    # Generated data modules, using both indexing and constructor expressions.
    return ("return {\n" + "".join(
        f'    ["{i}-{k}"] = {{pos = Vector3.new({i}, {k}, {rev}), cost = {10 + k}}},\n'
        for k in range(opts.rows)) + "}\n")


def fixture(root, opts):
    (root / "default.project.json").write_text('{"name":"Test","tree":{"$className":"DataModel"}}')
    (root / "events.blink").write_text("event JoinLobby {\n    slot: u8,\n}\n")
    paths = []
    for i in range(opts.scripts):
        category = "server" if i % opts.handler_stride == 0 else "client" if i % 4 == 1 else "shared"
        path = root / category / f"item{i:05}.luau"
        path.parent.mkdir(exist_ok=True)
        path.write_text(script(i, 0, opts))
        paths.append(path)
    return paths


def request(proc, request_id, root, output, count):
    args = dict(path=str(root))
    tool = "check_ledger" if output == "ledger" else "scan_place"
    if output != "ledger":
        args["format"] = output
    req = dict(jsonrpc="2.0", id=request_id, method="tools/call",
               params=dict(name=tool, arguments=args))
    line = json.dumps(req).encode() + b"\n"
    clock = Path(f"/proc/{proc.pid}/schedstat")
    cpu = int(clock.read_text().split()[0])
    signal.alarm(120)
    try:
        start = time.perf_counter_ns()
        proc.stdin.write(line)
        proc.stdin.flush()
        response = proc.stdout.readline()
        ms = (time.perf_counter_ns() - start) / 1e6
    finally:
        signal.alarm(0)
    cpu_ms = (int(clock.read_text().split()[0]) - cpu) / 1e6
    reply = json.loads(response)
    if reply.get("id") != request_id or "error" in reply:
        raise ValueError(reply)
    if reply["result"].get("isError"):
        raise ValueError(reply["result"])
    report = json.loads(reply["result"]["content"][0]["text"])
    if output == "json" and report["scripts_scanned"] != count:
        raise ValueError("incomplete scan")
    return response, (ms, cpu_ms, len(response)), report


def samples(opts, root, session):
    paths = fixture(root, opts)
    print("scripts", len(paths), "bytes", sum(p.stat().st_size for p in paths))
    with ExitStack() as stack:
        procs = [stack.enter_context(subprocess.Popen(
            [binary.resolve(), "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            env=dict(os.environ, ARBITER_MCP_ROOT=str(root))))
            for binary in (opts.before, opts.after)]
        for proc in procs:
            stack.callback(proc.kill)
        samples = {}
        turn = 0

        def measure(name, fmt="json"):
            nonlocal turn
            turn += 1
            pair = samples.setdefault(name, [[], []])
            out = []
            # Alternate within each scenario, even when each iteration has
            # an even number of different tools or edit shapes.
            first = (session + len(pair[0])) % 2
            for j in (first, 1 - first):
                data, metrics, report = request(procs[j], turn, root, fmt, opts.scripts)
                out.append(data)
                pair[j].append(metrics)
            if out[0] != out[1]:
                raise ValueError(f"different responses for {name} on turn {turn}")
            return report

        report = measure("first")
        if not any(f["rule_id"] == "ARB-001" for f in report["findings"]):
            raise ValueError("fixture must exercise the sanitizer rule")
        for i in range(opts.runs):
            measure("unchanged")
            # Alternate equal-length edits on one handler, keeping mtime identical.
            old = paths[0].stat()
            paths[0].write_text(script(0, (i + 1) % 2, opts))
            os.utime(paths[0], ns=(old.st_atime_ns, old.st_mtime_ns))
            measure("one")
            for j in range(1, 9):
                paths[j].write_text(script(j, (i + 1) % 2, opts) + "\n" * ((i + 1) % 2))
            measure("eight")
            if opts.ledger:
                measure("ledger", "ledger")
        measure("sarif", "sarif")
        (root / "events.blink").write_text("event JoinLobby2 {\n    slot: u8,\n}\n")
        if measure("schema")["remotes"][0]["name"] != "JoinLobby2":
            raise ValueError("stale schema")
        config = root / "arbiter.toml"
        for _ in range(min(5, opts.runs)):
            config.write_text('sanitizers = ["Verify"]\n')
            if measure("config")["findings"]:
                raise ValueError("sanitizer not applied")
            config.unlink()
            if not measure("reset")["findings"]:
                raise ValueError("stale sanitizer")
        for proc in procs:
            print(proc.args[0], next(s for s in Path(f"/proc/{proc.pid}/status")
                                     .read_text().splitlines() if s.startswith("VmHWM")))
            proc.stdin.close()
            if proc.wait(timeout=10):
                raise RuntimeError("MCP server failed")
        return samples


def summary(samples):
    print("scenario binary n wall_ms_p50 p95 p99 sd cpu_ms_median response_bytes_median")
    for name, pair in samples.items():
        for label, group in zip(("before", "after"), pair):
            wall, cpu, sizes = zip(*group)
            p95, p99 = [sorted(wall)[math.ceil(p * len(wall)) - 1] for p in (.95, .99)]
            print(name, label, len(group),
                  *(round(x, 3) for x in (median(wall), p95, p99, pstdev(wall),
                                           median(cpu), median(sizes))))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--scripts", type=int, default=256)
    parser.add_argument("--rows", type=int, default=64)
    parser.add_argument("--handler-stride", type=int, default=16)
    parser.add_argument("--handler-rows", type=int, default=0)
    parser.add_argument("--ledger", action="store_true")
    parser.add_argument("--check", action="store_true", help="fail on large warm edit regressions")
    parser.add_argument("--runs", type=int, default=15)
    parser.add_argument("--sessions", type=int, default=1)
    opts = parser.parse_args()
    if min(opts.runs, opts.sessions) < 1 or not (9 <= opts.scripts <= 24999):
        parser.error("use at least one run and session and 9 to 24999 scripts")
    if opts.handler_stride < 1 or opts.rows < 1 or opts.handler_rows < 0:
        parser.error("require positive --handler-stride and --rows, nonnegative --handler-rows")
    def timeout(*_):
        raise TimeoutError("MCP reply took more than 120 seconds")

    signal.signal(signal.SIGALRM, timeout)
    results = {}
    for session in range(opts.sessions):
        with tempfile.TemporaryDirectory() as d:
            for name, pair in samples(opts, Path(d), session).items():
                for dest, group in zip(results.setdefault(name, [[], []]), pair):
                    dest.extend(group)
    summary(results)
    if opts.check:
        for name in ("unchanged", "one", "eight"):
            before, after = (median(x[0] for x in group) for group in results[name])
            if after > 1.25 * before + 1:
                raise SystemExit(f"Wall-time regression on {name}")
