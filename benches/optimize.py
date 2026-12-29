"""Linux, cc and Python 3.9+. Check candidate selection, output and overhead."""
import argparse
import json
import math
from pathlib import Path
from statistics import median, pstdev
import subprocess
import tempfile

HEADER = """local RunService = game:GetService("RunService")
local save = game:GetService("DataStoreService"):GetDataStore("test")
"""
CALLS = [
    "pcall(function() save:UpdateAsync(key, commit) end)",
    "local item = save:GetAsync(key)",
    "player.CharacterAdded:Connect(update)",
    "state:FireAllClients(snapshot)",
    "local list = workspace:GetDescendants()",
    "for _, pos in positions do workspace:Raycast(pos, offset) end",
    'local marker = Instance.new("Frame")',
    "for _, part in parts do task.spawn(work, part) end",
]


def generate(root, count):
    # One hot file per hundred. The rest include callbacks on non-frame
    # signals and the same calls outside callbacks.
    for i in range(count):
        if i % 100 == 0:
            code = HEADER + "RunService.Heartbeat:Connect(function()\n" + "\n".join(CALLS) + "\nend)\n"
        elif i % 100 == 1:
            code = HEADER + "other.Heartbeat:Connect(function()\n" + "\n".join(CALLS) + "\nend)\n"
        elif i % 100 == 2:
            code = HEADER + "RunService.PreRender:Connect(function() end)\n" + "\n".join(CALLS)
        else:
            code = f"return {{id = {i}}}\n"
        (root / f"file{i:05}.luau").write_text(code)


def bench(binary, root, meter, args, runs):
    samples = []
    reference = None
    for i in range(runs + 1):
        result = subprocess.run([meter, binary, *args, root], capture_output=True, check=True, timeout=30)
        if reference is None:
            reference = result.stdout
        if reference != result.stdout:
            raise SystemExit("unstable output")
        if i:
            samples.append([float(n) for n in result.stderr.split()])
    print(args, "bytes", len(reference))
    for name, data in zip(["wall_ms", "cpu_ms", "peak_KiB"], zip(*samples)):
        p95, p99 = [sorted(data)[math.ceil(len(data) * p) - 1] for p in (.95, .99)]
        print(f"{name} median {median(data):.3f} sd {pstdev(data):.3f} p95 {p95:.3f} p99 {p99:.3f}")
    return json.loads(reference)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--before", type=Path, help="Check scan output against a second release binary")
    parser.add_argument("--runs", type=int, default=15)
    opts = parser.parse_args()
    if opts.runs < 1:
        parser.error("--runs must be positive")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        meter = root / "measure"
        subprocess.run(["cc", "benches/measure.c", "-o", meter], check=True)
        generate(root, 2000)
        scan = ["scan", "--format", "json", "--compact"]
        if opts.before:
            reference = bench(opts.before, root, meter, scan, opts.runs)
            if reference != bench(opts.binary, root, meter, scan, opts.runs):
                raise SystemExit("scan output changed")
            print("scan findings", len(reference["findings"]))
        report = bench(opts.binary, root, meter, ["optimize", "--format", "json"], opts.runs)
        counts = (report["checked"], report["parsed"], report["groups"], report["omitted"])
        print("checked, parsed, groups, omitted", counts)
        if counts != (2000, 60, 160, 155):
            raise SystemExit("unexpected candidate or report counts")
        for i, item in enumerate(report["findings"]):
            if item["id"] != "PERF-001" or item["path"] != f"file{i * 100:05}.luau":
                raise SystemExit("unexpected ranking or false positive")
