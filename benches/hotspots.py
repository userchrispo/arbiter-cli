"""From repo root on Linux: python3 benches/hotspots.py target/release/arbiter"""
import argparse
import json
from math import ceil
from pathlib import Path
from statistics import median, pstdev
import subprocess
import tempfile


def fixture(root, name, count, factor):
    path = root / name
    functions = [
        dict(Name=f"step{i}", Line=i + 1, Source="Workspace.Track",
             TotalDuration=(i % 41 + 1) * factor)
        for i in range(count)
    ]
    functions[-1]["TotalDuration"] += (factor - 1) * 10000
    path.write_text(json.dumps(dict(Version=2, SessionStartTime=0,
                                    SessionEndTime=10000 * factor,
                                    Functions=functions)))
    return path


def measure(root, opts):
    meter = root / "measure"
    subprocess.run(["cc", "benches/measure.c", "-o", meter], check=True)
    for count in [100, 10000, 100000]:
        old = fixture(root, "old.json", count, 1)
        new = fixture(root, "new.json", count, 2)
        samples = []
        for _ in range(opts.runs + 1):
            p = subprocess.run([meter, opts.binary.resolve(), "hotspots", new,
                                "--baseline", old, "--growth", "--format", "json"],
                               capture_output=True, check=True)
            r = json.loads(p.stdout)
            if (r["compared"] != count or r["eligible"] != 1
                    or r["rows"][0]["line"] != count
                    or r["rows"][0]["change_ms_per_second"] != 0.5):
                raise SystemExit("incorrect comparison")
            samples.append(tuple(map(float, p.stderr.split())))
        wall, cpu, rss = zip(*samples[1:])
        print(f"{count} functions, {opts.runs} pairs, {len(p.stdout)} output bytes",
              f"wall ms median {median(wall):.3f} sd {pstdev(wall):.3f}",
              f"p95 {sorted(wall)[ceil(0.95 * len(wall)) - 1]:.3f}",
              f"CPU ms median {median(cpu):.3f} peak KiB median {median(rss):g}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--runs", type=int, default=15)
    options = parser.parse_args()
    if options.runs < 1:
        parser.error("--runs must be positive")
    with tempfile.TemporaryDirectory() as directory:
        measure(Path(directory), options)
