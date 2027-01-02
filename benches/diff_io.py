"""Compare two Arbiter binaries on a Git diff with one edited script and
512 unchanged 128 KiB scripts. Requires Git, Python 3.9+ and about 65 MiB of temp space.
Run: python3 benches/diff_io.py ./old-arbiter ./target/release/arbiter
"""

import argparse
import json
from pathlib import Path
from statistics import median
import subprocess
import tempfile
import time


def fixture(root):
    def git(*args):
        subprocess.run(["git", *args], cwd=root, check=True)

    git("init", "-q")
    catalog = b"-- synthetic catalog\n".ljust(128 * 1024, b" ")
    for i in range(512):
        (root / f"catalog-{i:04}.luau").write_bytes(catalog)
    edited = root / "changed.luau"
    edited.write_bytes(b"return 42\n")
    git("add", "-f", ".")
    git("-c", "user.name=test", "-c", "user.email=test@example.org",
        "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
    edited.write_bytes(b"return 123\n")


def compare(root, binaries, runs):
    fixture(root)
    samples = [[], []]
    reference = None
    for i in range(runs + 1):
        # Warm both binaries once, then alternate first position.
        for j in (i % 2, 1 - i % 2):
            args = [binaries[j], "scan", ".", "--diff", "HEAD", "--format", "json"]
            start = time.perf_counter_ns()
            data = subprocess.check_output(args, cwd=root)
            elapsed_ms = (time.perf_counter_ns() - start) / 1e6
            if reference is None:
                if json.loads(data)["scripts_scanned"] != 1:
                    raise SystemExit("Expected exactly one script in the diff")
                reference = data
            elif data != reference:
                raise SystemExit(f"Different scan JSON from {binaries[j]}")
            if i:
                samples[j].append(elapsed_ms)

    print(f"Identical scan JSON. Median wall time over {runs} runs per binary")
    for binary, times in zip(binaries, samples):
        print(f"{binary}  {median(times):.3f} ms")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--runs", type=int, default=11)
    opts = parser.parse_args()
    if opts.runs < 1:
        parser.error("--runs must be positive")
    with tempfile.TemporaryDirectory() as directory:
        compare(Path(directory), [opts.before.resolve(), opts.after.resolve()], opts.runs)
