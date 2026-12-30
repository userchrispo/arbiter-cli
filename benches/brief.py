"""Compare CLI report sizes on synthetic edits. Never execute the Luau fixtures."""
import argparse
import json
import statistics
import subprocess
import tempfile
import time
from math import ceil
from pathlib import Path


def fixture(root):
    def git(*args):
        subprocess.run(["git", *args], cwd=root, check=True)

    git("init", "-q")
    src = root / "src"
    src.mkdir()
    for index in range(256):
        (src / f"script{index}.luau").write_text("return {}\n")
    git("add", "src")
    git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.org",
        "-c", "commit.gpgsign=false", "commit", "-qm", "Synthetic project")
    return src / "script0.luau"


def scan(binary, root, fmt, total):
    cmd = [binary, "scan", "src", "--diff", "HEAD", "--fail-on", "high", "--format", fmt]
    if fmt == "json":
        cmd.append("--compact")
    start = time.perf_counter_ns()
    result = subprocess.run(cmd, cwd=root, capture_output=True)
    elapsed = (time.perf_counter_ns() - start) / 1e6
    assert result.returncode == int(total > 0), result.stderr
    return result.stdout, elapsed


def verify(outputs, total):
    raw, brief = (json.loads(outputs[key]) for key in ("json", "brief"))
    assert brief["scope"] == "changed_files"
    assert brief["checked"] == raw["scripts_scanned"] == 1
    assert brief["waived"] == len(raw["waived_findings"]) == 1
    assert brief["blocked"] == brief["total"] == len(raw["findings"]) == total
    assert brief["omitted"] == total - len(brief["groups"])
    assert sum(g["count"] for g in brief["groups"]) == total
    for group in brief["groups"]:
        matches = [f for f in raw["findings"] if f["rule_id"] == group["rule_id"]]
        assert len(matches) == group["count"]
        assert group["path"] == matches[0]["roblox_path"]
        assert group["line"] == matches[0]["line"]
        assert group["severity"] == matches[0]["severity"]
        assert group["rule_id"].encode() in outputs["markdown"]
    for label in [b"private_exception"] + ([b"private_message"] if total else []):
        assert label in outputs["json"]
        assert label not in outputs["brief"] and label not in outputs["markdown"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--before", type=Path, help="Verify unchanged JSON and Markdown bytes")
    parser.add_argument("--runs", type=int, default=21)
    args = parser.parse_args()
    if not __debug__:
        parser.error('Run without -O to enable verification')
    if args.runs < 1:
        parser.error("--runs must be positive")
    binary = args.binary.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        edited = fixture(root)
        formats = ["json", "markdown", "brief"]
        print("findings format bytes median_ms population_sd_ms p95_ms p99_ms runs")
        for total in [0, 1, 65, 4001]:
            edited.write_text(
                "require(12345)\n" * max(0, total - 1)
                + ('Notice:InvokeClient(player, "private_message")\n' if total else "")
                + "-- arbiter-ignore ARB-005: private_exception\nrequire(22222)\n"
            )
            outputs = {fmt: scan(binary, root, fmt, total)[0] for fmt in formats}
            verify(outputs, total)
            if args.before:
                for fmt in ["json", "markdown"]:
                    assert scan(args.before.resolve(), root, fmt, total)[0] == outputs[fmt]
            times = {fmt: [] for fmt in formats}
            for i in range(args.runs):
                offset = i % len(formats)
                for fmt in formats[offset:] + formats[:offset]:
                    output, elapsed = scan(binary, root, fmt, total)
                    assert outputs[fmt] == output
                    times[fmt].append(elapsed)
            for fmt, samples in times.items():
                ordered = sorted(samples)
                metrics = [statistics.median(samples), statistics.pstdev(samples)]
                metrics += [ordered[ceil(p * len(samples)) - 1] for p in (0.95, 0.99)]
                print(total, fmt, len(outputs[fmt]), *(round(m, 3) for m in metrics), len(samples))


if __name__ == "__main__":
    main()
