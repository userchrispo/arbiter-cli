"""Compare three offline JSON reports with one repeated report on Linux, Python 3.9+."""
import argparse
import json
from pathlib import Path
import resource
from statistics import median, pstdev
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter_ns


def write_run(path, us, last=23000):
    path.write_text(json.dumps({
        "schema": "arbiter.heartbeat.v1", "context": "client",
        "frames_us": [us] * 1199 + [last], "render_sum_us": us * 1200,
    }))


def group(runs):
    worst = max(runs, key=lambda r: r["worst_ms"])
    results = {
        "runs": len(runs), "runs_over_budget": sum(r["p95_ms"] > 16.67 for r in runs),
        "worst_run": runs.index(worst) + 1, "worst_frame": worst["worst_frame"],
        "worst_start_ms": worst["worst_start_ms"],
    }
    for key in ("p95_ms", "sampled_fps", "worst_ms"):
        values = [r[key] for r in runs]
        results[key] = {"min": min(values), "median": median(values), "max": max(values)}
    return results


def pairs(binary, files):
    raw = [subprocess.check_output([binary, "profile", a, "--baseline", b, "--format", "json"])
           for a, b in files]
    reports = [json.loads(r) for r in raw]
    before = group([r["baseline"] for r in reports])
    after = group([r["current"] for r in reports])
    a, b = after["p95_ms"], before["p95_ms"]
    return {
        "schema": "arbiter.repeated-profile.v1", "context": reports[0]["current"]["context"],
        "budget_ms": reports[0]["budget_ms"], "current": after, "baseline": before,
        "p95_delta_ms": round(a["median"] - b["median"], 4),
        "sampled_fps_delta": after["sampled_fps"]["median"] - before["sampled_fps"]["median"],
        "p95_ranges_overlap": a["min"] <= b["max"] and b["min"] <= a["max"],
    }, sum(map(len, raw))


def repeated(binary, files):
    (after, before), *extra = files
    command = [binary, "profile", after, "--baseline", before, "--format", "json"]
    for a, b in extra:
        command.extend(["--repeat", a, "--baseline-repeat", b])
    raw = subprocess.check_output(command)
    return json.loads(raw), len(raw)


def check_existing_commands(old, new, files):
    for a, b in files:
        for args in [[], ["--baseline", b], ["--baseline", b, "--max-p95-increase-ms", "0"]]:
            for fmt in ["human", "json"]:
                def invoke(binary):
                    p = subprocess.run([binary, "profile", a, *args, "--format", fmt],
                                       capture_output=True)
                    assert p.returncode in (0, 1)
                    return p.stdout, p.stderr, p.returncode
                assert invoke(old) == invoke(new)


def cpu_ms():
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return 1000 * (r.ru_utime + r.ru_stime)


def benchmark(old, new, root):
    files = []
    for i, (a, b) in enumerate([(12000, 18000), (18900, 17800), (19000, 18200)], 1):
        after, before = root / f"after{i}.json", root / f"before{i}.json"
        write_run(after, a, 95000 if i == 2 else 23000)
        write_run(before, b)
        files.append((after, before))
    check_existing_commands(old, new, files)
    expected, _ = pairs(old, files)
    assert expected["p95_delta_ms"] == 0.9 and expected["p95_ranges_overlap"]
    assert expected["current"]["worst_ms"]["max"] == 95
    assert round(expected["sampled_fps_delta"], 2) == -2.65
    cases = [(pairs, old), (repeated, new)]
    rows = {fn: [] for fn, _ in cases}
    for iteration in range(32):
        for fn, binary in cases:
            cpu, start = cpu_ms(), perf_counter_ns()
            report, size = fn(binary, files)
            wall = (perf_counter_ns() - start) / 1e6
            cpu = cpu_ms() - cpu
            assert report == expected, report
            if iteration:
                rows[fn].append((wall, cpu, size))
        cases.reverse()
    for fn, results in rows.items():
        print(fn.__name__, len(results), "samples")
        for label, values in zip(["wall ms", "child CPU ms", "stdout bytes"], zip(*results)):
            print(f"  {label} median {median(values):.3f}, population SD {pstdev(values):.3f}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    options = parser.parse_args()
    with TemporaryDirectory() as directory:
        benchmark(options.old, options.new, Path(directory))
