"""Mock Studio capture and benchmark the release CLI on Linux with Python 3.9+, Luau and cc."""
from pathlib import Path
from statistics import median, pstdev
import argparse
import json
import subprocess
import tempfile


def describe(label, values):
    print(f"{label}: median {median(values):.3f}, population SD {pstdev(values):.3f}")


def capture(directory, luau):
    mock = Path("benches/profile_host.luau").read_text()
    plugin = Path("studio-plugin/ArbiterPlugin.server.luau").read_text()
    advice = directory / "advice.luau"
    advice.write_text(mock.split("-- INSERT ACTUAL PLUGIN HERE")[0] + plugin + "\n" +
                      Path("benches/advice_host.luau").read_text())
    subprocess.run([luau, "-O2", advice], check=True)
    program = directory / "heartbeat.luau"
    program.write_text(mock.replace("-- INSERT ACTUAL PLUGIN HERE", plugin))
    output = subprocess.check_output([luau, program], text=True).splitlines()
    payload = json.loads(output[0])
    assert set(payload) == {"schema", "context", "start", "finish", "frames_us", "render_sum_us"}
    assert payload["render_sum_us"] == 1200 * 20000
    assert payload["frames_us"] == [16667]*299 + [40000] + [16667]*900
    path = directory / "capture.json"
    path.write_text(output[0])
    print("Mock export bytes", path.stat().st_size)
    timings = [list(map(float, row.split())) for row in output[2:]]
    assert len(timings) == 21
    idle, active = zip(*timings)
    describe("Mock idle signal ns", idle)
    describe("Mock active signal ns", active)
    describe("Paired overhead ns", [b - a for a, b in timings])
    return path


def compare(directory, binary, path):
    meter = directory / "measure"
    subprocess.run(["cc", "benches/measure.c", "-o", meter], check=True)
    metrics = []
    for iteration in range(22):
        result = subprocess.run(
            [meter, binary, "profile", path, "--baseline", path,
             "--fail-on-budget", "--max-p95-increase-ms", "0", "--format", "json"],
            check=True, capture_output=True)
        report = json.loads(result.stdout)
        current = report["current"]
        assert current == report["baseline"] and report["p95_delta_ms"] == 0
        assert current["start"]["instances"] == 100 and current["finish"]["instances"] == 113
        assert current["sampled_fps"] == 50 and report["sampled_fps_delta"] == 0
        assert current["p95_ms"] == 16.667 and current["over_double_budget"] == 1
        assert current["worst_frame"] == 300 and current["context"] == "client"
        if iteration:
            metrics.append(list(map(float, result.stderr.split())))
    print("Report bytes", len(result.stdout))
    for label, values in zip(["CLI wall ms", "CLI CPU ms", "CLI peak KiB"], zip(*metrics)):
        describe(label, values)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--luau", default="luau")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        compare(root, options.binary, capture(root, options.luau))
