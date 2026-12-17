"""Linux, cc and Python 3.9+. Run from the repository root with two release binaries."""
import argparse
import json
from pathlib import Path
from statistics import median
import subprocess
import tempfile
import time


def scan(binary, path, compact=False):
    args = [binary, "scan", path, "--format", "json"]
    if compact:
        args.append("--compact")
    result = subprocess.run([path_to_meter, *args], capture_output=True, check=True)
    wall, cpu, rss = result.stderr.split()
    return result.stdout, (float(wall), float(cpu), int(rss), len(result.stdout))


def repeated(binary, path, expected, runs):
    with subprocess.Popen([binary, 'mcp'], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        times = []
        for i in range(runs + 1):
            req = dict(jsonrpc="2.0", id=i, method="tools/call",
                       params=dict(name="scan_place", arguments=dict(path=str(path))))
            line = json.dumps(req).encode() + b'\n'
            start = time.perf_counter_ns()
            proc.stdin.write(line)
            proc.stdin.flush()
            reply = proc.stdout.readline()
            times.append((time.perf_counter_ns() - start) / 1e6)
            obj = json.loads(reply)
            assert obj["id"] == i and json.loads(obj["result"]["content"][0]["text"]) == expected
        proc.stdin.close()
        assert proc.wait(timeout=10) == 0
    return median(times[1:])


def compare(opts, root):
    plugin = Path("studio-plugin/ArbiterPlugin.server.luau").resolve()
    demo = root / "demo.rbxl"
    subprocess.run([opts.before, 'init-demo', demo], check=True)
    clean = root / "catalog.luau"
    clean.write_text("return {\n" + "".join(f'  item{i} = {i},\n' for i in range(30000)) + "}\n")
    dense = root / "legacy.server.luau"
    dense.write_text("require(12345)\n" * 4000)
    regressions = []
    for path in (plugin, demo, clean, dense):
        ref = scan(opts.before, path)[0]
        expected = json.loads(ref)
        assert expected['scripts_scanned'] > 0
        if path == dense:
            assert len(expected['findings']) >= 4000
        if path == clean:
            assert not expected['findings']
        samples = [[], []]
        binaries = [opts.before, opts.after]
        # With --allow-output-change each binary must only agree with itself,
        # for timing a deliberate rule change.
        refs = [ref, scan(opts.after, path)[0] if opts.allow_output_change else ref]
        for i in range(opts.runs + 1):
            for j in (i % 2, 1 - i % 2):
                data, metrics = scan(binaries[j], path)
                assert data == refs[j], (path, binaries[j])
                if i:
                    samples[j].append(metrics)
        print(path.name, "wall_ms cpu_ms maxrss_KiB bytes")
        before, after = [[median(col) for col in zip(*group)] for group in samples]
        for results in (before, after):
            print("  ", *(round(value, 3) for value in results))
        if opts.check:
            if after[1] > before[1] * 1.25 + 1 or after[2] > before[2] * 1.25 + 512:
                regressions.append(path.name)
        expected_after = json.loads(refs[1])
        data, _ = scan(opts.after, path, True)
        assert json.loads(data) == expected_after
        assert len(data) < len(refs[1])
        print("  compact bytes", len(data))
        if path in (plugin, clean):
            warm = [repeated(b, path, json.loads(r), opts.runs) for b, r in zip(binaries, refs)]
            print("  warm MCP ms", *(round(t, 3) for t in warm))
            if opts.check and warm[1] > warm[0] * 1.5 + 0.1:
                regressions.append(path.name + " MCP")
    if regressions:
        raise SystemExit(f"Performance regressions: {regressions}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--runs", type=int, default=7)
    parser.add_argument("--check", action="store_true", help="fail on large CPU, RSS or MCP regressions")
    parser.add_argument("--allow-output-change", action="store_true",
                        help="time binaries whose scan output differs on purpose")
    with tempfile.TemporaryDirectory() as directory:
        path_to_meter = Path(directory) / 'measure'
        subprocess.run(['cc', 'benches/measure.c', '-o', path_to_meter], check=True)
        compare(parser.parse_args(), Path(directory))
