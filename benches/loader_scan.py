"""Compare release scan output and costs on Linux, using Python 3.9+ and cc."""
import argparse
import json
from math import ceil
from pathlib import Path
from random import Random
from statistics import median, pstdev
import subprocess
import tempfile


def fixtures(root):
    yield Path("studio-plugin/ArbiterPlugin.server.luau")
    cases = {
        "bare": "  item{0} = {0},\n",
        "indexed": "    [{0}] = {0},\n",
        "vectors": '    ["{0}"] = {{pos = Vector3.new(123, {0}, 0), cost = {0}}},\n',
        "markers": ('    ["green_{0}"] = {{ flag = "Account{0}", pos = '
                    'CFrame.new({0}, 2, 3), quality = "Astro" }},\n'),
    }
    for name, row in cases.items():
        path = root / (name + ".luau")
        path.write_text("return {\n" + "".join(row.format(i) for i in range(30000)) + "}\n")
        yield path
    long_line = root / "quoted.luau"
    long_line.write_text('return f("' + "g() " * 300000 + '")\n')
    yield long_line
    symbols = root / "symbols.luau"
    symbols.write_text("local x = q(" + "Q" * (1 << 20) + ")\n")
    yield symbols


def compare(opts, root):
    binaries = [opts.before.resolve(), opts.after.resolve()]
    if opts.count_allocations:
        for path in fixtures(root):
            a, b = [subprocess.run([binary, "scan", path, "--format", "json"],
                                    check=True, capture_output=True, timeout=60)
                    for binary in binaries]
            if a.stdout != b.stdout or not all(p.stderr.startswith(b"malloc/calloc ") for p in (a, b)):
                raise ValueError(f"expected equal output and instrumented binaries for {path}")
            print(path.name, a.stderr.decode().strip(), "->", b.stderr.decode().strip())
        return
    meter = root / "measure"
    subprocess.run(["cc", "benches/measure.c", "-o", meter], check=True)
    print("case binary n p50_ms p95_ms p99_ms sd_ms cpu_ms peak_KiB input_B output_B")
    for path in fixtures(root):
        expected = None
        samples = [[], []]
        for i in range(opts.runs + 1):
            for j in (i % 2, 1 - i % 2):
                result = subprocess.run([meter, binaries[j], "scan", path, "--format", "json"],
                                        check=True, capture_output=True, timeout=60)
                if expected is None:
                    expected = result.stdout
                    report = json.loads(expected)
                    if report["scripts_scanned"] != 1 or report["findings"]:
                        raise ValueError(f"expected a clean single script: {path}")
                if result.stdout != expected:
                    raise ValueError(f"different scan JSON: {path}")
                if i:
                    samples[j].append(tuple(map(float, result.stderr.split())))
        for label, group in zip(("before", "after"), samples):
            wall, cpu, rss = zip(*group)
            tail = [sorted(wall)[ceil(q * len(wall)) - 1] for q in (.95, .99)]
            stats = (median(wall), *tail, pstdev(wall), median(cpu), median(rss))
            print(path.name, label, opts.runs, *(round(x, 3) for x in stats),
                  path.stat().st_size, len(expected), flush=True)

    # Outside timing, mix malformed input, signatures, misses, Unicode and
    # changing line lengths. Use exactly the same paths for both executables.
    rng = Random(42)
    script = root / "mixed.client.luau"
    atoms = ["getfenv", "setfenv", "loadstring", "require(12345)", "require(4_11)",
             r'"\114\101\113"', r'"\X72 \X65 \X71"', '["GETFENV"]', ":LoadAsset(",
             "string.char(114,101,113)", "f()", "flag[g]", " ", "\t", "\u2003", "猫",
             '"', "'", "--", "(", ")", "\\", "foo", "=", "1"]
    for i in range(100):
        rows = ["".join(rng.choices(atoms, k=rng.randrange(1, 16))) for _ in range(25)]
        script.write_text("\r\n".join(rows), encoding="utf-8")
        a, b = [subprocess.check_output([binary, "scan", script, "--format", "json"], timeout=10)
                for binary in binaries]
        if a != b:
            raise ValueError(f"different mixed JSON on iteration {i}")
    print("100 deterministic mixed scripts matched")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--runs", type=int, default=21)
    parser.add_argument("--count-allocations", action="store_true",
                        help="compare GNU linker counters instead of measuring times")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    with tempfile.TemporaryDirectory() as directory:
        compare(args, Path(directory))
