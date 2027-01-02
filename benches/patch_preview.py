"""End-to-end merged patch preview comparison. Linux, Python 3.9+, cc, release binaries."""
import argparse
from itertools import product
from math import ceil
from pathlib import Path
from statistics import median, pstdev
import subprocess
import tempfile


def fixtures():
    yield "plugin", Path("studio-plugin/ArbiterPlugin.server.luau").read_bytes()
    yield "single", b"local module = require(12345)\nreturn module\n"
    for count in (25, 100, 400):
        # Synthetic import list, with a stable header, comments, CRLF and final return.
        body = "".join(f"-- dependency {n}\r\nmodules[{n}] = require({100000 + n})\r\n"
                       for n in range(count))
        yield f"assigned-{count}", ("local modules = {}\r\n" + body + "return modules").encode()
    yield "standalone-400", b"require(12345)\n" * 400
    # Each expression below has a line which cannot be quarantined in isolation.
    yield "continuations-25", b"local value = (\nrequire(12345)\n)\n" * 25
    yield "nested-25", b"do\n" + b"    require(12345)\n" * 25 + b"end\n"


def check_apply(opts, root):
    """Exercise both code paths only on disposable files generated in root."""
    sources = {}
    fragments = [
        "require(12345)", "mod = require(12345);", "local x = require(12345)",
        "require(12345); print(21)", "require(12345) -- trailing",
        "local x = (\nrequire(12345)\n)", "local x = require(12345)\n()",
        "local x = (require(12345)\n+require(12346))",
        "local t = [[\nrequire(12345)\n]]", "--[[ comment\nrequire(12345)\n]]",
        "local x = --[[ inside ]] require(12345)", "local x =\nrequire(12345)",
        "require(12345) \n ;", "require(12345)\nreturn require(67890)",
        "local s = 'require(12345)'", "-- arbiter-ignore ARB-005: fixture\nrequire(12345)",
    ]
    tails = ["", "\n", "\nreturn 1\n", "\nprint(1)", "\nif true then"]
    cases = product(fragments, ["\n", "\r\n"], ["flat", "block", "mixed"], tails)
    for i, (fragment, ending, kind, tail) in enumerate(cases):
        body = "require(12345)\n" * 4 + fragment
        if kind == "block":
            body = "do\n" + body + "\nend"
        source = ("-- café 🎮\nlocal m = {}\n" + body + tail).replace("\n", ending)
        if kind == "mixed":
            source = source.replace(ending, "\n", 3).replace("m = {}\n", "m = {}\r\n")
        sources[root / f"fixture{i}.luau"] = source.encode()
    for flags in [[], ["--apply", "--json"]]:
        outputs = []
        for binary in (opts.before.resolve(), opts.after.resolve()):
            for path, source in sources.items():
                path.write_bytes(source)
            p = subprocess.run([binary, "patch", root, *flags], capture_output=True,
                               check=True, timeout=120)
            final = {path: path.read_bytes() for path in root.iterdir()}
            if (not flags and final != sources) or (flags and final == sources):
                raise ValueError(f"unexpected file changes for {flags}")
            outputs.append((p.stdout, p.stderr, final))
        if outputs[0] != outputs[1]:
            raise ValueError(f"output or source mismatch for {flags}")
    print(f"Identical previews, application reports and final bytes on {len(sources)} scripts")


def compare(opts, directory):
    meter = directory / "measure"
    subprocess.run(["cc", "benches/measure.c", "-o", meter], check=True)
    binaries = [opts.before.resolve(), opts.after.resolve()]
    print("case binary n p50_ms p95_ms p99_ms sd_ms cpu_ms peak_KiB bytes")
    for label, source in fixtures():
        path = directory / f"{label}.server.luau"
        path.write_bytes(source)
        expected = None
        paired = [[], []]
        for i in range(opts.runs + 1):
            for j in (i % 2, 1 - i % 2):
                result = subprocess.run([meter, binaries[j], "patch", path],
                                        capture_output=True, check=True, timeout=120)
                if expected is None:
                    expected = result.stdout
                    if label.startswith(("assigned-", "standalone-")):
                        count = int(label.split("-")[1])
                        if expected.count(b"Quarantined suspicious dynamic loader:") != count:
                            raise ValueError(f"expected {count} edits in {label}")
                if result.stdout != expected or path.read_bytes() != source:
                    raise ValueError(f"changed output or source for {label}, {binaries[j]}")
                if i:
                    paired[j].append(tuple(map(float, result.stderr.split())))
        for role, group in zip(("before", "after"), paired):
            wall, cpu, rss = zip(*group)
            tail = [sorted(wall)[ceil(q * len(wall)) - 1] for q in (.95, .99)]
            metrics = (median(wall), *tail, pstdev(wall), median(cpu), median(rss))
            print(label, role, opts.runs, *(round(x, 3) for x in metrics), len(expected), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--runs", type=int, default=11)
    parser.add_argument("--check-apply", action="store_true",
                        help="also compare --apply on synthetic scripts in a disposable directory")
    options = parser.parse_args()
    if options.runs < 1:
        parser.error("--runs must be positive")
    with tempfile.TemporaryDirectory() as root:
        compare(options, Path(root))
    if options.check_apply:
        with tempfile.TemporaryDirectory() as root:
            check_apply(options, Path(root))
