"""Release CLI and pipelined stdio benchmarks. Run at repository root on Linux."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
from math import ceil
import os
from pathlib import Path
from statistics import median, pstdev
import subprocess
import tempfile
import time
from threading import Timer


def stats(samples):
    ordered = sorted(samples)
    return {"median": round(median(ordered), 3), "sd": round(pstdev(ordered), 3),
            "p95": round(ordered[ceil(len(ordered) * .95) - 1], 3),
            "p99": round(ordered[ceil(len(ordered) * .99) - 1], 3)}


def cases(root, opts):
    yield "startup", ["--version"], None
    yield "plugin", ["scan", Path("studio-plugin/ArbiterPlugin.server.luau").resolve()], 1
    binary = root / "demo.rbxl"
    subprocess.run([opts.before.resolve(), "init-demo", binary], check=True, stdout=subprocess.DEVNULL)
    yield "binary", ["scan", binary], 3
    place = root / "hierarchy.rbxlx"
    with place.open("w") as out:
        out.write('<roblox version="4"><Item class="Workspace" referent="W"><Properties>'
                  '<string name="Name">Workspace</string></Properties>')
        for i in range(opts.count):
            out.write(f'<Item class="Folder" referent="F{i}"><Properties>'
                      f'<string name="Name">Zone{i}</string></Properties>'
                      f'<Item class="Part" referent="P{i}"><Properties/></Item></Item>')
        out.write('<Item class="Script" referent="S"><Properties><string name="Name">Game</string>'
                  '<ProtectedString name="Source">print(1)</ProtectedString>'
                  '</Properties></Item></Item></roblox>')
    yield "xml", ["scan", place], 1
    project = root / "rojo"
    project.mkdir()
    (project / "default.project.json").write_text('{"name":"Bench","tree":{"$className":"DataModel"}}')
    for i in range(opts.count):
        (project / f"M{i:05}.luau").write_text(f"local id = {i}\nreturn {{id = id}}\n")
    yield "rojo", ["scan", project], opts.count


def measure(root, opts, binaries):
    meter = root / "meter"
    subprocess.run(["cc", "benches/measure.c", "-o", meter], check=True)
    for name, args, count in cases(root, opts):
        if count is not None:
            args.extend(["--format", "json", "--compact"])
        expected = None
        runs = [[], []]
        for i in range(opts.runs + 1):
            for j in (i % 2, 1 - i % 2):
                p = subprocess.run([meter, binaries[j], *args], capture_output=True,
                                   timeout=120, check=True)
                if expected is None:
                    expected = p.stdout
                    if count is not None and json.loads(expected)["scripts_scanned"] != count:
                        raise ValueError(f"wrong script count in {name}")
                if p.stdout != expected:
                    raise ValueError(f"{name} output mismatch at iteration {i}")
                runs[j].append(list(map(float, p.stderr.split())))
        for j, values in enumerate(runs):
            wall, cpu, rss = zip(*values[1:])
            print(json.dumps(dict(case=name, binary=j, n=len(wall), first_wall_ms=values[0][0],
                                  wall_ms=stats(wall), cpu_ms=stats(cpu), peak_KiB=stats(rss),
                                  output_bytes=len(expected))))


def pipeline(root, binary, path, count, depth):
    # One producer, one reader. A single blocking write loop can deadlock when
    # responses fill the output pipe before all requests have been sent.
    with ExitStack() as stack:
        proc = stack.enter_context(subprocess.Popen(
            [binary, "mcp"], env=dict(os.environ, ARBITER_MCP_ROOT=str(root)),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE))
        stack.callback(proc.kill)
        watchdog = Timer(120, proc.kill)
        stack.callback(watchdog.cancel)
        watchdog.start()
        io_path = Path(f"/proc/{proc.pid}/io")
        def counters():
            return {key: int(n) for key, n in
                    (s.split(": ") for s in io_path.read_text().splitlines())}
        def message(n):
            return (json.dumps(dict(jsonrpc="2.0", id=n, method="tools/call",
                                    params=dict(name="scan_place", arguments=dict(path=str(path)))))
                    + "\n").encode()
        def response(n):
            data = proc.stdout.readline()
            obj = json.loads(data)
            if obj["id"] != n or obj["result"].get("isError"):
                raise ValueError("incorrect MCP reply")
            return data, obj["result"]["content"][0]["text"]
        # Check recovery before measuring. Do not include errors or warmup in counters.
        proc.stdin.write(b"{\n")
        proc.stdin.flush()
        if json.loads(proc.stdout.readline())["error"]["code"] != -32700:
            raise ValueError("invalid parse error")
        proc.stdin.write(message(0))
        proc.stdin.flush()
        _, expected = response(0)
        if json.loads(expected)["scripts_scanned"] != 1:
            raise ValueError("incomplete MCP scan")
        start = counters()
        cpu_path = Path(f"/proc/{proc.pid}/schedstat")
        cpu = int(cpu_path.read_text().split()[0])
        digest = hashlib.sha256()
        batches = []
        total = 0
        input_bytes = 0
        def send(items):
            proc.stdin.writelines(items)
            proc.stdin.flush()
        with ThreadPoolExecutor(max_workers=1) as writer:
            for offset in range(0, count, depth):
                requests = [message(n) for n in range(offset + 1, offset + depth + 1)]
                input_bytes += sum(map(len, requests))
                t = time.perf_counter_ns()
                pending = writer.submit(send, requests)
                replies = [response(k) for k in range(offset + 1, offset + depth + 1)]
                pending.result()
                batches.append((time.perf_counter_ns() - t) / 1e6)
                for data, result in replies:
                    if result != expected:
                        raise ValueError("inconsistent MCP result")
                    digest.update(data)
                    total += len(data)
        cpu_ms = (int(cpu_path.read_text().split()[0]) - cpu) / 1e6
        end = counters()
        rss = next(int(line.split()[1]) for line in Path(f"/proc/{proc.pid}/status")
                   .read_text().splitlines() if line.startswith("VmHWM:"))
        proc.stdin.close()
        if proc.wait(timeout=10) != 0:
            raise ValueError("MCP did not shut down cleanly")
        return dict(case="pipelined", requests=count, depth=depth, batch_ms=stats(batches),
                    requests_per_sec=round(1000 * count / sum(batches), 1),
                    session_cpu_ms=round(cpu_ms, 3), peak_KiB=rss,
                    input_bytes=input_bytes, output_bytes=total,
                    reply_digest=digest.hexdigest(),
                    io={k: end[k]-start[k] for k in ("rchar", "wchar", "read_bytes", "write_bytes")})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--count", type=int, default=2000)
    parser.add_argument("--runs", type=int, default=15)
    parser.add_argument("--requests", type=int, default=1000)
    parser.add_argument("--depth", type=int, default=8)
    opts = parser.parse_args()
    if not 1 <= opts.count <= 25000 or opts.runs < 1 or not 1 <= opts.depth <= 128:
        parser.error("use 1–25000 scripts, positive runs and depth 1–128")
    if opts.requests < opts.depth or opts.requests % opts.depth:
        parser.error("use a positive request count divisible by depth")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        binaries = [opts.before.resolve(), opts.after.resolve()]
        measure(root, opts, binaries)
        path = root / "session.luau"
        path.write_text("local a = 1\nreturn a\n")
        digest = None
        for j, binary in enumerate(binaries):
            row = pipeline(root, binary, path, opts.requests, opts.depth)
            if digest is not None and digest != row["reply_digest"]:
                raise ValueError("MCP response bytes changed")
            digest = row["reply_digest"]
            print(json.dumps(dict(binary=j, **row)))


if __name__ == "__main__":
    main()
