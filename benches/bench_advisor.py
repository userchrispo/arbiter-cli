"""Measure local Studio-to-helper round trips against an in-memory fake provider.

Run from the checkout root using python3 -B benches/bench_advisor.py.
These timings include loopback HTTP connection, JSON and routing overhead.
They exclude Studio, provider transport, real inference and Tk rendering.
"""
import argparse
import http.client
import importlib.util
import json
import math
from pathlib import Path
import statistics
import threading
import time

QUESTION = ("Roblox playtest. Before (client, 1200 updates). 57.0 sampled FPS. "
            "95% within 18.50 ms. Longest wait 50.30 ms. After (client, 1200 updates). "
            "60.0 sampled FPS. 95% within 16.67 ms. Longest wait 16.70 ms. "
            "Explain what this means and one way to test for smoother play without "
            "changing how the game looks or behaves.")
ANSWER = "Simulated provider. Repeat the same route and compare the longest waits."


class TestDouble:
    provider = "Ollama"
    calls = 0

    def ask(self, question):
        assert question == QUESTION
        self.calls += 1
        return ANSWER


def measure(module, sessions):
    results = {"connect": [], "advice": []}
    for trial in range(sessions + 1):
        provider = TestDouble()
        server = module.Session(provider, ("127.0.0.1", 0))
        worker = threading.Thread(target=server.run)
        worker.start()
        try:
            for _ in range(module.LIMIT):
                for route, data in (("connect", {}), ("advice", {"question": QUESTION})):
                    start = time.perf_counter_ns()
                    c = http.client.HTTPConnection(*server.server_address, timeout=4)
                    try:
                        c.request("POST", "/" + route, json.dumps(data).encode(), {
                            "Content-Type": "application/json",
                            "X-Arbiter-Code": server.code,
                        })
                        result = c.getresponse()
                        assert result.status == 200
                        raw = result.read()
                        payload = json.loads(raw)
                    finally:
                        c.close()
                    elapsed = (time.perf_counter_ns() - start) / 1_000_000
                    assert server.code.encode() not in raw
                    if route == "connect":
                        assert payload["provider"] == provider.provider
                    else:
                        assert payload["answer"] == ANSWER
                    if trial:
                        results[route].append(elapsed)
            assert provider.calls == module.LIMIT
            assert server.remaining == 0
        finally:
            server.stop.set()
            worker.join(5)
            assert not worker.is_alive()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helper", type=Path, default=Path("companion/arbiter_ai.py"))
    parser.add_argument("--sessions", type=int, default=10)
    args = parser.parse_args()
    assert 1 <= args.sessions <= 100
    spec = importlib.util.spec_from_file_location("arbiter_ai", args.helper)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    print("Synthetic loopback only, fake provider. One full warmup session discarded.")
    print("route n median_ms population_sd_ms p95_ms p99_ms")
    for route, times in measure(module, args.sessions).items():
        n = len(times)
        times.sort()
        metrics = [statistics.median(times), statistics.pstdev(times),
                   times[math.ceil(n * .95)-1], times[math.ceil(n * .99)-1]]
        print(route, n, *(f"{value:.4f}" for value in metrics))


if __name__ == "__main__":
    main()
