"""Replay packaged Studio requests through both local AI connections.

Run with Python 3.10+ and Luau on a trusted, extracted kit. Close other Arbiter
helpers first. The Studio host from PR #5 supplies mock events and JSON. This
executes the shipped plugin and Python files. No game, API key or AI app needed.

python3 -I benches/studio_connections.py /path/to/kit benches/profile_host.luau
"""
import argparse
import http.client
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import threading


PRIVATE = ("PrivateScript", "PrivatePlayer", "privateLabel", "privateItems", "element.Name",
           "758699998", "mock-token", "mock-nonce", "fixture-only-secret", "ARB-")


def capture(args, provider):
    prefix, marker, _ = args.host.read_text(encoding="utf-8").partition("-- INSERT ACTUAL PLUGIN HERE")
    assert marker, "Expected benches/profile_host.luau from the Studio dashboard PR"
    driver = Path(__file__).with_suffix(".luau").read_text(encoding="utf-8")
    plugin = (args.kit / "Arbiter.lua").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory() as directory:
        script = Path(directory) / "capture.luau"
        script.write_text(prefix + driver.replace("-- INSERT PACKAGE HERE", plugin), encoding="utf-8")
        raw = subprocess.check_output([args.luau, "-O2", script, "-a", provider], timeout=15)
    records = [json.loads(line) for line in raw.splitlines()]
    assert len(records) == 4
    assert records[1]["preview"] != records[3]["preview"]
    return records


def replay(records, code, provider, read):
    # The Luau CLI cannot open sockets. Replay each exact body with a live
    # local pairing code in place of the fixture code, only to this endpoint.
    for record, path in zip(records, ["/connect", "/advice"] * 2, strict=True):
        req, text = record["request"], record["preview"]
        assert req["Url"] == "http://127.0.0.1:49123" + path and req["Method"] == "POST"
        headers = req["Headers"]
        assert headers == {"Content-Type": "application/json", "X-Arbiter-Code": "ARB-" + "0" * 32}
        assert json.loads(req["Body"]) == ({} if path == "/connect" else {"question": text})
        assert not any(word in text for word in PRIVATE), "Private fixture data appeared in a question"
        headers["X-Arbiter-Code"] = code
        conn = http.client.HTTPConnection("127.0.0.1", 49123, timeout=3)
        try:
            conn.request(req["Method"], path, req["Body"].encode(), headers)
            reply = conn.getresponse()
            payload = json.loads(reply.read())
            assert reply.status == 200 and not any(word in str(payload) for word in PRIVATE)
        finally:
            conn.close()
        if path == "/connect":
            assert payload["provider"] == provider
        else:
            answer = payload["answer"]
            assert isinstance(answer, str) and 0 < len(answer.encode()) <= 4800
            assert read() == text


def check_helper(folder, records):
    received = []

    class FakeClaude:
        provider = "Claude"
        key = "fixture-only-secret"

        def ask(self, question):
            received.append(question)
            return "Synthetic response."

    session = runpy.run_path(str(folder / "arbiter_ai.py"))["Session"](FakeClaude())
    thread = threading.Thread(target=session.run, daemon=True)
    thread.start()
    try:
        replay(records, session.code, "Claude", lambda: received[-1])
        assert received == [records[1]["preview"], records[3]["preview"]]
    finally:
        session.stop.set()
        thread.join(4)
        assert not thread.is_alive()


def check_mcp(folder, records):
    script = (folder / "studio_mcp.py").resolve()
    config = json.loads(subprocess.check_output([sys.executable, "-I", script, "--config"], timeout=5))
    server = config["mcpServers"]["arbiter-studio"]
    assert server == {"command": sys.executable, "args": ["-I", str(script)]}
    with subprocess.Popen([server["command"], *server["args"]], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as child:
        timer = threading.Timer(15, child.kill)
        timer.start()

        def call(method, **params):
            request = {"jsonrpc": "2.0", "method": method, "params": params}
            if method != "notifications/initialized":
                request["id"] = 1
            child.stdin.write(json.dumps(request).encode() + b"\n")
            child.stdin.flush()
            if "id" in request:
                return json.loads(child.stdout.readline())["result"]

        def read():
            response = call("tools/call", name="arbiter_read_question")
            if not response["isError"]:
                return json.loads(response["content"][0]["text"].splitlines()[-1])["question"]

        try:
            call("initialize", protocolVersion="2025-11-25")
            call("notifications/initialized")
            pair = call("tools/call", name="arbiter_pair_studio")
            assert not pair["isError"], pair["content"][0]["text"]
            assert read() is None
            replay(records, pair["content"][0]["text"].splitlines()[-1], "MCP", read)
            assert not call("tools/call", name="arbiter_disconnect")["isError"]
            assert read() is None
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill()
                raise
            finally:
                timer.cancel()
        assert child.returncode == 0


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Enable Python assertions for this check.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kit", type=Path)
    parser.add_argument("host", type=Path)
    parser.add_argument("--luau", default="luau")
    args = parser.parse_args()
    for provider, check in [("Claude", check_helper), ("MCP", check_mcp)]:
        check(args.kit / "AI", capture(args, provider))
        label = "Mock Claude provider" if provider == "Claude" else "Local MCP inbox"
        print(label, "received both displayed questions over loopback.")
