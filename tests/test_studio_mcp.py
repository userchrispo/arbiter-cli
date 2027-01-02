"""Integration tests against a disposable MCP process and loopback Studio double."""
import http.client
import json
from pathlib import Path
import runpy
import socket
import statistics
import subprocess
import sys
import time
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "companion" / "studio_mcp.py"
HOST = "127.0.0.1"
PAIR, READ, END = "arbiter_pair_studio", "arbiter_read_question", "arbiter_disconnect"
QUESTION = "Roblox playtest. Before 60 FPS. After 52 FPS. How do I check this?"
META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {}}


class Client:
    def __init__(self, port):
        self.port = port
        launcher = ('import runpy,sys; runpy.run_path(sys.argv[1])["serve"]('
                    'sys.stdin.buffer,sys.stdout.buffer,("127.0.0.1",int(sys.argv[2])))')
        self.process = subprocess.Popen([sys.executable, "-I", "-B", "-c", launcher, SCRIPT, str(port)],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def close(self):
        self.process.stdin.close()
        self.process.wait(timeout=3)
        assert self.process.returncode == 0
        assert self.process.stdout.read() == b""
        assert self.process.stderr.read() == b""
        self.process.stdout.close()
        self.process.stderr.close()

    def raw(self, data, reply=True):
        self.process.stdin.write(data + b"\n")
        self.process.stdin.flush()
        if reply:
            return json.loads(self.process.stdout.readline())

    def request(self, method, params=None, identifier=1):
        msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if identifier is not None:
            msg["id"] = identifier
        return self.raw(json.dumps(msg).encode(), identifier is not None)

    def initialize(self):
        reply = self.request("initialize", {"protocolVersion": "2025-11-25"})
        assert reply["result"]["protocolVersion"] == "2025-11-25"
        self.request("notifications/initialized", identifier=None)

    def tool(self, name):
        return self.request("tools/call", {"name": name, "arguments": {}})["result"]

    def pair(self):
        result = self.tool(PAIR)
        assert not result["isError"]
        return result["content"][0]["text"].splitlines()[-1]

    def post(self, code, body, path="/advice", **extra):
        headers = {"Content-Type": "application/json", "X-Arbiter-Code": code, **extra}
        conn = http.client.HTTPConnection(HOST, self.port, timeout=2)
        try:
            conn.request("POST", path, body if isinstance(body, bytes) else json.dumps(body).encode(), headers)
            result = conn.getresponse()
            assert not result.getheader("Access-Control-Allow-Origin")
            payload = result.read()
            assert code.encode() not in payload
            return result.status, json.loads(payload)
        finally:
            conn.close()


def free_port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


class StudioTests(unittest.TestCase):
    def setUp(self):
        self.mc = Client(free_port())
        self.addCleanup(self.mc.close)

    def test_configuration_and_startup(self):
        config = subprocess.check_output([sys.executable, "-I", SCRIPT, "--config"])
        server = json.loads(config)["mcpServers"]["arbiter-studio"]
        self.assertEqual(server["args"], ["-I", str(SCRIPT)])
        output = subprocess.check_output([server["command"], *server["args"]],
                                         input=b'{"jsonrpc":"2.0","id":3,"method":"ping"}\n', timeout=3)
        self.assertEqual(json.loads(output)["id"], 3)

    def test_tool_lifecycle(self):
        mc = self.mc
        mc.initialize()
        tools = mc.request("tools/list")["result"]["tools"]
        self.assertEqual([item["name"] for item in tools], [PAIR, READ, END])
        self.assertTrue(mc.tool(READ)["isError"])
        mc.request("tools/call", {"name": PAIR}, identifier=None)
        self.assertEqual(mc.request("tools/call", {"name": PAIR, "arguments": {"path":"."}})["error"]["code"], -32602)
        with socket.socket() as busy:
            busy.bind((HOST, mc.port))
            busy.listen(1)
            self.assertTrue(mc.tool(PAIR)["isError"])
        code = mc.pair()
        self.assertRegex(code, r"^ARB-[0-9a-f]{32}$")
        self.assertEqual(mc.pair(), code)
        self.assertEqual(mc.post(code, {}, "/connect"), (200, {"provider":"MCP"}))
        self.assertTrue(mc.tool(READ)["isError"])
        self.assertEqual(mc.post(code, {"question": QUESTION})[0], 200)
        self.assertIn(QUESTION, str(mc.tool(READ)))
        latest = "Roblox playtest. Most recent action."
        self.assertEqual(mc.post(code, {"question": latest})[0], 200)
        text = mc.tool(READ)["content"][0]["text"]
        self.assertIn(latest, text)
        self.assertNotIn(QUESTION, text)
        self.assertNotIn(code, text)
        mc.tool(END)
        self.assertTrue(mc.tool(READ)["isError"])
        self.assertNotEqual(code, mc.pair())
        self.assertEqual(mc.post(code, {}, "/connect")[0], 403)

    def test_invalid_input_and_resumption(self):
        mc = self.mc
        mc.initialize()
        for raw in (b"{", b"\xff", b'{"id":42,"id":3}', b"["*10000, b"9"*9000):
            self.assertEqual(mc.raw(raw)["error"]["code"], -32700)
        self.assertEqual(mc.raw(b"x"*180000)["error"]["code"], -32000)
        self.assertEqual(mc.request("ping")["result"], {})
        code = mc.pair()
        self.assertEqual(mc.post("other", {}, "/connect")[0], 403)
        self.assertEqual(mc.post(code, {}, Origin="https://example.invalid")[0], 400)
        self.assertEqual(mc.post(code, {}, Host="localhost")[0], 400)
        self.assertEqual(mc.post(code, b"x"*2049)[0], 413)
        for body in (b"{", [], {"question":"Roblox playtest. "+code},
                     {"question":"irrelevant"}, {"question":QUESTION, "name":"private"}):
            self.assertEqual(mc.post(code, body)[0], 400)
        self.assertTrue(mc.tool(READ)["isError"])
        self.assertEqual(mc.post(code, {"question": QUESTION})[0], 200)
        self.assertIn(QUESTION, str(mc.tool(READ)))

    def test_protocol_metadata(self):
        mc = self.mc
        meta = {"_meta": META}
        self.assertEqual(mc.request("server/discover", meta)["result"]["resultType"], "complete")
        self.assertEqual(mc.request("tools/list", meta)["result"]["resultType"], "complete")
        modern = mc.request("tools/call", {**meta, "name": READ})["result"]
        self.assertTrue(modern["isError"])
        unknown = {"_meta": {**META, "io.modelcontextprotocol/protocolVersion": "unknown"}}
        self.assertEqual(mc.request("ping", unknown)["error"]["code"], -32022)
        self.assertEqual(mc.request("initialize", {"protocolVersion":"2025-03-26"})["result"]["protocolVersion"], "2025-03-26")

    def test_expiry(self):
        inbox = runpy.run_path(str(SCRIPT))["Inbox"]((HOST, 0))
        self.addCleanup(inbox.server_close)
        inbox.question = QUESTION
        inbox.discard_at = time.monotonic() - 1
        self.assertIsNone(inbox.read())
        inbox.question = QUESTION
        inbox.discard_at = time.monotonic() + 100
        inbox.expires = time.monotonic() - 1
        inbox.run()
        self.assertIsNone(inbox.question)
        self.assertFalse(inbox.code)
        self.assertEqual(inbox.fileno(), -1)


def benchmark():
    client = Client(free_port())
    try:
        client.initialize()
        code = client.pair()
        times = []
        for i in range(110):
            before = time.perf_counter_ns()
            assert client.post(code, {"question": QUESTION})[0] == 200
            result = client.tool(READ)
            elapsed = (time.perf_counter_ns()-before) / 1_000_000
            assert QUESTION in str(result)
            if i >= 10:
                times.append(elapsed)
        print("Synthetic Studio POST + MCP read, 100 samples after 10 warmups, ms")
        print("median %.4f  population SD %.4f  p95 %.4f  p99 %.4f" %
              (statistics.median(times), statistics.pstdev(times), sorted(times)[94], sorted(times)[98]))
    finally:
        client.close()


if __name__ == "__main__":
    if sys.argv[1:] == ["--benchmark"]:
        benchmark()
    else:
        unittest.main()
