"""Only loopback sockets and fake provider responses. No real credentials."""
from pathlib import Path
import http.client
import json
import sys
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "companion"))
import arbiter_ai as ai

FAKE = "synthetic-test-key"
QUESTION = "Roblox playtest. Before 50 FPS. After 60 FPS. Explain the change."


class AdviceTests(unittest.TestCase):
    def setUp(self):
        self.provider = ai.Advisor("OpenAI", "model", FAKE)
        self.session = ai.Session(self.provider, ("127.0.0.1", 0))
        self.thread = threading.Thread(target=self.session.run)
        self.thread.start()

    def tearDown(self):
        self.session.stop.set()
        self.thread.join(2)
        self.assertFalse(self.thread.is_alive())

    def request(self, path="/advice", data=None, **headers):
        c = http.client.HTTPConnection(*self.session.server_address, timeout=3)
        headers.setdefault("X-Arbiter-Code", self.session.code)
        headers.setdefault("Content-Type", "application/json")
        if not isinstance(data, bytes):
            data = json.dumps({"question": QUESTION} if data is None else data).encode()
        try:
            c.request("POST", path, data, headers)
            response = c.getresponse()
            self.assertFalse(response.getheader("Access-Control-Allow-Origin"))
            raw = response.read()
            self.assertNotIn(FAKE.encode(), raw)
            self.assertNotIn(self.session.code.encode(), raw)
            return response.status, json.loads(raw)
        finally:
            c.close()

    def test_misplaced_credentials(self):
        for provider, key in [("OpenAI", "sk-ant-example"), ("Claude", "sk-svcacct-example"),
                              ("Claude", "sk-proj-example"), ("OpenAI", self.session.code),
                              ("Claude", self.session.code)]:
            with self.assertRaises(ValueError):
                ai.Advisor(provider, "model", key)
        for model in ["sk-ant-example", self.session.code, FAKE]:
            with self.assertRaises(ValueError):
                ai.Advisor("OpenAI", model, FAKE)

    def test_pairing_and_rejection(self):
        with patch.object(self.provider, "ask") as ask:
            self.assertEqual(self.request("/connect", {}), (200, {"provider":"OpenAI", "remaining":ai.LIMIT}))
            self.assertEqual(self.request(**{"X-Arbiter-Code":"bad"})[0], 403)
            self.assertEqual(self.request(Origin="https://example.invalid")[0], 400)
            self.assertEqual(self.request(Host="example.invalid")[0], 400)
            self.assertEqual(self.request(**{"Content-Type":"text/plain"})[0], 400)
            self.assertEqual(self.request("/unknown")[0], 400)
            self.assertEqual(self.request(data=b"x"*2049)[0], 413)
            for bad in (b"not json", {}, [], {"source":"secret"}, {"question":5},
                        {"question":"Roblox playtest. " + self.session.code}):
                self.assertEqual(self.request(data=bad)[0], 400)
            self.assertFalse(ask.called)
            self.assertEqual(self.session.remaining, ai.LIMIT)

    def test_limits_and_provider_failures(self):
        self.session.remaining = 2
        with patch.object(self.provider, "ask", side_effect=["Repeat the test.", ai.Unavailable("Try later.")]) as ask:
            self.assertEqual(self.request(), (200, {"answer":"Repeat the test.", "remaining":1}))
            self.assertEqual(self.request(), (502, {"error":"Try later."}))
            self.assertEqual(self.request()[0], 429)
            self.session.expires = 0
            self.thread.join(1)
            self.assertFalse(self.thread.is_alive())
            with self.assertRaises(OSError):
                self.request("/connect", {})
            self.assertEqual(ask.call_count, 2)

    def test_claude_api(self):
        self.provider.provider = "Claude"
        with patch.object(ai.http.client, "HTTPSConnection") as cls:
            reply = cls.return_value.getresponse.return_value
            reply.status = 200
            reply.read.return_value = b'{"content":[{"type":"thinking"},{"type":"text","text":"Test the menu."}]}'
            self.assertEqual(self.request()[1]["answer"], "Test the menu.")
            cls.assert_called_once_with("api.anthropic.com", timeout=24)
            method, url, body, headers = cls.return_value.request.call_args.args
            self.assertEqual((method, url), ("POST", "/v1/messages"))
            self.assertEqual(json.loads(body)["messages"], [{"role":"user", "content":QUESTION}])
            self.assertEqual(headers["x-api-key"], FAKE)
            self.assertNotIn("Authorization", headers)
            self.assertNotIn(FAKE.encode(), body)
            reply.read.return_value = b'{"content":[]}'
            self.assertEqual(self.request()[0], 502)

    def test_exclusive_listener_and_restart(self):
        address = self.session.server_address
        with self.assertRaises(OSError):
            ai.Session(self.provider, address)
        self.assertEqual(self.request("/connect", {})[0], 200)
        self.session.stop.set()
        self.thread.join(1)
        self.assertEqual(self.provider.key, "")
        with ai.Session(self.provider, address):
            pass

    def test_local_model_and_key_isolation(self):
        with self.assertRaises(ValueError):
            ai.Advisor("Ollama", "local", FAKE)
        with self.assertRaises(ValueError):
            ai.Advisor("custom", "local", FAKE)
        with self.assertRaises(ValueError):
            ai.Advisor("Ollama", "example:cloud", "")
        with self.assertRaises(ValueError):
            ai.Advisor("OpenAI", "example", FAKE+"\r\nx")
        with patch.object(ai.http.client, "HTTPConnection") as cls:
            provider = ai.Advisor("Ollama", "local:8b", "")
            response = cls.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = b'{"choices":[{"message":{"content":"Try a longer route."}}]}'
            self.assertEqual(provider.ask(QUESTION), "Try a longer route.")
            cls.assert_called_once_with("127.0.0.1", 11434, timeout=24)
            args = cls.return_value.request.call_args.args
            self.assertNotIn("Authorization", args[3])
            self.assertEqual(json.loads(args[2])["model"], "local:8b")

    def test_fixed_cloud_endpoint_no_redirect_no_provider_body_leak(self):
        with patch.object(ai.http.client, "HTTPSConnection") as cls:
            response = cls.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = b'{"choices":[{"message":{"content":"Test again."}}]}'
            self.assertEqual(self.request()[1]["answer"], "Test again.")
            cls.assert_called_once_with("api.openai.com", timeout=24)
            method, url, body, headers = cls.return_value.request.call_args.args
            self.assertEqual((method, url), ("POST", "/v1/chat/completions"))
            self.assertFalse(json.loads(body)["store"])
            self.assertEqual(json.loads(body)["messages"][1]["content"], QUESTION)
            self.assertEqual(headers["Authorization"], "Bearer "+FAKE)
            self.assertNotIn(FAKE.encode(), body)
            for status in [301, 401, 429, 503]:
                response.status = status
                response.read.return_value = FAKE.encode()
                self.assertEqual(self.request()[0], 502)
            response.status = 200
            for malformed in (b"{}", b"x"*65537, json.dumps({"choices":[{"message":{"content":FAKE}}]}).encode()):
                response.read.return_value = malformed
                self.assertEqual(self.request()[0], 502)
            cls.return_value.request.side_effect = TimeoutError(FAKE)
            self.assertEqual(self.request()[0], 502)
            self.assertEqual(cls.call_count, 9)


if __name__ == "__main__":
    unittest.main()
