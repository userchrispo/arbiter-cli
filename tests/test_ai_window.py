"""Run under a graphical session, e.g. xvfb-run -a python3 -I tests/test_ai_window.py."""
import json
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

try:
    import tkinter as tk
except ImportError:
    tk = None


@unittest.skipUnless(tk, "Tk is optional")
class WindowTests(unittest.TestCase):
    def setUp(self):
        try:
            self.root = tk.Tk()
        except tk.TclError:
            self.skipTest("Needs a graphical display")
        self.addCleanup(self.root.destroy)
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name) / "My AI"
        self.folder.mkdir()
        self.helper = self.folder / "arbiter_ai.py"
        self.helper.write_bytes((Path(__file__).resolve().parents[1] / "companion" / self.helper.name).read_bytes())

    def controls(self, parent):
        for child in parent.winfo_children():
            yield child
            yield from self.controls(child)

    def click(self, text):
        next(w for w in self.controls(self.root) if "text" in w.keys() and w["text"] == text).invoke()
        self.root.update()

    def entries(self):
        return [w for w in self.controls(self.root) if isinstance(w, tk.Entry)]

    def test_choose_answer_location(self):
        connector = self.folder / "studio_mcp.py"
        connector.touch()
        with patch("socket.socket") as socket:
            runpy.run_path(str(self.helper))["window"](self.root)
            self.assertFalse(self.entries())
            self.click("In Claude or Antigravity")
            self.assertFalse(self.entries())
            self.click("Copy MCP setup")
            entry = json.loads(self.root.clipboard_get())["mcpServers"]["arbiter-studio"]
            self.assertEqual(entry["args"], ["-I", str(connector.resolve())])
            self.click("Copy pairing request")
            self.assertIn("arbiter_pair_studio", self.root.clipboard_get())
            self.click("Copy request for advice")
            self.assertIn("arbiter_read_question", self.root.clipboard_get())
            self.click("Back")
            self.click("In Roblox Studio")
            self.click("Claude")
            model, key = self.entries()
            self.assertTrue(key["show"])
            self.assertIn("claude", model.get())
            key.insert(0, "example-fake-key")
            self.click("Back")
            self.click("In Roblox Studio")
            self.assertFalse(self.entries()[-1].get())
            socket.assert_not_called()


if __name__ == "__main__":
    unittest.main()
