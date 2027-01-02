"""Exercise the public Tk setup flow against temporary files and simulated clicks."""
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

SETUP = Path(__file__).resolve().parents[1] / "companion" / "studio_setup.py"
CONFIG = {"mcpServers": {"arbiter-studio": {
    "command": "/Private Folder/python", "args": ["-I", "/Tools/AI/studio_mcp.py"]}}}
ORIGINAL = b'{"other": ["PRIVATE", {"mcpServers":7}], "weight":0.1234567890123456789,\r\n"mcpServers":{"old":{"command":"tool"}}}\r\n'


class SetupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name).resolve()
        self.path = self.folder / "claude_desktop_config.json"
        self.path.write_bytes(ORIGINAL)
        self.tk = Mock()
        self.picker = self.tk.filedialog.askopenfilename
        self.picker.return_value = str(self.path)
        self.dialogs = self.tk.messagebox
        self.ask = self.dialogs.askokcancel
        self.ask.return_value = True

    def install(self):
        with patch.dict(sys.modules, {"tkinter": self.tk}):
            runpy.run_path(str(SETUP))["setup"](None, CONFIG)
        self.assertNotIn("PRIVATE", str(self.dialogs.mock_calls))

    def test_preserve_backup_and_retry(self):
        self.install()
        self.assertIn(str(self.path), str(self.ask.call_args))
        self.assertIn("studio_mcp.py", str(self.ask.call_args))
        expected = json.loads(ORIGINAL)
        expected["mcpServers"].update(CONFIG["mcpServers"])
        self.assertEqual(json.loads(self.path.read_bytes()), expected)
        self.assertIn(b"0.1234567890123456789,\r\n", self.path.read_bytes())
        backup, = self.folder.glob("*.bak")
        self.assertEqual(backup.read_bytes(), ORIGINAL)
        if os.name == "posix":
            for file in [self.path, backup]:
                self.assertEqual(file.stat().st_mode & 0o077, 0)
        changed = self.path.stat()
        self.install()
        self.assertEqual(self.path.stat().st_mtime_ns, changed.st_mtime_ns)
        self.assertEqual(self.path.stat().st_ino, changed.st_ino)
        self.assertEqual(len(list(self.folder.iterdir())), 2)
        self.ask.assert_called_once()
        self.dialogs.showerror.assert_not_called()

    def test_antigravity_and_blank_files(self):
        path = self.folder / "mcp_config.json"
        self.picker.return_value = str(path)
        for before in (b"", b"  \n", b"{}", b'{"other": 1}', b'{"mcpServers":{}}',
                       b'{"mcpServ\\u0065rs": {}, "other": 1}'):
            with self.subTest(before=before):
                path.write_bytes(before)
                self.install()
                after = json.loads(path.read_bytes())
                self.assertEqual(after["mcpServers"], CONFIG["mcpServers"])
                self.assertEqual("other" in after, b"other" in before)
        self.assertEqual(len(list(self.folder.glob("*.bak"))), 6)
        self.assertIn("Antigravity", str(self.ask.call_args))

    def test_invalid_or_conflicting_file(self):
        for invalid in (b'{', b'[]', b'{"mcpServers": null}', b'{"mcpServers": []}',
                        b'{"mcpServers": {}, "mcpServers": {}}', b'{"PRIVATE": NaN}',
                        b'{"McpServers": {}}', b'{"mcpServers":{"arbiter-studio":{"command":"PRIVATE"}}}',
                        b'{"mcpServers":{"Arbiter-Studio":{}}}', b'{"x":1e309}',
                        b'\xff', b"[" * 2048, b" " * 1048577):
            with self.subTest(invalid=invalid[:70]):
                self.path.write_bytes(invalid)
                self.install()
                self.dialogs.showerror.assert_called_once()
                self.dialogs.reset_mock()
                self.assertEqual(self.path.read_bytes(), invalid)
                self.assertEqual(list(self.folder.iterdir()), [self.path])

    def test_cancel(self):
        self.ask.return_value = False
        self.install()
        self.ask.assert_called_once()
        self.picker.return_value = ""
        self.install()
        self.ask.assert_called_once()
        self.assertEqual(self.path.read_bytes(), ORIGINAL)
        self.assertEqual(list(self.folder.iterdir()), [self.path])

    def test_changed_during_confirmation(self):
        def concurrent(*args, **kwargs):
            self.path.write_bytes(b'{"concurrent":true}')
            return True
        self.ask.side_effect = concurrent
        self.install()
        self.dialogs.showerror.assert_called_once()
        self.assertEqual(self.path.read_bytes(), b'{"concurrent":true}')
        self.assertEqual(list(self.folder.iterdir()), [self.path])

    def test_failed_backup(self):
        with patch("os.fsync", side_effect=[None, OSError("PRIVATE")]):
            self.install()
        self.dialogs.showerror.assert_called_once()
        self.assertEqual(self.path.read_bytes(), ORIGINAL)
        self.assertEqual(list(self.folder.iterdir()), [self.path])

    def test_changed_while_saving(self):
        calls = 0
        def concurrent(_):
            nonlocal calls
            calls += 1
            if calls == 2:
                self.path.write_bytes(b'{"concurrent":true}')
        with patch("os.fsync", side_effect=concurrent):
            self.install()
        self.dialogs.showerror.assert_called_once()
        self.assertEqual(self.path.read_bytes(), b'{"concurrent":true}')
        self.assertEqual(list(self.folder.glob("*.tmp")), [])
        backup, = self.folder.glob("*.bak")
        self.assertEqual(backup.read_bytes(), ORIGINAL)

    def test_failed_replace_and_retry(self):
        with patch("os.replace", side_effect=OSError("PRIVATE")):
            self.install()
        backup, = self.folder.glob("*.bak")
        self.assertEqual(list(self.folder.glob("*.tmp")), [])
        self.assertEqual(backup.read_bytes(), ORIGINAL)
        self.assertEqual(self.path.read_bytes(), ORIGINAL)
        self.install()
        self.assertEqual(backup.read_bytes(), ORIGINAL)
        self.assertEqual(len(list(self.folder.glob("*.bak"))), 2)
        self.assertIn("arbiter-studio", json.loads(self.path.read_bytes())["mcpServers"])

    def test_unsupported_name(self):
        self.picker.return_value = str(self.folder / "settings.json")
        self.install()
        self.dialogs.showerror.assert_called_once()
        self.ask.assert_not_called()
        self.assertEqual(list(self.folder.iterdir()), [self.path])

    @unittest.skipUnless(os.name == "posix", "POSIX file modes and links")
    def test_links_and_read_only(self):
        self.path.chmod(0o400)
        self.install()
        self.path.chmod(0o600)
        linked = self.folder / "mcp_config.json"
        linked.hardlink_to(self.path)
        self.install()
        linked.unlink()
        linked.symlink_to(self.path)
        self.picker.return_value = str(linked)
        self.install()
        alias = self.folder / "alias"
        alias.symlink_to(self.folder)
        self.picker.return_value = str(alias / self.path.name)
        self.install()
        self.assertEqual(self.dialogs.showerror.call_count, 4)
        self.ask.assert_not_called()
        self.assertEqual(self.path.read_bytes(), ORIGINAL)


if __name__ == "__main__":
    unittest.main()
