"""Check the Studio kit builder from a directory outside the checkout."""
from pathlib import Path
from subprocess import run
from sys import executable
from tempfile import TemporaryDirectory
import unittest

PLUGIN = Path(__file__).resolve().parents[1] / "studio-plugin"
RULES = [PLUGIN / (name + ".luau") for name in
         ("HierarchyMembership", "TextWork", "TableWork", "WorldWork", "UniqueWork")]
LOAD = PLUGIN / "PlaytestLoad.luau"


class StudioBuildTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.output = self.folder / "Arbiter Kit.lua"

    def build(self, *options, output=None, status=0):
        result = run([executable, PLUGIN / "build.py", *options, "--output", output or self.output],
                     cwd=self.folder, capture_output=True)
        self.assertEqual(result.returncode, status, result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)

    def test_full_matches_explicit_review_order(self):
        explicit = self.folder / "explicit.lua"
        self.build(*RULES, "--load", LOAD, output=explicit)
        self.build("--full")
        self.assertEqual(self.output.read_bytes(), explicit.read_bytes())

    def test_individual_rules_still_work_without_sampling(self):
        self.build(RULES[0])
        content = self.output.read_text(encoding="utf-8")
        self.assertIn(RULES[0].read_text(encoding="utf-8"), content)
        self.assertNotIn(RULES[1].read_text(encoding="utf-8"), content)
        self.assertIn("-- BUNDLE_LOAD", content)

    def test_reject_ambiguous_or_incomplete_selections(self):
        for args in [(), ("--load", LOAD), ("--full", RULES[0]), ("--full", "--load", LOAD),
                     (RULES[0], RULES[0]), ("missing.luau",)]:
            with self.subTest(args=args):
                self.build(*args, status=2)
                self.assertFalse(self.output.exists())

    def test_never_replace_an_existing_plugin(self):
        self.output.write_bytes(b"custom")
        for args in [("--full",), (RULES[0],)]:
            self.build(*args, status=2)
            self.assertEqual(self.output.read_bytes(), b"custom")

    def test_require_lua_extension(self):
        invalid = self.output.with_suffix(".lua.txt")
        self.build("--full", output=invalid, status=2)
        self.assertFalse(invalid.exists())
