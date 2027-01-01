import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from repotree.cli import Scanner, TreeError, escaped_name, excluded, kind_of, render


def flatten(node):
    yield node
    for child in node.get("children", []):
        yield from flatten(child)


class RepoTreeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.root = self.base / "repository"
        self.root.mkdir()
        (self.root / "README.md").write_text("SENSITIVE_FILE_CONTENT", encoding="utf-8")
        (self.root / "src").mkdir()
        (self.root / "src" / "app.py").write_text("NEVER_READ_ME", encoding="utf-8")
        (self.root / "tests").mkdir()
        (self.root / "tests" / "test_app.py").touch()

    def tearDown(self):
        self.temp.cleanup()

    def scan(self, depth=5, limit=2000, hidden=False, patterns=None):
        return Scanner(depth, limit, hidden, patterns or []).run(self.root)

    def paths(self, result):
        return [n["path"] for n in flatten(result["tree"])]

    def assert_paths(self, result, expected):
        self.assertEqual(self.paths(result), expected)

    def test_deterministic_tree(self):
        result = self.scan()
        expected = [".", "README.md", "src", "src/app.py", "tests", "tests/test_app.py"]
        self.assert_paths(result, expected)
        self.assertEqual(result, self.scan())
        self.assertEqual(result["entries"], 5)
        self.assertFalse(result["truncated"])

    def test_text_shape(self):
        expected = ".\n|-- README.md\n|-- src/\n|   `-- app.py\n`-- tests/\n    `-- test_app.py\n"
        self.assertEqual(render(self.scan(), "text"), expected)

    def test_relative_paths_and_values_private(self):
        for fmt in ("text", "markdown", "json"):
            output = render(self.scan(), fmt)
            self.assertNotIn(str(self.base), output)
            self.assertNotIn("SENSITIVE_FILE_CONTENT", output)
            self.assertNotIn("NEVER_READ_ME", output)

    def test_no_file_content_reads(self):
        # os.scandir, stat and directory descriptors are permitted; file content
        # reads via Python open APIs are not needed.
        with patch("builtins.open", side_effect=AssertionError("unexpected file read")), patch.object(Path, "open", side_effect=AssertionError("unexpected file read")):
            self.assertEqual(self.scan()["entries"], 5)

    def test_defaults_exclude_and_prune(self):
        for name in ("node_modules", ".git", "venv", "cache", "__pycache__", "dist", ".next"):
            d = self.root / name
            d.mkdir()
            (d / "never_list.txt").touch()
        for name in (".env", ".env.dev", ".ENV.example", "server.PEM", "credentials.json", ".npmrc"):
            (self.root / name).touch()
        expected = [".", "README.md", "src", "src/app.py", "tests", "tests/test_app.py"]
        self.assert_paths(self.scan(), expected)
        self.assert_paths(self.scan(hidden=True), expected)

    def test_hidden_opt_in(self):
        (self.root / ".gitignore").touch()
        self.assertNotIn(".gitignore", self.paths(self.scan()))
        self.assertIn(".gitignore", self.paths(self.scan(hidden=True)))

    def test_glob_exclusion(self):
        self.assert_paths(self.scan(patterns=["src/app.*", "test*"]), [".", "README.md", "src"])

    def test_depth_limit_no_recursion(self):
        result = self.scan(depth=1)
        self.assert_paths(result, [".", "README.md", "src", "tests"])
        self.assertTrue(result["truncated"])
        self.assertEqual(result["tree"]["children"][1]["limited"], "depth")
        self.assertEqual(self.paths(self.scan(depth=0)), ["."])

    def test_entry_limit(self):
        result = self.scan(limit=2)
        self.assert_paths(result, [".", "README.md", "src"])
        self.assertTrue(result["truncated"])
        self.assertIn("[entries limit]", render(result, "text"))

    def test_scan_budget(self):
        with patch("repotree.cli.MAX_SCANNED", 1):
            with self.assertRaises(TreeError):
                self.scan()

    def symlink(self, target, link, directory=False):
        try:
            link.symlink_to(target, target_is_directory=directory)
        except (OSError, NotImplementedError):
            self.skipTest("Symlink permission unavailable on this platform")

    def test_symlink_outside_and_loop(self):
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "private.txt").touch()
        self.symlink(outside, self.root / "external", True)
        self.symlink(self.root, self.root / "loop", True)
        self.symlink(outside / "private.txt", self.root / "file-link")
        data = self.scan()
        nodes = {n["path"]: n for n in flatten(data["tree"])}
        for name in ("external", "loop", "file-link"):
            self.assertEqual(nodes[name]["type"], "symlink")
            self.assertNotIn("children", nodes[name])
        self.assertNotIn("private.txt", render(data, "json"))

    def test_root_symlink_rejected(self):
        alias = self.base / "alias"
        self.symlink(self.root, alias, True)
        with self.assertRaises(TreeError):
            Scanner(5, 2000, False, []).run(alias)

    def test_dangling_symlink(self):
        self.symlink(self.base / "missing", self.root / "dangling")
        node = next(n for n in flatten(self.scan()["tree"]) if n["path"] == "dangling")
        self.assertEqual(node["type"], "symlink")

    def test_special_metadata(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("FIFO not supported")
        os.mkfifo(self.root / "pipe")
        node = next(n for n in flatten(self.scan()["tree"]) if n["path"] == "pipe")
        self.assertEqual(node["type"], "other")

    def test_control_escape(self):
        self.assertEqual(escaped_name("a\nb\x1b\\"), r"a\nb\u001b\\")
        self.assertNotIn("\u2028", escaped_name("bad\u2028name"))

    def test_safe_markdown_fence(self):
        (self.root / "~~~~~~").touch()
        text = render(self.scan(), "markdown")
        self.assertIn("~~~~~~~text\n", text)
        self.assertTrue(text.endswith("~~~~~~~\n"))

    def test_regular_file_root_rejected(self):
        with self.assertRaises(TreeError):
            Scanner(5, 2000, False, []).run(self.root / "README.md")

    def test_reparse_point_metadata(self):
        from types import SimpleNamespace
        import stat
        data = SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400)
        self.assertEqual(kind_of(data), "symlink")

    def invoke(self, *args):
        return subprocess.run([sys.executable, "-m", "repotree", *map(str, args)], cwd=self.base, text=True, capture_output=True, timeout=20)

    def test_cli_version_and_json(self):
        self.assertEqual(self.invoke("--version").stdout.strip(), "0.1.0")
        result = self.invoke(self.root, "--format", "json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["entries"], 5)

    def test_cli_create_only_output(self):
        output = self.base / "out.md"
        result = self.invoke(self.root, "--format", "markdown", "-o", output)
        self.assertEqual(result.returncode, 0, result.stderr)
        original = output.read_bytes()
        self.assertIn(b"Repository structure", original)
        self.assertEqual(self.invoke(self.root, "-o", output).returncode, 2)
        self.assertEqual(output.read_bytes(), original)

    def test_cli_invalid_depth_and_root(self):
        self.assertEqual(self.invoke(self.root, "--depth", "65").returncode, 2)
        result = self.invoke(self.base / "non-existent")
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(str(self.base), result.stderr)

    def test_hidden_windows_metadata_flag(self):
        self.assertTrue(excluded("ordinary", "ordinary", False, [], windows_hidden=True))
        self.assertFalse(excluded("ordinary", "ordinary", True, [], windows_hidden=True))


if __name__ == "__main__":
    unittest.main()
