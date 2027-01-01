"""Bounded name-only repository traversal and tree rendering."""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import fnmatch
import json
import os
from pathlib import Path
import stat
import sys
import unicodedata
from typing import Any

from . import __version__

DEFAULT_EXCLUDES = frozenset({".git", ".hg", ".svn", "node_modules", "venv", ".venv", "__pycache__", ".cache", "cache", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".nox", ".next", ".nuxt", "dist", "build", "coverage", ".idea", ".DS_Store".casefold()})
SECRET_NAMES = frozenset({".envrc", "env.local", "credentials.json", "secrets.json", "id_rsa", "id_ed25519", ".netrc", ".npmrc", ".pypirc"})
SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".kdbx")
MAX_DEPTH = 64
MAX_ENTRIES = 50_000
MAX_SCANNED = 200_000
POSIX_SAFE = os.name == "posix" and hasattr(os, "O_NOFOLLOW") and os.scandir in os.supports_fd and os.open in os.supports_dir_fd


class TreeError(Exception):
    """A concise user-facing error with no absolute filesystem location."""


@dataclass
class Node:
    path: str
    kind: str
    name: str
    children: list[Node] = field(default_factory=list)
    limited: str | None = None

    def as_dict(self) -> dict[str, Any]:
        record: dict[str, Any] = {"path": self.path, "type": self.kind, "name": self.name}
        if self.kind == "directory":
            record["children"] = [node.as_dict() for node in self.children]
        if self.limited is not None:
            record["limited"] = self.limited
        return record


def excluded(name: str, path: str, hidden: bool, patterns: list[str], windows_hidden: bool = False) -> bool:
    folded = name.casefold()
    if folded in DEFAULT_EXCLUDES or folded in SECRET_NAMES or folded.startswith(".env") or folded.endswith(SECRET_SUFFIXES):
        return True
    if not hidden and (name.startswith(".") or windows_hidden):
        return True
    return any(fnmatch.fnmatchcase(path, pattern) or fnmatch.fnmatchcase(name, pattern) for pattern in patterns)


def is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def kind_of(info: os.stat_result) -> str:
    if is_link(info):
        return "symlink"
    if stat.S_ISDIR(info.st_mode):
        return "directory"
    if stat.S_ISREG(info.st_mode):
        return "file"
    return "other"


def escaped_name(name: str) -> str:
    # Keep normal Unicode legible but escape terminal/control/format characters,
    # surrogate-escaped names and newlines. Backslashes are also escaped.
    return "".join(("\\\\" if ch == "\\" else json.dumps(ch, ensure_ascii=True)[1:-1] if unicodedata.category(ch).startswith("C") or ch in "\u2028\u2029" else ch) for ch in name)


@dataclass
class Scanner:
    depth: int
    limit: int
    hidden: bool
    patterns: list[str]
    count: int = 0
    scanned: int = 0
    entry_limited: bool = False
    depth_limited: bool = False

    def collect(self, path: Path, node: Node, depth: int, fd: int | None = None) -> None:
        if depth >= self.depth:
            node.limited = "depth"
            self.depth_limited = True
            return
        if self.count >= self.limit:
            node.limited = "entries"
            self.entry_limited = True
            return
        candidates: list[tuple[str, str]] = []
        try:
            # The fd-based implementation never traverses a symlink even if a
            # directory name is swapped between enumeration and opening.
            if fd is None and kind_of(path.lstat()) != "directory":
                raise TreeError("Directory changed during scan")
            with os.scandir(fd if fd is not None else path) as items:
                for item in items:
                    self.scanned += 1
                    if self.scanned > MAX_SCANNED:
                        raise TreeError("Scan budget exceeded (200000 directory entries)")
                    relative = item.name if node.path == "." else f"{node.path}/{item.name}"
                    if excluded(item.name, relative, self.hidden, self.patterns):
                        continue
                    info = item.stat(follow_symlinks=False)
                    is_hidden = bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_HIDDEN", 0x2))
                    if excluded(item.name, relative, self.hidden, self.patterns, is_hidden):
                        continue
                    candidates.append((item.name, kind_of(info)))
        except OSError:
            raise TreeError("Cannot enumerate a directory or entry changed during scan") from None
        candidates.sort(key=lambda entry: (entry[0].casefold(), entry[0]))
        for name, kind in candidates:
            if self.count >= self.limit:
                node.limited = "entries"
                self.entry_limited = True
                break
            relative = name if node.path == "." else f"{node.path}/{name}"
            child = Node(relative, kind, name)
            node.children.append(child)
            self.count += 1
            if kind == "directory":
                if fd is not None and depth + 1 < self.depth and self.count < self.limit:
                    try:
                        cfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    except OSError:
                        raise TreeError("Directory changed or access denied during scan") from None
                    try:
                        self.collect(path / name, child, depth + 1, cfd)
                    finally:
                        os.close(cfd)
                else:
                    self.collect(path / name, child, depth + 1)

    def run(self, root: Path) -> dict[str, Any]:
        try:
            if kind_of(root.lstat()) != "directory":
                raise TreeError("Root must be a regular directory, not a link")
        except OSError:
            raise TreeError("Root directory is unreadable or does not exist") from None
        node = Node(".", "directory", ".")
        if POSIX_SAFE:
            try:
                fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            except OSError:
                raise TreeError("Root directory changed or access denied") from None
            try:
                self.collect(root, node, 0, fd)
            finally:
                os.close(fd)
        else:
            self.collect(root, node, 0)
        return {"format": "repotree/v1", "entries": self.count, "truncated": self.entry_limited or self.depth_limited, "tree": node.as_dict()}


def text_tree(result: dict[str, Any]) -> str:
    lines = ["."]

    def visit(node: dict[str, Any], prefix: str) -> None:
        children = node.get("children", [])
        limited = node.get("limited")
        for index, child in enumerate(children):
            last = index == len(children) - 1 and not limited
            line = "`-- " if last else "|-- "
            name = escaped_name(child["name"])
            suffix = {"directory": "/", "symlink": " [link]", "other": " [special]", "file": ""}[child["type"]]
            lines.append(prefix + line + name + suffix)
            visit(child, prefix + ("    " if last else "|   "))
        if limited:
            lines.append(prefix + "`-- [" + limited + " limit]")

    visit(result["tree"], "")
    return "\n".join(lines) + "\n"


def render(result: dict[str, Any], format_name: str) -> str:
    if format_name == "json":
        return json.dumps(result, ensure_ascii=True, indent=2) + "\n"
    tree = text_tree(result)
    if format_name == "markdown":
        # Tilde fence longer than any run in a filename, so filenames do not
        # escape the fenced text block even when rendering untrusted repos.
        import re
        longest = max((len(m.group()) for m in re.finditer(r"~+", tree)), default=0)
        fence = "~" * max(3, longest + 1)
        return f"# Repository structure\n\n{fence}text\n{tree}{fence}\n"
    return tree


def bounded(low: int, high: int):
    def convert(raw: str) -> int:
        try:
            value = int(raw)
        except ValueError:
            raise argparse.ArgumentTypeError("expected an integer") from None
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"must be between {low} and {high}")
        return value
    return convert


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Render a name-only tree of a local repository.")
    p.add_argument("root", nargs="?", default=".", help="Repository directory (default current directory)")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--format", choices=("text", "markdown", "json"), default="text")
    p.add_argument("--hidden", action="store_true", help="Include hidden entries except protected exclusions")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="Exclude a name or root-relative POSIX glob; repeatable")
    p.add_argument("--depth", type=bounded(0, MAX_DEPTH), default=5, help="Maximum path depth (default 5, max 64)")
    p.add_argument("--max-entries", type=bounded(1, MAX_ENTRIES), default=2000, help="Maximum displayed entries without root (default 2000, max 50000)")
    p.add_argument("-o", "--output", metavar="FILE", default="-", help="Create output file exclusively (default stdout)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        result = Scanner(args.depth, args.max_entries, args.hidden, args.exclude).run(Path(args.root))
        content = render(result, args.format)
        if args.output == "-":
            sys.stdout.write(content)
        else:
            try:
                with open(args.output, "x", encoding="utf-8", newline="\n") as stream:
                    stream.write(content)
            except OSError:
                raise TreeError("Cannot create output (existing files are not overwritten)") from None
        return 0
    except TreeError as exc:
        print(f"repotree: {exc}", file=sys.stderr)
        return 2
    except (OSError, UnicodeError):
        print("repotree: filesystem or output error", file=sys.stderr)
        return 2
