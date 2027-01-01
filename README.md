# RepoTree

**Turn a repository into a clean, shareable structure diagram from your terminal.**

RepoTree is a local Python CLI that lists file and directory names, without reading file contents or following symbolic links. Generate deterministic text, Markdown, or JSON documentation without uploading anything.

## Install

Requires Python 3.10+ and Git for repository installation:

```sh
python -m pip install git+https://github.com/borayeim-blip/repotree.git
repotree --version
```

Alternatively, install from a local checkout with `python -m pip install .`. The runtime uses only Python's standard library.

## Usage

```sh
repotree .
repotree . --depth 3 --format markdown -o structure.md
repotree . --format json --max-entries 500
repotree . --hidden --exclude '*.log' --exclude 'docs/drafts'
```

Example:

```text
.
|-- README.md
|-- src/
|   `-- app.py
`-- tests/
    `-- test_app.py
```

`--format text` is the default. Markdown wraps the tree in a safe fenced text block. JSON provides a versioned `repotree/v1` object with root-relative paths, entry types, children, entry count and truncation state. A link (including Windows reparse points) is represented but never expanded; its target is not disclosed. Special filesystem entries are labeled rather than read. Entries are sorted by case-folded name, then original name.

Options:

* `--depth N`: root is depth 0; default 5, range 0–64. A directory at the depth limit is marked `[depth limit]`, even if empty, since its contents were not inspected.
* `--max-entries N`: total displayed entries excluding the root; default 2000, range 1–50000. Truncation is marked in text/JSON.
* `--hidden`: include dot-prefixed names and Windows hidden attributes except protected exclusions.
* `--exclude GLOB`: repeatable, case-sensitive shell-style glob matched against basename or root-relative `/`-separated path. Quote globs in the shell. Matching directories are pruned.
* `-o FILE`: create a new file; existing files are never overwritten. Default is stdout.

Exit codes: `0` for a generated tree (including explicitly marked truncation); `2` for invalid arguments, unreadable roots/entries, scan-budget exhaustion, or output errors.

## Privacy and safety

RepoTree enumerates directory metadata only. It does not read file contents, symlink targets, repository history, credentials or make network requests. It does not automatically interpret `.gitignore`. Default exclusions are always active, including when `--hidden` is set: common VCS, virtual environment, dependency, build and cache directory names; `.env*` names (including templates); `.envrc`, `env.local`, `credentials.json`, `secrets.json`, `id_rsa`, `id_ed25519`, `.netrc`, `.npmrc`, `.pypirc`, and common private key/container suffixes `.pem`, `.key`, `.p12`, `.pfx`, `.kdbx`. This is not a comprehensive secret scanner: file and directory **names themselves** can contain private data. Inspect output before sharing and use `--exclude` as needed.

The root is shown as `.` to avoid revealing absolute paths. A final root symlink is rejected. POSIX systems supporting fd-based enumeration and no-follow open use those protections against symlink substitutions. Other systems check metadata immediately before traversal, but cannot guarantee protection against concurrent hostile filesystem mutation. Scan only trusted local directories and avoid running during concurrent changes. Windows reparse points are never knowingly traversed. Scans stop with a clear error after 200,000 enumerated entries (including excluded names); scanning a huge external volume is not recommended. No file contents or targets are inspected, and the only write is an explicitly requested new output file.

## Development

```sh
python -m venv .venv
# Activate the environment for your OS, then:
python -m pip install .
python -m unittest discover -s tests -v
```

CI tests installed CLI on Linux, macOS, Windows and Python 3.10/3.12. MIT, YEIM BORA.
