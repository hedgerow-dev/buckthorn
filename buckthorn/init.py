"""buckthorn init: turn on the checks that already exist for a repo's lockfiles.

Writes a GitHub Actions workflow that runs the released Action once per
lockfile, and adds the pre-commit hook to a .pre-commit-config.yaml that is
already there. Nothing is fetched and nothing is scanned here.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import sys
from pathlib import Path

from buckthorn import lock

# The release the generated files pin. Every `uses:` is a full commit SHA: a tag
# can be moved, and this is a security check.
RELEASE = "v0.5.0"
RELEASE_SHA = "f9c9dd453abf8e782cb78c3a1366d2e53ce88900"
CHECKOUT = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0"
UPLOAD_SARIF = (
    "github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5"
)

REPO_URL = "https://github.com/hedgerow-dev/buckthorn"
WORKFLOW = Path(".github/workflows/buckthorn.yml")
# The first release whose Action takes min-age. Until RELEASE is one, the
# workflow leaves it out: an older Action would warn of an unknown input and
# hold nothing.
HOLD_SINCE = (0, 6, 0)
HOLD = """          # Hold back releases under 7 days old: most malware is reported by then.
          min-age: "7d"
"""
PRECOMMIT = Path(".pre-commit-config.yaml")

# What the released Action reads. NuGet lockfiles are checked on main but not
# by RELEASE, so they are reported as skipped, with the others it never reads.
_SUPPORTED = ("uv.lock", "poetry.lock", *lock.NPM_LOCKFILES)
_REQUIREMENTS = re.compile(r"requirements[^/]*\.txt")
_UNSUPPORTED = (
    *lock.NUGET_LOCKFILES,
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
    "Pipfile.lock",
)
# Installed or vendored code and test data, not the project's own lockfiles.
# Folders whose name starts with "." (.git, .venv, .tox) are skipped too.
_SKIP_DIRS = {
    *("node_modules", "venv", "site-packages", "__pycache__", "vendor", "dist", "build"),
    *("fixtures", "testdata"),
}
# A path goes into YAML and a glob paths filter: plain characters only, and no
# glob operator (+ is one there).
_PLAIN_PATH = re.compile(r"[A-Za-z0-9_./@ -]+")
# Branch names init accepts, from --branch or origin's HEAD.
_BRANCH = re.compile(r"[A-Za-z0-9._/-]+")


class InitError(Exception):
    """Bad input: reported on stderr, exit code 2."""


def find_lockfiles(root: Path) -> tuple[list[str], list[tuple[str, str]]]:
    """Repo-relative POSIX paths the released Action reads, sorted, and the
    lockfiles skipped, each with the reason."""
    found, skipped = [], []
    for folder, dirs, files in os.walk(root):  # symlinked folders are not followed
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in _SKIP_DIRS)
        for name in sorted(files):
            path = Path(folder, name)
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                continue
            if name in _SUPPORTED or _REQUIREMENTS.fullmatch(name):
                if not _PLAIN_PATH.fullmatch(rel):
                    skipped.append((rel, "unusual characters in the path; add it by hand"))
                elif rel.startswith("-") or any(p != p.strip() for p in rel.split("/")):
                    # A leading "-" reads as an option; a stray space is easy to miss.
                    skipped.append((rel, "starts with - or has a space at a name's edge"))
                else:
                    found.append(rel)
            elif name in _UNSUPPORTED:
                skipped.append((rel, f"not read by the released Action ({RELEASE})"))
    return found, skipped


def unchecked_lines(path: Path) -> int:
    """How many lines of a requirements file the check reports as not checked
    (BKT-LOCK-002): no --hash, not pinned with ==, -r or -e."""
    return sum(bool(pin.problem) for pin in lock.parse(path))


_SARIF_IF = (
    "${{ !cancelled() && (github.event_name != 'pull_request'"
    " || github.event.pull_request.head.repo.full_name == github.repository)"
    " && hashFiles('buckthorn.sarif') != '' }}"
)


def workflow(lockfiles: list[str], branch: str) -> str:
    def q(text: str) -> str:
        return json.dumps(text)  # a JSON string is a YAML double-quoted scalar

    paths = "".join(f"      - {q(p)}\n" for p in [*lockfiles, WORKFLOW.as_posix()])
    matrix = "".join(f"          - {q(p)}\n" for p in lockfiles)
    pinned = tuple(int(part) for part in RELEASE.removeprefix("v").split("."))
    hold = HOLD if pinned >= HOLD_SINCE else ""
    return f"""\
# Written by `buckthorn init`. Checks every file these lockfiles pin for code
# that runs at install, start-up or import, before anything is installed.
# A finding, or anything that could not be fully read, fails the build.
# After adding a lockfile, `buckthorn init --force` rewrites this file.
name: Buckthorn

on:
  pull_request:
    paths:
{paths}  push:
    branches: [{q(branch)}]
    paths:
{paths}  # Weekly, so pins that did not change are checked again, with the new rules
  # of each release the Action below is upgraded to.
  schedule:
    - cron: "23 5 * * 1"

permissions:
  contents: read

jobs:
  check:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    # Job-wide: GitHub has no per-step permissions. Only the SARIF upload needs
    # security-events.
    permissions:
      contents: read
      security-events: write
    strategy:
      fail-fast: false
      matrix:
        lockfile:
{matrix}    steps:
      - uses: {CHECKOUT}
        with:
          persist-credentials: false
      - uses: hedgerow-dev/buckthorn@{RELEASE_SHA} # {RELEASE}
        with:
          lockfile: ${{{{ matrix.lockfile }}}}
          cache: "true"
{hold}      - uses: {UPLOAD_SARIF}
        # Fork pull requests get no security-events token, and code scanning may
        # be off for a private repo: the upload never fails the build, the check
        # above does.
        if: {_SARIF_IF}
        continue-on-error: true
        with:
          sarif_file: buckthorn.sarif
          category: buckthorn-${{{{ matrix.lockfile }}}}
"""


def precommit_entry(indent: str, nl: str) -> str:
    return (
        f"{indent}- repo: {REPO_URL}{nl}"
        f"{indent}  rev: {RELEASE_SHA}  # frozen: {RELEASE}{nl}"
        f"{indent}  hooks:{nl}"
        f"{indent}    - id: buckthorn-check{nl}"
    )


def update_precommit(text: str) -> tuple[str | None, str]:
    """The config with the hook added or its rev updated, and a note. None when the
    file is not in a shape this can edit safely; then the note says what to add."""
    nl = "\r\n" if "\r\n" in text else "\n"
    lines = text.splitlines(keepends=True)
    bare = [line.rstrip("\r\n") for line in lines]
    repo_line = re.compile(
        r"(\s*)-\s+repo:\s*['\"]?" + re.escape(REPO_URL) + r"(\.git)?['\"]?\s*(#.*)?"
    )
    entries = [i for i, line in enumerate(bare) if repo_line.fullmatch(line)]
    if len(entries) > 1:
        return None, "it lists hedgerow-dev/buckthorn more than once"
    if entries:
        i = entries[0]
        dash = len(bare[i]) - len(bare[i].lstrip())
        end = i + 1
        while end < len(lines) and (
            not bare[end].strip() or len(bare[end]) - len(bare[end].lstrip()) > dash
        ):
            end += 1
        block = bare[i + 1 : end]
        revs = [n for n, b in enumerate(block) if re.fullmatch(r"\s*rev:.*", b)]
        if len(revs) != 1:
            return None, "the buckthorn entry has no single rev: line"
        rev = block[revs[0]]
        indent = rev[: len(rev) - len(rev.lstrip())]
        lines[i + 1 + revs[0]] = f"{indent}rev: {RELEASE_SHA}  # frozen: {RELEASE}{nl}"
        # Comments are dropped first, and the id must end there: not buckthorn-check-old.
        hook = re.compile(r"(?<![\w-])id:\s*['\"]?buckthorn-check['\"]?\s*([,}\]].*)?$")
        note = ""
        if not any(hook.search(b.split("#")[0].rstrip()) for b in block):
            note = "the buckthorn entry does not list the buckthorn-check hook; add it"
        return "".join(lines), note
    if "hedgerow-dev/buckthorn" in text:
        return None, "it names hedgerow-dev/buckthorn in a form this cannot edit"
    starts = [i for i, line in enumerate(bare) if re.fullmatch(r"repos:\s*(#.*)?", line)]
    if len(starts) != 1:
        return None, "it has no top-level `repos:` block list"
    # Only a plain block list is edited: the first line under repos: is a `- key`
    # item, and the list ends at a line indented less than the items, a top-level
    # key, or a document marker. Any other shape is left for a person to edit.
    shape = "the list under repos: is not in a shape this can edit"
    body = [n for n in range(starts[0] + 1, len(bare)) if bare[n].strip()[:1] not in ("", "#")]
    item = re.match(r"(\s*)-\s+\S", bare[body[0]]) if body else None
    if item is None:
        return None, shape
    first = body[0]
    indent = item[1]
    last = first
    for n in range(first + 1, len(bare)):
        line = bare[n]
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if re.match(r"(---|\.\.\.)(\s|$)", line):
            break
        depth = len(line) - len(line.lstrip())
        if depth < len(indent):
            break
        if depth == len(indent) and not re.match(r"\s*-\s+\S", line):
            if indent or line.startswith("-"):
                return None, shape  # a lone "-", or a key level with the items
            break  # the next top-level key
        last = n
    if not lines[last].endswith(("\n", "\r")):
        lines[last] += nl
    lines.insert(last + 1, precommit_entry(indent, nl))
    return "".join(lines), ""


def _diff(path: Path, old: str, new: str) -> str:
    return "".join(
        difflib.unified_diff(
            old.splitlines(keepends=True),
            new.splitlines(keepends=True),
            f"a/{path.as_posix()}",
            f"b/{path.as_posix()}",
        )
    )


def _refuse_links(root: Path, rel: Path) -> None:
    """Never write through a symlink: not the file, nor a folder on the way to it."""
    for n in range(1, len(rel.parts) + 1):
        if (root / Path(*rel.parts[:n])).is_symlink():
            raise InitError(f"{Path(*rel.parts[:n])} is a symlink; not writing through it")


def _valid_branch(name: str) -> bool:
    return bool(_BRANCH.fullmatch(name)) and not name.startswith("-") and ".." not in name


def _branch(root: Path) -> str:
    """The default branch from origin's HEAD, as `git clone` records it, else main."""
    head = root / ".git/refs/remotes/origin/HEAD"
    try:
        if head.is_symlink():
            return "main"
        text = head.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return "main"
    match = re.fullmatch(r"ref: refs/remotes/origin/(.+)", text)
    return match[1] if match and _valid_branch(match[1]) else "main"


def run(
    root: Path,
    force: bool = False,
    dry_run: bool = False,
    branch: str | None = None,
    claude_hook: bool = False,
) -> int:
    """0 set up (or already set up), 1 the workflow file differs and --force was
    not given (nothing written), 2 bad input or no supported lockfile.

    claude_hook also adds the Claude Code hook to the repo's .claude/settings.json,
    as `buckthorn hook install` does (same codes, same --force and --dry-run). Then
    no lockfile is a note, not an error, and the exit code is the worse of the two.
    """
    if branch is not None and not _valid_branch(branch):
        print(f"buckthorn: --branch {branch!r}: not a branch name init accepts", file=sys.stderr)
        return 2  # bad input: nothing is written, the hook neither
    try:
        code = _run(root, force, dry_run, branch, claude_hook)
    except (OSError, UnicodeDecodeError, InitError) as exc:
        # A folder in the way, a file not UTF-8, a symlink: bad input, as --branch is,
        # so the hook is not written either.
        print(f"buckthorn: {exc}", file=sys.stderr)
        return 2
    if claude_hook and root.is_dir():
        code = max(code, _claude_hook(root, force, dry_run))
    return code


def _claude_hook(root: Path, force: bool, dry_run: bool) -> int:
    from buckthorn import hook  # hook builds on cli, which imports this module
    from buckthorn.cli import InputError

    try:
        return hook.install(root / ".claude" / "settings.json", None, force, dry_run)
    except InputError as exc:
        print(f"buckthorn: {exc}", file=sys.stderr)
        return 2


def _run(root: Path, force: bool, dry_run: bool, branch: str | None, claude_hook: bool) -> int:
    if not root.is_dir():
        raise InitError(f"{root}: not a folder")
    lockfiles, skipped = find_lockfiles(root)
    for rel, why in skipped:
        print(f"skipped {rel}: {why}")
    if not lockfiles and claude_hook:
        print(f"{root}: no lockfile the Action reads, so no workflow was written")
        return 0
    if not lockfiles:
        raise InitError(
            f"{root}: no lockfile the Action reads (hash-pinned requirements*.txt, uv.lock, "
            "poetry.lock, package-lock.json, npm-shrinkwrap.json); nothing written"
        )
    for rel in lockfiles:
        print(f"found {rel}")
        if _REQUIREMENTS.fullmatch(Path(rel).name):
            try:
                count = unchecked_lines(root / rel)
            except (OSError, ValueError) as exc:
                print(f"  could not read it: {exc}")
                continue
            if count:
                print(
                    f"  {count} line{'s' if count > 1 else ''} will be reported as not checked "
                    "(no --hash, no == pin, or -r/-e), and that fails the build. "
                    "pip-compile --generate-hashes writes a file the check can read."
                )

    changes: list[tuple[Path, str]] = []  # (repo-relative path, new text)
    conflict = False
    branch = _branch(root) if branch is None else branch
    print(f"push trigger: branch {branch} (--branch changes it)")
    _refuse_links(root, WORKFLOW)
    current = (root / WORKFLOW).read_bytes().decode("utf-8") if (root / WORKFLOW).exists() else None
    wanted = workflow(lockfiles, branch)
    if current is not None and "\r\n" in current:
        wanted = wanted.replace("\n", "\r\n")  # a CRLF checkout keeps its line ends
    if current is None:
        changes.append((WORKFLOW, wanted))
    elif current != wanted:
        if force:
            changes.append((WORKFLOW, wanted))
        else:
            print(_diff(WORKFLOW, current, wanted), end="")
            print(f"{WORKFLOW.as_posix()} differs from what init writes; --force replaces it")
            conflict = True

    _refuse_links(root, PRECOMMIT)
    if (root / PRECOMMIT).exists():
        text = (root / PRECOMMIT).read_bytes().decode("utf-8")  # keeps CRLF line ends
        updated, note = update_precommit(text)
        if updated is None:
            print(f"{PRECOMMIT} not changed: {note}. Add this under repos:")
            print(precommit_entry("  ", "\n"), end="")
        elif updated != text:
            changes.append((PRECOMMIT, updated))
        if updated is not None and note:
            print(f"{PRECOMMIT}: {note}")
    else:
        print(f"no {PRECOMMIT}, so none was made. To check lockfiles before each commit, add:")
        print("repos:\n" + precommit_entry("  ", "\n"), end="")

    if conflict:
        return 1
    if not changes:
        print("already set up")
        return 0
    for rel, text in changes:
        old = (root / rel).read_bytes().decode("utf-8") if (root / rel).exists() else ""
        if dry_run or old:
            print(_diff(rel, old, text), end="")
        if dry_run:
            print(f"would write {rel.as_posix()}")
            continue
        _refuse_links(root, rel)  # again, just before writing
        lock._store(root / rel, text.encode("utf-8"))  # beside it, then renamed over it
        print(f"wrote {rel.as_posix()}")
    return 0
