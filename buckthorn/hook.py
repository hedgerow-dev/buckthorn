"""buckthorn hook: a Claude Code PreToolUse hook on Bash that runs guard on plain
pip and uv installs before they run.

A best-effort speed bump for one coding agent, not a sandbox and not
install-time enforcement. It reads one narrow grammar (see parse). Anything
else that looks like an install is "not checked" and goes to the user, never
passes as clean. It never answers "allow", so the user's own permission rules
still apply to everything it lets through. It fails closed: a crash, a timeout,
bad input or an answer from guard it cannot read denies the call.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from buckthorn import guard
from buckthorn.cli import InputError, _printable
from buckthorn.findings import COVERAGE_RULE_IDS

HOOK_COMMAND = "buckthorn hook claude"
HOOK_TIMEOUT = 120  # seconds, in the settings entry: Claude Code blocks when it is reached
GUARD_TIMEOUT = 100.0  # seconds the hook waits for guard, under HOOK_TIMEOUT
MAX_GUARD_TIMEOUT = 110.0  # the most BUCKTHORN_HOOK_TIMEOUT can set, still under HOOK_TIMEOUT
TIMEOUT_ENV = "BUCKTHORN_HOOK_TIMEOUT"
UNCHECKED_ENV = "BUCKTHORN_HOOK_UNCHECKED"
ALLOWLIST_NAME = "buckthorn-allow.json"
MAX_FINDINGS = 5
MAX_FIELD = 200  # characters of any one path, message or reason from guard's report
MAX_REASON = 2000  # characters of the whole permissionDecisionReason

# A word whose name (see _name) is one of these makes a command install-looking.
# Matched case-insensitively: macOS runs PIP as pip.
_INSTALLER = re.compile(
    r"pip(-\w+)?|uvx?|pipx|npm|npx|pnpx|yarn|pnpm|bunx?|easy_install|conda|mamba|micromamba"
    r"|poetry|pdm|pipenv|rye|pixi|hatch"
)
# Programs that run another command. With one in a command, or shell syntax, or
# -c or -e (code given inline), every word is looked at; otherwise only the first,
# so `git commit -m 'bump uv'` and `cat uv.lock` pass with no output.
_WRAPPERS = frozenset(
    {
        "env", "sudo", "doas", "su", "runuser", "exec", "execdir", "command", "builtin",
        "xargs", "nohup", "time", "nice", "timeout", "stdbuf", "eval", "setsid",
        "caffeinate", "ionice", "chrt", "taskset", "unbuffer", "watch", "flock",
        "parallel", "script", "busybox", "arch", "ssh", "strace", "systemd-run", "direnv",
        "bash", "sh", "zsh", "dash", "ksh", "fish",
    }
)  # fmt: skip
_INLINE_CODE = frozenset({"-c", "-e", "--eval"})
# Shell expansion that can spell an installer's name without writing it: globs,
# braces, $'...', variables and backticks. Before install or add in the same
# simple command: not checked.
_EXPANSION = re.compile(r"[*?\[`]|\$|\{[^}]*(,|\.\.)")
# uv sync and uv run options that resolve again or read another source, instead
# of installing what uv.lock pins (prefixes: -Pdemo and --index-url=... too).
_UV_RESOLVES = (
    "-U", "--upgrade", "-P", "-i", "--index", "--default-index", "--extra-index-url",
    "-f", "--find-links", "--prerelease", "--resolution", "--exclude-newer",
    "--no-binary", "--no-build-isolation-package", "--constraint", "--override",
)  # fmt: skip
# pip and uv settings that can be left in the environment with no effect on what
# is installed. Any other PIP_* or UV_* variable makes an install not checked.
_SAFE_ENV = frozenset(
    {
        "PIP_DISABLE_PIP_VERSION_CHECK", "PIP_NO_COLOR", "PIP_PROGRESS_BAR", "PIP_QUIET",
        "PIP_NO_INPUT", "PIP_CACHE_DIR", "PIP_NO_CACHE_DIR", "PIP_REQUIRE_VIRTUALENV",
        "PIP_ROOT_USER_ACTION", "UV_CACHE_DIR", "UV_NO_CACHE", "UV_COLOR", "UV_NO_PROGRESS",
        "UV_PYTHON_INSTALL_DIR", "UV_TOOL_DIR", "UV_TOOL_BIN_DIR", "UV_LINK_MODE",
    }
)  # fmt: skip
# Project files that can send pip or uv to another index or source.
_CONFIG_FILES = ("pip.conf", "uv.toml", ".uv.toml")
_UV_KEYS = frozenset(
    {
        "index", "index-url", "extra-index-url", "find-links", "sources", "prerelease",
        "resolution", "exclude-newer", "constraint-dependencies", "override-dependencies",
        "no-binary", "no-build-isolation-package", "pip",
    }
)  # fmt: skip
# A Bash command that mentions one of these is asked about, whatever
# BUCKTHORN_HOOK_UNCHECKED says: the agent must not accept its own findings or
# remove the hook unseen.
_SELF_APPROVAL = (
    ALLOWLIST_NAME.split(".")[0],
    "--write-allowlist",
    "buckthorn hook uninstall",
    ".claude/settings",
)
# Archive names pip installs from a local file when one is there (guard.is_local
# knows the others).
_ARCHIVES = (".tbz", ".txz", ".tlz", ".tar.lz", ".tar.lzma")
_PIP = re.compile(r"pip(\d+(\.\d+)?)?")
_PYTHON = re.compile(r"python(\d+(\.\d+)?)?")
_OWN_PYTHON = f"{sys.version_info.major}.{sys.version_info.minor}"
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
# Options that change nothing about which package is fetched.
FLAGS = frozenset(
    {
        "-U",
        "--upgrade",
        "-q",
        "--quiet",
        "-v",
        "--verbose",
        "--user",
        "--no-cache-dir",
        "--no-cache",
        "--no-deps",
        "--force-reinstall",
        "--reinstall",
        "--break-system-packages",
        "--system",
        "--dev",
    }
)
_REFUSED = {
    "-r": "a requirements file",
    "--requirement": "a requirements file",
    "-c": "a constraints file",
    "--constraint": "a constraints file",
    "-e": "an editable install",
    "--editable": "an editable install",
    "-i": "another package index",
    "--index-url": "another package index",
    "--extra-index-url": "another package index",
    "--index": "another package index",
    "--default-index": "another package index",
    "-f": "another package index",
    "--find-links": "another package index",
    "--pre": "--pre (pre-releases are not resolved)",
}
# Subcommands that install nothing: no output, the normal permission flow.
_READ_ONLY = frozenset({"list", "show", "freeze", "check", "help", "--version", "-V", "tree"})
_READ_ONLY_PAIRS = (["config", "list"], ["cache", "dir"])
_UV_READ_ONLY = (["--version"], ["-V"], ["lock", "--check"])
_UV_READ_ONLY_START = (["tree"], ["export"], ["python", "list"], ["cache", "dir"])
_NPM_READ_ONLY = frozenset({"test", "run", "ls", "--version"})
# uv run options that add packages the lockfile does not pin.
_UV_RUN_ADDS = ("--with", "-w", "--from", "--script")
_UNCHECKED_TAIL = (
    "This hook only checks plain pip/uv installs of registry packages (requirements "
    "files, URLs, local paths, npm and chained commands come in a later version). "
    "Run it yourself or check with buckthorn first."
)
_BYPASS = (
    "To go ahead anyway, run the command yourself outside the agent, or remove the "
    "hook with: buckthorn hook uninstall (or delete its entry from .claude/settings.json)."
)


@dataclass(frozen=True)
class Parsed:
    """kind is "install" (specs to check), "not_checked" (why), "ask" (why: asked
    about whatever BUCKTHORN_HOOK_UNCHECKED says) or "none". tool is pip or uv."""

    kind: str
    specs: tuple[str, ...] = ()
    why: str = ""
    tool: str = ""


def parse(command: str) -> Parsed:
    """What a Bash command installs, from a narrow grammar. Best effort: the shell
    has more ways to run a program than this reads.

    install: one simple command, `pip install`, `pip3[.X] install`,
    `python[3[.X]] -m pip install` (with or without a path), `uv pip install`,
    `uv add` or `uv tool install`, followed only by FLAGS and PyPI requirement specs.
    none: no installer as the command (or anywhere, when shell syntax, a wrapper
    such as sudo or xargs, or -c could run one), or a read-only subcommand.
    not_checked: everything else with an installer in it.
    ask: anything that mentions the allowlist, --write-allowlist, removing the hook
    or Claude Code's settings, so the agent cannot approve its own install unseen.
    Quote ranges: an unquoted > is shell syntax.
    """
    # Quotes and backslashes join words in the shell (p""ip is pip), so drop them first.
    dequoted = re.sub(r"['\"\\]", "", command)
    # Case-folded, single spaces, and // or /./ in paths as one /.
    folded = re.sub(r"/(\.?/)+", "/", " ".join(dequoted.lower().split()))
    if mention := next((m for m in _SELF_APPROVAL if m in folded), None):
        return Parsed("ask", why=f"it mentions {mention}, which a person should do")
    if (".claude" in folded and "settings" in folded) or (
        ("buckthorn-" in folded or ".claude" in folded) and _EXPANSION.search(command)
    ):
        return Parsed("ask", why="it may write the allowlist or Claude Code's settings")
    words = [w for w in re.split(r"[\s;&|<>$`(){}=,:]+", dequoted) if w]
    names = [_name(w) for w in words]
    syntax = _shell_syntax(command)
    wide = bool(
        syntax
        or _INLINE_CODE & set(words)
        or _ASSIGNMENT.match(dequoted.lstrip())
        or any(n.lstrip("-") in _WRAPPERS for n in names)
        or (names and _PYTHON.fullmatch(names[0]))
    )
    looked = names if wide else names[:1]
    mcp_add = (wide or names[:1] == ["claude"]) and any(
        a == "mcp" and b in ("add", "add-json", "add-from-claude-desktop")
        for a, b in zip(names, names[1:], strict=False)
    )
    if not mcp_add and not any(_INSTALLER.fullmatch(n) for n in looked):
        # In each simple command, expansion anywhere before an install word.
        for part in re.split(r"[;&|\n()]+", command):
            raw = part.split()
            for n, word in enumerate(raw):
                if word.lower() in ("install", "add") and _EXPANSION.search(" ".join(raw[:n])):
                    return _not_checked("it uses shell expansion before an install word")
        return Parsed("none")
    if syntax:
        return _not_checked(f"it uses shell syntax ({syntax!r})")
    try:
        tokens = shlex.split(command)
    except ValueError:
        return _not_checked("its quoting could not be read")
    if not tokens:
        return _not_checked("it could not be split into words")
    if _ASSIGNMENT.match(tokens[0]):
        return _not_checked("it sets an environment variable first")
    program, rest = tokens[0].rsplit("/", 1)[-1], tokens[1:]
    if pip := _PIP.fullmatch(program):
        version, tool, sub, args = pip.group(1), "pip", rest[:1], rest[1:]
    elif (python := _PYTHON.fullmatch(program)) and rest[:2] == ["-m", "pip"]:
        version, tool, sub, args = python.group(1), "pip", rest[2:3], rest[3:]
    elif program == "uv" and rest[:1] == ["pip"]:
        version, tool, sub, args = None, "uv", rest[1:2], rest[2:]
    elif program == "uv":
        return _uv(rest)
    elif program == "npm" and rest[:1] and rest[0] in _NPM_READ_ONLY:
        return Parsed("none")
    else:
        return _not_checked(f"it runs {_short(' '.join(tokens[:2]))}")
    if sub == ["install"]:
        if version and "." in version and version != _OWN_PYTHON:
            return _not_checked(
                f"it names Python {version} and Buckthorn runs on {_OWN_PYTHON}, so pip "
                "may pick another file than the one checked"
            )
        return _specs(args, tool)
    if (sub and sub[0] in _READ_ONLY) or (sub + args[:1]) in _READ_ONLY_PAIRS:
        return Parsed("none")
    return _not_checked(f"it runs {_short(' '.join(tokens[: len(tokens) - len(args)]))}")


def _name(word: str) -> str:
    """A word as a program name: no path, lower case, no leading python flags ending
    in m (-m, -Im), no .exe/.cmd/.bat/.__main__ and no version (pip3.12 is pip)."""
    name = re.sub(r"^-[a-z]*m", "", word.rsplit("/", 1)[-1].lower())
    name = re.sub(r"\.(exe|cmd|bat|__main__)$", "", name)
    return re.sub(r"\d+(\.\d+)*$", "", name)


def _uv(args: list[str]) -> Parsed:
    """uv add, uv tool install, the read-only subcommands, a plain uv run, uv sync."""
    if args[:1] == ["add"]:
        return _specs(args[1:], "uv")
    if args[:2] == ["tool", "install"]:
        return _specs(args[2:], "uv")
    if args in _UV_READ_ONLY or any(args[: len(s)] == s for s in _UV_READ_ONLY_START):
        return Parsed("none")
    # uv sync installs what uv.lock pins, which the CI lockfile check covers.
    if args[:1] == ["sync"] and not any(a.startswith(_UV_RESOLVES) for a in args):
        return Parsed("none")
    # uv run with no extra packages runs the project as uv.lock pins it.
    if args[:1] == ["run"] and not any(
        a.startswith(_UV_RUN_ADDS + _UV_RESOLVES)
        or a.lower().endswith(".py")
        or "://" in a
        or _INSTALLER.fullmatch(_name(a))
        for a in args[1:]
    ):
        return Parsed("none")
    return _not_checked(f"it runs {_short(' '.join(['uv', *args[:1]]))}")


def _shell_syntax(command: str) -> str | None:
    """The first character that makes this more than one plain command, or lets the
    shell expand it: operators, redirections, subshells, globs and escapes outside
    quotes; $, backticks and escapes inside double quotes; a newline anywhere."""
    quote = ""
    for char in command:
        if char in "\n\r":
            return char
        if quote == "'":
            quote = "" if char == "'" else quote
        elif quote == '"':
            if char in "$`\\":
                return char
            quote = "" if char == '"' else quote
        elif char in "'\"":
            quote = char
        elif char in ";&|<>(){}$`\\*?[]":
            return char
    return None


def _specs(args: list[str], tool: str) -> Parsed:
    specs = []
    names = set()
    for arg in args:
        if arg.startswith("-"):
            if arg in FLAGS:
                continue
            option = arg.split("=", 1)[0]
            return _not_checked(_REFUSED.get(option, f"the option {_short(option)}"))
        if "://" in arg or re.match(r"(git|hg|svn|bzr)\+", arg):
            return _not_checked("a URL or VCS source")
        if guard.is_local(arg) or arg.lower().endswith(_ARCHIVES):
            return _not_checked(f"a local file or path ({_short(arg)})")
        try:
            requirement = Requirement(arg)
        except InvalidRequirement:
            return _not_checked(f"{_short(arg)} is not a package name")
        if requirement.url:
            return _not_checked("a URL or VCS source")
        if requirement.extras:
            return _not_checked(
                f"{_short(arg)} asks for extras, which pull in other packages that are not read"
            )
        name = canonicalize_name(requirement.name)
        if name in names:
            # pip joins the ranges, and may install a version neither spec alone picks.
            return _not_checked(f"{_short(requirement.name)} is named more than once")
        names.add(name)
        specs.append(arg)
    if not specs:
        return _not_checked("no package is named")
    return Parsed("install", tuple(specs), tool=tool)


def _not_checked(why: str) -> Parsed:
    return Parsed("not_checked", why=why)


def _short(text: str) -> str:
    return text if len(text) <= 60 else text[:57] + "..."


class _CouldNot(Exception):
    """The install could not be checked: the hook denies it."""


def answer(text: str, guard_args: list[str], environ: dict[str, str]) -> dict | None:
    """The hook's answer to one PreToolUse event, or None to leave the call to the
    normal permission flow. Never permissionDecision "allow"."""
    try:
        return _answer(text, guard_args, environ)
    except _CouldNot as exc:
        return could_not(str(exc))


def _answer(text: str, guard_args: list[str], environ: dict[str, str]) -> dict | None:
    try:
        event = json.loads(text)
    except ValueError:
        raise _CouldNot("the hook input is not JSON") from None
    if not isinstance(event, dict):
        raise _CouldNot("the hook input is not a JSON object")
    tool = event.get("tool_name")
    if not isinstance(tool, str):
        raise _CouldNot("the hook input has no tool_name")
    # The Bash matcher also fires for Monitor commands; any other tool is not ours.
    if tool not in ("Bash", "Monitor"):
        return None
    tool_input = event.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str):
        raise _CouldNot(f"the {tool} call has no command")
    parsed = parse(command)
    cwd = event.get("cwd")
    if parsed.kind == "install":
        if not isinstance(cwd, str) or not cwd:
            raise _CouldNot("the hook input has no cwd")
        if why := _unchecked_here(parsed, Path(cwd), environ):
            parsed = _not_checked(why)
    if parsed.kind == "none":
        return None
    if parsed.kind in ("not_checked", "ask"):
        policy = environ.get(UNCHECKED_ENV) or "ask"
        if policy not in ("ask", "allow", "deny"):
            raise _CouldNot(f"{UNCHECKED_ENV} must be ask, allow or deny")
        if policy == "allow" and parsed.kind == "not_checked":
            return None
        reason = _printable(f"buckthorn: not checked: {parsed.why}. {_UNCHECKED_TAIL}")
        return _decision("ask" if policy == "allow" else policy, reason)
    project = environ.get("CLAUDE_PROJECT_DIR") or str(cwd)  # an install has a cwd
    allowlist: Path | None = Path(project) / ALLOWLIST_NAME
    if allowlist.is_symlink():
        raise _CouldNot(f"{ALLOWLIST_NAME} is a symlink")
    if not allowlist.is_file():
        allowlist = None
    report = _run_guard(parsed.specs, guard_args, allowlist, _timeout(environ))
    if report["decision"] == "allow":
        return None
    return _decision(
        "deny" if report["decision"] == "block" else "ask", _explain(report, allowlist)
    )


def _unchecked_here(parsed: Parsed, cwd: Path, environ: dict[str, str]) -> str | None:
    """Why what pip or uv installs here may not be the PyPI release guard checks:
    a PIP_* or UV_* setting, a project config file, or a local path of that name."""
    for name in sorted(environ):
        if name.startswith(("PIP_", "UV_")) and not (
            name in _SAFE_ENV or name.startswith("UV_CONCURRENT_")
        ):
            return f"{name} is set, so the install may not be what was checked"
    folders = [cwd]
    if environ.get("CLAUDE_PROJECT_DIR"):
        folders.append(Path(environ["CLAUDE_PROJECT_DIR"]))
    for folder in folders:
        for config in _CONFIG_FILES:
            if os.path.lexists(folder / config):
                where = _short(str(folder))
                return f"{config} is in {where} and can change where packages come from"
        if parsed.tool == "uv" and (why := _uv_settings(folder / "pyproject.toml")):
            return why
    for spec in parsed.specs:
        if os.path.lexists(cwd / spec):
            return f"{_short(spec)} is also a file or folder here, which pip would install instead"
    return None


def _uv_settings(path: Path) -> str | None:
    """Why a pyproject.toml's [tool.uv] can change what uv installs, else None."""
    if not os.path.lexists(path):
        return None
    try:
        with path.open("rb") as fh:
            document = tomllib.load(fh)
    except (OSError, ValueError):  # TOMLDecodeError and UnicodeDecodeError are ValueErrors
        return "pyproject.toml could not be read"
    tool = document.get("tool")
    uv = tool.get("uv") if isinstance(tool, dict) else None
    if uv is None:
        return None
    if not isinstance(uv, dict):
        return "pyproject.toml has a [tool.uv] that could not be read"
    if found := sorted(_UV_KEYS & set(uv)):
        return f"pyproject.toml sets [tool.uv] {found[0]}, which can change what uv installs"
    return None


def _timeout(environ: dict[str, str]) -> float:
    """BUCKTHORN_HOOK_TIMEOUT, at most MAX_GUARD_TIMEOUT so the hook always answers
    before Claude Code's own timeout. Anything but a positive number: the default."""
    try:
        seconds = float(environ.get(TIMEOUT_ENV) or GUARD_TIMEOUT)
    except ValueError:
        return GUARD_TIMEOUT
    if not 0 < seconds < float("inf"):  # also false for nan
        return GUARD_TIMEOUT
    return min(seconds, MAX_GUARD_TIMEOUT)


def _run_guard(
    specs: tuple[str, ...], guard_args: list[str], allowlist: Path | None, timeout: float
) -> dict:
    """guard in its own process, so a hang or a crash is contained. -I (isolated)
    ignores PYTHONPATH and the other PYTHON* variables, user site-packages and the
    cwd, so a buckthorn/ folder in the project is never imported in its place."""
    command = [sys.executable, "-I", "-m", "buckthorn", "guard", "--json", "--resolve-unpinned"]
    command += guard_args
    if allowlist:
        command += ["--allowlist", str(allowlist)]
    command += ["--", *specs]
    try:
        done = subprocess.run(  # noqa: S603 - our own interpreter and module, no shell
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise _CouldNot(f"the check took longer than {timeout:g} s") from None
    except OSError as exc:
        raise _CouldNot(f"guard did not start: {exc.strerror or type(exc).__name__}") from None
    try:
        report = json.loads(done.stdout)
    except ValueError:
        raise _CouldNot(f"guard exited {done.returncode} with no answer") from None
    if isinstance(report, dict) and isinstance(report.get("error"), str):
        raise _CouldNot(report["error"])
    decision = report.get("decision") if isinstance(report, dict) else None
    if decision not in guard.EXIT_CODES or done.returncode != guard.EXIT_CODES[decision]:
        raise _CouldNot(f"guard's answer could not be read (exit {done.returncode})")
    packages = report.get("packages")
    if (
        not isinstance(packages, list)
        or len(packages) < len(specs)
        or not all(isinstance(p, dict) for p in packages)
    ):
        raise _CouldNot("guard's answer could not be read")
    return report


def _explain(report: dict, allowlist: Path | None) -> str:
    """Plain text: each package not allowed, its findings, and how to accept them."""
    block = report["decision"] == "block"
    lines = [
        "buckthorn blocked this install. Nothing was installed."
        if block
        else "buckthorn warns about this install. It has not run yet: say yes only if "
        "you accept the findings."
    ]
    accept = []
    for p in report["packages"]:
        if p.get("decision") == "allow":
            continue
        label = f"{p['name']} {p['version']}" if p.get("name") and p.get("version") else p["input"]
        shown = [f for f in p.get("findings", []) if f.get("severity") != "info"]
        # The reason is the first finding when there are findings: list them, once.
        lines.append(f"{_clip(label)}:" if shown else f"{_clip(label)}: {_clip(p.get('reason'))}")
        for f in shown[:MAX_FINDINGS]:
            where = f"{f['path']}:{f['line']}" if f.get("line") else f["path"]
            lines.append(f"- {_clip(f['rule'])} at {_clip(where)}: {_clip(f['message'])}")
        if len(shown) > MAX_FINDINGS:
            lines.append(f"- and {len(shown) - MAX_FINDINGS} more")
        if p.get("resolved_from"):
            lines.append(
                f"{_clip(p['version'])} was checked: the newest release "
                f"{_clip(p['resolved_from'])} allows on PyPI now. A later release could differ."
            )
        if p.get("version") and any(f["rule"] not in COVERAGE_RULE_IDS for f in shown):
            accept.append(shlex.quote(_clip(f"{p['name']}=={p['version']}")))
    if accept:
        keep = f" --allowlist {ALLOWLIST_NAME}" if allowlist else ""
        lines.append(
            "A person who has reviewed the findings and accepts them can run, outside the "
            f"agent: buckthorn guard {' '.join(accept)}{keep} --write-allowlist "
            f"{ALLOWLIST_NAME}. Read that file and keep it in the project root: this hook "
            "passes it to guard when it is there."
        )
    return "\n".join(_printable(line) for line in lines)


def _clip(text: object, limit: int = MAX_FIELD) -> str:
    """A string from guard's report (it can come from the package) cut to limit."""
    text = str(text)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def could_not(reason: str) -> dict:
    return _decision(
        "deny",
        _printable(f"buckthorn: could not check this install ({reason}). Nothing was installed. ")
        + _BYPASS,
    )


def _decision(decision: str, reason: str) -> dict:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": _clip(reason, MAX_REASON),
        }
    }


def command(args: argparse.Namespace) -> int:
    if args.hook_command == "claude":
        guard_args = ["--mode", args.mode] if args.mode else []
        guard_args += ["--allow-not-verified"] if args.allow_not_verified else []
        try:
            out = answer(sys.stdin.read(), guard_args, dict(os.environ))
        except Exception as exc:  # fail closed: any failure denies the call
            out = could_not(f"the hook failed: {type(exc).__name__}")
        if out is not None:
            print(json.dumps(out))
        return 0
    settings = args.settings
    if settings is None:
        settings = project_root(dict(os.environ), Path.cwd()) / ".claude" / "settings.json"
        print(f"buckthorn: settings file: {settings}")
    try:
        if args.hook_command == "install":
            return install(settings, args.mode, args.force, args.dry_run)
        return uninstall(settings, args.dry_run)
    except InputError as exc:
        print(f"buckthorn: {exc}", file=sys.stderr)
        return 2


def project_root(environ: dict[str, str], cwd: Path) -> Path:
    """$CLAUDE_PROJECT_DIR, else the nearest folder from cwd up holding a .git, else cwd."""
    if environ.get("CLAUDE_PROJECT_DIR"):
        return Path(environ["CLAUDE_PROJECT_DIR"])
    for folder in (cwd, *cwd.parents):
        if (folder / ".git").exists():
            return folder
    return cwd


def entry(mode: str | None = None) -> dict:
    """The handler written into settings.json."""
    return {
        "type": "command",
        "command": HOOK_COMMAND + (f" --mode {mode}" if mode else ""),
        "timeout": HOOK_TIMEOUT,
        "onFailure": "block",
    }


def install(path: Path, mode: str | None, force: bool, dry_run: bool) -> int:
    """0 written or already set up, 1 a different buckthorn entry is there (no --force),
    2 (InputError) a settings file that is not JSON, or a symlink."""
    old_text, settings = _load(path)
    wanted = entry(mode)
    found = _ours(settings)
    if found == [("Bash", wanted)]:
        print(f"buckthorn: the hook is already set up in {path}")
        return 0
    if found and not force:
        print(
            f"buckthorn: {path} has a different buckthorn hook entry; --force replaces it",
            file=sys.stderr,
        )
        return 1
    _remove_ours(settings)
    hooks = settings.setdefault("hooks", {})
    hooks.setdefault("PreToolUse", []).append({"matcher": "Bash", "hooks": [wanted]})
    code = _save(path, old_text, settings, dry_run)
    if settings.get("disableAllHooks") is True:
        print(
            f"buckthorn: warning: {path} sets disableAllHooks, so Claude Code runs no "
            "hooks from it, this one included.",
            file=sys.stderr,
        )
    if code == 0 and not dry_run and shutil.which("buckthorn") is None:
        print(
            "buckthorn: warning: buckthorn is not on PATH here. Claude Code blocks every "
            "Bash call while the hook cannot start.",
            file=sys.stderr,
        )
    return code


def uninstall(path: Path, dry_run: bool) -> int:
    old_text, settings = _load(path)
    if not _ours(settings):
        print(f"buckthorn: no buckthorn hook in {path}")
        return 0
    _remove_ours(settings)
    return _save(path, old_text, settings, dry_run)


def _refuse_symlinks(path: Path) -> None:
    """InputError when the file or any folder on the way to it is a symlink. A
    relative path is checked from the project root (the cwd) down. An absolute one
    is checked below the top level, where macOS keeps /tmp, /var and /etc as links."""
    parts = path.parts
    for end in range(3 if path.is_absolute() else 1, len(parts) + 1):
        if Path(*parts[:end]).is_symlink():
            raise InputError(f"{path}: will not write through a symlink ({Path(*parts[:end])})")


def _load(path: Path) -> tuple[str, dict]:
    _refuse_symlinks(path)
    if not path.exists():
        return "", {}
    try:
        text = path.read_text(encoding="utf-8")
        settings = json.loads(text)
    except (OSError, ValueError) as exc:
        raise InputError(f"{path}: {exc}") from exc
    if not isinstance(settings, dict):
        raise InputError(f"{path}: not a JSON object")
    hooks = settings.get("hooks", {})
    if not isinstance(hooks, dict) or not isinstance(hooks.get("PreToolUse", []), list):
        raise InputError(f"{path}: hooks.PreToolUse is not a list")
    return text, settings


def _groups(settings: dict) -> list[dict]:
    groups = settings.get("hooks", {}).get("PreToolUse", [])
    return [g for g in groups if isinstance(g, dict) and isinstance(g.get("hooks"), list)]


def _is_ours(handler: object) -> bool:
    """`buckthorn hook claude ...`, with any path, quoted or not, or in exec form
    (command "buckthorn", args ["hook", "claude"])."""
    command = handler.get("command") if isinstance(handler, dict) else None
    if not isinstance(command, str):
        return False
    try:
        words = shlex.split(command)
    except ValueError:
        words = command.split()
    args = handler.get("args") if isinstance(handler, dict) else None
    if isinstance(args, list):
        words += [str(a) for a in args]
    if len(words) < 3:
        return False
    return Path(words[0]).name == "buckthorn" and words[1:3] == ["hook", "claude"]


def _ours(settings: dict) -> list[tuple[object, dict]]:
    return [(g.get("matcher"), h) for g in _groups(settings) for h in g["hooks"] if _is_ours(h)]


def _remove_ours(settings: dict) -> None:
    """Our handlers out; a group, PreToolUse or hooks left empty by that goes too."""
    hooks = settings.get("hooks")
    if not hooks or "PreToolUse" not in hooks:
        return
    kept = []
    for group in hooks["PreToolUse"]:
        handlers = group.get("hooks") if isinstance(group, dict) else None
        if isinstance(handlers, list) and any(_is_ours(h) for h in handlers):
            group["hooks"] = [h for h in handlers if not _is_ours(h)]
            if not group["hooks"]:
                continue
        kept.append(group)
    hooks["PreToolUse"] = kept
    if not kept:
        del hooks["PreToolUse"]
    if not hooks:
        del settings["hooks"]


def _save(path: Path, old_text: str, settings: dict, dry_run: bool) -> int:
    """Show the diff, then replace the file in one step, never through a symlink."""
    new_text = json.dumps(settings, indent=2) + "\n"
    before = str(path) if old_text else "/dev/null"
    diff = difflib.unified_diff(
        old_text.splitlines(keepends=True), new_text.splitlines(keepends=True), before, str(path)
    )
    sys.stdout.writelines(diff)
    if dry_run:
        print("buckthorn: dry run, nothing written")
        return 0
    _refuse_symlinks(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        _refuse_symlinks(path)
        if path.exists():
            mode = stat.S_IMODE(path.stat().st_mode)
        else:
            umask = os.umask(0)
            os.umask(umask)
            mode = 0o666 & ~umask
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".buckthorn-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(new_text)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, mode)
            os.replace(tmp, path)  # replaces a link put here since, never writes through it
        except BaseException:
            os.unlink(tmp)
            raise
    except OSError as exc:
        raise InputError(f"could not write {path}: {exc}") from exc
    print(f"buckthorn: wrote {path}")
    return 0
