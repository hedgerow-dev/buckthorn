"""buckthorn hook: a Claude Code PreToolUse hook that runs guard on plain package
installs before they run, and keeps the agent's file edits off the allowlist and
Claude Code's settings.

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
import fnmatch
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
from dataclasses import dataclass, replace
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from buckthorn import guard, lock, mcp_config
from buckthorn.cli import InputError, _printable
from buckthorn.findings import COVERAGE_RULE_IDS

HOOK_COMMAND = "buckthorn hook claude"
HOOK_TIMEOUT = 120  # seconds, in the settings entry: Claude Code blocks when it is reached
EDIT_MATCHER = "Edit|Write|MultiEdit|NotebookEdit"
EDIT_TIMEOUT = 30  # seconds, for the file-edit entry: it reads no network
GUARD_TIMEOUT = 100.0  # seconds the hook waits for guard, under HOOK_TIMEOUT
MAX_GUARD_TIMEOUT = 110.0  # the most BUCKTHORN_HOOK_TIMEOUT can set, still under HOOK_TIMEOUT
TIMEOUT_ENV = "BUCKTHORN_HOOK_TIMEOUT"
UNCHECKED_ENV = "BUCKTHORN_HOOK_UNCHECKED"
# Packages one install may name (with requirements files and the dependencies
# extras add); more is not checked. BUCKTHORN_HOOK_MAX_PACKAGES, up to the most.
MAX_PACKAGES = 40
MOST_PACKAGES = 100
MAX_PACKAGES_ENV = "BUCKTHORN_HOOK_MAX_PACKAGES"
MAX_REQUIREMENTS_BYTES = 1024 * 1024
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
    "--config-file", "-C", "--config-setting", "--env-file",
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
        "no-binary", "no-build-isolation-package", "pip", "no-binary-package",
        "no-build-isolation", "index-strategy", "config-settings", "allow-insecure-host",
    }
)  # fmt: skip
# The same for poetry and pdm: [tool.<name>] keys, config files and variables.
_TOOL_KEYS = {
    "uv": _UV_KEYS,
    "poetry": frozenset({"source"}),
    "pdm": frozenset({"source", "resolution"}),
}
_TOOL_CONFIG = {"poetry": ("poetry.toml",), "pdm": ("pdm.toml", ".pdm.toml")}
_TOOL_ENV = {"poetry": "POETRY_", "pdm": "PDM_", "pipenv": "PIPENV_"}
_PYPI_SIMPLE = ("https://pypi.org/simple", "https://pypi.org/simple/")
# The user's own pip and uv config files, from the home folder: an index set there.
_HOME_PIP = (".config/pip/pip.conf", ".pip/pip.conf", "Library/Application Support/pip/pip.conf")
_HOME_UV = ".config/uv/uv.toml"
_PIP_KEYS = frozenset(
    {
        "index-url", "extra-index-url", "find-links", "no-index", "index", "constraint", "pre",
        "no-binary", "only-binary", "prefer-binary", "proxy", "trusted-host", "cert",
        "config-settings",
    }
)  # fmt: skip
# With XDG_CONFIG_HOME set, pip, uv, bun and pnpm read these below it (as ~/.npmrc).
_XDG_PIP, _XDG_UV, _XDG_NPM = "pip/pip.conf", "uv/uv.toml", (".bunfig.toml", "pnpm/rc")
# Variables that send any tool's downloads through a proxy or change which TLS
# certificates it trusts: set in the hook's environment, an install is not checked.
_TLS_ENV = re.compile(
    r"HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NODE_TLS_REJECT_UNAUTHORIZED|NODE_EXTRA_CA_CERTS"
    r"|SSL_CERT_FILE|SSL_CERT_DIR|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE"
)
# npm, pnpm, yarn and bun: variables and config files that can set a registry.
_NPM_ENV = ("NPM_CONFIG_", "PNPM_CONFIG_", "YARN_", "BUN_CONFIG_")
_NPM_CONFIG = (".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml", ".pnpmfile.cjs")
_HOME_NPM = (
    ".npmrc", ".yarnrc", ".yarnrc.yml", ".bunfig.toml", ".config/pnpm/rc",
    "Library/Preferences/pnpm/rc",
)  # fmt: skip
# .npmrc and .yarnrc keys that change nothing about which package is fetched; any
# other key (registry, @scope:registry, tag, before, ...) makes an install not checked.
_NPMRC_SAFE = frozenset(
    {
        "save-exact", "save", "save-prefix", "fund", "audit", "progress", "loglevel",
        "engine-strict", "package-lock", "update-notifier", "color", "email", "lastupdatecheck",
        "prefix", "cache",
    }
)  # fmt: skip
_NPMRC_SAFE_PREFIX = ("init-", "//registry.npmjs.org/:")  # npm init defaults, the npm login
# .yarnrc.yml top-level keys that change nothing about which package is fetched,
# each written plainly as `key: value`; any other line makes an install not checked.
_YARNRC_YML_SAFE = frozenset(
    {
        "nodeLinker", "enableTelemetry", "compressionLevel",
        "enableImmutableInstalls", "enableProgressBars", "enableColors", "nmMode",
        "defaultSemverRangePrefix", "httpTimeout", "networkConcurrency", "enableHardenedMode",
        "enableScripts", "enableInlineBuilds",
    }
)  # fmt: skip
# `claude mcp add -e` names that can change what an npm launcher fetches or runs,
# matched case-insensitively, besides mcp_config's list and _TLS_ENV.
_MCP_NODE_ENV = re.compile(
    r"(NPM_CONFIG_|PNPM_CONFIG_|YARN_|BUN_CONFIG_).*|NODE_OPTIONS|NODE_PATH|HOME|XDG_CONFIG_HOME"
)
# uvx, uv and pipx options in a claude mcp add launch that change which file is
# installed or how it is built: guard reads the wheel for this platform.
_MCP_ARTIFACT_OPTIONS = frozenset(
    "--no-binary --no-binary-package --no-build-isolation --no-build-isolation-package "
    "--python-platform -C --config-setting --index-strategy --allow-insecure-host -b "
    "--build-constraints --no-build --no-build-package --keyring-provider".split()
)
# Programs npx -p and uv run must not run: they run code given to them.
_RUNTIMES = frozenset({"node", "nodejs", "bun", "deno"})
_INTERPRETERS = frozenset(
    {"perl", "ruby", "php", "lua", "osascript", "pwsh", "powershell", "awk", "gawk", "tclsh"}
)
# An option that gives code inline: -c, -e, -E and combined short flags of python,
# perl, ruby and node that take no value (-Ic, -Bc, -ne, -pe). Not -Werror.
_CODE_OPTION = re.compile(r"-[bBdhiIOPqsSuvxnplaw]*[ceE].*|--(eval|exec|command)(=.*)?", re.DOTALL)
# What separates words inside one argument: `sh -c "pip install x"`, ["pip","install"].
_ARG_WORDS = re.compile(r"[\s;&|()`$\"',\[\]{}=:]+")
# The lockfile-age rule reads at most this many manifests below the lockfile's
# folder, and this many folders; more is not checked.
MAX_MANIFESTS = 500
MAX_FOLDERS = 10_000
# Folders it does not look in: installed packages and build output, not members.
_NOT_MEMBERS = frozenset(
    {"node_modules", "venv", "site-packages", "__pycache__", "build", "dist", "target", "vendor"}
)
# Flags after `poetry add`, `pdm add` or `pipenv install`, and options with a value.
_ADD_FLAGS = frozenset({"--dev", "-D", "-d"})
_ADD_VALUES = ("--group", "-G")
# Flags that change nothing about which npm package is fetched.
_NPM_QUIET = frozenset({"--silent", "-s", "--no-fund", "--no-audit"})
_NPM_FLAGS = _NPM_QUIET | {
    "-D", "--save-dev", "-E", "--save-exact", "-O", "--save-optional", "-g", "--global",
    "--no-save",
}  # fmt: skip
_PNPM_FLAGS = frozenset({"-D", "-g", "-E"})
_YARN_FLAGS = frozenset({"-D", "--dev", "-E", "--exact"})
_BUN_FLAGS = frozenset({"-d", "-D", "--dev", "-E", "--exact"})
# `claude mcp add` options before the server name, each with a value.
_MCP_OPTIONS = ("-s", "--scope", "-e", "--env", "-t", "--transport")
# A Bash command that mentions one of these is asked about, whatever
# BUCKTHORN_HOOK_UNCHECKED says: the agent must not accept its own findings or
# remove the hook unseen.
_SELF_APPROVAL = (
    ALLOWLIST_NAME.split(".")[0],
    "--write-allowlist",
    "buckthorn hook uninstall",
    "buckthorn hook install",
    "--claude-hook",
    ".claude/settings",
)
# More brace groups or expansions than this in one word is asked about unread.
_MAX_BRACES = 64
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
# uv sync and uv run options that install only what uv.lock pins, as it is.
_UV_AS_LOCKED = frozenset({"--locked", "--frozen", "--no-sync"})
_UNCHECKED_TAIL = (
    "This hook only checks plain installs of registry packages (pip, uv, poetry, pdm, "
    "pipenv, npm, npx, pnpm, yarn, bun, and claude mcp add of a uvx or npx server). "
    "Run it yourself or check with buckthorn first."
)
_BYPASS = (
    "To go ahead anyway, run the command yourself outside the agent, or remove the "
    "hook with: buckthorn hook uninstall (or delete its entry from .claude/settings.json)."
)


@dataclass(frozen=True)
class Parsed:
    """kind is "install" (specs and requirements files to check), "locked" (silent
    when no setting sends the tool elsewhere and lock, the lockfiles, is not older
    than manifest or any manifest below it, else not checked; frozen: the age is not
    read, the tool installs the lockfile as it is), "not_checked" (why), "ask" (why:
    asked about whatever BUCKTHORN_HOOK_UNCHECKED says) or "none". tool is pip, uv,
    poetry, pdm, pipenv or npm. specs are PyPI requirement specs, or guard's
    npm:name@version targets for npm."""

    kind: str
    specs: tuple[str, ...] = ()
    why: str = ""
    tool: str = ""
    files: tuple[str, ...] = ()  # requirements files, as written after -r
    manifest: str = ""
    lock: tuple[str, ...] = ()
    frozen: bool = False
    venv: str = ""  # pip run by path (.venv/bin/pip): the folder its pip.conf is in


def parse(command: str) -> Parsed:
    """What a Bash command installs, from a narrow grammar. Best effort: the shell
    has more ways to run a program than this reads.

    install: one simple command, `pip install`, `pip3[.X] install`,
    `python[3[.X]] -m pip install` (with or without a path), `uv pip install`,
    `uv add` or `uv tool install` (FLAGS, -r FILE and PyPI requirement specs),
    `poetry add`, `pdm add` or `pipenv install` (PyPI specs, --dev, --group NAME),
    `npm install|i|add`, `pnpm add`, `yarn add`, `bun add` (npm specs and a few
    flags), `npx`, `bunx`, `pnpm dlx`, `yarn dlx` (the package run), and
    `claude mcp add` of a server launched by uvx, uv, pipx, npx, bunx or pnpm dlx.
    locked: `uv sync`, a plain `uv run`, a bare `npm install`.
    none: no installer as the command (or anywhere, when shell syntax, a wrapper
    such as sudo or xargs, or -c could run one), a read-only subcommand, `npm ci`.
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
    if re.search(r"(?<![\w.-])\.claude(?![\w.-])", folded):
        # rm, mv, ln, git checkout or cd on the folder that holds the hook's settings.
        return Parsed("ask", why="it names a .claude folder, which holds this hook's settings")
    # A POSIX class ([[:alpha:]]) holds a :, which the split below would cut.
    if re.search(r"\[[^\]\s]*\[:", folded) or any(
        _could_match_protected(w) for w in re.split(r"[\s;&|<>()`=:]+", folded)
    ):
        return Parsed(
            "ask", why="it uses a pattern that could match .claude or buckthorn-allow.json"
        )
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
    # mcp, then add anywhere after it: options can sit between them. After the first
    # mcp is enough (and one pass, however many times mcp is written).
    mcp_add = (
        (wide or names[:1] == ["claude"])
        and "mcp" in names
        and bool(
            set(names[names.index("mcp") + 1 :]) & {"add", "add-json", "add-from-claude-desktop"}
        )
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
    elif program in ("npm", "npx", "pnpm", "yarn", "bun", "bunx"):
        return _npm(program, rest)
    elif program in ("poetry", "pdm") and rest[:1] == ["add"]:
        return _specs(rest[1:], program)
    elif program == "pipenv" and rest[:1] == ["install"] and rest[1:]:
        return _specs(rest[1:], program)
    elif program == "claude" and rest[:2] == ["mcp", "add"]:
        return _mcp_add(rest[2:])
    else:
        return _not_checked(f"it runs {_words(tokens[:2])}")
    if sub == ["install"]:
        if version and "." in version and version != _OWN_PYTHON:
            return _not_checked(
                f"it names Python {version} and Buckthorn runs on {_OWN_PYTHON}, so pip "
                "may pick another file than the one checked"
            )
        parsed = _specs(args, tool)
        if tool == "pip" and "/" in tokens[0] and parsed.kind == "install":
            # pip reads pip.conf in its environment's folder: .venv/bin/pip, .venv/pip.conf.
            parsed = replace(parsed, venv=os.path.dirname(os.path.dirname(tokens[0])) or ".")
        return parsed
    if (sub and sub[0] in _READ_ONLY) or (sub + args[:1]) in _READ_ONLY_PAIRS:
        return Parsed("none")
    return _not_checked(f"it runs {_words(tokens[: len(tokens) - len(args)])}")


def _could_match_protected(word: str) -> bool:
    """Whether a glob or brace word (case-folded) could match .claude or
    buckthorn-allow.json: a dot part that matches .claude (.cl*, .??*, .*; not
    .github/*), or a last part that matches buckthorn-allow.json (bu*, *allow*,
    *.json, also in a subfolder: config/*.json) or is only bracket groups ([b]*).
    Patterns Python reads differently from the shell are asked about unread: a
    class ([[:alpha:]]) and a range ({a..c}); [^x] is read as [!x]. ${NAME} is not
    a brace."""
    word = re.sub(r"\$\{[^}]*\}", "$v", word)
    if not re.search(r"[*?[{]", word):
        return False
    if "[:" in word or re.search(r"\{[^{}]*\.\.[^{}]*\}", word):
        return True
    word = word.replace("[^", "[!")
    if word.count("{") > _MAX_BRACES:
        return True
    expansions = _braces(word)
    if len(expansions) > _MAX_BRACES:
        return True
    for expanded in expansions:
        parts = expanded.split("/")
        if any(p.startswith(".") and fnmatch.fnmatchcase(".claude", p) for p in parts):
            return True
        last = parts[-1]
        # A bare * also matches it, but only names files that exist: it can delete the
        # allowlist (stricter), not write a new one, so it stays silent. Not ?: twenty
        # of them name only files as long as the allowlist's name.
        if re.fullmatch(r"\**", last):
            continue
        if not re.sub(r"\[[^\]]*\]?|[*?]", "", last) or fnmatch.fnmatchcase(ALLOWLIST_NAME, last):
            return True
    return False


def _braces(word: str) -> list[str]:
    """The word with each {a,b} group expanded, innermost first. Stops once past
    _MAX_BRACES results."""
    group = re.search(r"\{([^{}]*)\}", word)
    if not group:
        return [word]
    out: list[str] = []
    for choice in group.group(1).split(","):
        out += _braces(word[: group.start()] + choice + word[group.end() :])
        if len(out) > _MAX_BRACES:
            break
    return out


def _words(tokens: list[str]) -> str:
    """Words for a message, each without what follows an = (an option's value, which
    can be a credential: --index-url=https://user:token@host)."""
    return _short(" ".join(t.split("=", 1)[0] for t in tokens))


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
    # uv sync, and uv run with no extra packages, install what uv.lock pins, which
    # the CI lockfile check covers, unless uv locks again first (see _stale_lock).
    plain = not any(a.startswith(_UV_RESOLVES + ("--directory", "--project")) for a in args)
    if args[:1] == ["run"]:
        # uv's own options, then the program: an unknown option, -s (--script), or an
        # interpreter, shell or runtime as the program (it runs code given to it).
        own = mcp_config._options(args[1:])
        program = _name(own[1][0]) if own and own[1] else ""
        plain = (
            plain
            and own is not None
            and not {"-s", "--script"} & {name for name, _ in own[0]}
            and not (_PYTHON.fullmatch(program) or program in _RUNTIMES | _WRAPPERS | _INTERPRETERS)
            and not any(
                a.startswith(_UV_RUN_ADDS) or a.lower().endswith(".py") or "://" in a
                for a in args[1:]
            )
            and not _runs_code(args[1:])
        )
    if args[:1] in (["sync"], ["run"]) and plain:
        # Only uv's own options count, not the arguments of the command uv run starts.
        options = []
        for arg in args[1:]:
            if not arg.startswith("-"):
                break
            options.append(arg)
        frozen = bool(_UV_AS_LOCKED & set(options))
        return Parsed(
            "locked", tool="uv", manifest="pyproject.toml", lock=("uv.lock",), frozen=frozen
        )
    return _not_checked(f"it runs {_words(['uv', *args[:1]])}")


def _runs_code(args: list[str]) -> bool:
    """Whether any argument gives code inline (-c, -e, -Ic, --eval) or has an
    installer or a wrapper as a word: `sh -c "pip install x"`, ["pip","install"]."""
    for arg in args:
        if _CODE_OPTION.fullmatch(arg):
            return True
        for word in _ARG_WORDS.split(arg):
            name = _name(word)
            if word and (_INSTALLER.fullmatch(name) or name in _WRAPPERS):
                return True
    return False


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
    """PyPI specs after pip or uv (FLAGS, -r FILE), or after poetry add, pdm add or
    pipenv install (--dev, --group NAME)."""
    specs: list[str] = []
    files: list[str] = []
    names: set[str] = set()
    rest = list(args)
    while rest:
        arg = rest.pop(0)
        if arg.startswith("-"):
            option, eq, value = arg.partition("=")
            if arg in (FLAGS if tool in ("pip", "uv") else _ADD_FLAGS):
                continue
            if tool in ("poetry", "pdm") and option in _ADD_VALUES:
                if not eq and (not rest or rest[0].startswith("-")):
                    return _not_checked(f"{option} has no value")
                if not eq:
                    rest.pop(0)
                continue
            requirements = (
                ("--requirement", "--requirements") if tool == "uv" else ("--requirement",)
            )
            if tool in ("pip", "uv") and (option in requirements or arg.startswith("-r")):
                # -r FILE, -rFILE, --requirement FILE or =FILE. Not -r=FILE: pip reads "=FILE".
                if arg.startswith("-r="):
                    return _not_checked(f"{_shown(arg)} is read differently by pip and uv")
                spaced = not (eq if option in requirements else arg[2:])
                if spaced and rest and rest[0].startswith("-"):
                    return _not_checked(f"{_short(option)} is followed by an option, not a file")
                if option in requirements:
                    file = value if eq else (rest.pop(0) if rest else "")
                else:
                    file = arg[2:] or (rest.pop(0) if rest else "")
                if not file:
                    return _not_checked("-r has no file")
                files.append(file)
                continue
            return _not_checked(_REFUSED.get(option, f"the option {_short(option)}"))
        if problem := _spec_problem(arg):
            return _not_checked(problem)
        name = canonicalize_name(Requirement(arg).name)
        if name in names:
            # pip joins the ranges, and may install a version neither spec alone picks.
            return _not_checked(f"{_short(arg)} names a package more than once")
        names.add(name)
        specs.append(arg)
    if not specs and not files:
        return _not_checked("no package is named")
    return Parsed("install", tuple(specs), tool=tool, files=tuple(files))


def _spec_problem(spec: str) -> str | None:
    """Why a word is not a PyPI requirement spec this hook checks, else None.
    Extras are checked: guard adds the direct dependencies they ask for."""
    if "://" in spec or re.match(r"(git|hg|svn|bzr)\+", spec):
        return "a URL or VCS source"
    if guard.is_local(spec) or spec.lower().endswith(_ARCHIVES):
        return f"a local file or path ({_shown(spec)})"
    try:
        requirement = Requirement(spec)
    except InvalidRequirement:
        return f"{_shown(spec)} is not a package name"
    if requirement.url:
        return "a URL or VCS source"
    return None


def _npm(program: str, args: list[str]) -> Parsed:
    """npm install|i|add, npm ci, npx, pnpm add|dlx, yarn add|dlx, bun add, bunx."""
    sub = args[:1]
    lockfiles = ("package-lock.json", "npm-shrinkwrap.json")
    if program == "npm" and sub and sub[0] in _NPM_READ_ONLY:
        return Parsed("none")
    if program == "npm" and sub == ["ci"] and set(args[1:]) <= _NPM_QUIET:
        # npm ci installs package-lock.json as it is, or fails; a registry setting
        # can still send its fetches elsewhere.
        return Parsed("locked", tool="npm", manifest="package.json", lock=lockfiles, frozen=True)
    if program == "npm" and sub and sub[0] in ("install", "i", "add"):
        if set(args[1:]) <= _NPM_QUIET:
            return Parsed("locked", tool="npm", manifest="package.json", lock=lockfiles)
        return _npm_specs(args[1:], _NPM_FLAGS)
    if program == "npx":
        return _npx(args)
    if program == "bunx":
        return _npm_run(args)
    if program in ("pnpm", "yarn") and sub == ["dlx"]:
        return _npm_run(args[1:])
    flags = {"pnpm": _PNPM_FLAGS, "yarn": _YARN_FLAGS, "bun": _BUN_FLAGS}.get(program)
    if flags and sub == ["add"]:
        return _npm_specs(args[1:], flags)
    return _not_checked(f"it runs {_words([program, *sub])}")


def _npm_specs(args: list[str], flags: frozenset[str]) -> Parsed:
    """npm specs (name, name@1.0.0, name@tag, @scope/name[@...]) as guard targets."""
    specs: list[str] = []
    names: set[str] = set()
    for arg in args:
        if arg.startswith("-"):
            if arg in flags:
                continue
            return _not_checked(f"the option {_short(arg.split('=', 1)[0])}")
        try:
            name, wanted = lock.npm_spec(arg)
        except ValueError as exc:
            return _not_checked(f"{_shown(arg)} is {exc}")
        if name.lower() in names:
            return _not_checked(f"{_short(name)} is named more than once")
        names.add(name.lower())
        specs.append(f"npm:{name}@{wanted}")
    if not specs:
        return _not_checked("no package is named")
    return Parsed("install", tuple(specs), tool="npm")


def _npx(args: list[str]) -> Parsed:
    """npx [-y|--yes] [-p|--package SPEC]... COMMAND [ARGS]: the -p packages, else the
    first word is the package that runs. What follows it is the command's own. With
    -p, COMMAND must be named exactly like one of the -p packages (its own program)
    and not be a program on PATH: npx runs any other command (a path, a shell, perl,
    an installer) with them on PATH. Its arguments must not give code inline."""
    packages: list[str] = []
    rest = list(args)
    while rest and rest[0].startswith("-"):
        arg = rest.pop(0)
        if arg in ("-y", "--yes"):
            continue
        if arg in ("-p", "--package") and rest and not rest[0].startswith("-"):
            packages.append(rest.pop(0))
        elif arg.startswith("--package="):
            packages.append(arg.partition("=")[2])
        else:
            return _not_checked(f"the option {_short(arg.split('=', 1)[0])}")
    if not rest:
        return _not_checked("no package is named")
    if packages:
        provided = set()
        for spec in packages:
            try:
                provided.add(lock.npm_spec(spec)[0].rsplit("/", 1)[-1])
            except ValueError:
                pass  # _npm_specs says why
        program = rest[0]
        # npx runs a program already on PATH when the package has no such command.
        if (
            program not in provided
            or shutil.which(program) is not None
            or _name(program) in _WRAPPERS | _RUNTIMES | _INTERPRETERS
            or _PYTHON.fullmatch(_name(program))
            or _INSTALLER.fullmatch(_name(program))
        ):
            return _not_checked(
                "with -p, only a command named exactly like one of the -p packages, and "
                "not a program on PATH, is checked"
            )
        if _runs_code(rest[1:]):
            return _not_checked("with -p, the command is given code or an installer to run")
    return _npm_specs(packages or rest[:1], frozenset())


def _npm_run(args: list[str]) -> Parsed:
    """bunx, pnpm dlx, yarn dlx: the first word is the package; no options before it."""
    if not args or args[0].startswith("-"):
        return _not_checked("only `<runner> <package> [args]` is read")
    return _npm_specs(args[:1], frozenset())


def _mcp_add(args: list[str]) -> Parsed:
    """claude mcp add [-s S] [-e K=V]... [-t stdio] NAME [--] COMMAND [ARGS]. The
    server's package is checked when uvx, uv, pipx, npx, bunx or pnpm dlx launch it.
    -e values are never put in a message."""
    env: list[str] = []
    transport = "stdio"
    rest = list(args)
    name = None
    while rest and rest[0] != "--":
        arg = rest.pop(0)
        option, eq, value = arg.partition("=")
        if option in _MCP_OPTIONS and not eq and rest[:1] and rest[0].startswith("-"):
            return _not_checked(f"{option} is followed by an option, not a value")
        if option in _MCP_OPTIONS and (eq or rest):
            value = value if eq else rest.pop(0)
            if option in ("-e", "--env"):
                env.append(value.partition("=")[0])
            elif option in ("-t", "--transport"):
                transport = value
        elif arg.startswith("-"):
            return _not_checked("it gives claude mcp add an option this hook does not read")
        elif name is None:
            name = arg
        else:
            rest.insert(0, arg)  # the server's command, with no -- before it
            if any(a.startswith("-") for a in rest):
                return _not_checked("the server's command has options but no -- before it")
            break
    command = rest[1:] if rest[:1] == ["--"] else rest
    if transport != "stdio":
        return _not_checked("it adds a remote MCP server (not stdio)")
    if name is None or not command:
        return _not_checked("it names no server command")
    # Names only, upper-cased: npm_config_registry is NPM_CONFIG_REGISTRY to npm.
    if any(
        mcp_config._RISKY_ENV.fullmatch(n.upper())
        or _MCP_NODE_ENV.fullmatch(n.upper())
        or _TLS_ENV.fullmatch(n.upper())
        for n in env
    ):
        return _not_checked("it sets an environment variable that can change what the server runs")
    program, launch = command[0], command[1:]
    if program == "npx":
        return _npx(launch)
    if program == "bunx" or (program == "pnpm" and launch[:1] == ["dlx"]):
        return _npm_run(launch if program == "bunx" else launch[1:])
    if program not in ("uvx", "uv", "pipx"):
        return _not_checked("only uvx, uv, pipx, npx, bunx and pnpm dlx servers are checked")
    requirements, findings = mcp_config._launch("server", command)
    if findings or not requirements:
        why = findings[0].message if findings else "names no package"
        return _not_checked(f"the server's launch {why}")
    for name, value in _launch_options(launch):
        if name in _MCP_ARTIFACT_OPTIONS:
            return _not_checked(
                f"the server's launch sets {name}, which can install another file than the "
                "one checked"
            )
        if name in ("--python", "-p") and value != _OWN_PYTHON:
            return _not_checked(
                f"the server's launch asks for Python {_short(value)} and Buckthorn runs on "
                f"{_OWN_PYTHON}, so another file than the one checked may be installed"
            )
    return _specs([str(r) for r in requirements], "pip" if program == "pipx" else "uv")


def _launch_options(words: list[str]) -> list[tuple[str, str]]:
    """The (name, value) options of a uvx, uv or pipx launch, from its own options
    (before and between tool and run), not the server's arguments."""
    found = []
    while True:
        parsed = mcp_config._options(words)
        if parsed is None:
            return found  # mcp_config._launch has already refused an unknown option
        options, words = parsed
        found += options
        if words[:1] not in (["tool"], ["run"]):
            return found
        words = words[1:]


def _not_checked(why: str) -> Parsed:
    return Parsed("not_checked", why=why)


def _short(text: str) -> str:
    return text if len(text) <= 60 else text[:57] + "..."


class _CouldNot(Exception):
    """The install could not be checked: the hook denies it."""


class _NotChecked(Exception):
    """What the install would fetch is not what guard would read: not checked."""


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
    if tool in EDIT_MATCHER.split("|"):
        return _edit(event, tool)
    # The Bash matcher also fires for Monitor commands; any other tool is not ours.
    if tool not in ("Bash", "Monitor"):
        return None
    tool_input = event.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str):
        raise _CouldNot(f"the {tool} call has no command")
    cwd = event.get("cwd")
    if isinstance(cwd, str) and cwd and _in_claude_folder(cwd):
        # A shell left in .claude can rewrite settings.json without naming it.
        why = "it runs inside a .claude folder, which holds this hook's settings"
        return _unchecked(Parsed("ask", why=why), environ)
    parsed = parse(command)
    if parsed.kind in ("install", "locked") and (not isinstance(cwd, str) or not cwd):
        raise _CouldNot("the hook input has no cwd")
    if parsed.kind == "locked":
        here = Path(cwd)
        why = _unchecked_here(parsed, here, environ, manifest_keys=False)
        why = why or (None if parsed.frozen else _stale_lock(parsed, here))
        parsed = _not_checked(why) if why else Parsed("none")
    if parsed.kind == "none":
        return None
    if parsed.kind in ("not_checked", "ask"):
        return _unchecked(parsed, environ)
    cap = _max_packages(environ)
    try:
        targets, origins, count = _targets(parsed, Path(cwd), environ, cap)
        project = environ.get("CLAUDE_PROJECT_DIR") or str(cwd)  # an install has a cwd
        allowlist: Path | None = Path(project) / ALLOWLIST_NAME
        if allowlist.is_symlink():
            raise _CouldNot(f"{ALLOWLIST_NAME} is a symlink")
        if not allowlist.is_file():
            allowlist = None
        more = guard_args + ["--max-extra-deps", str(cap - count)]
        report = _run_guard(targets, more, allowlist, _timeout(environ))
    except _NotChecked as exc:
        return _unchecked(_not_checked(str(exc)), environ)
    if report["decision"] == "allow":
        return None
    return _decision(
        "deny" if report["decision"] == "block" else "ask", _explain(report, allowlist, origins)
    )


def _unchecked(parsed: Parsed, environ: dict[str, str]) -> dict | None:
    """not_checked as BUCKTHORN_HOOK_UNCHECKED says (ask by default); ask is always asked."""
    policy = environ.get(UNCHECKED_ENV) or "ask"
    if policy not in ("ask", "allow", "deny"):
        raise _CouldNot(f"{UNCHECKED_ENV} must be ask, allow or deny")
    if policy == "allow" and parsed.kind == "not_checked":
        return None
    reason = _printable(f"buckthorn: not checked: {parsed.why}. {_UNCHECKED_TAIL}")
    return _decision("ask" if policy == "allow" else policy, reason)


def _in_claude_folder(cwd: str) -> bool:
    """Whether cwd, as given or with links resolved, is in a folder named .claude
    (any case). That includes worktrees Claude Code makes in .claude/worktrees."""
    return any(
        ".claude" in (part.lower() for part in Path(path).parts)
        for path in (os.path.normpath(cwd), os.path.realpath(cwd))
    )


def _edit(event: dict, tool: str) -> dict | None:
    """Deny an edit of buckthorn-allow.json or a .claude/settings*.json anywhere,
    by the path as given (~ expanded) or with links resolved, in any case. Else no
    output. NotebookEdit is read by notebook_path, the others by file_path; a call
    that names both, differently, is denied."""
    tool_input = event.get("tool_input")
    given = None
    if isinstance(tool_input, dict):
        key = "notebook_path" if tool == "NotebookEdit" else "file_path"
        other = "file_path" if key == "notebook_path" else "notebook_path"
        given = tool_input.get(key)
        if other in tool_input and tool_input[other] != given:
            reason = f"buckthorn: the {tool} call names two different files, so it is denied."
            return _decision("deny", reason)
    cwd = event.get("cwd")
    if not isinstance(given, str) or not given or "\0" in given:
        return _decision(
            "deny", f"buckthorn: the {tool} call names no file it writes, so it is denied."
        )
    expanded = {os.path.expanduser(given)}
    if given[:1] == "~" and given[1:2] in ("", "/", os.sep):
        # Windows reads ~ as USERPROFILE, a Bash shell as HOME: they can differ.
        for var in ("HOME", "USERPROFILE"):
            if home := os.environ.get(var):
                expanded.add(home + given[1:])
    if not all(map(os.path.isabs, expanded)) and (not isinstance(cwd, str) or not cwd):
        return _decision("deny", f"buckthorn: the {tool} call has no cwd to read its path from.")
    paths = {os.path.join(cwd or "/", p) for p in (given, *expanded)}  # ~ read both ways
    candidates = [c for p in paths for c in (os.path.normpath(p), os.path.realpath(p))]
    for candidate in candidates:
        name = os.path.basename(candidate).lower()
        folder = os.path.basename(os.path.dirname(candidate)).lower()
        if name == ALLOWLIST_NAME:
            what = "it accepts findings"
        elif folder == ".claude" and re.fullmatch(r"settings.*\.json", name):
            what = "it controls this hook"
        else:
            continue
        reason = f"buckthorn: the agent may not edit {_clip(given)}; a person should ({what})."
        return _decision("deny", _printable(reason))
    return None


def _max_packages(environ: dict[str, str]) -> int:
    """BUCKTHORN_HOOK_MAX_PACKAGES, from 1 to MOST_PACKAGES; anything else: MAX_PACKAGES."""
    try:
        value = int(environ.get(MAX_PACKAGES_ENV) or MAX_PACKAGES)
    except ValueError:
        return MAX_PACKAGES
    return min(value, MOST_PACKAGES) if value >= 1 else MAX_PACKAGES


def _targets(
    parsed: Parsed, cwd: Path, environ: dict[str, str], cap: int
) -> tuple[list[str], dict[str, str], int]:
    """guard's targets, where each target from a requirements file came from, and how
    many packages that is. _NotChecked when guard would not read what is installed."""
    if why := _unchecked_here(parsed, cwd, environ):
        raise _NotChecked(why)
    if parsed.tool == "npm":
        if len(parsed.specs) > cap:
            raise _NotChecked(f"it names more than the {cap} packages this hook checks at once")
        return list(parsed.specs), {}, len(parsed.specs)
    specs = list(parsed.specs)  # PyPI specs, which pip could also read as a local path
    files: list[str] = []  # hash-pinned requirements files, read as buckthorn check reads them
    origins: dict[str, str] = {}
    names = {canonicalize_name(Requirement(s).name) for s in specs}
    count = len(specs)
    project = Path(environ.get("CLAUDE_PROJECT_DIR") or cwd)
    for file in parsed.files:
        path, pins = _requirements(file, cwd, project)
        origin = f"from -r {_short(file)}"
        hashed = [pin for pin in pins if pin.files]
        if hashed and len(hashed) != len(pins):
            raise _NotChecked(f"{_short(file)} mixes lines with and without --hash")
        for pin in pins:
            if not pin.spec:  # -r, -c or -e inside it
                raise _NotChecked(f"{_short(file)}: {pin.problem}")
            if _spec_problem(pin.spec):  # its text is not echoed: it can hold a credential
                raise _NotChecked(
                    f"{_short(file)} has a line that is not a plain PyPI spec (a URL, a "
                    "local path or another form)"
                )
            name = canonicalize_name(Requirement(pin.spec).name)
            if name in names:
                raise _NotChecked(f"{_short(name)} is named more than once")
            names.add(name)
        if hashed:
            # Checked as buckthorn check reads it: each pinned hash, nothing resolved.
            # guard reads a file by its name, so it must be named like one and not
            # like an archive (requirements.zip would be scanned as a zip).
            if not (
                path.suffix in (".txt", ".in") or path.name.startswith("requirements")
            ) or path.name.lower().endswith(guard.SCAN_SUFFIXES):
                raise _NotChecked(f"{_short(file)} is not named like a requirements file")
            files.append(str(path))
            origins[str(path)] = origin
        else:
            specs.extend(pin.spec for pin in pins)
            origins.update((pin.spec, origin) for pin in pins)
        count += len(pins)
    if not count:
        raise _NotChecked("no package is named")
    if count > cap:
        how = f"buckthorn check {_short(parsed.files[0])}" if parsed.files else "buckthorn guard"
        raise _NotChecked(
            f"it names {count} packages, more than the {cap} this hook checks at once; "
            f"check them with {how}, or rely on the CI lockfile check"
        )
    for spec in specs:
        # pip drops extras and reads demo-lib[fast] as ./demo-lib when that is there.
        name = Requirement(spec).name
        if os.path.lexists(cwd / spec) or os.path.lexists(cwd / name):
            raise _NotChecked(
                f"{_short(name)} is also a file or folder here, which pip would install instead"
            )
    return specs + files, origins, count


def _requirements(file: str, cwd: Path, project: Path) -> tuple[Path, list[lock.Pin]]:
    """A requirements file named after -r, read with lock's parser: inside the
    project, a regular file with no symlink on the way from cwd, plain lines only.
    _NotChecked otherwise."""
    shown = _shown(file)
    if "://" in file:
        raise _NotChecked("it names a requirements file by URL")
    if ".." in Path(file).parts:
        # via/../x: pip follows a link at via first; normpath would drop it unread.
        raise _NotChecked(f"{shown} has a .. in its path")
    # The path from cwd as written, against the same path with every link resolved:
    # a symlinked folder on the way makes them differ. Each folder on the way is
    # also looked at itself.
    raw = os.path.join(os.path.realpath(cwd), file)
    path = Path(os.path.normpath(raw))
    real = Path(os.path.realpath(raw))
    if real != path or any(p.is_symlink() for p in (path, *path.parents)):
        raise _NotChecked(f"{shown} is or goes through a symlink")
    root = Path(os.path.realpath(project))
    if real != root and root not in real.parents:
        raise _NotChecked(f"{shown} is outside the project")
    try:
        # Non-blocking, so a FIFO cannot hang the hook; then only a regular file is read.
        fd = os.open(real, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise _NotChecked(f"{shown} is not a regular file")
            data = fh.read(MAX_REQUIREMENTS_BYTES + 1)
        text = data.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        raise _NotChecked(f"{shown} could not be read") from None
    if len(data) > MAX_REQUIREMENTS_BYTES:
        raise _NotChecked(f"{shown} is too large to read here")
    if "${" in text:
        raise _NotChecked(f"{shown} uses ${{...}}, which pip fills in from the environment")
    if any(lock._COMMENT.search(raw) and raw.endswith("\\") for raw in text.splitlines()):
        # pip ends the comment at the line's end; this is not left to be read either way.
        raise _NotChecked(f"{shown} has a comment line ending in a backslash")
    for line in lock.requirement_lines(text):
        if line.startswith("-") and not line.startswith(
            ("-r", "--requirement", "-c", "--constraint", "-e", "--editable")
        ):
            option = _short(re.split(r"[\s=]", line, maxsplit=1)[0])
            raise _NotChecked(f"{shown} sets {option}, which can change what is installed")
        if line.startswith("-"):
            continue
        if any(a != "sha256" for a in re.findall(r"--hash[=\s]+([^:\s]*)", line)):
            raise _NotChecked(f"{shown} has a --hash other than sha256")
        if re.search(r"(^|\s)-", re.sub(r"\s--hash[=\s]+\S+", "", line)):
            # --config-settings, --global-option and the like, after the spec.
            raise _NotChecked(f"{shown} has an option on a requirement line")
    return real, lock._parse_requirements(text)


def _stale_lock(parsed: Parsed, cwd: Path) -> str | None:
    """Why uv sync, uv run or a bare npm install may resolve again, else None: no
    manifest from cwd up, no lockfile beside it, or a manifest changed after it: the
    one beside it or any below it (workspace members), outside dot-folders and
    _NOT_MEMBERS. A linked folder or one that cannot be read is not compared, so
    that is not checked too. Best effort: it reads file times, so touching the
    lockfile after an edit defeats it."""
    folder = next((f for f in (cwd, *cwd.parents) if (f / parsed.manifest).is_file()), None)
    lockfile = folder and next((folder / n for n in parsed.lock if (folder / n).is_file()), None)
    tail = (
        "so the lockfile may be re-resolved. Update the lockfile and let the CI check read "
        "it, or check it with buckthorn"
    )
    if folder is None:
        return f"no {parsed.manifest} was found here, {tail}"
    if lockfile is None:
        return f"{parsed.manifest} has no {parsed.lock[0]} beside it, {tail}"
    try:
        locked_at = lockfile.stat().st_mtime_ns
    except OSError:
        return f"{lockfile.name} could not be read, {tail}"
    manifests = folders = 0
    errors: list[OSError] = []
    for top, dirs, names in os.walk(folder, onerror=errors.append):
        if errors:
            return f"a folder below {lockfile.name} could not be read, {tail}"
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in _NOT_MEMBERS]
        if any(os.path.islink(os.path.join(top, d)) for d in dirs):
            # os.walk does not follow it, so a manifest behind it would go unread.
            return f"a folder below {lockfile.name} is a symlink, {tail}"
        folders += 1
        manifests += parsed.manifest in names
        if folders > MAX_FOLDERS or manifests > MAX_MANIFESTS:
            return f"the project is too large to compare every {parsed.manifest}, {tail}"
        if parsed.manifest not in names:
            continue
        path = Path(top) / parsed.manifest
        try:
            changed = path.stat().st_mtime_ns > locked_at
        except OSError:
            changed = True
        if changed:
            shown = _short(path.relative_to(folder).as_posix())
            return f"{shown} changed after {lockfile.name}, {tail}"
    if errors:  # the last folder os.walk tried
        return f"a folder below {lockfile.name} could not be read, {tail}"
    return None


def _unchecked_here(
    parsed: Parsed, cwd: Path, environ: dict[str, str], manifest_keys: bool = True
) -> str | None:
    """Why what the tool installs here may not be the release guard checks: a
    setting in the environment, in a config file in any folder from cwd up to the
    project root, or in the user's own config files. Names the file, never what is
    in it. manifest_keys: also pyproject.toml's [tool.*] settings and the Pipfile's
    sources (not for a lockfile install: the lockfile-age rule covers an edit)."""
    folders = _config_folders(cwd, environ)
    home = Path(environ.get("HOME") or Path.home())
    xdg = environ.get("XDG_CONFIG_HOME")

    def user_configs(in_home: tuple[str, ...], in_xdg: tuple[str, ...]) -> list[tuple[Path, str]]:
        """(path, as shown) of the user's own config files."""
        found = [(home / c, f"~/{c}") for c in in_home]
        return found + [(Path(xdg) / c, f"$XDG_CONFIG_HOME/{c}") for c in in_xdg if xdg]

    for name in sorted(environ):
        if _TLS_ENV.fullmatch(name.upper()):
            return f"{name} is set, so downloads may not come from where guard read them"
    if parsed.tool == "npm":
        for name in sorted(environ):
            if name.upper().startswith(_NPM_ENV):
                return f"{name} is set, so the install may not be what was checked"
        for folder in folders:
            for config in _NPM_CONFIG:
                if os.path.lexists(folder / config) and _npm_config_redirects(folder / config):
                    where = _short(str(folder))
                    return f"{config} in {where} may set a registry or change what is installed"
        for path, shown in user_configs(_HOME_NPM, _XDG_NPM):
            if os.path.lexists(path) and _npm_config_redirects(path):
                return f"{shown} may set a registry or change what is installed"
        return None
    for name in sorted(environ):
        risky = name.startswith(("PIP_", "UV_")) and not (
            name in _SAFE_ENV or name.startswith("UV_CONCURRENT_")
        )
        if risky or (parsed.tool in _TOOL_ENV and name.startswith(_TOOL_ENV[parsed.tool])):
            return f"{name} is set, so the install may not be what was checked"
    for folder in folders:
        for config in (*_CONFIG_FILES, *_TOOL_CONFIG.get(parsed.tool, ())):
            if os.path.lexists(folder / config):
                where = _short(str(folder))
                return f"{config} is in {where} and can change where packages come from"
        if manifest_keys and (why := _tool_settings(folder / "pyproject.toml", parsed.tool)):
            return why
        if manifest_keys and parsed.tool == "pipenv":
            if why := _pipfile_sources(folder / "Pipfile"):
                return why
    pip_configs = user_configs(_HOME_PIP, (_XDG_PIP,))
    if parsed.tool == "pip":
        # pip also reads pip.conf in the environment it runs in.
        if environ.get("VIRTUAL_ENV"):
            pip_configs.append((Path(environ["VIRTUAL_ENV"]) / "pip.conf", "$VIRTUAL_ENV/pip.conf"))
        if parsed.venv:
            # ~/venv/bin/pip: the shell expands ~ (as HOME here); ~user is read as written.
            venv = parsed.venv
            venv = str(home) + venv[1:] if venv == "~" or venv.startswith("~/") else venv
            pip_configs.append((cwd / venv / "pip.conf", f"{_short(parsed.venv)}/pip.conf"))
    for path, shown in pip_configs:
        if os.path.lexists(path) and _pip_conf_redirects(path):
            return f"{shown} may set a package index"
    for path, shown in user_configs((_HOME_UV,), (_XDG_UV,)):
        if os.path.lexists(path) and _uv_toml_redirects(path):
            return f"{shown} may set a package index"
    return None


def _config_folders(cwd: Path, environ: dict[str, str]) -> list[Path]:
    """cwd and each folder above it up to the project root (CLAUDE_PROJECT_DIR, else
    the git root, else cwd). If cwd is not inside the root: every folder above cwd,
    and the root."""
    root = project_root(environ, cwd)
    up = [cwd, *cwd.parents]
    if root in up:
        return up[: up.index(root) + 1]
    return [*up, root]


def _read_config(path: Path) -> bytes | None:
    """A config file's bytes, or None when it is a symlink, not a regular file, too
    large or unreadable (then it is taken to redirect)."""
    try:
        if path.is_symlink() or not path.is_file():
            return None
        with path.open("rb") as fh:
            data = fh.read(MAX_REQUIREMENTS_BYTES + 1)
    except OSError:
        return None
    return data if len(data) <= MAX_REQUIREMENTS_BYTES else None


def _npm_config_redirects(path: Path) -> bool:
    """Whether an npm, yarn, pnpm or bun config file can send an install elsewhere or
    change which version it picks, or cannot be read. .npmrc, .yarnrc and pnpm's rc:
    any key not on a short safe-list. .yarnrc.yml: any line but a plain top-level
    `key: value` with a key on its safe-list. bunfig.toml: [install] registry, scopes
    or minimumReleaseAge, or a top-level preload. .pnpmfile.cjs: always (it is code)."""
    data = _read_config(path)
    if data is None or path.name == ".pnpmfile.cjs":
        return True
    try:
        text = data.decode("utf-8")
        if path.name.endswith("bunfig.toml"):
            document = tomllib.loads(text)
            install = document.get("install", {})
            return (
                "preload" in document
                or not isinstance(install, dict)
                or bool({"registry", "scopes", "minimumReleaseAge"} & set(install))
            )
    except (ValueError, RecursionError):  # not UTF-8, not TOML
        return True
    if path.name == ".yarnrc.yml":
        for line in text.splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            # No nesting, quoting, escapes, anchors or tags: a key read as written.
            match = re.fullmatch(r"([A-Za-z]+):[ \t]+[\w./~+-]+[ \t]*(#.*)?", line)
            if not match or match.group(1) not in _YARNRC_YML_SAFE:
                return True
        return False
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        # .npmrc is key=value; .yarnrc is key value, either may be quoted.
        key = re.split(r"[\s=]", line, maxsplit=1)[0].strip("\"'").lower()
        if key not in _NPMRC_SAFE and not key.startswith(_NPMRC_SAFE_PREFIX):
            return True
    return False


def _pip_conf_redirects(path: Path) -> bool:
    """Whether a pip.conf sets an index, find-links, a constraint or --pre, or cannot be read."""
    data = _read_config(path)
    if data is None:
        return True
    try:
        lines = data.decode("utf-8").splitlines()
    except ValueError:
        return True
    for line in lines:
        key = line.partition("=")[0].partition(":")[0].strip().lower().replace("_", "-")
        if key in _PIP_KEYS:
            return True
    return False


def _uv_toml_redirects(path: Path) -> bool:
    """Whether a uv.toml sets an index or another uv setting that changes what is installed."""
    data = _read_config(path)
    if data is None:
        return True
    try:
        document = tomllib.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        return True
    return bool(_UV_KEYS & set(document))


def _tool_settings(path: Path, tool: str) -> str | None:
    """Why a pyproject.toml's [tool.uv], [tool.poetry] or [tool.pdm] can change what
    that tool installs, else None."""
    keys = _TOOL_KEYS.get(tool)
    if not keys or not os.path.lexists(path):
        return None
    data = _read_config(path)
    if data is None:
        return "pyproject.toml could not be read"
    try:
        document = tomllib.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):  # TOMLDecodeError and UnicodeDecodeError are ValueErrors
        return "pyproject.toml could not be read"
    section = document.get("tool")
    table = section.get(tool) if isinstance(section, dict) else None
    if table is None:
        return None
    if not isinstance(table, dict):
        return f"pyproject.toml has a [tool.{tool}] that could not be read"
    if found := sorted(keys & set(table)):
        return (
            f"pyproject.toml sets [tool.{tool}] {found[0]}, which can change what {tool} installs"
        )
    return None


def _pipfile_sources(path: Path) -> str | None:
    """Why a Pipfile can send pipenv elsewhere than PyPI, else None."""
    if not os.path.lexists(path):
        return None
    data = _read_config(path)
    if data is None:
        return "Pipfile could not be read"
    try:
        sources = tomllib.loads(data.decode("utf-8")).get("source", [])
    except (ValueError, RecursionError):
        return "Pipfile could not be read"
    if not isinstance(sources, list) or any(
        not isinstance(s, dict) or s.get("url") not in _PYPI_SIMPLE for s in sources
    ):
        return "Pipfile names a package source other than PyPI"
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
    targets: list[str], guard_args: list[str], allowlist: Path | None, timeout: float
) -> dict:
    """guard in its own process, so a hang or a crash is contained. -I (isolated)
    ignores PYTHONPATH and the other PYTHON* variables, user site-packages and the
    cwd, so a buckthorn/ folder in the project is never imported in its place.
    _NotChecked when the extras asked for add more packages than guard was let check."""
    command = [sys.executable, "-I", "-m", "buckthorn", "guard", "--json", "--resolve-unpinned"]
    command += guard_args
    if allowlist:
        command += ["--allowlist", str(allowlist)]
    command += ["--", *targets]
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
        if report.get("too_many") is True:
            raise _NotChecked(f"{report['error']}; check them with buckthorn guard")
        raise _CouldNot(report["error"])
    decision = report.get("decision") if isinstance(report, dict) else None
    if decision not in guard.EXIT_CODES or done.returncode != guard.EXIT_CODES[decision]:
        raise _CouldNot(f"guard's answer could not be read (exit {done.returncode})")
    packages = report.get("packages")
    if (
        not isinstance(packages, list)
        or len(packages) < len(targets)
        or not all(isinstance(p, dict) for p in packages)
    ):
        raise _CouldNot("guard's answer could not be read")
    return report


def _explain(report: dict, allowlist: Path | None, origins: dict[str, str]) -> str:
    """Plain text: each package not allowed, why it was included (a requirements file,
    another package's extras), its findings, and how to accept them."""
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
        if p.get("required_by"):
            label += f" (dependency of {p['required_by']})"
        elif p.get("input") in origins:
            label += f" ({origins[p['input']]})"
        shown = [f for f in p.get("findings", []) if f.get("severity") != "info"]
        # The reason is the first finding when there are findings: list them, once.
        lines.append(f"{_clip(label)}:" if shown else f"{_clip(label)}: {_clip(p.get('reason'))}")
        for f in shown[:MAX_FINDINGS]:
            where = f"{f['path']}:{f['line']}" if f.get("line") else f["path"]
            lines.append(f"- {_clip(f['rule'])} at {_clip(where)}: {_clip(f['message'])}")
        if len(shown) > MAX_FINDINGS:
            lines.append(f"- and {len(shown) - MAX_FINDINGS} more")
        npm = p.get("source") == "npm"
        if p.get("resolved_from") and npm:
            lines.append(
                f"{_clip(p['version'])} was checked: the version "
                f"{_clip(p['resolved_from'])} names on npm now. A later one could differ."
            )
        elif p.get("resolved_from"):
            lines.append(
                f"{_clip(p['version'])} was checked: the newest release "
                f"{_clip(p['resolved_from'])} allows on PyPI now. A later release could differ."
            )
        if p.get("version") and any(f["rule"] not in COVERAGE_RULE_IDS for f in shown):
            spec = f"npm:{p['name']}@{p['version']}" if npm else f"{p['name']}=={p['version']}"
            accept.append(shlex.quote(_clip(spec)))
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
            "permissionDecisionReason": _clip(_scrub(reason), MAX_REASON),
        }
    }


def _scrub(text: str) -> str:
    """Every URL cut to its scheme and host, so no credential or token in a URL in a
    command, a file name or guard's report reaches the message."""
    # The user part runs to the last @ before the path: a password can hold an @.
    return re.sub(r"([A-Za-z][A-Za-z0-9+.-]*://)(?:[^/\s]*@)?([^/\s:?#@]*)\S*", r"\1\2", text)


def _shown(arg: str) -> str:
    """An argument for a message, unless it can hold a credential (user:token@host)."""
    return "an argument" if re.search(r"://|:[^@\s]*@", arg) else _short(arg)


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


def entries(mode: str | None = None) -> list[tuple[str, dict]]:
    """(matcher, handler) for each group written: Bash installs, then file edits."""
    return [("Bash", entry(mode)), (EDIT_MATCHER, entry(mode) | {"timeout": EDIT_TIMEOUT})]


def install(path: Path, mode: str | None, force: bool, dry_run: bool) -> int:
    """0 written or already set up, 1 a different buckthorn entry is there (no --force),
    2 (InputError) a settings file that is not JSON, or a symlink. An install with
    only the Bash entry this would write is upgraded without --force."""
    old_text, settings = _load(path)
    wanted = entries(mode)
    found = _ours(settings)
    if found == wanted:
        print(f"buckthorn: the hook is already set up in {path}")
        return 0
    if found and found != wanted[:1] and not force:
        print(
            f"buckthorn: {path} has a different buckthorn hook entry; --force replaces it",
            file=sys.stderr,
        )
        return 1
    _remove_ours(settings)
    hooks = settings.setdefault("hooks", {})
    groups = hooks.setdefault("PreToolUse", [])
    groups.extend({"matcher": matcher, "hooks": [handler]} for matcher, handler in wanted)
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
            "Bash call and every file edit (Edit, Write, MultiEdit, NotebookEdit) while the "
            "hook cannot start.",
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
