"""buckthorn guard: allow, warn or block, from what scan and check already find.

A policy on top of the verdict. No new analysis: each input is read the way
`scan` (a wheel, sdist or folder), `check` (a lockfile or MCP config) or `diff`
(name==version from PyPI) reads it, the allowlist is applied the same way, and
the verdict is mapped to a decision by decide(). Nothing is cached between runs.
With an OSV snapshot (see osv.py), a name==version spec or lockfile pin it names
as known malware is blocked without being downloaded.
"""

from __future__ import annotations

import os
import re
import time
from importlib.metadata import version
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from buckthorn import lock, osv
from buckthorn.cli import (
    InputError,
    _apply_allowlist,
    _check_lockfile,
    _known_malware,
    _ordered,
    _package_of,
    _printable,
    artifacts,
    scan_file,
)
from buckthorn.findings import COVERAGE_RULE_IDS, Result, Severity
from buckthorn.scan import SCAN_SUFFIXES

SCHEMA_VERSION = 1  # raised when a key changes meaning or goes away
MODES = ("block", "warn")
DEFAULT_MODE = "block"
MODE_ENV = "BUCKTHORN_GUARD_MODE"
EXIT_CODES = {"allow": 0, "block": 1, "warn": 3}  # 2 is a usage or input error, as elsewhere
_RANK = {"allow": 0, "warn": 1, "block": 2}
# File names check reads, so a bare uv.lock is a file, never a package spec.
_CHECKED_NAMES = (
    "uv.lock",
    "poetry.lock",
    "mcp.json",
    "claude_desktop_config.json",
    *lock.NPM_LOCKFILES,
    *lock.NUGET_LOCKFILES,
)
_DIRECT_URL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\s*(\[[^\]]*\])?\s*@")


def resolve_mode(cli_mode: str | None) -> str:
    """--mode, else BUCKTHORN_GUARD_MODE, else block. An unknown value is an error."""
    source = "--mode" if cli_mode else MODE_ENV
    mode = cli_mode or os.environ.get(MODE_ENV) or DEFAULT_MODE
    if mode not in MODES:
        raise InputError(f"{source}={mode!r}: must be one of {', '.join(MODES)}")
    return mode


def decide(
    verdict: str, mode: str, allow_not_verified: bool = False, known_malware: bool = False
) -> str:
    """The decision table, in full:

    known malware (OSV)      -> block, in either mode: a fact, not a heuristic
    clean (info notes only)  -> allow
    flagged                  -> block in block mode, warn in warn mode
    not_verified             -> as flagged; warn (never allow) with allow_not_verified
    anything else            -> block (fail closed)
    """
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}")
    if known_malware:
        return "block"
    if verdict == "clean":
        return "allow"
    if verdict == "not_verified" and allow_not_verified:
        return "warn"
    if verdict in ("flagged", "not_verified"):
        return mode
    return "block"


def run(
    targets: list[str],
    mode: str = DEFAULT_MODE,
    allow_not_verified: bool = False,
    allowlist: list[dict[str, str]] | None = None,
    cache_dir: Path | None = None,
    verbose: bool = False,
    osv_state: osv.State | None = None,
) -> dict:
    """Read every target, apply the allowlist, and return the guard report.

    InputError for input that names nothing (no targets, a missing file, an
    unknown lockfile) or an unknown mode. verbose prints each download to stderr.
    osv_state is the known-malware snapshot for this run; None is disabled.
    """
    if not targets:
        raise InputError("nothing to guard: give a file, folder or name==version")
    if mode not in MODES:
        raise InputError(f"mode {mode!r}: must be one of {', '.join(MODES)}")
    started = time.monotonic()
    osv_state = osv_state or osv.State("disabled")
    known_malware = _known_malware(osv_state, allowlist or [])
    entries: list[tuple[str, str, str, str, Result]] = []  # (input, source, name, version, -)
    for target in targets:
        if osv_state.not_consulted:  # fail closed: nothing is read or fetched
            entries.append(_not_consulted(target, osv_state))
        else:
            entries.extend(_read(target, cache_dir, verbose, known_malware))
    _apply_allowlist([result for *_, result in entries], allowlist or [])
    packages = []
    for given, source, name, release, result in entries:
        known = any(f.rule_id == osv.RULE for f in result.findings)
        decision = decide(result.verdict, mode, allow_not_verified, known)
        packages.append(
            {
                "name": name or None,
                "version": release or None,
                "input": given,
                "source": source,
                "path": result.path,
                "sha256": result.sha256 or None,
                "verdict": result.verdict,
                "decision": decision,
                "reason": _reason(result) if decision != "allow" else None,
                "findings": [_finding(f) for f in _ordered(result.findings)],
                "allowed": [_finding(f) | {"reason": why} for f, why in result.allowed],
            }
        )
    decisions = [p["decision"] for p in packages]
    decision = max(decisions, key=_RANK.__getitem__)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": "buckthorn",
        "version": version("buckthorn"),
        "decision": decision,
        # The first block's reason, else the first warn's; None on allow.
        "reason": next(p["reason"] for p in packages if p["decision"] == decision),
        "mode": mode,
        "allow_not_verified": allow_not_verified,
        "osv": osv_state.to_json(),
        "packages": packages,
        "summary": {
            "checked": len(packages),
            "allow": decisions.count("allow"),
            "warn": decisions.count("warn"),
            "block": decisions.count("block"),
            "seconds": round(time.monotonic() - started, 3),
        },
    }


def is_local(target: str) -> bool:
    """A file or folder, decided from the text alone, before the filesystem is touched,
    so a file planted in the cwd and named like a spec is never read in its place."""
    if _DIRECT_URL.match(target):
        return False  # name @ url: a spec, though the URL has slashes
    name = re.split(r"[\\/]", target)[-1].lower()
    return (
        "/" in target
        or "\\" in target
        or target.startswith(".")
        or name.endswith(SCAN_SUFFIXES + (".txt", ".in"))
        or name in _CHECKED_NAMES
    )


def _read(
    target: str, cache_dir: Path | None, verbose: bool, known_malware: lock.KnownMalware
) -> list[tuple[str, str, str, str, Result]]:
    """source is "file" (a local artifact or folder), "lockfile" or "pypi" (name==version)."""
    if not is_local(target):
        return [_release(target, cache_dir, known_malware)]
    path = Path(target)
    if path.is_dir():
        source, results = "file", [scan_file(p) for p in artifacts([path])]
    elif path.is_file() and path.name.lower().endswith(SCAN_SUFFIXES):
        source, results = "file", [scan_file(path)]
    elif path.is_file():
        source = "lockfile"
        results = _check_lockfile(
            path,
            cache_dir,
            all_files=False,
            show_progress=verbose,
            known_malware=known_malware,
        )
    else:
        raise InputError(f"{target}: no such file or folder")
    if not results:
        return [(target, source, "", "", lock._gap(target, "", f"nothing to check in {target}"))]
    return [(target, source, *_package_of(r), r) for r in results]


def _not_consulted(target: str, state: osv.State) -> tuple[str, str, str, str, Result]:
    """A target left unread, not_verified, because the OSV snapshot in use could not be read."""
    path = Path(target)
    if not is_local(target):
        source = "pypi"
    elif path.is_dir() or path.name.lower().endswith(SCAN_SUFFIXES):
        source = "file"
    elif path.is_file():
        source = "lockfile"
    else:
        raise InputError(f"{target}: no such file or folder")
    return target, source, "", "", lock._gap(target, "", state.message or "")


def _release(
    spec: str, cache_dir: Path | None, known_malware: lock.KnownMalware
) -> tuple[str, str, str, str, Result]:
    """name==version, looked up in the OSV snapshot, then fetched from PyPI and
    hash-checked. Known malware is not fetched. Anything that cannot be fetched
    or read is not_verified, with the reason."""
    try:
        requirement = Requirement(spec)
    except InvalidRequirement:
        raise InputError(f"{spec}: not a package spec (give a folder as ./{spec})") from None
    name = requirement.name
    if requirement.url:
        message = "a direct URL, not a PyPI release; not fetched"
        return spec, "pypi", name, "", lock._gap(spec, "", message)
    specifiers = list(requirement.specifier)
    pinned = len(specifiers) == 1 and specifiers[0].operator in ("==", "===")
    release = specifiers[0].version if pinned else ""
    if not pinned or "*" in release:
        message = "not pinned to one version (name==version), so it was not fetched or read"
        return spec, "pypi", name, "", lock._gap(spec, "", message)
    known = known_malware("pypi", name, release)
    if lock.stops_download(known):
        return spec, "pypi", name, release, Result(f"{name}=={release}", "", known)
    try:
        result = lock.scan_release(name, release, cache_dir=cache_dir)
    except lock.FetchError as exc:
        result = lock._gap(spec, "", f"could not fetch from PyPI: {exc}")
    (result,) = lock.with_known([result], known)
    return spec, "pypi", name, release, result


def _line(f) -> int | None:
    return f.metadata.get("line") or (f.metadata.get("lines") or [None])[0]


def _finding(f) -> dict:
    return {
        "rule": f.rule_id,
        "severity": f.severity.value,
        "path": f.file_path,
        "line": _line(f),
        "message": f.message,
    }


def _reason(result: Result) -> str:
    """The finding that set the verdict: the most severe detection, else the first gap."""
    ordered = _ordered(result.findings)
    detections = [
        f for f in ordered if f.severity != Severity.INFO and f.rule_id not in COVERAGE_RULE_IDS
    ]
    gaps = [f for f in ordered if f.rule_id in COVERAGE_RULE_IDS]
    top = (detections or gaps or ordered or [None])[0]
    if top is None:
        return f"verdict {result.verdict}"
    where = f"{top.file_path}:{_line(top)}" if _line(top) else top.file_path
    if top in detections:
        return f"{top.rule_id} at {where}, {top.message.rstrip('.')}"
    return f"not fully read ({top.rule_id}): {top.message.rstrip('.')}"


def text_lines(report: dict, verbose: bool = False) -> list[str]:
    """One line per block or warn. Allow is silent unless verbose."""
    lines = []
    for p in report["packages"]:
        if p["decision"] == "allow":
            continue
        label = f"{p['name']} {p['version']}" if p["name"] and p["version"] else p["path"]
        verb = "blocked" if p["decision"] == "block" else "warning on"
        line = f"buckthorn: {verb} {label}. {p['reason']}."
        if p["decision"] == "block" and p["source"] == "pypi":
            line += " Buckthorn did not install it."
        lines.append(_printable(line))
    if verbose:
        n = report["summary"]["checked"]
        seconds = report["summary"]["seconds"]
        lines.append(f"buckthorn: checked {n} package{'s' if n != 1 else ''} in {seconds:.1f} s")
    return lines
