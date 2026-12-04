"""buckthorn guard: allow, warn or block, from what scan and check already find.

A policy on top of the verdict. No new analysis: each input is read the way
`scan` (a wheel, sdist or folder), `check` (a lockfile or MCP config) or `diff`
(name==version from PyPI) reads it, or an npm:name@version from the npm
registry as `check` reads a package-lock.json's tarballs, the allowlist is applied the same way, and
the verdict is mapped to a decision by decide(). Nothing is cached between runs.
With an OSV snapshot (see osv.py), a name==version spec or lockfile pin it names
as known malware is blocked without being downloaded.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import time
from importlib.metadata import version
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from buckthorn import lock, mcp_config, osv
from buckthorn.cli import (
    InputError,
    _apply_allowlist,
    _baseline,
    _check_lockfile,
    _known_malware,
    _ordered,
    _package_of,
    _printable,
    _write,
    artifacts,
    scan_file,
)
from buckthorn.findings import COVERAGE_RULE_IDS, Finding, Result, Severity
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


class TooMany(InputError):
    """Extras add more dependencies than max_extra_deps: nothing was checked."""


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
    resolve_unpinned: bool = False,
    write_allowlist: Path | None = None,
    max_extra_deps: int | None = None,
    osv_state: osv.State | None = None,
    min_age: tuple[float, str] = (0.0, ""),
) -> dict:
    """Read every target, apply the allowlist, and return the guard report.

    InputError for input that names nothing (no targets, a missing file, an
    unknown lockfile) or an unknown mode. verbose prints each download to stderr.
    resolve_unpinned checks a spec that is not name==version at the newest release
    on PyPI it allows. write_allowlist accepts every finding left, as
    scan --write-allowlist does (OSError if the file cannot be written).
    A PyPI spec with extras also checks each direct dependency the extras add,
    as an unpinned spec; TooMany when that is more than max_extra_deps in all.
    osv_state is the known-malware snapshot for this run; None is disabled.
    min_age is the release-age hold, (seconds, as given): a release younger than it
    is flagged and not fetched, and an unpinned PyPI spec resolves to the newest
    release old enough. (0.0, "") is none.
    osv.SnapshotError, before anything is read or fetched, when it is in use but
    cannot be consulted for these targets.
    """
    if not targets:
        raise InputError("nothing to guard: give a file, folder or name==version")
    if mode not in MODES:
        raise InputError(f"mode {mode!r}: must be one of {', '.join(MODES)}")
    started = time.monotonic()
    osv_state = osv_state or osv.State("disabled")
    osv_state.require({e for target in targets for e in _ecosystems(target)})
    hold = lock.release_age_hold(*min_age) if min_age[0] else None
    known_malware = _known_malware(osv_state, allowlist or [], hold)
    unheld = _known_malware(osv_state, allowlist or []) if hold else known_malware
    older_than = time.time() - min_age[0] if min_age[0] else None
    # (input, source, name, version, result, the spec whose extras added it)
    entries: list[tuple[str, str, str, str, Result, str | None]] = []
    added: list[tuple[str, str]] = []  # (dependency spec, the spec whose extras add it)
    for target in targets:
        read, deps = _read(
            target, cache_dir, verbose, known_malware, resolve_unpinned, older_than, unheld
        )
        entries.extend((*entry, None) for entry in read)
        added.extend((dep, target) for dep in deps)
    if max_extra_deps is not None and len(added) > max_extra_deps:
        raise TooMany(
            f"the extras asked for add {len(added)} dependencies, more than the "
            f"{max_extra_deps} checked at once; nothing was checked"
        )
    for dep, required_by in added:
        entries.append(
            (*_release(dep, cache_dir, known_malware, resolve_unpinned, older_than)[0], required_by)
        )
    _mark_joined(entries)
    results = [entry[4] for entry in entries]
    _apply_allowlist(results, allowlist or [])
    if write_allowlist:
        accepted = _baseline(results)
        text = json.dumps({"allow": (allowlist or []) + accepted}, indent=2) + "\n"
        _write(write_allowlist, text)
        _apply_allowlist(results, accepted)
    packages = []
    for given, source, name, release, result, required_by in entries:
        known = any(f.rule_id == osv.RULE for f in result.findings)
        decision = decide(result.verdict, mode, allow_not_verified, known)
        packages.append(
            {
                "name": name or None,
                "version": release or None,
                "input": given,
                "source": source,
                # The spec an unpinned input was resolved from (null when pinned): version
                # is the newest release it allowed (PyPI), or the dist-tag's version (npm),
                # when checked; a later one could differ.
                "resolved_from": given if release and _resolved(given, source, release) else None,
                # The spec with extras that added this dependency, else null.
                "required_by": required_by,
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


def _mark_joined(entries: list[tuple[str, str, str, str, Result, str | None]]) -> None:
    """A PyPI package named more than once in one run (as targets, or added by
    extras) with different versions, ranges, extras or markers: pip joins them and
    may install a version none of them picks alone, so each is not_verified."""
    ways: dict[str, set[str]] = {}
    for given, source, *_ in entries:
        if source == "pypi":
            requirement = Requirement(given)
            key = f"{sorted(requirement.extras)}{requirement.specifier}{requirement.marker}"
            ways.setdefault(canonicalize_name(requirement.name), set()).add(key)
    for given, source, _, _, result, _ in entries:
        name = canonicalize_name(Requirement(given).name) if source == "pypi" else ""
        if len(ways.get(name, ())) > 1:
            message = (
                f"{name} is asked for in {len(ways[name])} different ways in this install; "
                "pip joins them and may install a version none of them picks alone"
            )
            result.findings.append(Finding("BKT-LOCK-002", message, Severity.INFO, given))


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


Entry = tuple[str, str, str, str, Result]  # (input, source, name, version, result)


def _read(
    target: str,
    cache_dir: Path | None,
    verbose: bool,
    known_malware: lock.KnownMalware,
    resolve_unpinned: bool = False,
    older_than: float | None = None,
    unheld: lock.KnownMalware | None = None,
) -> tuple[list[Entry], list[str]]:
    """The entries for one target, and the specs of the dependencies its extras add.
    unheld is known_malware without the release-age hold, for npm lockfiles (npm
    gives a release's time only in its whole registry document).
    source is "file" (a local artifact or folder), "lockfile", "pypi" (name==version)
    or "npm" (npm:name@version)."""
    if target.startswith("npm:"):
        return [_npm_release(target, cache_dir, known_malware)], []
    if not is_local(target):
        entry, deps = _release(target, cache_dir, known_malware, resolve_unpinned, older_than)
        return [entry], deps
    path = Path(target)
    if path.is_dir():
        source, results = "file", [scan_file(p) for p in artifacts([path])]
    elif path.is_file() and path.name.lower().endswith(SCAN_SUFFIXES):
        source, results = "file", [scan_file(path)]
    elif path.is_file():
        source = "lockfile"
        npm = path.name in lock.NPM_LOCKFILES
        if npm and unheld is not None and unheld is not known_malware:
            note = "the release-age hold is not applied to npm lockfiles"
            print(f"buckthorn: {_printable(str(path))}: {note}", file=sys.stderr)
        results = _check_lockfile(
            path,
            cache_dir,
            all_files=False,
            show_progress=verbose,
            known_malware=unheld if npm and unheld is not None else known_malware,
            held=unheld is not None and unheld is not known_malware,
        )
    else:
        raise InputError(f"{target}: no such file or folder")
    if not results:
        return [
            (target, source, "", "", lock._gap(target, "", f"nothing to check in {target}"))
        ], []
    return [(target, source, *_package_of(r), r) for r in results], []


def _pinned(spec: str) -> str:
    """The version of name==version or name===version, else ""."""
    try:
        specifiers = list(Requirement(spec).specifier)
    except InvalidRequirement:
        return ""
    if len(specifiers) == 1 and specifiers[0].operator == "===":
        return specifiers[0].version
    if len(specifiers) == 1 and specifiers[0].operator == "==":
        return "" if "*" in specifiers[0].version else specifiers[0].version
    return ""


def _ecosystems(target: str) -> set[str]:
    """The OSV ecosystems a target is looked up in, decided as _read decides what it is."""
    if target.startswith("npm:"):
        return {"npm"}
    if not is_local(target):
        return {"pypi"}
    path = Path(target)
    if path.is_dir() or path.name.lower().endswith(SCAN_SUFFIXES):
        return set()
    return lock.ecosystems(path)


def _release(
    spec: str,
    cache_dir: Path | None,
    known_malware: lock.KnownMalware,
    resolve_unpinned: bool = False,
    older_than: float | None = None,
) -> tuple[Entry, list[str]]:
    """name==version, looked up in the OSV snapshot, then fetched from PyPI and
    hash-checked. Known malware is not fetched. Anything that cannot be fetched
    or read is not_verified, with the reason. With resolve_unpinned, any
    other spec is checked at the newest release on PyPI it allows, picked as an
    MCP config's are (not yanked, no pre-release unless only those match).
    Also the specs of the direct dependencies its extras add, if it has extras."""
    try:
        requirement = Requirement(spec)
    except InvalidRequirement:
        raise InputError(f"{spec}: not a package spec (give a folder as ./{spec})") from None
    name = requirement.name
    if requirement.url:
        message = "a direct URL, not a PyPI release; not fetched"
        return (spec, "pypi", name, "", lock._gap(spec, "", message)), []
    release = _pinned(spec)
    if not release and not resolve_unpinned:
        message = "not pinned to one version (name==version), so it was not fetched or read"
        return (spec, "pypi", name, "", lock._gap(spec, "", message)), []
    try:
        checked = release or mcp_config._newest(requirement, lock.fetch_url, older_than)
    except lock.FetchError as exc:
        gap = lock._gap(spec, "", f"could not fetch from PyPI: {exc}")
        return (spec, "pypi", name, release, gap), []
    # Looked up at the version that will be fetched, a pin or the one chosen here.
    known = known_malware("pypi", name, checked)
    if lock.stops_download(known):
        return (spec, "pypi", name, checked, Result(f"{name}=={checked}", "", known)), []
    try:
        # A version chosen here skips yanked files, as pip's choice does; a pin does not.
        result = lock.scan_release(
            name, checked, cache_dir=cache_dir, skip_yanked=not release, match_python=True
        )
    except lock.FetchError as exc:
        gap = lock._gap(spec, "", f"could not fetch from PyPI: {exc}")
        (gap,) = lock.with_known([gap], known)
        return (spec, "pypi", name, release, gap), []
    (result,) = lock.with_known([result], known)
    deps: list[str] = []
    if requirement.extras:
        deps, why = _extra_deps(requirement, checked, cache_dir, skip_yanked=not release)
        if why:
            message = f"the dependencies its extras add could not be read: {why}"
            result.findings.append(Finding("BKT-LOCK-002", message, Severity.INFO, spec))
    return (spec, "pypi", name, checked, result), deps


def _extra_deps(
    requirement: Requirement, version: str, cache_dir: Path | None, skip_yanked: bool = False
) -> tuple[list[str], str | None]:
    """Specs of the direct dependencies the requested extras add to name==version on
    this Python, from its Requires-Dist, read as an MCP config's install set is.
    pkg[all] asking for pkg[fast] adds fast's too. Other packages' extras and
    dependencies are not followed. ([], why) when not known, or when the extras
    constrain one dependency more than once (pip joins the ranges, and may install a
    version neither alone picks). Metadata read from a file comes from the file guard
    checked: the same Python match and yanked rule."""
    with tempfile.TemporaryDirectory(prefix="buckthorn-") as tmp:
        resolver = mcp_config._Resolver(
            lock.fetch_url, cache_dir or Path(tmp), match_python=True, skip_yanked=skip_yanked
        )
        try:
            requires, why = resolver._dependency_strings(requirement.name, version)
        except mcp_config._SkipVersion as exc:
            return [], str(exc)
    if requires is None:
        return [], why
    try:
        deps = [Requirement(text) for text in requires]
    except InvalidRequirement:
        return [], "a dependency requirement could not be parsed"
    own = canonicalize_name(requirement.name)
    extras = frozenset(requirement.extras)
    while True:
        wanted = []
        for dep in deps:
            added = mcp_config._marker_applies(dep, extras)
            base = mcp_config._marker_applies(dep, frozenset())
            if added is None or base is None:
                return [], f"a marker on {dep.name} could not be evaluated"
            if added and not base:
                wanted.append(dep)
        # pkg[all] often asks for pkg[fast,db]: those extras are the package's own too.
        more = {e for d in wanted if canonicalize_name(d.name) == own for e in d.extras}
        if more <= extras:
            break
        extras |= more
    specs: list[str] = []
    named: set[str] = set()
    for dep in wanted:
        if canonicalize_name(dep.name) == own:
            continue
        if dep.url:
            return [], f"{dep.name} is a URL or a path, not a PyPI release"
        spec = f"{dep.name}{dep.specifier}"
        if spec in specs:
            continue
        if canonicalize_name(dep.name) in named:
            return [], f"the extras constrain {dep.name} more than once"
        named.add(canonicalize_name(dep.name))
        specs.append(spec)
    return specs, None


def _npm_release(target: str, cache_dir: Path | None, known_malware: lock.KnownMalware) -> Entry:
    """npm:name@version (or @tag, or no version: the latest tag) from registry.npmjs.org.
    A semver range, or anything that cannot be fetched or read, is not_verified."""
    try:
        name, wanted = lock.npm_spec(target.removeprefix("npm:"))
    except ValueError as exc:
        return target, "npm", "", "", lock._gap(target, "", f"{exc}; not fetched")
    try:
        version, result = lock.scan_npm_release(
            name, wanted, cache_dir=cache_dir, known_malware=known_malware
        )
    except lock.FetchError as exc:
        message = f"could not fetch from the npm registry: {exc}"
        return target, "npm", name, "", lock._gap(target, "", message)
    return target, "npm", name, version, result


def _resolved(given: str, source: str, release: str) -> bool:
    """Whether the version checked was picked here rather than named in the input."""
    if source == "pypi":
        return not _pinned(given)
    if source == "npm":
        return lock.npm_spec(given.removeprefix("npm:"))[1] != release
    return False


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
        if p["resolved_from"] and p["source"] == "npm":
            line += f" {p['version']} is the version {p['resolved_from']} names now."
        elif p["resolved_from"]:
            line += f" {p['version']} is the newest release {p['resolved_from']} allows now."
        if p["required_by"]:
            line += f" A dependency of {p['required_by']}."
        if p["decision"] == "block" and p["source"] in ("pypi", "npm"):
            line += " Buckthorn did not install it."
        lines.append(_printable(line))
    if verbose:
        n = report["summary"]["checked"]
        seconds = report["summary"]["seconds"]
        lines.append(f"buckthorn: checked {n} package{'s' if n != 1 else ''} in {seconds:.1f} s")
    return lines
