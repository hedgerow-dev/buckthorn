"""Check every artifact a lockfile pins: fetch it, check its hash, scan it.

Network goes only to pypi.org (the JSON API, to find the file a pinned hash
belongs to when the lockfile does not give its URL), files.pythonhosted.org
(the file itself), for package-lock.json and npm name@version registry.npmjs.org, and for
packages.lock.json and packages.config api.nuget.org, over https, with
redirects elsewhere refused. Nothing is read until its hash matches the
lockfile, except from packages.config, which pins no hash.
"""

from __future__ import annotations

import base64
import binascii
import concurrent.futures
import contextlib
import contextvars
import datetime
import functools
import hashlib
import http.client
import io
import json
import os
import platform
import posixpath
import re
import secrets
import ssl
import stat
import struct
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.tags import Tag, sys_tags
from packaging.utils import InvalidWheelFilename, canonicalize_name, parse_wheel_filename
from packaging.version import InvalidVersion, Version

from buckthorn import npm, nuget
from buckthorn.findings import Finding, Result, Severity, new_findings
from buckthorn.scan import (
    ARTIFACT_SUFFIXES,
    MAX_MEMBERS,
    MAX_TOTAL_BYTES,
    _sdist_stem,
    scan_artifact,
    sdist_metadata,
    split_artifact_name,
)

MAX_DOWNLOAD_BYTES = MAX_TOTAL_BYTES
MAX_INDEX_BYTES = 16 * 1024 * 1024
MAX_LOCKFILE_BYTES = 64 * 1024 * 1024
_MAX_WORKERS = 8
_MAX_REDIRECTS = 5
_ALLOWED_HOSTS = frozenset({"pypi.org", "files.pythonhosted.org"})
_NPM_HOSTS = frozenset({"registry.npmjs.org"})
_ALL_HOSTS = _ALLOWED_HOSTS | _NPM_HOSTS | frozenset({"api.nuget.org"})
NPM_LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
NPM_NAMED = ("", "http", "https")  # resolved URL schemes that keep npm's package names
_NUGET_HOSTS = frozenset({"api.nuget.org"})
NUGET_LOCKFILES = ("packages.lock.json", "packages.config")
_NUGET_FLAT = "https://api.nuget.org/v3-flatcontainer"
_NUGET_ID = re.compile(r"^[A-Za-z0-9_]+(?:[.-][A-Za-z0-9_]+)*$")
_NUGET_VERSION = re.compile(r"^(\d+(?:\.\d+){0,3})(-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
_PYPI_REGISTRY = "https://pypi.org/simple"
# Artifact file names are used as the last part of a cache path, so they must be plain.
_SAFE_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_LINKED = "cache entry is a link, not used"

Fetch = Callable[[str, int], bytes]
# (ecosystem, name, version) -> findings for a known malicious package (the OSV snapshot),
# each with metadata["allowlisted"] set if an allowlist entry covers it.
KnownMalware = Callable[[str, str, str], list[Finding]]


class FetchError(Exception):
    pass


@dataclass
class PinnedFile:
    sha256: str
    filename: str | None = None
    url: str | None = None


@dataclass
class Pin:
    name: str
    version: str
    files: list[PinnedFile] = field(default_factory=list)
    problem: str | None = None  # why this pin cannot be checked; reported as not_verified
    skip: bool = False  # the project itself or a local workspace member, not a dependency
    spec: str = ""  # a requirements line's spec as written: extras kept, marker dropped
    not_indexed: bool = False  # from git, a path or a URL: its name is not an index's

    @property
    def label(self) -> str:
        return f"{self.name}=={self.version}" if self.version else self.name


def is_lockfile(path: Path) -> bool:
    """True when path's name is a lockfile format Buckthorn checks."""
    return (
        path.name in ("uv.lock", "poetry.lock", *NPM_LOCKFILES, *NUGET_LOCKFILES)
        or path.suffix in (".txt", ".in")
        or path.name.startswith("requirements")
    )


def _diff_pin_entry(
    old_ver: str, old_results: list[Result], new_ver: str, new_results: list[Result]
) -> list[Result]:
    """Compare old and new Result sets for one upgraded package."""
    old_findings = [f for r in old_results for f in r.findings]
    old_paths = [r.path for r in old_results]
    out: list[Result] = []
    for nr in new_results:
        findings = new_findings(old_findings, nr.findings, old_ver, new_ver)
        if (
            old_paths
            and all(p.lower().endswith(".whl") for p in old_paths)
            and nr.path.lower().endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar", ".zip"))
        ):
            msg = (
                f"{old_paths[0]} installed as a wheel; {nr.path} is an sdist, "
                "so installing it now builds from source and runs install-time code"
            )
            findings.append(Finding("BKT-DIFF-001", msg, Severity.MEDIUM, nr.path))
        if findings:
            out.append(Result(nr.path, nr.sha256, findings))
    return out


def diff_lockfiles(
    old_path: Path,
    new_path: Path,
    fetch: Fetch | None = None,
    cache_dir: Path | None = None,
    progress: Callable[[str], None] | None = None,
    all_files: bool = False,
) -> list[Result]:
    """Compare two lockfiles: skip unchanged pins (0 fetches), fully check added
    pins, and report only new findings for upgraded pins."""
    fetch = fetch or fetch_url
    progress = progress or (lambda _: None)
    with tempfile.TemporaryDirectory(prefix="buckthorn-") as tmp:
        cache = cache_dir or Path(tmp)
        if new_path.name in NPM_LOCKFILES and old_path.name in NPM_LOCKFILES:
            return _diff_npm_locks(old_path, new_path, fetch, cache, progress, all_files)
        if new_path.name in NUGET_LOCKFILES and old_path.name in NUGET_LOCKFILES:
            return _diff_nuget_locks(old_path, new_path, fetch, cache, progress)
        if new_path.name not in (*NPM_LOCKFILES, *NUGET_LOCKFILES) and old_path.name not in (
            *NPM_LOCKFILES,
            *NUGET_LOCKFILES,
        ):
            return _diff_pypi_locks(old_path, new_path, fetch, cache, progress, all_files)
        return check(new_path, fetch=fetch, cache_dir=cache, progress=progress, all_files=all_files)


def _diff_pypi_locks(
    old_path: Path,
    new_path: Path,
    fetch: Fetch,
    cache: Path,
    progress: Callable[[str], None],
    all_files: bool,
) -> list[Result]:
    def key_of(pin: Pin) -> str:
        return re.sub(r"[-_.]+", "-", pin.name).lower()

    def fp_of(pin: Pin) -> tuple:
        return (
            key_of(pin),
            pin.version,
            pin.problem,
            tuple(sorted((f.sha256, f.filename or "", f.url or "") for f in pin.files)),
        )

    old_pins = [p for p in parse(old_path) if not p.skip]
    old_fps = {fp_of(p) for p in old_pins}
    old_by_name: dict[str, list[Pin]] = {}
    for p in old_pins:
        old_by_name.setdefault(key_of(p), []).append(p)
    results: list[Result] = []
    for pin in parse(new_path):
        if pin.skip or fp_of(pin) in old_fps:
            continue
        if pin.problem:
            results.append(_gap(pin.label, "", pin.problem))
            continue
        new_res = _check_pin(pin, fetch, cache, progress, all_files)
        prev_list = [p for p in old_by_name.get(key_of(pin), []) if not p.problem]
        if not prev_list:
            results.extend(new_res)
        else:
            old = prev_list[0]
            old_res = _check_pin(old, fetch, cache, lambda _: None, all_files)
            results.extend(_diff_pin_entry(old.version, old_res, pin.version, new_res))
    return results


def _entry_platform_fp(entry: dict) -> tuple[tuple[str, ...], tuple[str, ...]]:
    os_vals = tuple(sorted(str(v) for v in (entry.get("os") or [])))
    cpu_vals = tuple(sorted(str(v) for v in (entry.get("cpu") or [])))
    return os_vals, cpu_vals


def _npm_lock_map(path: Path) -> tuple[dict[str, tuple[str, str, str, dict]] | None, list[Result]]:
    """Map lock path -> (fingerprint, package name, version, raw entry) for npm lockfiles."""
    if path.name in ("yarn.lock", "pnpm-lock.yaml"):
        text = read_lockfile_text(path)
        entries, gaps = (
            _parse_yarn_lock(text) if path.name == "yarn.lock" else _parse_pnpm_lock(text)
        )
        if gaps:
            return None, gaps
        out: dict[str, tuple[str, str, str, dict]] = {}
        for idx, (n, v, e) in enumerate(entries):
            plat = _entry_platform_fp(e)
            fp = f"{n}\0{v}\0{e.get('resolved', '')}\0{e.get('integrity', '')}\0{plat}"
            out[f"{n}@{v}#{idx}"] = (fp, n, v, e)
        return out, []
    try:
        data = json.loads(read_lockfile_text(path))
    except RecursionError:
        raise ValueError("JSON nested too deeply to parse") from None
    packages = data.get("packages") if isinstance(data, dict) else None
    if not isinstance(packages, dict):
        return None, [_gap(path.name, "", "no 'packages' map (lockfileVersion 1?)")]
    by_key: dict[str, tuple[str, str, str, dict]] = {}
    for key, entry in sorted(packages.items()):
        if (
            not key
            or not isinstance(entry, dict)
            or entry.get("link")
            or "node_modules/" not in key
        ):
            continue
        name = str(entry.get("name") or key.rsplit("node_modules/", 1)[-1])
        version = str(entry.get("version", ""))
        integrity = str(entry.get("integrity", ""))
        resolved = str(entry.get("resolved", ""))
        plat = _entry_platform_fp(entry)
        fp = f"{name}\0{version}\0{resolved}\0{integrity}\0{plat}"
        by_key[key] = (fp, name, version, entry)
    return by_key, []


def _diff_npm_locks(
    old_path: Path,
    new_path: Path,
    fetch: Fetch,
    cache: Path,
    progress: Callable[[str], None],
    all_files: bool,
) -> list[Result]:
    old_map, _ = _npm_lock_map(old_path)
    new_map, gaps = _npm_lock_map(new_path)
    if new_map is None or old_map is None:
        return gaps or check(
            new_path, fetch=fetch, cache_dir=cache, progress=progress, all_files=all_files
        )
    here = npm_platform()
    old_fps = {fp for fp, _, _, _ in old_map.values()}
    old_by_name: dict[str, list[tuple[str, dict]]] = {}
    for _, (_, name, ver, entry) in old_map.items():
        if all_files or all(
            npm_allows(entry.get(field) or [], val)
            for field, val in zip(("os", "cpu"), here, strict=True)
        ):
            old_by_name.setdefault(name, []).append((ver, entry))
    results: list[Result] = []
    seen_sha: set[str] = set()
    fetched_at: dict[str, Path] = {}
    listed: dict[Path, dict[str, tuple[str, str]]] = {}
    off_platform: set[str] = set()

    def ensure_cached(name: str, ver: str, entry: dict, emit_progress: bool) -> Result | None:
        url, sha512 = entry.get("resolved"), _sha512_of(entry.get("integrity"))
        if url is None and sha512:
            base = name.rsplit("/", 1)[-1]
            url = f"https://registry.npmjs.org/{name}/-/{base}-{ver}.tgz"
        fetched = _npm_tarball(url)
        problem = _npm_entry_error(name, ver, url, sha512, fetched)
        if problem or fetched is None:
            return _gap(f"{name}=={ver}", "", problem or "")
        label = f"{name}-{ver}.tgz"
        if emit_progress:
            progress(label)
        return _fetch_and_scan(fetched[2], sha512, str(url), fetch, cache, "sha512", label)[0]

    for lock_key, (fp, name, ver, entry) in sorted(new_map.items()):
        parents = [
            lock_key[:i] for i in range(len(lock_key)) if lock_key.startswith("/node_modules/", i)
        ]
        if any(p in off_platform for p in parents):
            continue
        fits = all_files or all(
            npm_allows(entry.get(field) or [], val)
            for field, val in zip(("os", "cpu"), here, strict=True)
        )
        if not fits:
            off_platform.add(lock_key)
            continue
        sha512 = _sha512_of(entry.get("integrity"))
        if fp in old_fps:
            url = entry.get("resolved")
            if url is None and sha512:
                base = name.rsplit("/", 1)[-1]
                url = f"https://registry.npmjs.org/{name}/-/{base}-{ver}.tgz"
            fetched = _npm_tarball(url)
            if fetched is not None and sha512:
                target = cache / sha512 / fetched[2]
                if target.is_file():
                    fetched_at[lock_key] = target
            continue
        bundle_shape = not entry.get("resolved") and not entry.get("integrity")
        if bundle_shape:
            parent = next((p for p in reversed(parents) if p in new_map), None)
            if parent and parent not in fetched_at:
                _, p_name, p_ver, p_entry = new_map[parent]
                p_url, p_sha = p_entry.get("resolved"), _sha512_of(p_entry.get("integrity"))
                if p_url is None and p_sha:
                    p_base = p_name.rsplit("/", 1)[-1]
                    p_url = f"https://registry.npmjs.org/{p_name}/-/{p_base}-{p_ver}.tgz"
                p_fetched = _npm_tarball(p_url)
                if p_fetched is not None and p_sha and allowed_url(p_url, _NPM_HOSTS):
                    ensure_cached(p_name, p_ver, p_entry, False)
                    target = cache / p_sha / p_fetched[2]
                    if target.is_file():
                        fetched_at[parent] = target
            if _bundled_in(lock_key, parents, fetched_at, listed) is not None:
                continue
        if sha512 and sha512 in seen_sha:
            continue
        if sha512:
            seen_sha.add(sha512)
        new_res = ensure_cached(name, ver, entry, True)
        if new_res is None:
            continue
        url = entry.get("resolved")
        if url is None and sha512:
            url = f"https://registry.npmjs.org/{name}/-/{name.rsplit('/', 1)[-1]}-{ver}.tgz"
        fetched = _npm_tarball(url)
        if fetched is not None and sha512:
            target = cache / sha512 / fetched[2]
            if target.is_file():
                fetched_at[lock_key] = target
        prev = old_by_name.get(name)
        if not prev or any(f.rule_id in ("BKT-LOCK-001", "BKT-LOCK-002") for f in new_res.findings):
            results.append(new_res)
            continue
        old_ver, old_entry = prev[0]
        old_res = ensure_cached(name, old_ver, old_entry, False)
        if old_res is None:
            results.append(new_res)
        else:
            results.extend(_diff_pin_entry(old_ver, [old_res], ver, [new_res]))
    return results


def _scan_nuget_pin(
    package_id: str,
    version: str,
    sha512: str | None,
    fetch: Fetch,
    cache: Path,
    progress: Callable[[str], None],
) -> Result:
    normalized = _nuget_version(version)
    if not (_NUGET_ID.fullmatch(package_id) and len(package_id) <= 100 and normalized):
        label = f"{package_id[:100]} {version[:64]}"
        return _gap(label, "", "not a plain NuGet id and exact version")
    label = f"{package_id}.{normalized}.nupkg"
    if sha512 == "":
        return _gap(label, "", "no sha512 contentHash, so the package cannot be checked")
    filename = label.lower()
    url = f"{_NUGET_FLAT}/{package_id.lower()}/{normalized.lower()}/{filename}"
    progress(label)
    if sha512 is not None:
        return _fetch_and_scan(filename, sha512, url, fetch, cache, "nuget", label)[0]
    try:
        body = fetch(url, MAX_DOWNLOAD_BYTES)
    except FetchError as exc:
        return _gap(label, "", f"could not fetch: {exc}")
    sha256 = hashlib.sha256(body).hexdigest()
    target = cache / sha256 / filename
    try:
        _store(target, body)
    except FetchError as exc:
        return _gap(label, sha256, str(exc))
    message = "packages.config pins no hash: this is what nuget.org serves now"
    note = Finding("BKT-LOCK-004", message, Severity.INFO, url)
    findings = scan_artifact(target, body)
    del body
    return Result(label, sha256, [*findings, note])


def _diff_nuget_locks(
    old_path: Path,
    new_path: Path,
    fetch: Fetch,
    cache: Path,
    progress: Callable[[str], None],
) -> list[Result]:
    def load_pins(path: Path) -> tuple[list[NuGetPin], list[Result]]:
        data = read_lockfile(path)
        if path.name == "packages.lock.json":
            return _nuget_lock_pins(data)
        return _packages_config_pins(data)

    old_pins, _ = load_pins(old_path)
    new_pins, results = load_pins(new_path)
    old_exact = {(pid.lower(), (_nuget_version(ver) or ver).lower(), h) for pid, ver, h in old_pins}
    old_by_id: dict[str, tuple[str, str, str | None]] = {}
    for pid, ver, h in old_pins:
        old_by_id.setdefault(pid.lower(), (pid, ver, h))
    seen: set[tuple[str, str, str | None]] = set()
    for pid, ver, h in new_pins:
        key = (pid.lower(), (_nuget_version(ver) or ver).lower(), h)
        if key in seen or key in old_exact:
            continue
        seen.add(key)
        new_res = _scan_nuget_pin(pid, ver, h, fetch, cache, progress)
        prev = old_by_id.get(pid.lower())
        if not prev or any(f.rule_id in ("BKT-LOCK-001", "BKT-LOCK-002") for f in new_res.findings):
            results.append(new_res)
            continue
        old_res = _scan_nuget_pin(*prev, fetch, cache, lambda _: None)
        results.extend(_diff_pin_entry(prev[1], [old_res], ver, [new_res]))
    return results


def parse(path: Path) -> list[Pin]:
    """Pins from a requirements file, uv.lock or poetry.lock. ValueError for anything else."""
    text = read_lockfile_text(path)
    if path.name in ("uv.lock", "poetry.lock"):
        try:
            data = tomllib.loads(text)
        except RecursionError:
            raise ValueError("TOML nested too deeply to parse") from None
        return _parse_uv(data) if path.name == "uv.lock" else _parse_poetry(data)
    if path.suffix in (".txt", ".in") or path.name.startswith("requirements"):
        return _parse_requirements(text)
    raise ValueError(
        f"{path.name}: not a requirements file, uv.lock, poetry.lock, package-lock.json, "
        "packages.lock.json, packages.config or MCP config"
    )


_COMMENT = re.compile(r"(^|\s+)#.*$")


def requirement_lines(text: str) -> list[str]:
    """A requirements file's lines: continuations joined, then comments and blank
    lines dropped, as pip's join_lines does: a line with a comment ends there, even
    with a backslash at its end, so it never hides the next line."""
    joined: list[str] = []
    pending: list[str] = []
    for raw in text.splitlines():
        if raw.endswith("\\") and not _COMMENT.search(raw):
            # Only the continuation backslash. pip strips every backslash at either end;
            # one left here makes the line fail to parse, which is the stricter way.
            pending.append(raw[:-1])
            continue
        joined.append("".join(pending) + (" " + raw if pending and _COMMENT.search(raw) else raw))
        pending = []
    if pending:
        joined.append("".join(pending))
    return [line for raw in joined if (line := _COMMENT.sub("", raw).strip())]


def ecosystems(path: Path) -> set[str]:
    """The OSV ecosystems check looks a lockfile's pins up in, routed as check and parse
    route it: none for NuGet files and MCP configs. Keep in step with both. A file named
    like a requirements file but read as an MCP config still asks for PyPI."""
    if path.name in NPM_LOCKFILES:
        return {"npm"}
    pypi = path.name in ("uv.lock", "poetry.lock") or path.suffix in (".txt", ".in")
    return {"pypi"} if pypi or path.name.startswith("requirements") else set()


def _parse_requirements(text: str) -> list[Pin]:
    pins = []
    for line in requirement_lines(text):
        if line.startswith(("-r", "--requirement", "-c", "--constraint")):
            pins.append(Pin(line, "", problem="includes another file, which was not read"))
        elif line.startswith(("-e", "--editable")):
            pins.append(Pin(line, "", problem="editable install, not checked"))
        elif line.startswith("-"):
            continue  # --index-url and other options
        else:
            hashes = re.findall(r"--hash[=\s]+sha256:([0-9A-Fa-f]+)", line)
            algorithms = re.findall(r"--hash[=\s]+([^:\s]*)", line)
            spec = re.split(r"\s--hash", line)[0].split(";")[0].strip()
            match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*(\S+)", spec)
            if any(a != "sha256" for a in algorithms):
                # pip accepts a file matching any hash listed: one checked here must
                # not stand for another that is not.
                problem = "a --hash other than sha256, so not checked"
                pins.append(Pin(match[1] if match else spec, "", problem=problem, spec=spec))
            elif not match:
                pins.append(Pin(spec, "", problem="not pinned with ==, so not checked", spec=spec))
            elif not hashes:
                problem = "no --hash, so the artifact to check is unknown"
                pins.append(Pin(match[1], match[3], problem=problem, spec=spec))
            else:
                files = [PinnedFile(h.lower()) for h in hashes]
                pins.append(Pin(match[1], match[3], files, spec=spec))
    return pins


def _parse_uv(data: dict) -> list[Pin]:
    pins = []
    for package in data.get("package", []):
        pin = Pin(str(package.get("name", "")), str(package.get("version", "")))
        source = package.get("source", {})
        if source.keys() & {"editable", "virtual", "directory"}:
            pin.skip = True
        elif source.get("registry", "").rstrip("/") != _PYPI_REGISTRY:
            pin.problem = f"source {source} is not on PyPI, not checked"
            pin.not_indexed = "registry" not in source  # a mirror keeps the names
        else:
            entries = ([package["sdist"]] if "sdist" in package else []) + package.get("wheels", [])
            for entry in entries:
                url = str(entry.get("url", ""))
                filename = urllib.parse.unquote(urllib.parse.urlparse(url).path.rsplit("/", 1)[-1])
                pin.files.append(PinnedFile(_sha256_of(entry.get("hash")), filename, url))
        pins.append(pin)
    return pins


def _parse_poetry(data: dict) -> list[Pin]:
    pins = []
    for package in data.get("package", []):
        pin = Pin(str(package.get("name", "")), str(package.get("version", "")))
        source = package.get("source")
        if source:
            pin.not_indexed = source.get("type") != "legacy"  # legacy: another index
            pin.problem = (
                f"source {source.get('type')} {source.get('url')} is not PyPI, not checked"
            )
        for entry in package.get("files", []):
            pin.files.append(PinnedFile(_sha256_of(entry.get("hash")), str(entry.get("file", ""))))
        pins.append(pin)
    return pins


def _sha256_of(value: object) -> str:
    """The hex digest from "sha256:<hex>", or "" for anything else (then not checked)."""
    algorithm, _, digest = str(value or "").partition(":")
    return digest.lower() if algorithm == "sha256" else ""


def _run_parallel(items: list, fn: Callable) -> list:
    """Run fn(item) in deterministic order with bounded concurrency and context propagation."""
    if len(items) <= 1:
        return [fn(item) for item in items]
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(_MAX_WORKERS, len(items))) as pool:
        futures = [pool.submit(contextvars.copy_context().run, fn, item) for item in items]
        return [future.result() for future in futures]


def _locked_progress(progress: Callable[[str], None]) -> Callable[[str], None]:
    lock = threading.Lock()

    def wrapped(label: str) -> None:
        with lock:
            progress(label)

    return wrapped


def _npm_entry_error(
    name: str, version: str, url: object, sha512: str, fetched: tuple[str, str, str] | None
) -> str | None:
    if not allowed_url(url if isinstance(url, str) else None, _NPM_HOSTS):
        return f"source {url} is not on registry.npmjs.org, not checked"
    if not sha512:
        return "no sha512 integrity, so the tarball cannot be checked"
    if fetched is None:
        return "not a plain npm registry tarball URL"
    if fetched[:2] != (name, version):
        return f"resolved URL is {fetched[0]}@{fetched[1]}, not {name}@{version}"
    return None


def check(
    path: Path,
    fetch: Fetch | None = None,
    cache_dir: Path | None = None,
    progress: Callable[[str], None] | None = None,
    all_files: bool = False,
    known_malware: KnownMalware | None = None,
) -> list[Result]:
    """One Result per pinned artifact, plus one per pin that cannot be checked.

    By default only the file this machine would install is checked for each pin:
    lockfiles list every platform's wheels. all_files checks every pinned file.
    progress, if given, is called with each artifact's file name before it is fetched.
    known_malware, if given, is asked about each PyPI or npm pin first: a pin it
    names is reported with its findings and never fetched.
    """
    fetch = fetch or fetch_url
    safe_progress = _locked_progress(progress or (lambda _: None))
    if path.name in NPM_LOCKFILES:
        if path.name == "yarn.lock":
            return _check_yarn(path, fetch, cache_dir, safe_progress, known_malware)
        if path.name == "pnpm-lock.yaml":
            return _check_pnpm(path, fetch, cache_dir, safe_progress, all_files, known_malware)
        return _check_npm(path, fetch, cache_dir, safe_progress, all_files, known_malware)
    if path.name in NUGET_LOCKFILES:
        return _check_nuget(path, fetch, cache_dir, safe_progress)
    pins = parse(path)
    with tempfile.TemporaryDirectory(prefix="buckthorn-") as tmp:
        cache = cache_dir or Path(tmp)

        def handle_pin(pin: Pin) -> list[Result]:
            if pin.skip:
                return []
            lookup = None if pin.not_indexed else known_malware
            known = lookup("pypi", pin.name, pin.version) if lookup else []
            if stops_download(known):
                return [Result(pin.label, "", known)]  # known malware: not fetched
            if pin.problem:
                found = [_gap(pin.label, "", pin.problem)]
            else:
                found = _check_pin(pin, fetch, cache, safe_progress, all_files, lookup)
            return with_known(found, known, pin.label)

        nested = _run_parallel(pins, handle_pin)
    return [result for group in nested for result in group]


def _check_pin(
    pin: Pin,
    fetch: Fetch,
    cache: Path,
    progress: Callable[[str], None],
    all_files: bool,
    known_malware: KnownMalware | None = None,
) -> list[Result]:
    """Each file is fetched only if its name is this pin's release: one named for
    another (a lockfile that says one package and fetches another) is a gap. Every
    other release its name can be read as is looked up in known_malware as well, and
    an sdist's PKG-INFO must name the pin's release."""
    results = []
    usable: list[tuple[str, str, str]] = []  # (filename, sha256, url)
    riding: dict[str, list[Finding]] = {}  # file name -> allowlisted hits under other names
    index: dict[str, tuple[str, str]] | None = None  # sha256 -> (filename, url), fetched once
    for pinned in pin.files:
        sha, filename, url = pinned.sha256, pinned.filename, pinned.url
        if not _SHA256.match(sha):
            results.append(_gap(filename or pin.label, "", "no sha256 pinned for this file"))
            continue
        if url is None:
            if index is None:
                try:
                    index = _release_files(pin, fetch)
                except FetchError as exc:
                    index = {}
                    results.append(_gap(pin.label, "", f"could not read the PyPI index: {exc}"))
            if sha not in index:
                if index:
                    message = f"pinned hash is not a file of {pin.label} on PyPI"
                    results.append(_gap(filename or pin.label, sha, message))
                continue
            index_filename, url = index[sha]
            filename = filename or index_filename
        filename = filename or ""
        if not (_SAFE_FILENAME.match(filename) and filename.lower().endswith(ARTIFACT_SUFFIXES)):
            results.append(_gap(filename or pin.label, sha, "not a plain wheel or sdist file name"))
            continue
        if not allowed_url(url):
            results.append(_gap(filename, sha, f"{url} is not on PyPI's file host, not fetched"))
            continue
        # Every other release the file name can be read as is looked up before it is fetched.
        others = [
            (n, v)
            for n, v in _file_releases(filename)
            if not (
                canonicalize_name(n) == canonicalize_name(pin.name)
                and _same_version(v, pin.version)
            )
        ]
        # The hold is for the pin's own release, not for other readings of a file name.
        hits = (
            {
                (n, v): [f for f in known_malware("pypi", n, v) if not f.metadata.get("hold")]
                for n, v in others
            }
            if known_malware
            else {}
        )
        stopped = [(n, v, found) for (n, v), found in hits.items() if stops_download(found)]
        if stopped:
            results.extend(Result(f"{n}=={v}", "", found) for n, v, found in stopped)
            continue
        allowlisted = [f for found in hits.values() for f in found]  # ride along with the scan
        if not _file_is_release(filename, pin.name, pin.version):
            other, other_version = split_artifact_name(filename)
            message = (
                f"file name says {other} {other_version} but the lockfile says {pin.label}, "
                "so it was not fetched"
            )
            results.extend(with_known([_gap(filename, sha, message)], allowlisted))
            continue
        usable.append((filename, sha, url))
        riding[filename] = allowlisted
    chosen = usable if all_files else _installable_here(usable)
    if usable and not chosen:
        message = "no file of this pin installs on this machine, so none was checked (--all-files)"
        results.append(
            Result(pin.label, "", [Finding("BKT-LOCK-003", message, Severity.INFO, pin.label)])
        )
    for filename, sha, url in chosen:
        progress(filename)
        result = _fetch_and_scan(filename, sha, url, fetch, cache)[0]
        if not filename.lower().endswith(".whl"):
            _check_pkg_info(result, cache / sha / filename, pin)
        results.extend(with_known([result], riding[filename]))
    return results


def _file_releases(filename: str) -> list[tuple[str, str]]:
    """Every (name, version) a wheel or sdist file name can be read as: a wheel's own,
    or for an sdist the last-dash split and each split whose right side is a PEP 440
    version (foo-2-1.tar.gz is foo-2 1, and foo 2.post1)."""
    found = {split_artifact_name(filename)}
    if not filename.lower().endswith(".whl"):
        stem = _sdist_stem(filename)
        for i, c in enumerate(stem):
            if c != "-":
                continue
            try:
                Version(stem[i + 1 :])
            except InvalidVersion:
                continue
            found.add((stem[:i], stem[i + 1 :]))
    return sorted(release for release in found if all(release))


def _check_pkg_info(result: Result, path: Path, pin: Pin) -> None:
    """A coverage gap on an sdist whose PKG-INFO is not the pin's release. Its file
    name can be read more than one way; what it says it is cannot."""
    if not path.is_file() or any(
        f.rule_id in ("BKT-LOCK-001", "BKT-LOCK-002") for f in result.findings
    ):
        return  # not fetched, or not the pinned bytes: already flagged or a gap
    name, version = sdist_metadata(path) or ("", "")
    if canonicalize_name(name) == canonicalize_name(pin.name) and _same_version(
        version, pin.version
    ):
        return
    said = f"says {name} {version}" if name else "names no release"
    message = f"PKG-INFO {said}, the lockfile says {pin.label}"
    result.findings.append(Finding("BKT-LOCK-002", message, Severity.INFO, result.path))


def _file_is_release(filename: str, name: str, version: str) -> bool:
    """Whether a wheel or sdist file name is name==version: names compared as PEP 503
    folds them, versions as PEP 440 compares them. An sdist's name may hold dashes,
    so each split of its stem is tried."""
    if filename.lower().endswith(".whl"):
        parts = filename[: -len(".whl")].split("-")
        candidates = [(parts[0], parts[1])] if len(parts) in (5, 6) else []
    else:
        stem = _sdist_stem(filename)
        candidates = [(stem[:i], stem[i + 1 :]) for i, c in enumerate(stem) if c == "-"]
    return any(
        canonicalize_name(n) == canonicalize_name(name) and _same_version(v, version)
        for n, v in candidates
    )


def _same_version(a: str, b: str) -> bool:
    if not (a and b):
        return False
    try:
        return Version(a) == Version(b)
    except InvalidVersion:
        return a == b


@functools.cache
def _tag_ranks() -> dict[Tag, int]:
    """This interpreter's wheel tags, best first: the same for every pin in a run."""
    return {tag: n for n, tag in enumerate(sys_tags())}


def _installable_here(files: list[tuple[str, str, str]]) -> list[tuple[str, str, str]]:
    """The file pip would pick on this machine: the best compatible wheel, else the sdist."""
    rank = _tag_ranks()
    best: tuple[int, tuple[str, str, str]] | None = None
    for entry in files:
        if not entry[0].lower().endswith(".whl"):
            continue
        try:
            tags = parse_wheel_filename(entry[0])[3]
        except InvalidWheelFilename:
            continue
        score = min((rank[t] for t in tags if t in rank), default=None)
        if score is not None and (best is None or score < best[0]):
            best = (score, entry)
    if best:
        return [best[1]]
    sdists = [e for e in files if not e[0].lower().endswith(".whl")]
    return sdists[:1]


def scan_release(
    name: str,
    version: str,
    fetch: Fetch | None = None,
    cache_dir: Path | None = None,
    skip_yanked: bool = False,
    match_python: bool = False,
) -> Result:
    """Fetch and scan the file of name==version this machine would install.

    match_python passes over a file whose requires_python excludes this Python, as
    pip does. skip_yanked passes over yanked files too, as pip does for a version it
    chose itself (an exact pin installs even a yanked file).
    FetchError when the release cannot be read from PyPI or has no such file.
    """
    return _scan_release(name, version, fetch, cache_dir, skip_yanked, match_python)[0]


def _scan_release(
    name: str,
    version: str,
    fetch: Fetch | None,
    cache_dir: Path | None,
    skip_yanked: bool = False,
    match_python: bool = False,
) -> tuple[Result, bytes | None]:
    """scan_release, plus the hash-checked bytes that were scanned (None if none were)."""
    fetch = fetch or fetch_url
    usable = [
        (filename, sha, url)
        for sha, filename, url, requires, yanked in _release_entries(Pin(name, version), fetch)
        if _SHA256.match(sha)
        and _SAFE_FILENAME.match(filename)
        and filename.lower().endswith(ARTIFACT_SUFFIXES)
        and allowed_url(url)
        and (not match_python or _python_allows(requires))
        and not (skip_yanked and yanked)
        and _file_is_release(filename, name, version)  # only what was looked up is fetched
    ]
    chosen = _installable_here(usable)
    if not chosen:
        raise FetchError(f"no file of {name}=={version} installs on this machine")
    filename, sha, url = chosen[0]
    with tempfile.TemporaryDirectory(prefix="buckthorn-") as tmp:
        return _fetch_and_scan(filename, sha, url, fetch, cache_dir or Path(tmp))


def _release_files(pin: Pin, fetch: Fetch) -> dict[str, tuple[str, str]]:
    return {sha: (filename, url) for sha, filename, url, *_ in _release_entries(pin, fetch)}


def _release_entries(pin: Pin, fetch: Fetch) -> list[tuple[str, str, str, object, bool]]:
    """(sha256, filename, url, requires_python, yanked) for each file of the release."""
    name = urllib.parse.quote(pin.name, safe="")
    version = urllib.parse.quote(pin.version, safe="")
    raw = fetch(f"https://pypi.org/pypi/{name}/{version}/json", MAX_INDEX_BYTES)
    try:
        return [
            (
                str(e["digests"]["sha256"]).lower(),
                str(e["filename"]),
                str(e["url"]),
                e.get("requires_python"),
                bool(e.get("yanked")),
            )
            for e in json.loads(raw)["urls"]
        ]
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise FetchError(f"unexpected index response: {exc}") from exc


def _python_allows(requires: object) -> bool:
    """False when requires_python is a specifier this Python is outside of."""
    if not isinstance(requires, str) or not requires.strip():
        return True
    try:
        spec = SpecifierSet(requires)
    except InvalidSpecifier:
        return True
    version = Version(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")
    return spec.contains(version, prereleases=True)


def _fetch_and_scan(
    filename: str,
    sha: str,
    url: str,
    fetch: Fetch,
    cache: Path,
    algorithm: str = "sha256",
    label: str | None = None,
) -> tuple[Result, bytes | None]:
    """sha is the pinned hex digest in algorithm ("nuget" is NuGet's content hash).
    The Result is named label (else filename) and carries the file's sha256,
    whatever the lockfile pinned. Returned with it are the hash-checked bytes
    that were scanned (None if none were): the cached file is not opened again
    after the check, so swapping it then changes nothing."""
    label = label or filename
    # The cache is keyed by the pinned hash and re-checked on every read, so a
    # tampered entry is fetched again rather than trusted.
    target = cache / sha / filename
    gap_sha = sha if algorithm == "sha256" else ""
    if _linked(target):
        return _gap(label, gap_sha, _LINKED), None
    data = _read_cached(target)  # None if not cached, or too large to be: fetched again
    if data is None or _digest(algorithm, data) != sha:
        try:
            data = fetch(url, MAX_DOWNLOAD_BYTES)
        except FetchError as exc:
            return _gap(label, gap_sha, f"could not fetch: {exc}"), None
        actual = _digest(algorithm, data)
        if not actual:
            message = "not a package NuGet would read, so its content hash is unknown"
            return _gap(label, hashlib.sha256(data).hexdigest(), message), None
        if actual != sha:
            kind = "NuGet content hash" if algorithm == "nuget" else algorithm
            message = f"downloaded file's {kind} is {actual}, the lockfile pins {sha}"
            finding = Finding("BKT-LOCK-001", message, Severity.HIGH, url)
            return Result(label, hashlib.sha256(data).hexdigest(), [finding]), None
        try:
            _store(target, data)
        except FetchError as exc:
            return _gap(label, gap_sha, str(exc)), None
    data_sha256 = sha if algorithm == "sha256" else hashlib.sha256(data).hexdigest()
    return Result(label, data_sha256, scan_artifact(target, data)), data


def _linked(target: Path) -> bool:
    """Whether the hash folder or the file in it is a link. Only these two are
    made by buckthorn; the cache folder itself may be a link to another disk."""
    return _is_link(target.parent) or _is_link(target)


def _is_link(path: Path) -> bool:
    """A symlink, or on Windows a junction or mount point, which is_symlink misses."""
    if path.is_symlink():
        return True
    isjunction = getattr(os.path, "isjunction", None)  # Python 3.12+
    if isjunction is not None:
        return isjunction(path)
    try:
        tag = getattr(os.lstat(path), "st_reparse_tag", 0)
    except OSError:
        return False
    return tag in (0xA000000C, 0xA0000003)  # IO_REPARSE_TAG_SYMLINK, _MOUNT_POINT (Windows)


# Where the hash folder can be opened once, without following a link, and the file
# in it read and written through that handle: a folder swapped for a link after the
# check is then never used. Elsewhere (Windows) paths are used, checked by _linked.
_DIR_FD = (
    os.open in os.supports_dir_fd
    and os.rename in os.supports_dir_fd  # os.replace shares its dir_fd support
    and os.unlink in os.supports_dir_fd
    and hasattr(os, "O_DIRECTORY")
    and hasattr(os, "O_NOFOLLOW")
)
_WINDOWS = os.name == "nt"
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_BINARY = getattr(os, "O_BINARY", 0)  # Windows: no text mode, where 0x1A ends a read


def _open_hash_folder(target: Path) -> int | None:
    """An fd of target's hash folder, opened without following a link; None without _DIR_FD."""
    if not _DIR_FD:
        return None
    return os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW)


def _read_cached(target: Path) -> bytes | None:
    """target's bytes if it is a regular file of at most MAX_DOWNLOAD_BYTES, not
    reached through a link; None otherwise."""
    try:
        folder = _open_hash_folder(target)
        try:
            name = Path(target.name) if folder is not None else target
            return _read_capped(name, MAX_DOWNLOAD_BYTES, _NOFOLLOW, dir_fd=folder)
        finally:
            if folder is not None:
                os.close(folder)
    except (OSError, ValueError):
        return None


def _store(target: Path, data: bytes) -> None:
    """Write data to target through a temp file of its own beside it, renamed over
    target, so runs sharing a cache never touch each other's temp files.
    FetchError if the hash folder or target is a link, or it cannot be written."""
    if _linked(target):
        raise FetchError(_LINKED)
    try:
        target.parent.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(FileExistsError):
            target.parent.mkdir()
        if _linked(target):
            raise FetchError(_LINKED)
        folder = _open_hash_folder(target)
        try:
            _write_beside(target, data, folder)
        finally:
            if folder is not None:
                os.close(folder)
    except OSError as exc:
        raise FetchError(f"could not store cache entry: {exc}") from exc


def _write_beside(target: Path, data: bytes, folder: int | None) -> None:
    """_store's write: names are relative to folder if there is one, else full paths."""
    prefix = "" if folder is not None else f"{target.parent}{os.sep}"
    partial = f"{prefix}.{target.name}.{secrets.token_hex(8)}.partial"
    final = f"{prefix}{target.name}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _BINARY
    fd = os.open(partial, flags, 0o600, dir_fd=folder)
    try:
        try:
            file = os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)
            raise
        with file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        for attempt in range(5):
            try:
                os.replace(partial, final, src_dir_fd=folder, dst_dir_fd=folder)
                return
            except PermissionError:
                if not _WINDOWS:
                    raise
                time.sleep(0.05 * (attempt + 1))  # another run has target open: wait
        # Still refused: fine if another run already stored these same bytes.
        try:
            same = _read_capped(Path(final), len(data), _NOFOLLOW, dir_fd=folder) == data
        except (OSError, ValueError):
            same = False
        if not same:
            raise FetchError("could not store cache entry: it is in use")
        with contextlib.suppress(OSError):
            os.unlink(partial, dir_fd=folder)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(partial, dir_fd=folder)
        raise


def read_lockfile(path: Path) -> bytes:
    """A lockfile's bytes. ValueError for a FIFO or device, or a file over
    MAX_LOCKFILE_BYTES."""
    return _read_capped(path, MAX_LOCKFILE_BYTES)


def read_lockfile_text(path: Path) -> str:
    """read_lockfile as UTF-8 text, line endings made \\n as Path.read_text does."""
    text = read_lockfile(path).decode("utf-8")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _read_capped(path: Path, limit: int, flags: int = 0, dir_fd: int | None = None) -> bytes:
    """A regular file of at most limit bytes. ValueError otherwise: a FIFO or
    device is opened without blocking and not read; a larger file is read only
    to limit + 1, so one that grows after the size check is still caught."""
    nonblock = getattr(os, "O_NONBLOCK", None)
    if nonblock is None and not stat.S_ISREG(os.stat(path, dir_fd=dir_fd).st_mode):
        raise ValueError("not a regular file, not read")  # opening it could block here
    fd = os.open(path, os.O_RDONLY | (nonblock or 0) | _BINARY | flags, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("not a regular file, not read")
        if info.st_size > limit:
            raise ValueError(f"larger than {limit} bytes, not read")
        file = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with file:
        data = file.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"larger than {limit} bytes, not read")
    return data


def _digest(algorithm: str, data: bytes) -> str:
    """Hex digest; for "nuget", NuGet's content hash, or "" if NuGet would refuse the file."""
    if algorithm != "nuget":
        return hashlib.new(algorithm, data).hexdigest()
    try:
        return nuget_content_hash(data)
    except ValueError:
        return ""


def _check_npm(
    path: Path,
    fetch: Fetch,
    cache_dir: Path | None,
    progress: Callable[[str], None],
    all_files: bool,
    known_malware: KnownMalware | None = None,
) -> list[Result]:
    """package-lock.json or npm-shrinkwrap.json, lockfileVersion 2 or 3.

    Each registry tarball is fetched from registry.npmjs.org and checked against
    its sha512 integrity before it is read. A package npm would not install on
    this machine (its os or cpu field) is skipped unless all_files.
    """
    try:
        data = json.loads(read_lockfile_text(path))
    except RecursionError:
        raise ValueError("JSON nested too deeply to parse") from None
    packages = data.get("packages") if isinstance(data, dict) else None
    if not isinstance(packages, dict):
        message = "no 'packages' map (lockfileVersion 1?): run npm install to update it"
        return [_gap(path.name, "", message)]
    results: list[Result] = []
    seen: set[str] = set()  # sha512s scanned
    verified: set[str] = set()  # sha512s fetched or read from the cache and hash-checked
    reported: set[str] = set()  # known-malware hits reported, by name-version.tgz
    fetched_at: dict[str, Path] = {}  # lock key -> its hash-checked tarball in the cache
    listed: dict[Path, dict[str, tuple[str, str]]] = {}  # this run's bundled package.json lists
    off_platform: set[str] = set()  # lock keys npm skips here, and so their nested ones
    here = _npm_platform()
    # Group entries by node_modules nesting depth so parent tarballs are fetched
    # before children check _bundled_in(), while each wave runs in parallel.
    waves: dict[int, list[tuple[str, dict]]] = {}
    for key, entry in sorted(packages.items()):
        if not key or not isinstance(entry, dict) or entry.get("link"):
            continue  # the project, or a workspace link
        if "node_modules/" not in key:
            continue  # a workspace folder: its files are in the repository, not fetched
        depth = key.count("node_modules/")
        waves.setdefault(depth, []).append((key, entry))
    with tempfile.TemporaryDirectory(prefix="buckthorn-") as tmp:
        cache = cache_dir or Path(tmp)
        for depth in sorted(waves):
            to_fetch: list[tuple[str, str, str, str, list[Finding]]] = []
            keys_by_sha: dict[str, list[str]] = {}
            filename_by_sha: dict[str, str] = {}
            for key, entry in waves[depth]:
                parents = [key[:i] for i in range(len(key)) if key.startswith("/node_modules/", i)]
                if any(p in off_platform for p in parents):
                    continue  # nested in a package npm does not install here
                folder = key.rsplit("node_modules/", 1)[-1]
                name = str(entry.get("name") or folder)
                version = str(entry.get("version", ""))
                url, sha512 = entry.get("resolved"), _sha512_of(entry.get("integrity"))
                if url is None and sha512:  # npm's omit-lockfile-registry-resolved
                    base = name.rsplit("/", 1)[-1]
                    url = f"https://registry.npmjs.org/{name}/-/{base}-{version}.tgz"
                fetched = _npm_tarball(url)
                bundle_shape = not entry.get("resolved") and not entry.get("integrity")
                shipped = _bundled_in(key, parents, fetched_at, listed) if bundle_shape else None
                known: list[Finding] = []
                if known_malware and urllib.parse.urlparse(str(url or "")).scheme in NPM_NAMED:
                    named = {(name, version), (folder, version)} | (
                        {fetched[:2]} if fetched else set()
                    )
                    named |= {shipped} if shipped and all(shipped) else set()
                    hits = {(n, v): known_malware("npm", n, v) for n, v in sorted(named)}
                    if any(stops_download(found) for found in hits.values()):
                        for (n, v), found in hits.items():
                            if stops_download(found) and f"{n}-{v}.tgz" not in reported:
                                results.append(Result(f"{n}-{v}.tgz", "", found))
                                reported.add(f"{n}-{v}.tgz")
                        continue
                    known = [f for found in hits.values() for f in found]
                if shipped is not None:
                    if not all(shipped) or shipped != (name, version):
                        said = "@".join(shipped) if all(shipped) else "no name and version"
                        message = (
                            f"bundled package.json says {said}, the lockfile says {name}@{version}"
                        )
                        results.extend(with_known([_gap(f"{name}=={version}", "", message)], known))
                        continue
                    results.extend(with_known([], known, f"{name}-{version}.tgz"))
                    continue
                problem = _npm_entry_error(name, version, url, sha512, fetched)
                if problem or fetched is None:
                    results.extend(
                        with_known([_gap(f"{name}=={version}", "", problem or "")], known)
                    )
                    continue
                filename = fetched[2]
                label = f"{name}-{version}.tgz"
                fits = all(
                    _npm_allows(entry.get(field) or [], value)
                    for field, value in zip(("os", "cpu"), here, strict=True)
                )
                if not (fits or all_files):
                    off_platform.add(key)
                    message = (
                        "npm does not install this package on this machine (os, cpu), not checked"
                    )
                    info = Finding("BKT-LOCK-003", message + " (--all-files)", Severity.INFO, label)
                    results.extend(with_known([Result(label, "", [info])], known))
                    continue
                keys_by_sha.setdefault(sha512, []).append(key)
                filename_by_sha[sha512] = filename
                if sha512 not in seen:
                    seen.add(sha512)
                    to_fetch.append((filename, sha512, str(url), label, known))
                elif known:
                    results.extend(with_known([], known, label))

            def worker(
                item: tuple[str, str, str, str, list[Finding]],
            ) -> tuple[str, Result, list[Finding]]:
                filename, sha512, url, label, known = item
                progress(label)
                res = _fetch_and_scan(filename, sha512, url, fetch, cache, "sha512", label)[0]
                return sha512, res, known

            for sha512, res, known in _run_parallel(to_fetch, worker):
                results.extend(with_known([res], known))
                unchecked = {"BKT-LOCK-001", "BKT-LOCK-002"}
                if not any(f.rule_id in unchecked for f in res.findings):
                    verified.add(sha512)
            for sha512, keys in keys_by_sha.items():
                if sha512 in verified:
                    target = cache / sha512 / filename_by_sha[sha512]
                    for k in keys:
                        fetched_at[k] = target
    return results


def _strip_yaml_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def _split_yarn_header(header: str) -> str:
    """First selector in a yarn.lock v1 header, respecting quoted commas."""
    in_quote: str | None = None
    for i, ch in enumerate(header):
        if ch in ('"', "'") and (i == 0 or header[i - 1] != "\\"):
            in_quote = None if in_quote == ch else ch if in_quote is None else in_quote
        elif ch == "," and in_quote is None:
            return header[:i].strip()
    return header.strip()


def _parse_yarn_lock(text: str) -> tuple[list[tuple[str, str, dict]], list[Result]]:
    """Parse yarn.lock v1 entries into (name, version, entry_dict).

    Yarn Berry (__metadata:) is reported as BKT-LOCK-002 (fail closed).
    """
    if re.search(r"^__metadata:\s*$", text, re.MULTILINE):
        msg = "Yarn Berry lockfile (__metadata) is not checked yet"
        return [], [_gap("yarn.lock", "", msg)]
    entries: list[tuple[str, str, dict]] = []
    gaps: list[Result] = []
    cur_header = ""
    cur: dict[str, str] = {}

    def flush() -> None:
        if not cur_header:
            return
        spec = _strip_yaml_quotes(_split_yarn_header(cur_header))
        at = spec.find("@", 1 if spec.startswith("@") else 0)
        name = spec[:at] if at > 0 else spec
        if not cur:
            gaps.append(_gap(name or "yarn.lock", "", "yarn.lock entry has no metadata"))
            return
        version = cur.get("version", "")
        resolved = cur.get("resolved", "")
        if "#" in resolved:
            resolved = resolved.split("#", 1)[0]
        entry: dict = {"version": version}
        if resolved:
            entry["resolved"] = resolved
        if "integrity" in cur:
            entry["integrity"] = cur["integrity"]
        entries.append((name, version, entry))

    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" \t"))
        if indent == 0 and line.endswith(":"):
            flush()
            cur_header = line[:-1]
            cur = {}
        elif cur_header and indent == 2:
            stripped = line.strip()
            parts = stripped.split(None, 1)
            if len(parts) == 2:
                key, val = parts[0].rstrip(":"), _strip_yaml_quotes(parts[1])
                if key in ("version", "resolved", "integrity"):
                    cur[key] = val
    flush()
    return entries, gaps


def _check_yarn(
    path: Path,
    fetch: Fetch,
    cache_dir: Path | None,
    progress: Callable[[str], None],
    known_malware: KnownMalware | None = None,
) -> list[Result]:
    entries, gaps = _parse_yarn_lock(read_lockfile_text(path))
    if gaps:
        return gaps
    results: list[Result] = []
    seen: set[str] = set()
    reported: set[str] = set()
    to_fetch: list[tuple[str, str, str, str, list[Finding]]] = []
    for name, version, entry in entries:
        url = entry.get("resolved")
        sha512 = _sha512_of(entry.get("integrity"))
        fetched = _npm_tarball(url)
        known: list[Finding] = []
        if known_malware and urllib.parse.urlparse(str(url or "")).scheme in NPM_NAMED:
            named = {(name, version)} | ({fetched[:2]} if fetched else set())
            hits = {(n, v): known_malware("npm", n, v) for n, v in sorted(named)}
            if any(stops_download(found) for found in hits.values()):
                for (n, v), found in hits.items():
                    if stops_download(found) and f"{n}-{v}.tgz" not in reported:
                        results.append(Result(f"{n}-{v}.tgz", "", found))
                        reported.add(f"{n}-{v}.tgz")
                continue
            known = [f for found in hits.values() for f in found]
        problem = _npm_entry_error(name, version, url, sha512, fetched)
        if problem or fetched is None:
            results.extend(with_known([_gap(f"{name}=={version}", "", problem or "")], known))
            continue
        label = f"{name}-{version}.tgz"
        if sha512 in seen:
            if known:
                results.extend(with_known([], known, label))
            continue
        seen.add(sha512)
        to_fetch.append((fetched[2], sha512, str(url), label, known))
    with tempfile.TemporaryDirectory(prefix="buckthorn-") as tmp:
        cache = cache_dir or Path(tmp)

        def worker(item: tuple[str, str, str, str, list[Finding]]) -> list[Result]:
            filename, sha512, url, label, known = item
            progress(label)
            res = _fetch_and_scan(filename, sha512, url, fetch, cache, "sha512", label)[0]
            return with_known([res], known)

        for group in _run_parallel(to_fetch, worker):
            results.extend(group)
    return results


def _parse_yaml_list(text: str) -> list[str]:
    text = text.strip()
    if text.startswith("[") and text.endswith("]"):
        return [_strip_yaml_quotes(x) for x in text[1:-1].split(",") if x.strip()]
    return []


def _parse_pnpm_lock(text: str) -> tuple[list[tuple[str, str, dict]], list[Result]]:
    """Parse pnpm-lock.yaml v6/v9 packages block using stdlib only (no PyYAML)."""
    version_match = re.search(r"^lockfileVersion:\s*['\"]?([^'\"\s]+)", text, re.MULTILINE)
    lock_ver = version_match.group(1) if version_match else ""
    if not (lock_ver.startswith("6.") or lock_ver.startswith("9.") or lock_ver in ("6", "9")):
        msg = f"unsupported pnpm-lock.yaml version {lock_ver!r} (only 6.x and 9.x are read)"
        return [], [_gap("pnpm-lock.yaml", "", msg)]
    lines = text.splitlines()
    in_packages = False
    saw_packages_section = False
    cur_key = ""
    cur_entry: dict = {}
    in_resolution = False
    cur_list_key = ""
    raw_entries: list[tuple[str, dict]] = []
    gaps: list[Result] = []

    def flush() -> None:
        if cur_key:
            raw_entries.append((cur_key, cur_entry))

    for raw in lines:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        stripped = raw.strip()
        if indent == 0:
            if in_packages:
                flush()
                cur_key = ""
                cur_entry = {}
            in_packages = stripped == "packages:"
            if in_packages:
                saw_packages_section = True
            elif stripped.startswith("packages:") and stripped[9:].strip() not in ("{}", ""):
                msg = "pnpm-lock.yaml packages block uses unsupported YAML syntax"
                gaps.append(_gap("pnpm-lock.yaml", "", msg))
            in_resolution = False
            cur_list_key = ""
            continue
        if not in_packages:
            continue
        if indent == 2:
            if stripped.endswith(":"):
                flush()
                cur_key = _strip_yaml_quotes(stripped[:-1])
                cur_entry = {}
                in_resolution = False
                cur_list_key = ""
            else:
                msg = "pnpm-lock.yaml package entry uses unsupported YAML syntax"
                gaps.append(_gap("pnpm-lock.yaml", "", msg))
            continue
        if not cur_key:
            msg = "pnpm-lock.yaml packages block uses unexpected indentation"
            gaps.append(_gap("pnpm-lock.yaml", "", msg))
            in_packages = False
            continue
        if indent == 4:
            cur_list_key = ""
            if stripped == "resolution:":
                in_resolution = True
            elif stripped.startswith("resolution:"):
                in_resolution = False
                inline = stripped.partition(":")[2].strip()
                if inline.startswith("{") and inline.endswith("}"):
                    for part in inline[1:-1].split(","):
                        k, _, v = part.partition(":")
                        k = k.strip()
                        if k in ("integrity", "tarball", "directory", "type"):
                            cur_entry[k] = _strip_yaml_quotes(v)
            elif stripped.startswith(("os:", "cpu:")):
                in_resolution = False
                k, _, v = stripped.partition(":")
                items = _parse_yaml_list(v)
                if items:
                    cur_entry[k] = items
                else:
                    cur_list_key = k
            else:
                in_resolution = False
        elif indent == 6 and in_resolution:
            k, _, v = stripped.partition(":")
            k = k.strip()
            if k in ("integrity", "tarball", "directory", "type"):
                cur_entry[k] = _strip_yaml_quotes(v)
        elif indent == 6 and cur_list_key and stripped.startswith("- "):
            cur_entry.setdefault(cur_list_key, []).append(_strip_yaml_quotes(stripped[2:]))
    if in_packages:
        flush()

    if not saw_packages_section and gaps:
        return [], gaps
    entries: list[tuple[str, str, dict]] = []
    for raw_key, info in raw_entries:
        key = raw_key.split("(", 1)[0].lstrip("/")
        at = key.find("@", 1 if key.startswith("@") else 0)
        if at <= 0:
            entries.append((key, "", info))
            continue
        name, version = key[:at], key[at + 1 :]
        if info.get("tarball"):
            info["resolved"] = info["tarball"]
        elif info.get("directory") or info.get("type"):
            info["resolved"] = str(info.get("directory") or info.get("type"))
        entries.append((name, version, info))
    return entries, gaps


def _check_pnpm(
    path: Path,
    fetch: Fetch,
    cache_dir: Path | None,
    progress: Callable[[str], None],
    all_files: bool,
    known_malware: KnownMalware | None = None,
) -> list[Result]:
    entries, gaps = _parse_pnpm_lock(read_lockfile_text(path))
    if gaps:
        return gaps
    here = _npm_platform()
    results: list[Result] = []
    seen: set[str] = set()
    reported: set[str] = set()
    to_fetch: list[tuple[str, str, str, str, list[Finding]]] = []
    for name, version, entry in entries:
        if entry.get("directory") or entry.get("type"):
            results.append(_gap(f"{name}=={version}", "", "non-registry pnpm source, not checked"))
            continue
        url = entry.get("resolved")
        sha512 = _sha512_of(entry.get("integrity"))
        if url is None and sha512 and version:
            base = name.rsplit("/", 1)[-1]
            url = f"https://registry.npmjs.org/{name}/-/{base}-{version}.tgz"
        fetched = _npm_tarball(url)
        known: list[Finding] = []
        if known_malware and urllib.parse.urlparse(str(url or "")).scheme in NPM_NAMED:
            named = {(name, version)} | ({fetched[:2]} if fetched else set())
            hits = {(n, v): known_malware("npm", n, v) for n, v in sorted(named)}
            if any(stops_download(found) for found in hits.values()):
                for (n, v), found in hits.items():
                    if stops_download(found) and f"{n}-{v}.tgz" not in reported:
                        results.append(Result(f"{n}-{v}.tgz", "", found))
                        reported.add(f"{n}-{v}.tgz")
                continue
            known = [f for found in hits.values() for f in found]
        problem = _npm_entry_error(name, version, url, sha512, fetched)
        if problem or fetched is None:
            results.extend(with_known([_gap(f"{name}=={version}", "", problem or "")], known))
            continue
        label = f"{name}-{version}.tgz"
        fits = all(
            _npm_allows(entry.get(field) or [], val)
            for field, val in zip(("os", "cpu"), here, strict=True)
        )
        if not (fits or all_files):
            msg = "npm does not install this package on this machine (os, cpu), not checked"
            info = Finding("BKT-LOCK-003", msg + " (--all-files)", Severity.INFO, label)
            results.extend(with_known([Result(label, "", [info])], known))
            continue
        if sha512 in seen:
            if known:
                results.extend(with_known([], known, label))
            continue
        seen.add(sha512)
        to_fetch.append((fetched[2], sha512, str(url), label, known))
    with tempfile.TemporaryDirectory(prefix="buckthorn-") as tmp:
        cache = cache_dir or Path(tmp)

        def worker(item: tuple[str, str, str, str, list[Finding]]) -> list[Result]:
            filename, sha512, url, label, known = item
            progress(label)
            res = _fetch_and_scan(filename, sha512, url, fetch, cache, "sha512", label)[0]
            return with_known([res], known)

        for group in _run_parallel(to_fetch, worker):
            results.extend(group)
    return results


_NPM_EXACT = re.compile(
    r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?"
)
_NPM_TAG = re.compile(r"[A-Za-z][A-Za-z0-9._-]*")
_SHA1 = re.compile(r"[0-9a-f]{40}")


def npm_spec(spec: str) -> tuple[str, str]:
    """(name, exact version or dist-tag) from name, name@1.0.0, name@tag or
    @scope/name[@...]; no version is the latest tag. ValueError for anything else,
    a semver range included: there is no range resolver here."""
    at = spec.find("@", 1)
    name, wanted = (spec[:at], spec[at + 1 :]) if at > 0 else (spec, "latest")
    if not (_NPM_NAME.fullmatch(name) and len(name) <= 214):
        raise ValueError("not an npm package name")
    if name.lower().endswith((".tgz", ".tar", ".tar.gz")):
        raise ValueError("a local tarball to npm, not a registry package")
    if re.match(r"[vV]\d|[vV]?[xX](\.|$)", wanted):
        raise ValueError("a version range (npm reads v1, vx and x as ranges)")
    if not (
        _NPM_EXACT.fullmatch(wanted) or (_NPM_TAG.fullmatch(wanted) and wanted not in ("x", "X"))
    ):
        raise ValueError("a version range or other form that is not an exact version or a tag")
    return name, wanted


def fetch_npm_packument(name: str, fetch: Fetch | None = None) -> dict:
    """Fetch an npm package's packument JSON from registry.npmjs.org."""
    if not _NPM_NAME.fullmatch(name):
        raise FetchError(f"not a plain npm package name: {name}")
    fetch = fetch or fetch_url
    quoted = urllib.parse.quote(name, safe="@")
    raw = fetch(f"https://registry.npmjs.org/{quoted}", MAX_INDEX_BYTES)
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise FetchError(f"unexpected npm registry response: {exc}") from exc
    if not isinstance(doc, dict):
        raise FetchError("unexpected npm registry response")
    return doc


def _read_npm_manifest_from_tarball_bytes(data: bytes) -> tuple[dict | None, str]:
    """Read the tarball's package.json as npm unpacks it: normalized path, last copy wins."""
    found: tuple[dict | None, str] = (None, "package/package.json")
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
            for info in tf:
                if not info.isfile():
                    continue
                norm = posixpath.normpath(info.name.replace("\\", "/")).lstrip("/")
                parts = norm.split("/")
                if len(parts) == 2 and parts[1] == "package.json":
                    fh = tf.extractfile(info)
                    if fh is None:
                        found = (None, norm)
                        continue
                    raw = fh.read(npm.MAX_MANIFEST_BYTES + 1)
                    if len(raw) > npm.MAX_MANIFEST_BYTES:
                        found = (None, norm)
                        continue
                    parsed, _ = npm._load(raw)
                    found = (parsed, norm)
    except (tarfile.TarError, OSError, EOFError):
        return None, "package/package.json"
    return found


def scan_npm_release(
    name: str,
    wanted: str,
    fetch: Fetch | None = None,
    cache_dir: Path | None = None,
    known_malware: KnownMalware | None = None,
    version_doc: dict | None = None,
) -> tuple[str, Result]:
    """The version of an npm package at an exact version or a dist-tag, and the scan
    of its registry tarball, checked against the registry's dist.integrity (sha512)
    before it is read, as a lockfile's tarballs are. dist.shasum (sha1) is used only
    when there is no integrity at all: an integrity with no sha512 is not checked.

    Also detects manifest confusion (BKT-NPM-META-002) against the verified tarball bytes.
    FetchError when the registry document cannot be read or has no such version.
    """
    fetch = fetch or fetch_url
    if version_doc is None:
        raw = fetch(
            f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}", MAX_INDEX_BYTES
        )
        try:
            document = json.loads(raw)
            versions, tags = document["versions"], document.get("dist-tags") or {}
            version = wanted if _NPM_EXACT.fullmatch(wanted) else tags.get(wanted)
            if not isinstance(version, str) or version not in versions:
                raise FetchError(f"no version {wanted} of {name} on the registry")
            doc = versions[version]
            dist = doc["dist"]
            url, integrity, shasum = dist.get("tarball"), dist.get("integrity"), dist.get("shasum")
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
            raise FetchError(f"unexpected registry response: {type(exc).__name__}") from exc
    else:
        version = wanted
        doc = version_doc
        try:
            dist = doc["dist"]
            url, integrity, shasum = dist.get("tarball"), dist.get("integrity"), dist.get("shasum")
        except (KeyError, TypeError, AttributeError) as exc:
            raise FetchError(f"unexpected registry response: {type(exc).__name__}") from exc
    sha, algorithm = _sha512_of(integrity), "sha512"
    if integrity is None and isinstance(shasum, str) and _SHA1.fullmatch(shasum):
        sha, algorithm = shasum, "sha1"
    if not sha:
        raise FetchError(f"{name}@{version} has no sha512 integrity or shasum on the registry")
    fetched = _npm_tarball(url) if allowed_url(url, _NPM_HOSTS) else None
    if fetched is None or fetched[:2] != (name, version):
        raise FetchError(f"{name}@{version}'s tarball is not a plain registry.npmjs.org URL")
    # Looked up at the version that will be fetched, before anything is.
    known = known_malware("npm", name, version) if known_malware else []
    if stops_download(known):
        return version, Result(f"{name}-{version}.tgz", "", known)
    with tempfile.TemporaryDirectory(prefix="buckthorn-") as tmp:
        label = f"{name}-{version}.tgz"
        cache = cache_dir or Path(tmp)
        result, data = _fetch_and_scan(fetched[2], sha, str(url), fetch, cache, algorithm, label)
        if data is not None and not any(
            f.rule_id in ("BKT-LOCK-001", "BKT-LOCK-002") for f in result.findings
        ):
            tar_manifest, manifest_path = _read_npm_manifest_from_tarball_bytes(data)
            if tar_manifest is not None:
                result.findings.extend(
                    npm.check_manifest_confusion(doc, tar_manifest, manifest_path)
                )
        (result,) = with_known([result], known)
        return version, result


def scan_nuget_release(
    package_id: str, version: str, fetch: Fetch | None = None, cache_dir: Path | None = None
) -> Result:
    """Fetch a NuGet package from api.nuget.org and scan it."""
    normalized = _nuget_version(version)
    if not (_NUGET_ID.fullmatch(package_id) and len(package_id) <= 100 and normalized):
        raise FetchError(f"not a plain NuGet id and exact version: {package_id} {version}")
    fetch = fetch or fetch_url
    label = f"{package_id}.{normalized}.nupkg"
    filename = label.lower()
    url = f"{_NUGET_FLAT}/{package_id.lower()}/{normalized.lower()}/{filename}"
    body = fetch(url, MAX_DOWNLOAD_BYTES)
    sha256 = hashlib.sha256(body).hexdigest()
    with tempfile.TemporaryDirectory(prefix="buckthorn-") as tmp:
        cache = cache_dir or Path(tmp)
        target = cache / sha256 / filename
        _store(target, body)
        return Result(label, sha256, scan_artifact(target, body))


def _bundled_in(
    key: str,
    parents: list[str],
    fetched_at: dict[str, Path],
    listed: dict[Path, dict[str, tuple[str, str]]],
) -> tuple[str, str] | None:
    """(name, version) from the package.json the nearest parent read so far ships this
    package with, "" for either it does not give as text; None if it ships no such file.

    npm works bundling out from the parent's tarball, so neither a lockfile flag nor
    the lockfile's name and version is trusted: the package.json in the hash-checked
    tarball is.
    """
    parent = next((p for p in reversed(parents) if p in fetched_at), None)
    if parent is None:
        return None
    path = fetched_at[parent]
    if path not in listed:
        listed[path] = _bundled_manifests(path)
    return listed[path].get(key[len(parent) + 1 :] + "/package.json")


MAX_MANIFEST_BYTES = 1 << 20  # one bundled package.json
MAX_MANIFESTS_BYTES = 16 << 20  # every bundled package.json in one tarball, together


def _bundled_manifests(path: Path) -> dict[str, tuple[str, str]]:
    """{path below the top folder: (name, version)} of each node_modules/.../package.json
    in a cached tarball, the last copy of each as an unpacker keeps it. ("", "") for
    one that is not a plain file, past the byte caps or unreadable. Empty if the tarball
    cannot be read, no longer matches the sha512 its folder is named for, or has more
    than MAX_MEMBERS members: then nothing is taken as bundled."""
    data = _read_cached(path)
    if data is None or hashlib.sha512(data).hexdigest() != path.parent.name:
        return {}
    manifests: dict[str, tuple[str, str]] = {}
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
            for count, member in enumerate(tf, 1):
                if count > MAX_MEMBERS:
                    return {}
                inner = member.name.split("/", 1)[-1]
                if not (inner.startswith("node_modules/") and inner.endswith("/package.json")):
                    continue
                fh = tf.extractfile(member) if member.isfile() else None
                raw = (
                    fh.read(MAX_MANIFEST_BYTES + 1) if fh and total <= MAX_MANIFESTS_BYTES else b""
                )
                total += len(raw)
                manifests[inner] = _manifest_release(raw)
    except (tarfile.TarError, OSError, EOFError):
        return {}
    return manifests


def _manifest_release(raw: bytes) -> tuple[str, str]:
    """(name, version) from package.json bytes, "" for either it does not give as text.
    The version as npm writes it into a lockfile: trimmed, a leading v or = dropped."""
    try:
        data = json.loads(raw) if len(raw) <= MAX_MANIFEST_BYTES else None
    except (ValueError, RecursionError):
        data = None
    data = data if isinstance(data, dict) else {}
    name, version = data.get("name"), data.get("version")
    version = version.strip().lstrip("=v") if isinstance(version, str) else ""
    return (name if isinstance(name, str) else "", version)


_NPM_NAME = re.compile(r"^(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$", re.IGNORECASE)
NPM_NAME = _NPM_NAME


def npm_platform() -> tuple[str | None, str | None]:
    """This machine as npm names it (process.platform, process.arch); None if unknown."""
    return _npm_platform()


def npm_allows(values: object, here: str | None) -> bool:
    """Whether an npm os or cpu list allows this platform."""
    return _npm_allows(values, here)


def split_npm_spec(raw: str) -> tuple[str, str]:
    """Split name@version or @scope/name@version into (name, version_or_empty)."""
    text = raw.strip()
    if text.startswith("@"):
        scope_end = text.find("/")
        at = text.find("@", scope_end + 1) if scope_end >= 0 else -1
    else:
        at = text.find("@")
    if at >= 0:
        return text[:at], text[at + 1 :].strip()
    return text, ""


def _npm_tarball(url: object) -> tuple[str, str, str] | None:
    """(name, version, file name) from a registry URL /<name>/-/<base>-<version>.tgz."""
    path = urllib.parse.unquote(urllib.parse.urlparse(str(url)).path)
    name, sep, filename = path.lstrip("/").partition("/-/")
    base = name.rsplit("/", 1)[-1]
    if not (sep and _NPM_NAME.match(name) and _SAFE_FILENAME.match(filename)):
        return None
    if not (filename.startswith(f"{base}-") and filename.endswith(".tgz")):
        return None
    version = filename[len(base) + 1 : -len(".tgz")]
    return (name, version, filename) if version else None


def _sha512_of(value: object) -> str:
    """Hex sha512 from an npm integrity string ("sha512-<base64>", maybe among others)."""
    for part in str(value or "").split():
        algorithm, _, digest = part.partition("-")
        if algorithm == "sha512":
            return _sha512_hex(digest)
    return ""


def _sha512_hex(value: object) -> str:
    """Hex from a base64 sha512 digest; "" if it is not one."""
    try:
        raw = base64.b64decode(str(value or ""), validate=True)
    except (binascii.Error, ValueError):
        return ""
    return raw.hex() if len(raw) == 64 else ""


def _npm_platform() -> tuple[str | None, str | None]:
    """This machine as npm names it (process.platform, process.arch); None if unknown."""
    os_name = next(
        (
            n
            for n in ("linux", "darwin", "win32", "freebsd", "openbsd")
            if sys.platform.startswith(n)
        ),
        None,
    )
    machine = platform.machine().lower()
    cpu = {
        "x86_64": "x64",
        "amd64": "x64",
        "arm64": "arm64",
        "aarch64": "arm64",
        "i386": "ia32",
        "i686": "ia32",
        "x86": "ia32",
        "armv7l": "arm",
    }.get(machine)
    return os_name, cpu


def _npm_allows(values: object, here: str | None) -> bool:
    """npm's os and cpu fields: a "!x" entry excludes x; any plain entry must include here.
    Unknown here or an odd field counts as allowed, so more is checked, not less."""
    if here is None or not isinstance(values, list):
        return True
    names = [str(v) for v in values]
    if f"!{here}" in names:
        return False
    wanted = [v for v in names if not v.startswith("!")]
    return not wanted or here in wanted


NuGetPin = tuple[str, str, str | None]  # (id, version, hex content hash or None if not pinned)


def _check_nuget(
    path: Path, fetch: Fetch, cache_dir: Path | None, progress: Callable[[str], None]
) -> list[Result]:
    """packages.lock.json or packages.config. Each package is fetched from nuget.org.

    A lockfile entry is checked against its contentHash before it is read. Neither
    file says which feed a package came from, so nuget.org is assumed. A
    packages.config entry pins no hash: what nuget.org serves now is scanned.
    """
    data = read_lockfile(path)
    if path.name == "packages.lock.json":
        pins, results = _nuget_lock_pins(data)
    else:
        pins, results = _packages_config_pins(data)
    seen: set[tuple[str, str, str | None]] = set()  # ids and versions in any case
    to_fetch: list[tuple[str, str, str | None]] = []
    for package_id, version, sha512 in pins:
        key = (package_id.lower(), (_nuget_version(version) or version).lower(), sha512)
        if key in seen:
            continue  # the same package in another target framework
        seen.add(key)
        normalized = _nuget_version(version)
        if not (_NUGET_ID.fullmatch(package_id) and len(package_id) <= 100 and normalized):
            label = f"{package_id[:100]} {version[:64]}"
            results.append(_gap(label, "", "not a plain NuGet id and exact version"))
            continue
        if sha512 == "":
            label = f"{package_id}.{normalized}.nupkg"
            message = "no sha512 contentHash, so the package cannot be checked"
            results.append(_gap(label, "", message))
            continue
        to_fetch.append((package_id, version, sha512))
    with tempfile.TemporaryDirectory(prefix="buckthorn-") as tmp:
        cache = cache_dir or Path(tmp)

        def worker(item: tuple[str, str, str | None]) -> Result:
            return _scan_nuget_pin(*item, fetch, cache, progress)

        results.extend(_run_parallel(to_fetch, worker))
    return results


def _nuget_lock_pins(data: bytes) -> tuple[list[NuGetPin], list[Result]]:
    """Every package of every target in a packages.lock.json, version 1, 2 or 3.
    Local project references (type Project) are left out: they are not fetched."""
    try:
        lockfile = json.loads(data)
    except RecursionError:
        raise ValueError("JSON nested too deeply to parse") from None
    version = lockfile.get("version") if isinstance(lockfile, dict) else None
    targets: object = None
    if type(version) is int and version in (1, 2):
        targets = lockfile.get("dependencies")
    elif type(version) is int and version == 3:
        targets = {
            k: v.get("dependencies") if isinstance(v, dict) else v
            for k, v in lockfile.items()
            if k != "version"
        }
    if not isinstance(targets, dict):
        message = f"not a packages.lock.json of version 1, 2 or 3 (version {version!r})"
        return [], [_gap("packages.lock.json", "", message)]
    pins: list[NuGetPin] = []
    results: list[Result] = []
    for target, packages in targets.items():
        if not isinstance(packages, dict):
            results.append(_gap(f"packages.lock.json {target}", "", "target is not a map"))
            continue
        for package_id, entry in packages.items():
            if not isinstance(entry, dict):
                results.append(_gap(str(package_id)[:100], "", "lockfile entry is not a map"))
            elif entry.get("type") != "Project":
                resolved = entry.get("resolved")
                version_text = resolved if isinstance(resolved, str) else ""
                pins.append((package_id, version_text, _sha512_hex(entry.get("contentHash"))))
    return pins, results


def _packages_config_pins(data: bytes) -> tuple[list[NuGetPin], list[Result]]:
    """Every <package id version> in a packages.config. It pins no hashes."""
    root, problem = nuget._xml(data, "packages.config")
    if root is not None and root.tag != "packages":
        root, problem = None, "packages.config has no <packages> root"
    if root is None:
        return [], [_gap("packages.config", "", problem)]
    pins: list[NuGetPin] = [
        (element.get("id", ""), element.get("version", ""), None)
        for element in root
        if element.tag == "package"
    ]
    return pins, []


def _nuget_version(version: str) -> str | None:
    """The version as NuGet names the file: build metadata dropped, three numbers
    without leading zeros, a fourth only if it is not 0. None if not exact."""
    match = _NUGET_VERSION.fullmatch(version) if len(version) <= 64 else None
    if not match:
        return None
    numbers = [str(int(n)) for n in match[1].split(".")]
    numbers += ["0"] * (3 - len(numbers))
    if len(numbers) == 4 and numbers[3] == "0":
        numbers.pop()
    return ".".join(numbers) + (match[2] or "")


_SIGNATURE_NAME = b".signature.p7s"
_CENTRAL_HEADER = struct.Struct("<IHHHHHHIIIHHHHHII")  # 46 bytes, as the zip spec lays it out
_END_RECORD = struct.Struct("<IHHHHIIH")  # 22 bytes


def nuget_content_hash(data: bytes) -> str:
    """NuGet's contentHash of a .nupkg, as hex: the sha512 of the file, or for a
    signed package the sha512 of the zip as it was before the signature was
    added. Ported from NuGet.Client's SignedPackageArchiveUtility.GetPackageContentHash.
    ValueError for a file NuGet would refuse.
    """
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            signed = _SIGNATURE_NAME.decode() in zf.namelist()
    # NotImplementedError: zipfile on some corrupt headers.
    except (zipfile.BadZipFile, OSError, EOFError, NotImplementedError) as exc:
        raise ValueError(f"not a zip: {exc}") from exc
    if not signed:
        return hashlib.sha512(data).hexdigest()
    # The end of central directory record: the last signature in the final 64 KB.
    found = data.rfind(b"PK\x05\x06", max(0, len(data) - 22 - 0xFFFF), len(data) - 18)
    if found < 0:
        raise ValueError("no end of central directory record")
    _, _, _, on_disk, total, cd_size, cd_offset, _ = _END_RECORD.unpack_from(data, found)
    if 0xFFFF in (on_disk, total) or 0xFFFFFFFF in (cd_size, cd_offset):
        raise ValueError("a zip64 package, which NuGet does not sign")
    # Each central directory record: [position, local header offset, record size, entry size].
    records: list[list[int]] = []
    signature = -1
    position = cd_offset
    while data[position : position + 4] == b"PK\x01\x02":
        if position + 46 > len(data):
            raise ValueError("central directory runs past the end of the file")
        fields = _CENTRAL_HEADER.unpack_from(data, position)
        flags, name_len, extra_len, comment_len, local = fields[3], *fields[10:13], fields[16]
        name = data[position + 46 : position + 46 + name_len]
        if name == _SIGNATURE_NAME and not flags & 0x800:
            if signature >= 0:
                raise ValueError("more than one package signature file")
            signature = len(records)
        size = 46 + name_len + extra_len + comment_len
        records.append([position, local, size, 0])
        position += size
    if not records or signature < 0:
        raise ValueError("no package signature file in the central directory")
    start_of_entries = min(min(r[1] for r in records), len(data))
    end_of_entries = min(r[0] for r in records)
    by_offset = sorted(records, key=lambda r: r[1])
    for current, following in zip(by_offset, by_offset[1:] + [None], strict=True):
        current[3] = (following[1] if following else end_of_entries) - current[1]
    end_of_directory = records[-1][0] + records[-1][2]
    signature_record = records[signature]
    kept = [r for r in by_offset if r is not signature_record]

    digest = hashlib.sha512(data[:start_of_entries])
    for _, local, _, entry_size in kept:
        digest.update(data[local : local + entry_size])
    # Where each entry moves to once the signature entry is gone.
    shift: dict[int, int] = {}
    previous_end = 0
    for record in kept:
        shift[id(record)] = previous_end - record[1]
        previous_end = record[1] + record[3] + shift[id(record)]
    for record in sorted(kept, key=lambda r: r[0]):
        start, size = record[0], record[2]
        digest.update(data[start : start + 42])
        local = struct.unpack_from("<I", data, start + 42)[0]
        digest.update(struct.pack("<I", (local + shift[id(record)]) & 0xFFFFFFFF))
        digest.update(data[start + 46 : start + size])
    end = end_of_directory
    if data[end : end + 4] != b"PK\x05\x06" or end + 22 > len(data):
        raise ValueError("central directory is not followed by its end record")
    on_disk, total, cd_size, cd_offset = struct.unpack_from("<HHII", data, end + 8)
    digest.update(data[end : end + 8])
    digest.update(struct.pack("<HH", (on_disk - 1) & 0xFFFF, (total - 1) & 0xFFFF))
    digest.update(struct.pack("<I", (cd_size - signature_record[2]) & 0xFFFFFFFF))
    digest.update(struct.pack("<I", (cd_offset - signature_record[3]) & 0xFFFFFFFF))
    digest.update(data[end + 20 :])
    return digest.hexdigest()


def _gap(path: str, sha: str, message: str) -> Result:
    return Result(path, sha, [Finding("BKT-LOCK-002", message, Severity.INFO, path)])


def with_known(found: list[Result], known: list[Finding], label: str = "") -> list[Result]:
    """found, carrying allowlisted known-malware findings (the allowlist moves them aside).

    Allowlisted known malware is only ever allowed by what a scan read: a result
    with nothing read (no sha256), or no result at all, gets a coverage gap too.
    """
    if not known:
        return found
    message = "allowlisted (known malware or the release-age hold), but no file of it was scanned"
    if not found:
        found = [_gap(label, "", message)]
    for result in found:
        if not result.sha256:
            result.findings.append(Finding("BKT-LOCK-002", message, Severity.INFO, result.path))
        result.findings.extend(known)
    return found


# The release-age hold (--min-age): a release younger than the hold is not
# fetched. In the live watch OSV reported 53 of 118 malicious releases with code
# within 48 hours of publish, and 104 within 7 days (eval/live-watch/RESULTS.md).
AGE_RULE = "BKT-LOCK-005"
MIN_AGE_ENV = "BUCKTHORN_MIN_AGE"
_MIN_AGE = re.compile(r"(\d+)([mhd])")
_UNITS = {"m": 60, "h": 3600, "d": 86400}
_MAX_HOLD = 3650 * 86400  # ten years: past that it is a typo, not a hold


def parse_min_age(text: str) -> float:
    """Seconds in a hold written as 90m, 48h or 7d (any case); 0 is none.
    ValueError for anything else."""
    value = text.strip().lower()
    if value == "0":
        return 0.0
    match = _MIN_AGE.fullmatch(value)
    if not match:
        raise ValueError(f"{text!r}: give the hold in minutes, hours or days, as 90m, 48h or 7d")
    seconds = int(match[1]) * _UNITS[match[2]]
    if seconds > _MAX_HOLD:
        raise ValueError(f"{text!r}: a hold of more than 3650 days")
    return float(seconds)


def release_time(ecosystem: str, name: str, version: str, fetch: Fetch) -> float | None:
    """When the registry says name==version was published: PyPI's newest file
    upload (a file added to an old release is as new as the day it was added),
    npm's time entry. None when it does not say. FetchError when the registry
    cannot be read."""
    if ecosystem == "pypi":
        quoted = urllib.parse.quote(name, safe=""), urllib.parse.quote(version, safe="")
        url = f"https://pypi.org/pypi/{quoted[0]}/{quoted[1]}/json"
    elif ecosystem == "npm":
        url = f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}"
    else:
        return None
    try:
        document = json.loads(fetch(url, MAX_INDEX_BYTES))
        if ecosystem == "pypi":
            stamps = [entry.get("upload_time_iso_8601") for entry in document["urls"]]
        else:
            stamps = [(document.get("time") or {}).get(version)]
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise FetchError(f"unexpected registry response: {type(exc).__name__}") from exc
    times = []
    for stamp in stamps:
        if isinstance(stamp, str):
            try:
                when = datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            except ValueError:
                continue
            if when.tzinfo is not None:  # a time with no zone says nothing for sure
                times.append(when.timestamp())
    return max(times) if times else None


def release_age_hold(
    min_age: float, shown: str, now: Callable[[], float] = time.time
) -> KnownMalware:
    """A lookup, as known_malware is asked, that finds a release younger than
    min_age seconds (BKT-LOCK-005), or one whose release time cannot be read (a
    coverage gap). Either stops the download, unless an allowlist entry for that
    exact version covers it. shown is the hold as the user gave it."""

    def lookup(ecosystem: str, name: str, version: str) -> list[Finding]:
        label = f"{name}@{version}" if ecosystem == "npm" else f"{name}=={version}"
        # "hold" marks these apart from known-malware hits (see _check_pin).
        meta: dict = {"ecosystem": ecosystem, "name": name, "version": version, "hold": True}
        try:
            when = release_time(ecosystem, name, version, fetch_url)
        except FetchError as exc:
            message = (
                f"its release time could not be read ({exc}), so the {shown} hold was not applied"
            )
            return [Finding("BKT-LOCK-002", message, Severity.INFO, label, meta)]
        if when is None:
            message = (
                f"the registry gives no release time for it, so the {shown} hold was not applied"
            )
            return [Finding("BKT-LOCK-002", message, Severity.INFO, label, meta)]
        age = now() - when
        if age >= min_age:
            return []
        clears = datetime.datetime.fromtimestamp(when + min_age, datetime.UTC)
        message = (
            f"released {_ago(age)} ago, under the {shown} hold (--min-age): it passes the "
            f"hold at {clears:%Y-%m-%d %H:%M} UTC, or allowlist {AGE_RULE} for this version"
        )
        return [Finding(AGE_RULE, message, Severity.MEDIUM, label, meta)]

    return lookup


def _ago(seconds: float) -> str:
    seconds = max(seconds, 0.0)
    if seconds < 2 * 3600:
        return f"{int(seconds // 60)} minutes"
    if seconds < 2 * 86400:
        return f"{int(seconds // 3600)} hours"
    return f"{int(seconds // 86400)} days"


def stops_download(known: list[Finding]) -> bool:
    """Whether known-malware findings mean the package is not fetched: any one that
    an allowlist entry does not cover. A covered one rides along with the scan."""
    return any(not f.metadata.get("allowlisted") for f in known)


def allowed_url(url: str | None, hosts: frozenset[str] = _ALLOWED_HOSTS) -> bool:
    if not url:
        return False
    parts = urllib.parse.urlparse(url)
    return (
        parts.scheme == "https"
        and parts.hostname in hosts
        and parts.port in (None, 443)
        and not parts.username
        and not parts.password
    )


class _PyPIOnlyRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if not allowed_url(newurl, _ALLOWED_HOSTS | _NPM_HOSTS | _NUGET_HOSTS):
            raise FetchError(f"redirect to {newurl} refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_TLS_POOL = threading.local()
_SSL_CONTEXT = ssl.create_default_context()
_DEFAULT_BUILD_OPENER = urllib.request.build_opener


def _conn_pool() -> dict[str, http.client.HTTPSConnection]:
    pool = getattr(_TLS_POOL, "conns", None)
    if pool is None:
        pool = {}
        _TLS_POOL.conns = pool
    return pool


def _request_headers(url: str) -> dict[str, str]:
    headers = {"User-Agent": "buckthorn"}
    parts = urllib.parse.urlparse(url)
    if parts.hostname in _NPM_HOSTS and "/-/" not in parts.path:
        # The abbreviated package document (dist-tags, versions, dist), so a package
        # with thousands of versions stays under max_bytes.
        headers["Accept"] = "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8"
    return headers


def _fetch_keepalive(url: str, max_bytes: int) -> bytes:
    """GET via a thread-local HTTPS keep-alive connection with strict host/redirect checks."""
    pool = _conn_pool()
    current = url
    for _ in range(_MAX_REDIRECTS + 1):
        if not allowed_url(current, _ALL_HOSTS):
            raise FetchError(f"redirect to {current} refused")
        parts = urllib.parse.urlparse(current)
        host = parts.hostname or ""
        target = parts.path or "/"
        if parts.query:
            target = f"{target}?{parts.query}"
        headers = _request_headers(current)
        response = None
        for attempt in range(2):
            conn = pool.get(host)
            if conn is None:
                conn = http.client.HTTPSConnection(host, 443, timeout=60, context=_SSL_CONTEXT)
                pool[host] = conn
            try:
                conn.request("GET", target, headers=headers)
                response = conn.getresponse()
                break
            except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError):
                pool.pop(host, None)
                conn.close()
                if attempt == 1:
                    raise
            except (http.client.HTTPException, OSError, ValueError) as exc:
                pool.pop(host, None)
                conn.close()
                raise FetchError(str(exc)) from exc
        if response is None:
            raise FetchError("no HTTP response")
        status = response.status
        if status in (301, 302, 303, 307, 308):
            location = response.getheader("Location")
            try:
                response.read(4096)  # drain small redirect body so connection stays reusable
            except (http.client.HTTPException, OSError):
                pool.pop(host, None)
                conn.close()
                raise
            if not response.isclosed():
                pool.pop(host, None)
                conn.close()
            if not location:
                raise FetchError(f"HTTP {status} with no Location header")
            current = urllib.parse.urljoin(current, location)
            continue
        if status >= 400:
            pool.pop(host, None)
            conn.close()
            raise FetchError(f"HTTP Error {status}: {response.reason}")
        try:
            data = response.read(max_bytes + 1)
        except (http.client.HTTPException, OSError, ValueError) as exc:
            pool.pop(host, None)
            conn.close()
            raise FetchError(str(exc)) from exc
        if len(data) > max_bytes:
            pool.pop(host, None)
            conn.close()
            raise FetchError(f"larger than {max_bytes} bytes")
        return data
    raise FetchError("too many redirects")


def fetch_url(url: str, max_bytes: int) -> bytes:
    """GET an https URL on PyPI, the npm registry or nuget.org, up to max_bytes.
    FetchError otherwise."""
    if not allowed_url(url, _ALL_HOSTS):
        raise FetchError(f"{url} is not on PyPI, the npm registry or nuget.org")
    if not urllib.request.getproxies() and urllib.request.build_opener is _DEFAULT_BUILD_OPENER:
        try:
            return _fetch_keepalive(url, max_bytes)
        except (http.client.HTTPException, OSError, ValueError) as exc:
            raise FetchError(str(exc)) from exc
    opener = urllib.request.build_opener(_PyPIOnlyRedirects)
    # S310: https and the host were checked above, and redirects are checked too.
    request = urllib.request.Request(url, headers=_request_headers(url))  # noqa: S310
    try:
        with opener.open(request, timeout=60) as response:  # noqa: S310
            data = response.read(max_bytes + 1)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise FetchError(str(exc)) from exc
    if len(data) > max_bytes:
        raise FetchError(f"larger than {max_bytes} bytes")
    return data
