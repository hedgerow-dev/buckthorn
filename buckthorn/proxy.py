"""Zero-telemetry localhost registry and Hugging Face Hub proxy.

Routes on one loopback port:
  /pypi/...         PyPI Simple API (HTML and PEP 691 JSON), links rewritten to /pypi-files/...
  /pypi-files/...   PyPI artifact download, OSV-checked, hashed, scanned with Buckthorn
  /npm/...          npm registry packuments, dist.tarball rewritten to /npm-files/...
  /npm-files/...    npm tarball download, OSV-checked, hashed, scanned with Buckthorn
  /hf/...           Hugging Face Hub proxy (HF_ENDPOINT), redirects followed internally,
                    .py scanned with Buckthorn HF rules, model/config files with Hayward
  /healthz          Local in-memory counters only (zero outbound telemetry)
  /events           Recent local scan events (ring buffer, zero URLs/secrets)

Fail-closed: returns HTTP 403 Forbidden on flagged, not_verified, OSV hits, disallowed
redirects, or oversized non-SafeTensors blobs. Multi-GB SafeTensors files validate their
header and layout arithmetic via Hayward scan_bytes(..., total_size=...) before streaming.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import posixpath
import re
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from buckthorn import hf as bkt_hf
from buckthorn import lock, osv
from buckthorn.findings import COVERAGE_RULE_IDS, Finding, Result
from buckthorn.scan import scan_artifact, split_artifact_name

DEFAULT_PYPI_UPSTREAM = "https://pypi.org/simple"
DEFAULT_NPM_UPSTREAM = "https://registry.npmjs.org"
DEFAULT_HF_UPSTREAM = "https://huggingface.co"
DEFAULT_MAX_BYTES = 50 * 1024 * 1024  # 50 MB
DEFAULT_CACHE_MAX_BYTES = 512 * 1024 * 1024  # 512 MB
_MAX_METADATA_BYTES = 4 * 1024 * 1024  # PEP 658 .metadata files are small text
DEFAULT_TIMEOUT_S = 30.0
_SAFETENSORS_MAX_HEADER = 100_000_000
_STREAM_CHUNK = 64 * 1024

_PYPI_CDN_SUFFIXES = (".pythonhosted.org",)
_PYPI_CDN_HOSTS = frozenset({"pypi.org", "files.pythonhosted.org"})
_NPM_HOSTS = frozenset({"registry.npmjs.org"})
_HF_HOSTS = frozenset({"huggingface.co", "hf.co"})
_HF_SUFFIXES = (".huggingface.co", ".hf.co")

_HF_MODEL_EXTENSIONS = (
    ".pkl",
    ".pickle",
    ".pt",
    ".pth",
    ".ptl",
    ".th",
    ".ckpt",
    ".bin",
    ".gguf",
    ".keras",
    ".h5",
    ".hdf5",
    ".safetensors",
    ".onnx",
    ".pb",
    ".npy",
    ".npz",
    ".joblib",
    ".mar",
    ".nemo",
    ".skops",
    ".tflite",
    ".pmml",
    ".jinja",
    ".zip",
    ".tar",
    ".tgz",
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".7z",
)
_HF_CONFIG_NAMES = frozenset(
    {
        "config.json",
        "tokenizer_config.json",
        "generation_config.json",
        "preprocessor_config.json",
        "feature_extraction_config.json",
        "processor_config.json",
    }
)

_HTML_ANCHOR_RE = re.compile(r"(<a\b[^>]*>)(.*?)(</a>)", re.IGNORECASE | re.DOTALL)
_HTML_ATTR_HREF_RE = re.compile(r"""(\bhref\s*=\s*)(["'])(.*?)\2""", re.IGNORECASE | re.DOTALL)
_HTML_UPLOAD_TIME_RE = re.compile(
    r"""\bdata-upload-time\s*=\s*(["'])(.*?)\1""", re.IGNORECASE | re.DOTALL
)
_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-encoding",
        "content-length",
    }
)
_FORCED_RESPONSE_HEADERS = frozenset(
    {
        "x-hedgerow-proxy",
        "x-hedgerow-nonce",
        "x-content-type-options",
        "content-security-policy",
    }
)
_HF_PASSTHROUGH_HEADERS = (
    "x-repo-commit",
    "x-linked-size",
    "x-linked-etag",
    "etag",
    "content-type",
    "last-modified",
    "cache-control",
    "accept-ranges",
)
_SIZE_RE = re.compile(r"^\s*(\d+)\s*([kmgt]?)b?\s*$", re.IGNORECASE)
_SIZE_UNITS = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3, "t": 1024**4}
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_PIN_RE = re.compile(r"/resolve/([0-9a-f]{40})/")
_URL_RE = re.compile(r"https?://\S+")
_TEMP_PATH_RE = re.compile(r"(?:/var/folders|/tmp|/private)/\S+")


class DisallowedUpstreamError(Exception):
    """Raised when a target URL or redirect leaves the configured allowlist."""


class ArtifactTooLargeError(Exception):
    """Raised when an upstream response exceeds the configured scan cap."""


def parse_byte_size(text: str) -> int:
    """Parse a positive byte size like '50M', '512MB', or '1048576'."""
    match = _SIZE_RE.fullmatch(text)
    if not match:
        raise ValueError(f"invalid byte size {text!r}")
    value = int(match.group(1)) * _SIZE_UNITS[match.group(2).lower()]
    if value <= 0:
        raise ValueError(f"byte size must be positive: {text!r}")
    return value


def is_loopback(host: str) -> bool:
    return host.strip().lower() in _LOOPBACK_HOSTS


def proxy_env_vars(base_url: str) -> dict[str, str]:
    """Environment variables pointing pip, uv, npm, and huggingface_hub at the proxy."""
    base = base_url.rstrip("/")
    return {
        "PIP_INDEX_URL": f"{base}/pypi/",
        "UV_DEFAULT_INDEX": f"{base}/pypi/",
        "npm_config_registry": f"{base}/npm/",
        "HF_ENDPOINT": f"{base}/hf",
        "HF_HUB_DISABLE_XET": "1",
    }


def _origin_tuple(url: str) -> tuple[str, str, int] | None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    if parsed.username or parsed.password:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    return (parsed.scheme, parsed.hostname.lower(), port)


def _parse_iso_utc(raw: str) -> datetime | None:
    if not raw:
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _host_allowed(
    url: str, origin: tuple[str, str, int] | None, hosts: frozenset[str], suffixes: tuple[str, ...]
) -> bool:
    target = _origin_tuple(url)
    if target is None:
        return False
    if origin is not None and target == origin:
        return True
    scheme, host, port = target
    if scheme != "https" or port not in (443,):
        return False
    if host in hosts:
        return True
    return any(host.endswith(suffix) for suffix in suffixes)


def _clean_filename(name: str) -> str:
    base = posixpath.basename(urllib.parse.unquote(name))
    if base in ("", ".", ".."):
        return "artifact"
    return base


def _normalize_pypi_metadata_request(filename: str, target_url: str) -> tuple[str, str]:
    """Map uv- and pip-style PEP 658 metadata requests onto (name, wheel URL).

    uv requests ``/pypi-files/<wheel>.metadata?u=<wheel-url>``. pip builds the
    metadata URL as ``url_without_fragment + ".metadata"``. Rewritten links put
    the upstream URL in ``?u=``, so pip's suffix lands on that query value:
    ``/pypi-files/<wheel>?u=<wheel-url>.metadata``. Return the wheel URL (no
    ``.metadata`` suffix) so the existing metadata serve path can fetch it.
    """
    if filename.endswith(".whl.metadata"):
        return filename, target_url
    if not target_url.endswith(".metadata"):
        return filename, target_url
    wheel_url = target_url[: -len(".metadata")]
    wheel_path = urllib.parse.urlsplit(wheel_url).path
    if not wheel_path.lower().endswith(".whl"):
        return filename, target_url
    if filename.lower().endswith(".whl"):
        return f"{filename}.metadata", wheel_url
    return f"{_clean_filename(wheel_path)}.metadata", wheel_url


def _is_hf_code(path: str) -> bool:
    return path.lower().endswith(".py")


def _is_hf_model_or_config(path: str) -> bool:
    lower = path.lower()
    base = posixpath.basename(lower)
    if base in _HF_CONFIG_NAMES:
        return True
    return lower.endswith(_HF_MODEL_EXTENSIONS)


def _format_bkt_findings(findings: list[Finding]) -> str:
    lines = []
    for f in findings[:10]:
        lines.append(f"  - [{f.severity.value.upper()}] {f.rule_id} ({f.file_path}): {f.message}")
    if len(findings) > 10:
        lines.append(f"  - ... and {len(findings) - 10} more finding(s)")
    return "\n".join(lines)


def _clean_member(raw: str, fallback: str) -> str:
    text = raw or fallback
    if not text:
        return ""
    if "://" in text:
        text = urllib.parse.urlparse(text).path
    text = text.split("#", 1)[0].split("?", 1)[0]
    text = text.replace("\\", "/")
    if text.startswith("/") or re.match(r"^[A-Za-z]:/", text):
        base = posixpath.basename(text)
        return fallback if base in ("", ".", "..") else base
    norm = posixpath.normpath(text)
    while norm.startswith("./"):
        norm = norm[2:]
    if norm in ("", ".", ".."):
        return fallback
    if norm.startswith("/") or norm.startswith("../") or "/../" in norm:
        base = posixpath.basename(norm)
        return fallback if base in ("", ".", "..") else base
    return norm


def _serialize_rules(findings: list[Any], fallback_name: str = "") -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    fallback = _clean_filename(fallback_name) if fallback_name else ""
    for f in findings:
        sev = str(
            getattr(getattr(f, "severity", None), "value", getattr(f, "severity", ""))
        ).lower()
        member = _clean_member(str(getattr(f, "file_path", "") or ""), fallback)
        raw_msg = str(getattr(f, "message", ""))
        message = _TEMP_PATH_RE.sub("[path]", _URL_RE.sub("[url]", raw_msg))[:240]
        out.append(
            {
                "rule_id": str(getattr(f, "rule_id", "")),
                "severity": sev,
                "member": member,
                "message": message,
            }
        )
    return out


def _format_hw_findings(findings: list[Any], fallback_name: str) -> str:
    lines = []
    for f in findings[:10]:
        sev = getattr(f.severity, "value", str(f.severity)).upper()
        fp = f.file_path or fallback_name
        lines.append(f"  - [{sev}] {f.rule_id} ({fp}): {f.message}")
    if len(findings) > 10:
        lines.append(f"  - ... and {len(findings) - 10} more finding(s)")
    return "\n".join(lines)


def _apply_allow_to_findings(
    result: Result,
    allow_entries: list[dict[str, str]],
    ack_entries: list[dict[str, str]],
) -> None:
    if not allow_entries and not ack_entries:
        return
    from buckthorn.cli import _apply_allowlist

    _apply_allowlist([result], allow_entries, ack_entries)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


class CleanCache:
    """Clean-only SHA-256 verdict and optional bounded LRU disk artifact cache."""

    def __init__(
        self,
        cache_dir: Path | None = None,
        max_bytes: int = DEFAULT_CACHE_MAX_BYTES,
    ) -> None:
        self.cache_dir = cache_dir
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        self._clean_shas: set[tuple[str, str]] = set()
        self._url_to_sha: dict[tuple[str, str], str] = {}
        self._content_types: dict[tuple[str, str], str] = {}

    def has_clean_sha(self, kind: str, sha256: str) -> bool:
        with self._lock:
            return (kind, sha256) in self._clean_shas

    def get_by_url(self, kind: str, url_key: str, filename: str) -> tuple[bytes, str] | None:
        """Return (verified_bytes, content_type) for an immutable clean URL cache hit."""
        if self.cache_dir is None:
            return None
        with self._lock:
            sha = self._url_to_sha.get((kind, url_key))
            ctype = self._content_types.get((kind, sha or ""), "application/octet-stream")
        if not sha or not _HEX64_RE.fullmatch(sha):
            return None
        safe_name = _clean_filename(filename)
        target = self.cache_dir / sha / safe_name
        data = lock._read_cached(target)
        if data is None or hashlib.sha256(data).hexdigest() != sha:
            # Tampered or evicted entry: forget mapping and re-fetch upstream.
            with self._lock:
                self._url_to_sha.pop((kind, url_key), None)
                self._clean_shas.discard((kind, sha))
            return None
        try:
            now = time.time()
            os.utime(target, (now, now))
        except OSError:
            pass
        return data, ctype

    def store_clean(
        self,
        kind: str,
        sha256: str,
        filename: str,
        data: bytes,
        *,
        url_key: str | None = None,
        content_type: str = "application/octet-stream",
    ) -> None:
        """Record a clean verdict and optionally persist verified bytes atomically."""
        if not _HEX64_RE.fullmatch(sha256):
            return
        with self._lock:
            self._clean_shas.add((kind, sha256))
            self._content_types[(kind, sha256)] = content_type
            if url_key:
                self._url_to_sha[(kind, url_key)] = sha256
        if self.cache_dir is None or len(data) > self.max_bytes:
            return
        safe_name = _clean_filename(filename)
        target = self.cache_dir / sha256 / safe_name
        try:
            lock._store(target, data)
        except lock.FetchError:
            return
        self._evict_if_needed()

    def _evict_if_needed(self) -> None:
        if self.cache_dir is None or not self.cache_dir.is_dir():
            return
        entries: list[tuple[float, int, Path]] = []
        total = 0
        for sha_dir in self.cache_dir.iterdir():
            if not sha_dir.is_dir() or sha_dir.is_symlink():
                continue
            for item in sha_dir.iterdir():
                if not item.is_file() or item.is_symlink():
                    continue
                try:
                    st = item.stat()
                except OSError:
                    continue
                entries.append((st.st_mtime, st.st_size, item))
                total += st.st_size
        if total <= self.max_bytes:
            return
        entries.sort(key=lambda row: row[0])
        for _mtime, size, item in entries:
            if total <= self.max_bytes:
                break
            sha = item.parent.name
            try:
                item.unlink(missing_ok=True)
                total -= size
                if not any(item.parent.iterdir()):
                    item.parent.rmdir()
            except OSError:
                continue
            with self._lock:
                for key in [k for k in self._clean_shas if k[1] == sha]:
                    self._clean_shas.discard(key)
                    self._content_types.pop(key, None)
                for ukey, uval in list(self._url_to_sha.items()):
                    if uval == sha:
                        self._url_to_sha.pop(ukey, None)

    def count(self) -> int:
        with self._lock:
            return len(self._clean_shas)


@dataclass
class ProxyConfig:
    pypi_upstream: str = DEFAULT_PYPI_UPSTREAM
    npm_upstream: str = DEFAULT_NPM_UPSTREAM
    hf_upstream: str = DEFAULT_HF_UPSTREAM
    max_bytes: int = DEFAULT_MAX_BYTES
    cache_dir: Path | None = None
    cache_max_bytes: int = DEFAULT_CACHE_MAX_BYTES
    min_age_seconds: int = 0
    timeout_s: float = DEFAULT_TIMEOUT_S
    max_concurrency: int = 16
    enable_hayward: bool = True
    hayward_scanner: Any | None = None
    osv_snapshot: osv.Snapshot | None = None
    allow_entries: list[dict[str, str]] = field(default_factory=list)
    ack_entries: list[dict[str, str]] = field(default_factory=list)
    auth_nonce: str = ""


class ProxyState:
    def __init__(self, config: ProxyConfig) -> None:
        self.config = config
        self.allow_non_loopback: bool = False
        self._scan_sem = threading.BoundedSemaphore(max(1, config.max_concurrency))
        self.pypi_origin = _origin_tuple(config.pypi_upstream)
        self.npm_origin = _origin_tuple(config.npm_upstream)
        self.hf_origin = _origin_tuple(config.hf_upstream)
        self.cache = CleanCache(config.cache_dir, config.cache_max_bytes)
        self._lock = threading.Lock()
        self.stats: dict[str, int] = {
            "clean_cache_hits": 0,
            "disk_cache_hits": 0,
            "clean_scans": 0,
            "blocked_flagged": 0,
            "blocked_not_verified": 0,
            "blocked_osv": 0,
            "blocked_size_cap": 0,
            "blocked_disallowed_url": 0,
            "blocked_upstream_error": 0,
            "filtered_min_age": 0,
        }
        self._hayward = config.hayward_scanner
        self._hayward_attempted = config.hayward_scanner is not None
        self._events: deque[dict[str, Any]] = deque(maxlen=200)
        self._event_seq: int = 0

    def inc(self, key: str, delta: int = 1) -> None:
        with self._lock:
            self.stats[key] = self.stats.get(key, 0) + delta

    def record_event(
        self,
        ecosystem: str,
        artifact: str,
        verdict: str,
        sha256: str = "",
        rules: list[dict[str, str]] | None = None,
    ) -> None:
        with self._lock:
            self._event_seq += 1
            seq = self._event_seq
            self._events.append(
                {
                    "seq": seq,
                    "ts": datetime.now(UTC).isoformat(),
                    "ecosystem": ecosystem,
                    "artifact": _clean_filename(artifact),
                    "sha256": sha256,
                    "verdict": verdict,
                    "rules": list(rules) if rules else [],
                }
            )

    def events_since(self, since: int = 0) -> dict[str, Any]:
        with self._lock:
            return {
                "latest_seq": self._event_seq,
                "events": [e for e in self._events if e["seq"] > since],
            }

    def get_hayward(self) -> Any | None:
        if not self.config.enable_hayward:
            return None
        if not self._hayward_attempted:
            with self._lock:
                if not self._hayward_attempted:
                    self._hayward_attempted = True
                    try:
                        from hayward.scanner import ModelFileScanner

                        scanner = ModelFileScanner()
                        scanner.report_unparsed_pickles = True
                        self._hayward = scanner
                    except ImportError:
                        self._hayward = None
        return self._hayward

    def health_snapshot(self) -> dict[str, Any]:
        hayward_ok = self.get_hayward() is not None
        cache_count = self.cache.count()
        with self._lock:
            return {
                "status": "ok",
                "cache_clean_entries": cache_count,
                "hayward_available": hayward_ok,
                **self.stats,
            }


def _check_osv_for_pypi(state: ProxyState, filename: str, url: str) -> list[Finding]:
    snap = state.config.osv_snapshot
    if snap is None or "pypi" not in snap.ecosystems:
        return []
    name, ver = split_artifact_name(filename)
    if not name or not ver:
        return []
    hits = snap.lookup("pypi", name, ver)
    if not hits:
        return []
    result = Result(filename, "", hits, ecosystem="pypi")
    _apply_allow_to_findings(result, state.config.allow_entries, state.config.ack_entries)
    return result.findings


def _check_osv_for_npm(state: ProxyState, url: str, filename: str) -> list[Finding]:
    snap = state.config.osv_snapshot
    if snap is None or "npm" not in snap.ecosystems:
        return []
    parsed = lock._npm_tarball(url)
    if parsed is None:
        return []
    name, ver, _ = parsed
    hits = snap.lookup("npm", name, ver)
    if not hits:
        return []
    result = Result(filename, "", hits, ecosystem="npm")
    _apply_allow_to_findings(result, state.config.allow_entries, state.config.ack_entries)
    return result.findings


def _immutable_cache_key(ecosystem: str, url: str, etag: str = "") -> str | None:
    if ecosystem == "pypi":
        return url.split("#", 1)[0] if url else None
    if ecosystem == "npm":
        return url if "/-/" in url and url.endswith((".tgz", ".tar.gz")) else None
    if ecosystem == "hf":
        if _COMMIT_PIN_RE.search(url):
            return url
        if etag:
            return f"{url}|etag={etag}"
    return None


def _rewrite_pypi_json(
    body: bytes, proxy_base: str, min_age_seconds: int, state: ProxyState
) -> bytes:
    data = json.loads(body)
    files = data.get("files")
    if not isinstance(files, list):
        return body
    now = datetime.now(UTC)
    kept = []
    for entry in files:
        if not isinstance(entry, dict):
            continue
        if min_age_seconds > 0:
            upload_dt = _parse_iso_utc(str(entry.get("upload-time") or ""))
            if upload_dt is not None and (now - upload_dt).total_seconds() < min_age_seconds:
                state.inc("filtered_min_age")
                continue
        raw_url = entry.get("url")
        if isinstance(raw_url, str) and raw_url:
            base_url, frag = urllib.parse.urldefrag(raw_url)
            fname = _clean_filename(
                str(entry.get("filename") or urllib.parse.urlparse(base_url).path)
            )
            encoded = urllib.parse.quote(base_url, safe="")
            rewritten = f"{proxy_base}/pypi-files/{urllib.parse.quote(fname)}?u={encoded}"
            if frag:
                rewritten = f"{rewritten}#{frag}"
            entry = dict(entry)
            entry["url"] = rewritten
        kept.append(entry)
    data["files"] = kept
    return json.dumps(data).encode("utf-8")


def _rewrite_pypi_html(
    body: bytes, base_url: str, proxy_base: str, min_age_seconds: int, state: ProxyState
) -> bytes:
    text = body.decode("utf-8", errors="replace")
    now = datetime.now(UTC)

    def replace_anchor(match: re.Match[str]) -> str:
        open_tag, inner, close_tag = match.group(1), match.group(2), match.group(3)
        if min_age_seconds > 0:
            tm = _HTML_UPLOAD_TIME_RE.search(open_tag)
            if tm:
                upload_dt = _parse_iso_utc(html.unescape(tm.group(2)))
                if upload_dt is not None and (now - upload_dt).total_seconds() < min_age_seconds:
                    state.inc("filtered_min_age")
                    return ""
        href_m = _HTML_ATTR_HREF_RE.search(open_tag)
        if not href_m:
            return match.group(0)
        raw_href = html.unescape(href_m.group(3))
        abs_url = urllib.parse.urljoin(base_url, raw_href)
        target, frag = urllib.parse.urldefrag(abs_url)
        fname = _clean_filename(urllib.parse.urlparse(target).path)
        encoded = urllib.parse.quote(target, safe="")
        rewritten = f"{proxy_base}/pypi-files/{urllib.parse.quote(fname)}?u={encoded}"
        if frag:
            rewritten = f"{rewritten}#{frag}"
        escaped = html.escape(rewritten, quote=True)
        new_open = open_tag[: href_m.start(3)] + escaped + open_tag[href_m.end(3) :]
        return f"{new_open}{inner}{close_tag}"

    return _HTML_ANCHOR_RE.sub(replace_anchor, text).encode("utf-8")


def _rewrite_npm_packument(
    body: bytes, proxy_base: str, min_age_seconds: int, state: ProxyState
) -> bytes:
    try:
        data = json.loads(body)
    except ValueError:
        return body
    if not isinstance(data, dict):
        return body
    versions = data.get("versions")
    if not isinstance(versions, dict):
        return body
    times = data.get("time") if isinstance(data.get("time"), dict) else {}
    now = datetime.now(UTC)
    new_versions: dict[str, Any] = {}
    removed: set[str] = set()
    for ver, meta in versions.items():
        if not isinstance(meta, dict):
            continue
        if min_age_seconds > 0 and isinstance(times, dict):
            pub_dt = _parse_iso_utc(str(times.get(ver) or ""))
            if pub_dt is not None and (now - pub_dt).total_seconds() < min_age_seconds:
                state.inc("filtered_min_age")
                removed.add(ver)
                continue
        dist = meta.get("dist")
        if isinstance(dist, dict) and isinstance(dist.get("tarball"), str):
            tar_url = dist["tarball"]
            fname = _clean_filename(urllib.parse.urlparse(tar_url).path)
            encoded = urllib.parse.quote(tar_url, safe="")
            meta = dict(meta)
            dist = dict(dist)
            dist["tarball"] = f"{proxy_base}/npm-files/{urllib.parse.quote(fname)}?u={encoded}"
            meta["dist"] = dist
        new_versions[ver] = meta
    data["versions"] = new_versions
    if removed and isinstance(data.get("dist-tags"), dict):
        data["dist-tags"] = {
            tag: ver
            for tag, ver in data["dist-tags"].items()
            if ver not in removed and ver in new_versions
        }
    return json.dumps(data).encode("utf-8")


def _open_with_redirects(
    url: str,
    headers: dict[str, str],
    origin: tuple[str, str, int] | None,
    allowed_hosts: frozenset[str],
    allowed_suffixes: tuple[str, ...],
    timeout_s: float,
    max_redirects: int = 8,
) -> tuple[Any, str, dict[str, str]]:
    """Open url while validating every redirect hop against the allowlist.

    Returns (response, final_url, preserved_headers).
    """
    opener = urllib.request.build_opener(_NoRedirectHandler())
    current = url
    req_headers = dict(headers)
    preserved: dict[str, str] = {}
    start_origin = _origin_tuple(url)
    for _ in range(max_redirects + 1):
        if not _host_allowed(current, origin, allowed_hosts, allowed_suffixes):
            raise DisallowedUpstreamError(f"upstream URL refused: {current}")
        cur_origin = _origin_tuple(current)
        hop_headers = dict(req_headers)
        if cur_origin != start_origin:
            for key in list(hop_headers):
                if key.lower() in ("authorization", "cookie"):
                    hop_headers.pop(key, None)
        req = urllib.request.Request(current, headers=hop_headers, method="GET")  # noqa: S310
        try:
            resp = opener.open(req, timeout=timeout_s)  # noqa: S310
            return resp, current, preserved
        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308):
                for hname in _HF_PASSTHROUGH_HEADERS:
                    val = exc.headers.get(hname)
                    if val is not None and hname not in preserved:
                        preserved[hname] = val
                loc = exc.headers.get("Location")
                exc.close()
                if not loc:
                    raise DisallowedUpstreamError(
                        f"redirect HTTP {exc.code} missing Location"
                    ) from exc
                nxt = urllib.parse.urljoin(current, loc)
                if not _host_allowed(nxt, origin, allowed_hosts, allowed_suffixes):
                    raise DisallowedUpstreamError(
                        f"redirect to disallowed host refused: {nxt}"
                    ) from exc
                current = nxt
                continue
            raise
    raise DisallowedUpstreamError("too many upstream redirects")


def _read_exact(stream: Any, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = stream.read(min(_STREAM_CHUNK, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_capped(resp: Any, max_bytes: int) -> bytes:
    cl = resp.headers.get("Content-Length")
    if cl is not None:
        try:
            declared = int(cl)
        except ValueError:
            declared = 0
        if declared > max_bytes:
            raise ArtifactTooLargeError(
                f"declared content-length {declared} exceeds cap {max_bytes}"
            )
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(_STREAM_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ArtifactTooLargeError(f"response exceeds cap {max_bytes}")
        chunks.append(chunk)
    return b"".join(chunks)


def _make_handler(state: ProxyState) -> type[BaseHTTPRequestHandler]:
    class ProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 15.0

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _validate_browser_and_host(self) -> str | None:
            for origin in self.headers.get_all("Origin") or ():
                if origin.strip():
                    return "Origin header not allowed"
            for fetch_site in self.headers.get_all("Sec-Fetch-Site") or ():
                if fetch_site.strip().lower() not in ("", "none"):
                    return "cross-site browser request not allowed"
            host_vals = self.headers.get_all("Host") or []
            if len(host_vals) > 1:
                return "multiple Host headers not allowed"
            if host_vals:
                try:
                    parsed = urllib.parse.urlsplit(f"http://{host_vals[0].strip()}")
                    port = parsed.port
                except ValueError:
                    return "invalid Host header"
                if (
                    not parsed.hostname
                    or parsed.username
                    or parsed.password
                    or parsed.path
                    or parsed.query
                    or parsed.fragment
                ):
                    return "invalid Host header"
                if not state.allow_non_loopback:
                    bound_port = self.server.server_address[1]
                    if parsed.hostname.lower() not in _LOOPBACK_HOSTS or port not in (
                        None,
                        bound_port,
                    ):
                        return "non-loopback or mismatched Host header not allowed"
            return None

        def _base_url(self) -> str:
            addr, port = self.server.server_address[:2]
            return f"http://[{addr}]:{port}" if ":" in str(addr) else f"http://{addr}:{port}"

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str = "application/octet-stream",
            extra_headers: dict[str, str] | None = None,
            head_only: bool = False,
            nonce_header: str = "",
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Hedgerow-Proxy", "active")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; sandbox")
            if nonce_header:
                self.send_header("X-Hedgerow-Nonce", nonce_header)
            if extra_headers:
                for k, v in extra_headers.items():
                    low = k.lower()
                    if low not in _HOP_BY_HOP and low not in _FORCED_RESPONSE_HEADERS:
                        self.send_header(k, v)
            self.send_header("Connection", "close")
            self.end_headers()
            if not head_only and body:
                self.wfile.write(body)

        def _send_block(self, message: str, status: int = 403, head_only: bool = False) -> None:
            body = (message.rstrip() + "\n").encode("utf-8")
            self._send_bytes(
                status,
                body,
                content_type="text/plain; charset=utf-8",
                extra_headers={"X-Hedgerow-Scan": "blocked"},
                head_only=head_only,
            )

        def _forward_headers(
            self, *, force_identity: bool = False, accept: str | None = None
        ) -> dict[str, str]:
            out: dict[str, str] = {"User-Agent": self.headers.get("User-Agent", "buckthorn-proxy")}
            if accept is not None:
                out["Accept"] = accept
            elif "Accept" in self.headers:
                out["Accept"] = self.headers["Accept"]
            if "Authorization" in self.headers:
                out["Authorization"] = self.headers["Authorization"]
            if force_identity:
                out["Accept-Encoding"] = "identity"
            elif "Accept-Encoding" in self.headers:
                out["Accept-Encoding"] = self.headers["Accept-Encoding"]
            return out

        def do_HEAD(self) -> None:
            self._dispatch(head_only=True)

        def do_GET(self) -> None:
            self._dispatch(head_only=False)

        def _dispatch(self, head_only: bool) -> None:
            err = self._validate_browser_and_host()
            if err is not None:
                self._send_block(
                    f"Buckthorn proxy blocked request: {err}", status=403, head_only=head_only
                )
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            if path in ("", "/"):
                body = (
                    b"Buckthorn / Hedgerow local package proxy is running here.\n"
                    b"Routes: /pypi/, /npm/, /hf/, /healthz\n"
                    b"To open the web dashboard, run: hedgerow ui\n"
                )
                self._send_bytes(
                    200,
                    body,
                    "text/plain; charset=utf-8",
                    head_only=head_only,
                )
                return
            if path in ("/healthz", "/events"):
                nonce = state.config.auth_nonce
                if nonce:
                    nonce_vals = self.headers.get_all("X-Hedgerow-Nonce") or []
                    got = nonce_vals[0].strip() if len(nonce_vals) == 1 else ""
                    if not got or not hmac.compare_digest(
                        got.encode("utf-8"), nonce.encode("utf-8")
                    ):
                        self._send_block(
                            "Buckthorn proxy: invalid or missing X-Hedgerow-Nonce",
                            head_only=head_only,
                        )
                        return
                if path == "/healthz":
                    body = json.dumps(state.health_snapshot()).encode("utf-8")
                else:
                    params = urllib.parse.parse_qs(parsed.query)
                    raw_since = (params.get("since") or ["0"])[0]
                    try:
                        since = max(0, int(raw_since))
                    except ValueError:
                        since = 0
                    body = json.dumps(state.events_since(since)).encode("utf-8")
                self._send_bytes(
                    200,
                    body,
                    "application/json",
                    head_only=head_only,
                    nonce_header=nonce,
                )
                return
            if not state._scan_sem.acquire(blocking=False):
                self._send_block(
                    "Buckthorn proxy busy: too many concurrent requests",
                    status=503,
                    head_only=head_only,
                )
                return
            try:
                if path.startswith("/pypi-files/"):
                    self._handle_artifact_file(
                        "pypi", path[len("/pypi-files/") :], parsed.query, head_only
                    )
                    return
                if path.startswith("/pypi/") or path == "/pypi":
                    self._handle_pypi_index(path[len("/pypi") :], parsed.query, head_only)
                    return
                if path.startswith("/npm-files/"):
                    self._handle_artifact_file(
                        "npm", path[len("/npm-files/") :], parsed.query, head_only
                    )
                    return
                if path.startswith("/npm/") or path == "/npm":
                    self._handle_npm(path[len("/npm") :], parsed.query, head_only)
                    return
                if path.startswith("/hf/") or path == "/hf":
                    self._handle_hf(path[len("/hf") :], parsed.query, head_only)
                    return
                self._send_block("Buckthorn proxy: unknown route", status=404, head_only=head_only)
            finally:
                state._scan_sem.release()

        def _handle_pypi_index(self, rest: str, query: str, head_only: bool) -> None:
            upstream = state.config.pypi_upstream.rstrip("/") + (
                rest if rest.startswith("/") else "/" + rest
            )
            if query:
                upstream += f"?{query}"
            headers = self._forward_headers(force_identity=True)
            try:
                resp, final_url, _ = _open_with_redirects(
                    upstream,
                    headers,
                    state.pypi_origin,
                    _PYPI_CDN_HOSTS,
                    _PYPI_CDN_SUFFIXES,
                    state.config.timeout_s,
                )
                with resp:
                    body = _read_capped(resp, state.config.max_bytes)
                    ctype = resp.headers.get("Content-Type", "text/html; charset=utf-8")
            except DisallowedUpstreamError as exc:
                state.inc("blocked_disallowed_url")
                self._send_block(f"Buckthorn proxy blocked PyPI index: {exc}", head_only=head_only)
                return
            except urllib.error.HTTPError as exc:
                err_body = exc.read(4096) if not head_only else b""
                exc.close()
                self._send_bytes(
                    exc.code, err_body, "text/plain; charset=utf-8", head_only=head_only
                )
                return
            except (urllib.error.URLError, OSError, ValueError, ArtifactTooLargeError) as exc:
                state.inc("blocked_upstream_error")
                self._send_block(
                    f"Buckthorn proxy upstream error: {exc}", status=502, head_only=head_only
                )
                return
            proxy_base = self._base_url()
            if "vnd.pypi.simple" in ctype and "json" in ctype:
                body = _rewrite_pypi_json(body, proxy_base, state.config.min_age_seconds, state)
            elif "html" in ctype:
                body = _rewrite_pypi_html(
                    body, final_url, proxy_base, state.config.min_age_seconds, state
                )
            self._send_bytes(200, body, ctype, head_only=head_only)

        def _handle_npm(self, rest: str, query: str, head_only: bool) -> None:
            if "/-/" in rest and rest.lower().endswith((".tgz", ".tar.gz")):
                upstream = state.config.npm_upstream.rstrip("/") + (
                    rest if rest.startswith("/") else "/" + rest
                )
                if query:
                    upstream += f"?{query}"
                fname = _clean_filename(rest)
                self._scan_and_serve_artifact("npm", fname, upstream, head_only)
                return
            upstream = state.config.npm_upstream.rstrip("/") + (
                rest if rest.startswith("/") else "/" + rest
            )
            if query:
                upstream += f"?{query}"
            accept = "application/json" if state.config.min_age_seconds > 0 else None
            headers = self._forward_headers(force_identity=True, accept=accept)
            try:
                resp, _final_url, _ = _open_with_redirects(
                    upstream, headers, state.npm_origin, _NPM_HOSTS, (), state.config.timeout_s
                )
                with resp:
                    body = _read_capped(resp, state.config.max_bytes)
                    ctype = resp.headers.get("Content-Type", "application/json")
            except DisallowedUpstreamError as exc:
                state.inc("blocked_disallowed_url")
                self._send_block(f"Buckthorn proxy blocked npm request: {exc}", head_only=head_only)
                return
            except urllib.error.HTTPError as exc:
                err_body = exc.read(4096) if not head_only else b""
                exc.close()
                self._send_bytes(
                    exc.code, err_body, "text/plain; charset=utf-8", head_only=head_only
                )
                return
            except (urllib.error.URLError, OSError, ValueError, ArtifactTooLargeError) as exc:
                state.inc("blocked_upstream_error")
                self._send_block(
                    f"Buckthorn proxy upstream error: {exc}", status=502, head_only=head_only
                )
                return
            if "json" in ctype:
                body = _rewrite_npm_packument(
                    body, self._base_url(), state.config.min_age_seconds, state
                )
            self._send_bytes(200, body, ctype, head_only=head_only)

        def _handle_artifact_file(
            self, ecosystem: str, raw_name: str, query: str, head_only: bool
        ) -> None:
            params = urllib.parse.parse_qs(query)
            targets = params.get("u") or []
            if not targets:
                state.inc("blocked_disallowed_url")
                self._send_block(
                    "Buckthorn proxy blocked request: missing target URL", head_only=head_only
                )
                return
            target_url = targets[0]
            fname = _clean_filename(raw_name)
            if ecosystem == "pypi":
                fname, target_url = _normalize_pypi_metadata_request(fname, target_url)
            self._scan_and_serve_artifact(ecosystem, fname, target_url, head_only)

        def _scan_and_serve_artifact(
            self, ecosystem: str, filename: str, target_url: str, head_only: bool
        ) -> None:
            origin = state.pypi_origin if ecosystem == "pypi" else state.npm_origin
            hosts = _PYPI_CDN_HOSTS if ecosystem == "pypi" else _NPM_HOSTS
            suffixes = _PYPI_CDN_SUFFIXES if ecosystem == "pypi" else ()
            if not _host_allowed(target_url, origin, hosts, suffixes):
                state.inc("blocked_disallowed_url")
                state.record_event(ecosystem, filename, "disallowed_url")
                self._send_block(
                    f"Buckthorn proxy blocked {filename}: upstream URL not allowed",
                    head_only=head_only,
                )
                return
            # PEP 658: uv and pip ask for <wheel>.metadata next to the wheel. It is plain
            # text, not an artifact: the wheel itself is still scanned when it is fetched.
            # pip's suffix can arrive on ?u= after link rewrite; that is normalized above.
            is_metadata = ecosystem == "pypi" and filename.endswith(".whl.metadata")
            osv_name = filename[: -len(".metadata")] if is_metadata else filename
            osv_hits = (
                _check_osv_for_pypi(state, osv_name, target_url)
                if ecosystem == "pypi"
                else _check_osv_for_npm(state, target_url, filename)
            )
            if osv_hits:
                state.inc("blocked_osv")
                state.record_event(
                    ecosystem, filename, "osv", rules=_serialize_rules(osv_hits, filename)
                )
                self._send_block(
                    f"Buckthorn proxy blocked {filename} (known malware, OSV):\n"
                    f"{_format_bkt_findings(osv_hits)}",
                    head_only=head_only,
                )
                return

            if is_metadata:
                self._serve_pypi_metadata(filename, target_url, origin, hosts, suffixes, head_only)
                return

            url_key = _immutable_cache_key(ecosystem, target_url)
            if url_key and state.cache.cache_dir is not None:
                hit = state.cache.get_by_url(ecosystem, url_key, filename)
                if hit is not None:
                    data, ctype = hit
                    state.inc("disk_cache_hits")
                    state.inc("clean_cache_hits")
                    state.record_event(ecosystem, filename, "cached", sha256="")
                    self._send_bytes(
                        200,
                        data,
                        ctype,
                        {"X-Hedgerow-Scan": "disk-cached-clean"},
                        head_only=head_only,
                    )
                    return

            headers = self._forward_headers(force_identity=True)
            try:
                resp, _final_url, _ = _open_with_redirects(
                    target_url, headers, origin, hosts, suffixes, state.config.timeout_s
                )
                with resp:
                    data = _read_capped(resp, state.config.max_bytes)
                    ctype = resp.headers.get("Content-Type", "application/octet-stream")
            except DisallowedUpstreamError as exc:
                state.inc("blocked_disallowed_url")
                state.record_event(ecosystem, filename, "disallowed_url")
                self._send_block(f"Buckthorn proxy blocked {filename}: {exc}", head_only=head_only)
                return
            except ArtifactTooLargeError as exc:
                state.inc("blocked_size_cap")
                state.record_event(ecosystem, filename, "size_cap")
                self._send_block(
                    f"Buckthorn proxy blocked {filename} (not_verified): {exc}",
                    head_only=head_only,
                )
                return
            except urllib.error.HTTPError as exc:
                err_body = exc.read(4096) if not head_only else b""
                exc.close()
                self._send_bytes(
                    exc.code, err_body, "text/plain; charset=utf-8", head_only=head_only
                )
                return
            except (urllib.error.URLError, OSError, ValueError) as exc:
                state.inc("blocked_upstream_error")
                self._send_block(
                    f"Buckthorn proxy upstream error for {filename}: {exc}",
                    status=502,
                    head_only=head_only,
                )
                return

            sha = hashlib.sha256(data).hexdigest()
            suffix = Path(filename).suffix.lower()
            cache_kind = f"{ecosystem}:{suffix}"
            if state.cache.has_clean_sha(cache_kind, sha):
                state.inc("clean_cache_hits")
                state.record_event(ecosystem, filename, "cached", sha256=sha)
                if url_key:
                    state.cache.store_clean(
                        ecosystem, sha, filename, data, url_key=url_key, content_type=ctype
                    )
                self._send_bytes(
                    200, data, ctype, {"X-Hedgerow-Scan": "cached-clean"}, head_only=head_only
                )
                return

            findings = scan_artifact(Path(filename), data)
            result = Result(filename, sha, findings, ecosystem=ecosystem)
            _apply_allow_to_findings(result, state.config.allow_entries, state.config.ack_entries)
            verdict = result.verdict
            if verdict == "flagged":
                state.inc("blocked_flagged")
                state.record_event(
                    ecosystem,
                    filename,
                    "flagged",
                    sha256=sha,
                    rules=_serialize_rules(result.findings, filename),
                )
                self._send_block(
                    f"Buckthorn proxy blocked {filename} (flagged):\n"
                    f"{_format_bkt_findings(result.findings)}",
                    head_only=head_only,
                )
                return
            if verdict != "clean":
                state.inc("blocked_not_verified")
                state.record_event(
                    ecosystem,
                    filename,
                    "not_verified",
                    sha256=sha,
                    rules=_serialize_rules(result.findings, filename),
                )
                self._send_block(
                    f"Buckthorn proxy blocked {filename} ({verdict}):\n"
                    f"{_format_bkt_findings(result.findings)}",
                    head_only=head_only,
                )
                return

            state.inc("clean_scans")
            state.record_event(ecosystem, filename, "clean", sha256=sha)
            state.cache.store_clean(cache_kind, sha, filename, data, content_type=ctype)
            if url_key:
                state.cache.store_clean(
                    ecosystem, sha, filename, data, url_key=url_key, content_type=ctype
                )
            self._send_bytes(200, data, ctype, {"X-Hedgerow-Scan": "clean"}, head_only=head_only)

        def _serve_pypi_metadata(
            self,
            filename: str,
            wheel_url: str,
            origin: tuple[str, str, int] | None,
            hosts: frozenset[str],
            suffixes: tuple[str, ...],
            head_only: bool,
        ) -> None:
            parts = urllib.parse.urlsplit(wheel_url)
            meta_url = urllib.parse.urlunsplit(
                (parts.scheme, parts.netloc, parts.path + ".metadata", parts.query, "")
            )
            try:
                resp, _final, _ = _open_with_redirects(
                    meta_url,
                    self._forward_headers(force_identity=True),
                    origin,
                    hosts,
                    suffixes,
                    state.config.timeout_s,
                )
                with resp:
                    data = _read_capped(resp, min(state.config.max_bytes, _MAX_METADATA_BYTES))
            except DisallowedUpstreamError as exc:
                state.inc("blocked_disallowed_url")
                self._send_block(f"Buckthorn proxy blocked {filename}: {exc}", head_only=head_only)
                return
            except ArtifactTooLargeError as exc:
                state.inc("blocked_size_cap")
                self._send_block(
                    f"Buckthorn proxy blocked {filename} (not_verified): {exc}",
                    head_only=head_only,
                )
                return
            except urllib.error.HTTPError as exc:
                err_body = exc.read(4096) if not head_only else b""
                exc.close()
                self._send_bytes(
                    exc.code, err_body, "text/plain; charset=utf-8", head_only=head_only
                )
                return
            except (urllib.error.URLError, OSError, ValueError) as exc:
                state.inc("blocked_upstream_error")
                self._send_block(
                    f"Buckthorn proxy upstream error for {filename}: {exc}",
                    status=502,
                    head_only=head_only,
                )
                return
            self._send_bytes(
                200,
                data,
                "text/plain; charset=utf-8",
                {"X-Hedgerow-Scan": "metadata"},
                head_only=head_only,
            )

        def _handle_hf(self, rest: str, query: str, head_only: bool) -> None:
            upstream = state.config.hf_upstream.rstrip("/") + (
                rest if rest.startswith("/") else "/" + rest
            )
            if query:
                upstream += f"?{query}"
            fname = _clean_filename(rest)
            is_code = _is_hf_code(rest)
            is_model = _is_hf_model_or_config(rest)
            is_safetensors = rest.lower().endswith(".safetensors")
            pinned_key = _immutable_cache_key("hf", upstream)
            if (is_code or is_model) and pinned_key and state.cache.cache_dir is not None:
                hit = state.cache.get_by_url("hf", pinned_key, fname)
                if hit is not None:
                    data, ctype = hit
                    state.inc("disk_cache_hits")
                    state.inc("clean_cache_hits")
                    state.record_event("hf", fname, "cached", sha256="")
                    self._send_bytes(
                        200,
                        data,
                        ctype,
                        {"X-Hedgerow-Scan": "disk-cached-clean"},
                        head_only=head_only,
                    )
                    return
            headers = self._forward_headers(force_identity=True)
            try:
                resp, _final_url, preserved = _open_with_redirects(
                    upstream,
                    headers,
                    state.hf_origin,
                    _HF_HOSTS,
                    _HF_SUFFIXES,
                    state.config.timeout_s,
                )
            except DisallowedUpstreamError as exc:
                state.inc("blocked_disallowed_url")
                state.record_event("hf", fname, "disallowed_url")
                self._send_block(f"Buckthorn proxy blocked {fname}: {exc}", head_only=head_only)
                return
            except urllib.error.HTTPError as exc:
                err_body = exc.read(4096) if not head_only else b""
                exc.close()
                self._send_bytes(
                    exc.code, err_body, "text/plain; charset=utf-8", head_only=head_only
                )
                return
            except (urllib.error.URLError, OSError, ValueError) as exc:
                state.inc("blocked_upstream_error")
                self._send_block(
                    f"Buckthorn proxy upstream error for {fname}: {exc}",
                    status=502,
                    head_only=head_only,
                )
                return

            with resp:
                out_headers = dict(preserved)
                for hname in _HF_PASSTHROUGH_HEADERS:
                    val = resp.headers.get(hname)
                    if val is not None:
                        out_headers[hname] = val
                ctype = out_headers.get("content-type", "application/octet-stream")
                etag = out_headers.get("etag", "")
                cl_raw = resp.headers.get("Content-Length")
                declared_len = int(cl_raw) if cl_raw and cl_raw.isdigit() else None

                # Streaming SafeTensors validation when weights exceed max_bytes.
                if (
                    is_safetensors
                    and declared_len is not None
                    and declared_len > state.config.max_bytes
                ):
                    scanner = state.get_hayward()
                    if scanner is None:
                        state.inc("blocked_not_verified")
                        state.record_event(
                            "hf",
                            fname,
                            "not_verified",
                            rules=[
                                {
                                    "rule_id": "MFV-SKIP-NO-HAYWARD",
                                    "severity": "info",
                                    "member": fname,
                                    "message": "hayward is not installed",
                                }
                            ],
                        )
                        self._send_block(
                            f"Buckthorn proxy blocked {fname} (not_verified): "
                            "hayward is not installed",
                            head_only=head_only,
                        )
                        return
                    prefix = _read_exact(resp, 8)
                    if len(prefix) < 8:
                        state.inc("blocked_not_verified")
                        state.record_event(
                            "hf",
                            fname,
                            "not_verified",
                            rules=[
                                {
                                    "rule_id": "MFV-SKIP-ST-TRUNCATED",
                                    "severity": "info",
                                    "member": fname,
                                    "message": "truncated safetensors header",
                                }
                            ],
                        )
                        self._send_block(
                            f"Buckthorn proxy blocked {fname} (not_verified): "
                            "truncated safetensors header",
                            head_only=head_only,
                        )
                        return
                    header_size = struct.unpack("<Q", prefix)[0]
                    if header_size > _SAFETENSORS_MAX_HEADER or 8 + header_size > declared_len:
                        state.inc("blocked_flagged")
                        state.record_event(
                            "hf",
                            fname,
                            "flagged",
                            rules=[
                                {
                                    "rule_id": "MFV-ST-HEADER",
                                    "severity": "high",
                                    "member": fname,
                                    "message": f"invalid safetensors header size {header_size}",
                                }
                            ],
                        )
                        self._send_block(
                            f"Buckthorn proxy blocked {fname} (flagged): "
                            f"invalid safetensors header size {header_size}",
                            head_only=head_only,
                        )
                        return
                    header_bytes = prefix + _read_exact(resp, header_size)
                    if len(header_bytes) != 8 + header_size:
                        state.inc("blocked_not_verified")
                        state.record_event(
                            "hf",
                            fname,
                            "not_verified",
                            rules=[
                                {
                                    "rule_id": "MFV-SKIP-ST-INCOMPLETE",
                                    "severity": "info",
                                    "member": fname,
                                    "message": "incomplete safetensors header",
                                }
                            ],
                        )
                        self._send_block(
                            f"Buckthorn proxy blocked {fname} (not_verified): "
                            "incomplete safetensors header",
                            head_only=head_only,
                        )
                        return
                    findings = scanner.scan_bytes(fname, header_bytes, total_size=declared_len)
                    if findings:
                        verdict = _hw_verdict(findings)
                        event_verdict = "flagged" if verdict == "flagged" else "not_verified"
                        state.inc(
                            "blocked_flagged" if verdict == "flagged" else "blocked_not_verified"
                        )
                        state.record_event(
                            "hf",
                            fname,
                            event_verdict,
                            rules=_serialize_rules(findings, fname),
                        )
                        self._send_block(
                            f"Buckthorn proxy blocked {fname} ({verdict}):\n"
                            f"{_format_hw_findings(findings, fname)}",
                            head_only=head_only,
                        )
                        return
                    state.inc("clean_scans")
                    state.record_event("hf", fname, "clean", sha256="")
                    self.send_response(200)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(declared_len))
                    self.send_header("X-Hedgerow-Proxy", "active")
                    self.send_header("X-Hedgerow-Scan", "stream-clean")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Content-Security-Policy", "default-src 'none'; sandbox")
                    for k, v in out_headers.items():
                        low = k.lower()
                        if low not in _HOP_BY_HOP and low not in _FORCED_RESPONSE_HEADERS:
                            self.send_header(k, v)
                    self.send_header("Connection", "close")
                    self.end_headers()
                    if not head_only:
                        self.wfile.write(header_bytes)
                        while True:
                            chunk = resp.read(_STREAM_CHUNK)
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                    return

                try:
                    data = _read_capped(resp, state.config.max_bytes)
                except ArtifactTooLargeError as exc:
                    state.inc("blocked_size_cap")
                    state.record_event("hf", fname, "size_cap")
                    self._send_block(
                        f"Buckthorn proxy blocked {fname} (not_verified): {exc}",
                        head_only=head_only,
                    )
                    return

            if not (is_code or is_model):
                passthrough_headers = {
                    k: v
                    for k, v in out_headers.items()
                    if k.lower() not in ("content-type", "content-disposition")
                }
                passthrough_headers["Content-Disposition"] = "attachment"
                self._send_bytes(
                    200,
                    data,
                    "application/octet-stream",
                    passthrough_headers,
                    head_only=head_only,
                )
                return

            sha = hashlib.sha256(data).hexdigest()
            cache_kind = f"hf:{Path(fname).suffix.lower()}"
            if state.cache.has_clean_sha(cache_kind, sha):
                state.inc("clean_cache_hits")
                state.record_event("hf", fname, "cached", sha256=sha)
                url_key = _immutable_cache_key("hf", upstream, etag=etag)
                if url_key:
                    state.cache.store_clean(
                        "hf", sha, fname, data, url_key=url_key, content_type=ctype
                    )
                out_headers["X-Hedgerow-Scan"] = "cached-clean"
                self._send_bytes(200, data, ctype, out_headers, head_only=head_only)
                return

            if is_code:
                result = bkt_hf.scan_code_bytes(fname, data)
                _apply_allow_to_findings(
                    result, state.config.allow_entries, state.config.ack_entries
                )
                if result.verdict != "clean":
                    event_verdict = "flagged" if result.verdict == "flagged" else "not_verified"
                    key = (
                        "blocked_flagged" if result.verdict == "flagged" else "blocked_not_verified"
                    )
                    state.inc(key)
                    state.record_event(
                        "hf",
                        fname,
                        event_verdict,
                        sha256=sha,
                        rules=_serialize_rules(result.findings, fname),
                    )
                    self._send_block(
                        f"Buckthorn proxy blocked {fname} ({result.verdict}):\n"
                        f"{_format_bkt_findings(result.findings)}",
                        head_only=head_only,
                    )
                    return
            else:
                scanner = state.get_hayward()
                if scanner is None:
                    state.inc("blocked_not_verified")
                    state.record_event(
                        "hf",
                        fname,
                        "not_verified",
                        sha256=sha,
                        rules=[
                            {
                                "rule_id": "MFV-SKIP-NO-HAYWARD",
                                "severity": "info",
                                "member": fname,
                                "message": "hayward is not installed",
                            }
                        ],
                    )
                    self._send_block(
                        f"Buckthorn proxy blocked {fname} (not_verified): hayward is not installed",
                        head_only=head_only,
                    )
                    return
                findings = scanner.scan_bytes(fname, data)
                verdict = _hw_verdict(findings)
                if verdict != "clean":
                    event_verdict = "flagged" if verdict == "flagged" else "not_verified"
                    key = "blocked_flagged" if verdict == "flagged" else "blocked_not_verified"
                    state.inc(key)
                    state.record_event(
                        "hf",
                        fname,
                        event_verdict,
                        sha256=sha,
                        rules=_serialize_rules(findings, fname),
                    )
                    self._send_block(
                        f"Buckthorn proxy blocked {fname} ({verdict}):\n"
                        f"{_format_hw_findings(findings, fname)}",
                        head_only=head_only,
                    )
                    return

            state.inc("clean_scans")
            state.record_event("hf", fname, "clean", sha256=sha)
            url_key = _immutable_cache_key("hf", upstream, etag=etag)
            state.cache.store_clean(cache_kind, sha, fname, data, content_type=ctype)
            if url_key:
                state.cache.store_clean("hf", sha, fname, data, url_key=url_key, content_type=ctype)
            out_headers["X-Hedgerow-Scan"] = "clean"
            self._send_bytes(200, data, ctype, out_headers, head_only=head_only)

    return ProxyHandler


def _hw_verdict(findings: list[Any]) -> str:
    if not findings:
        return "clean"
    has_flag = False
    has_gap = False
    for f in findings:
        rid = str(getattr(f, "rule_id", ""))
        sev = str(
            getattr(getattr(f, "severity", None), "value", getattr(f, "severity", ""))
        ).lower()
        if rid in COVERAGE_RULE_IDS or rid.startswith(("MFV-SKIP-", "MFV-LFS-")):
            has_gap = True
        elif sev in ("critical", "high", "medium", "low"):
            has_flag = True
        elif sev == "info":
            has_gap = True
    if has_flag:
        return "flagged"
    if has_gap:
        return "not_verified"
    return "clean"


class _QuietServer(ThreadingHTTPServer):
    """A client that hangs up mid-response (npm does) is not an error worth a traceback."""

    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


def start_server(
    config: ProxyConfig,
    host: str = "127.0.0.1",
    port: int = 8787,
    allow_non_loopback: bool = False,
) -> tuple[ThreadingHTTPServer, ProxyState, str]:
    """Create and bind the localhost proxy server without starting its loop."""
    if not allow_non_loopback and not is_loopback(host):
        raise ValueError(
            f"refusing to bind non-loopback host {host!r} without --allow-non-loopback"
        )
    state = ProxyState(config)
    state.allow_non_loopback = allow_non_loopback
    server = _QuietServer((host, port), _make_handler(state))
    bound_host, bound_port = server.server_address[:2]
    url = f"http://{bound_host}:{bound_port}"
    return server, state, url


def run_wrapped_command(
    command: list[str],
    config: ProxyConfig,
    host: str = "127.0.0.1",
    allow_non_loopback: bool = False,
) -> int:
    """Start an ephemeral proxy on port 0, run command with proxy env vars, shut down."""
    server, _state, base_url = start_server(
        config, host=host, port=0, allow_non_loopback=allow_non_loopback
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    env = os.environ.copy()
    env.update(proxy_env_vars(base_url))
    try:
        proc = subprocess.run(command, env=env, shell=False)  # noqa: S603
        return proc.returncode
    except OSError as exc:
        print(f"buckthorn proxy run: could not execute {command[0]}: {exc}", file=sys.stderr)
        return 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def format_env_exports(base_url: str) -> str:
    """Return POSIX export lines for an already-running proxy."""
    lines = [f"export {k}={v}" for k, v in proxy_env_vars(base_url).items()]
    return "\n".join(lines) + "\n"
