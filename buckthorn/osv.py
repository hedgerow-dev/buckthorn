"""An optional, offline snapshot of OSV's malicious-package advisories (MAL-*).

Known malware only: advisories whose id does not start with MAL- (CVEs and
other vulnerabilities) are dropped when the snapshot is built. A package that
is not in the snapshot is not known to be clean, only not reported.

The only network call is `buckthorn osv refresh`: a plain GET of OSV's public
all.zip for each ecosystem, with nothing about the caller in it. guard and
check read the snapshot from disk. It is one SQLite file, indexed on
(ecosystem, name) so a lookup reads a few pages, and a JSON file beside it with
what was built, when, from where, and the database's sha256 and size. Each
time the snapshot is opened, the database is read into memory once, its sha256
checked (about 15 ms for 40 MB), and that copy queried: no file is held open,
and what is queried is what was checked.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import json
import lzma
import math
import os
import re
import sqlite3
import stat
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
import zlib
from collections.abc import Callable, Generator, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packaging.version import InvalidVersion, Version

from buckthorn.findings import Finding, Severity
from buckthorn.lock import FetchError, allowed_url

RULE = "BKT-OSV-001"
SCHEMA_VERSION = 1
HOST = "osv-vulnerabilities.storage.googleapis.com"
ECOSYSTEMS = {"pypi": "PyPI", "npm": "npm"}  # our name -> OSV's
DB_NAME = "osv-snapshot.sqlite"
META_NAME = "osv-snapshot.json"
DIR_ENV = "BUCKTHORN_OSV_DIR"
ENABLE_ENV = "BUCKTHORN_OSV"
STALE_ENV = "BUCKTHORN_OSV_STALE_DAYS"
STALE_DAYS = 7
MAX_DOWNLOAD_BYTES = 1 << 30  # npm's all.zip is about 223 MB in late 2026
MAX_ENTRY_BYTES = 1 << 20  # one advisory; real ones are a few KB
MAX_ENTRIES = 2_000_000  # MAL entries in one zip; more fails the refresh, never a partial snapshot
MAX_MEMBERS = 4_000_000  # every member of one zip, MAL or not
MAX_UNCOMPRESSED_BYTES = 8 << 30  # read from one zip, all entries together
MAX_DOWNLOAD_SECONDS = 1800  # one all.zip, start to end
MAX_META_BYTES = 1 << 20
MAX_DB_BYTES = 1 << 30  # read into memory to be checked and queried
QUERY_SECONDS = 5  # one indexed query of the snapshot, then it is stopped
ROWS_SECONDS = 600  # copying one ecosystem's rows into a new snapshot, start to end
LOCK_NAME = ".osv-refresh.lock"
# The whole schema. An opened snapshot must have exactly this: tables, not views, no triggers.
META_SQL = "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
ADVISORY_SQL = (
    "CREATE TABLE advisory (ecosystem TEXT NOT NULL, name TEXT NOT NULL, "
    "id TEXT NOT NULL, affected TEXT NOT NULL)"
)
INDEX_SQL = "CREATE INDEX advisory_name ON advisory (ecosystem, name)"
_SCHEMA = {
    ("table", "meta", META_SQL),
    ("index", "sqlite_autoindex_meta_1", None),
    ("table", "advisory", ADVISORY_SQL),
    ("index", "advisory_name", INDEX_SQL),
}
# A range that is kept but cannot be evaluated, so it counts as a match (see matches()).
_UNEVALUABLE = '{"versions":[],"ranges":[{"type":"UNREADABLE"}]}'
# What reading one zip member can raise. RuntimeError: an encrypted member.
_MEMBER_ERRORS = (
    zipfile.BadZipFile,
    OSError,
    EOFError,
    NotImplementedError,
    RuntimeError,
    ValueError,
    zlib.error,
    lzma.LZMAError,
)

Opener = Callable[[urllib.request.Request], Any]  # returns a response, as urlopen does


class SnapshotError(Exception):
    """The snapshot cannot be built, written, read or queried."""


class _Changing(SnapshotError):
    """What a refresh between its two renames looks like: one file gone, or a hash
    or size that does not match. The only error worth one more try."""


def url_for(ecosystem: str) -> str:
    return f"https://{HOST}/{ECOSYSTEMS[ecosystem]}/all.zip"


def default_dir() -> Path:
    """$BUCKTHORN_OSV_DIR, else this user's cache folder: ~/Library/Caches/buckthorn on
    macOS, %LOCALAPPDATA%\\buckthorn on Windows, $XDG_CACHE_HOME/buckthorn or
    ~/.cache/buckthorn elsewhere."""
    if os.environ.get(DIR_ENV):
        return Path(os.environ[DIR_ENV])
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "buckthorn"
    if sys.platform == "win32" and os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"]) / "buckthorn"
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "buckthorn"


# Names and versions.


def normalize(ecosystem: str, name: str) -> str:
    """PyPI: PEP 503 (case, and runs of -_. folded). npm: as written, scope kept."""
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "pypi" else name


_SEMVER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def _semver_key(text: str) -> tuple:
    """A sort key for a semver version. ValueError if it is not one."""
    match = _SEMVER.match(text.strip())
    if not match:
        raise ValueError(f"not a semver version: {text!r}")
    major, minor, patch, pre = int(match[1]), int(match[2]), int(match[3]), match[4]
    if pre is None:
        return (major, minor, patch, 1, ())  # a release sorts after its prereleases
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return (major, minor, patch, 0, parts)


def _version_key(ecosystem: str, text: str) -> object:
    """Comparable version. ValueError if it cannot be read."""
    if ecosystem == "pypi":
        try:
            return Version(text)
        except InvalidVersion as exc:
            raise ValueError(str(exc)) from exc
    return _semver_key(text)


def matches(ecosystem: str, version: str, affected: dict) -> tuple[bool, bool]:
    """(matches, guessed): whether version is in one OSV affected entry.

    In its versions list, or in an ECOSYSTEM or SEMVER range evaluated as the
    OSV schema says. No versions and no ranges means every version. A range that
    cannot be evaluated (another type, an unreadable version) counts as a match,
    and guessed says so: malware advisories usually cover every version.
    """
    versions = affected.get("versions") or []
    ranges = affected.get("ranges") or []
    if not versions and not ranges:
        return True, False
    try:
        wanted = _version_key(ecosystem, version)
    except ValueError:
        wanted = None
    for listed in versions:
        if listed == version:
            return True, False
        try:
            if wanted is not None and _version_key(ecosystem, str(listed)) == wanted:
                return True, False
        except ValueError:
            continue
    guessed = False
    for r in ranges:
        hit = _in_range(ecosystem, wanted, r) if wanted is not None else None
        if hit is None:
            guessed = True
        elif hit:
            return True, False
    return guessed, guessed


def _in_range(ecosystem: str, wanted: object, r: object) -> bool | None:
    """Whether wanted falls in one range; None if the range cannot be evaluated."""
    if not isinstance(r, dict) or r.get("type") not in ("ECOSYSTEM", "SEMVER"):
        return None
    events = r.get("events")
    if not isinstance(events, list) or not events:
        return None
    keyed = []
    for event in events:
        if not isinstance(event, dict) or len(event) != 1:
            return None
        ((kind, value),) = event.items()
        if kind not in ("introduced", "fixed", "last_affected") or not isinstance(value, str):
            return None
        if kind == "introduced" and value == "0":
            keyed.append((0, None, kind))  # from the start: before every version
            continue
        try:
            keyed.append((1, _version_key(ecosystem, value), kind))
        except ValueError:
            return None
    # OSV does not order events. At one version: fixed, then introduced, then last_affected.
    rank = {"fixed": 0, "introduced": 1, "last_affected": 2}
    try:
        keyed.sort(key=lambda e: (e[0], e[1], rank[e[2]]) if e[1] is not None else (e[0],))
    except TypeError:
        return None
    affected = False
    for _, key, kind in keyed:
        if kind == "introduced" and (key is None or wanted >= key):  # type: ignore[operator]
            affected = True
        elif kind == "fixed" and wanted >= key:  # type: ignore[operator]
            affected = False
        elif kind == "last_affected" and wanted > key:  # type: ignore[operator]
            affected = False
    return affected


# Building a snapshot.


@dataclass
class Counts:
    advisories: int = 0  # MAL advisories kept
    withdrawn: int = 0
    malformed: int = 0
    oversized: int = 0


def _rows(ecosystem: str, zip_path: Path, counts: Counts):
    """(ecosystem, normalized name, advisory id, affected JSON) for each MAL entry.

    An entry that cannot be read is counted and skipped. SnapshotError, failing
    the refresh, for a zip that cannot be opened, one over the caps, and one that
    gives no MAL advisory (empty, OSV moved its files, or all are damaged or withdrawn).
    """
    try:
        zf = zipfile.ZipFile(zip_path)
    except _MEMBER_ERRORS as exc:
        raise SnapshotError(f"{zip_path}: not a zip: {exc}") from exc
    with zf:
        everything = zf.infolist()
        if len(everything) > MAX_MEMBERS:
            raise SnapshotError(f"{zip_path}: more than {MAX_MEMBERS} members, not read")
        members = [
            info
            for info in everything
            if not info.is_dir() and re.fullmatch(r"MAL-[^/\\]*\.json", info.filename)
        ]
        if len(members) > MAX_ENTRIES:
            raise SnapshotError(f"{zip_path}: more than {MAX_ENTRIES} MAL entries, not read")
        total = 0
        ids: set[str] = set()
        for info in members:
            if info.file_size > MAX_ENTRY_BYTES:
                counts.oversized += 1
                continue
            try:
                with zf.open(info) as fh:
                    raw = fh.read(MAX_ENTRY_BYTES + 1)
            except _MEMBER_ERRORS:
                counts.malformed += 1
                continue
            total += len(raw)
            if total > MAX_UNCOMPRESSED_BYTES:
                raise SnapshotError(
                    f"{zip_path}: more than {MAX_UNCOMPRESSED_BYTES} bytes uncompressed, not read"
                )
            if len(raw) > MAX_ENTRY_BYTES:  # the size in the zip was not the truth
                counts.oversized += 1
                continue
            rows = _advisory_rows(ecosystem, raw, counts)
            advisory_id = rows[0][2] if rows else None
            if advisory_id is None or advisory_id in ids:
                continue  # unreadable (counted), or a second copy of one already kept
            ids.add(advisory_id)
            counts.advisories += 1
            yield from rows
        if not counts.advisories:
            raise SnapshotError(
                f"{zip_path}: no MAL advisories read from its {len(everything)} members; "
                "the snapshot was not replaced"
            )


def _advisory_rows(ecosystem: str, raw: bytes, counts: Counts) -> list[tuple[str, str, str, str]]:
    """The rows of one advisory; none, and counted, if it is withdrawn or cannot be read."""
    try:
        advisory = json.loads(raw)
    except (ValueError, RecursionError):
        advisory = None
    if not isinstance(advisory, dict):
        advisory = {}
    advisory_id = advisory.get("id")
    if not isinstance(advisory_id, str) or not advisory_id.startswith("MAL-"):
        counts.malformed += 1
        return []
    if advisory.get("withdrawn"):
        counts.withdrawn += 1
        return []
    affected = advisory.get("affected")
    rows = []
    for entry in affected if isinstance(affected, list) else []:
        package = entry.get("package") if isinstance(entry, dict) else None
        if not isinstance(package, dict):
            continue
        osv_ecosystem, name = package.get("ecosystem"), package.get("name")
        if not isinstance(osv_ecosystem, str) or osv_ecosystem.lower() != ecosystem:
            continue
        if not (isinstance(name, str) and name):
            continue
        versions, ranges = entry.get("versions") or [], entry.get("ranges") or []
        kept = _UNEVALUABLE  # versions or ranges that are not lists: a match, guessed
        if isinstance(versions, list) and isinstance(ranges, list):
            try:
                kept = json.dumps({"versions": versions, "ranges": ranges}, separators=(",", ":"))
            except RecursionError:
                pass
        rows.append((ecosystem, normalize(ecosystem, name), advisory_id, kept))
    if not rows:
        counts.malformed += 1
    return rows


def build(
    sources: dict[str, tuple[Path, str, str | None]],
    directory: Path,
    keep: Snapshot | None = None,
) -> dict:
    """Write a new snapshot in directory from {ecosystem: (all.zip, source, last modified)},
    plus keep's advisories for any ecosystem not in sources.

    It replaces the one there: written beside it, synced, then renamed over it,
    so a reader sees the old snapshot or the new one, never half of one. Files
    are 0600. A symlink where either file goes is refused, never written through.
    created is when the oldest ecosystem in it was refreshed, so data carried
    over is never made to look new. Returns the metadata written.
    """
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    db_path, meta_path = directory / DB_NAME, directory / META_NAME
    for path in (db_path, meta_path):
        if path.is_symlink():
            raise SnapshotError(f"{path} is a symlink, not replaced")
    fd, tmp_db = tempfile.mkstemp(prefix=".osv-", suffix=".sqlite", dir=directory)
    os.close(fd)
    tmp_meta = None
    try:
        now = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
        ecosystems = {}
        db = sqlite3.connect(tmp_db)
        try:
            db.execute("PRAGMA journal_mode=OFF")
            db.execute(META_SQL)
            db.execute(ADVISORY_SQL)
            for ecosystem, (zip_path, source, last_modified) in sorted(sources.items()):
                counts = Counts()
                db.executemany(
                    "INSERT INTO advisory VALUES (?, ?, ?, ?)",
                    _rows(ecosystem, zip_path, counts),
                )
                ecosystems[ecosystem] = {
                    "source": source,
                    "last_modified": last_modified,
                    "refreshed": now,
                    **counts.__dict__,
                }
            kept = keep.ecosystems.items() if keep is not None else []
            for ecosystem, info in sorted(kept):
                if keep is None or ecosystem in sources or ecosystem not in ECOSYSTEMS:
                    continue
                db.executemany("INSERT INTO advisory VALUES (?, ?, ?, ?)", keep.rows(ecosystem))
                ecosystems[ecosystem] = info | {
                    "refreshed": info.get("refreshed", keep.created_text)
                }
            db.execute(INDEX_SQL)
            db.execute("INSERT INTO meta VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
            db.commit()
        finally:
            db.close()
            if keep:
                keep.close()  # done with it, and Windows will not replace an open file
        _fsync(tmp_db)
        meta = {
            "schema_version": SCHEMA_VERSION,
            "created": min([now, *(str(i["refreshed"]) for i in ecosystems.values())]),
            "ecosystems": ecosystems,
            "sha256": _sha256(Path(tmp_db)),
            "size": os.path.getsize(tmp_db),
        }
        fd, tmp_meta = tempfile.mkstemp(prefix=".osv-", suffix=".json", dir=directory)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(meta, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        # The database first: a crash between the two renames leaves a hash
        # mismatch, reported as unreadable, never a snapshot that reads as whole.
        os.replace(tmp_db, db_path)
        os.replace(tmp_meta, meta_path)
        _fsync_dir(directory)
        return meta
    except sqlite3.Error as exc:
        raise SnapshotError(f"could not write the snapshot: {exc}") from exc
    finally:
        for leftover in (tmp_db, tmp_meta):
            if leftover:
                Path(leftover).unlink(missing_ok=True)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _fsync(path: str) -> None:
    with open(path, "rb+") as fh:
        os.fsync(fh.fileno())


def _fsync_dir(directory: Path) -> None:
    if sys.platform == "win32":
        return  # directories cannot be opened to sync there
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


# Downloading OSV's all.zip.


class _SameHostRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise FetchError(f"redirect to {newurl} refused")


def _open(request: urllib.request.Request):
    opener = urllib.request.build_opener(_SameHostRedirects)
    return opener.open(request, timeout=120)  # noqa: S310 (https and the host are checked first)


def download(
    ecosystem: str, directory: Path, opener: Opener | None = None
) -> tuple[Path, str | None]:
    """Stream ecosystem's all.zip to a temporary file in directory.

    https on OSV's bucket only, redirects refused, no query string and no
    headers but a User-Agent. Refused over MAX_DOWNLOAD_BYTES, and when the
    response's x-goog-hash names an md5 the bytes do not have. Returns the file
    (the caller removes it) and the response's Last-Modified.
    """
    url = url_for(ecosystem)
    if not allowed_url(url, frozenset({HOST})) or "?" in url:
        raise FetchError(f"{url} is not OSV's bucket")
    request = urllib.request.Request(url, headers={"User-Agent": "buckthorn"})  # noqa: S310
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(prefix=".osv-", suffix=".zip", dir=directory)
    md5 = hashlib.md5(usedforsecurity=False)  # only to compare with what the bucket says
    total = 0
    started = time.monotonic()
    try:
        try:
            with os.fdopen(fd, "wb") as out, (opener or _open)(request) as response:
                final = response.geturl()
                if final != url:
                    raise FetchError(f"redirect to {final} refused")
                declared = response.headers.get("Content-Length")
                if declared and declared.isdigit() and int(declared) > MAX_DOWNLOAD_BYTES:
                    raise FetchError(f"larger than {MAX_DOWNLOAD_BYTES} bytes")
                while chunk := response.read(1 << 20):
                    total += len(chunk)
                    if total > MAX_DOWNLOAD_BYTES:
                        raise FetchError(f"larger than {MAX_DOWNLOAD_BYTES} bytes")
                    # The socket timeout is per read: this bounds a slow drip.
                    if time.monotonic() - started > MAX_DOWNLOAD_SECONDS:
                        raise FetchError(f"took longer than {MAX_DOWNLOAD_SECONDS} s")
                    md5.update(chunk)
                    out.write(chunk)
                encoded = response.headers.get("Content-Encoding")
                if declared and declared.isdigit() and not encoded and total != int(declared):
                    raise FetchError(f"cut short: got {total} of {declared} bytes")
                # GCS sends crc32c and md5 as two x-goog-hash headers.
                expected = _goog_md5(",".join(response.headers.get_all("x-goog-hash") or []))
                last_modified = response.headers.get("Last-Modified")
        # HTTPException: IncompleteRead and other broken responses.
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as exc:
            raise FetchError(str(exc)) from exc
        if expected is not None and expected != md5.digest():
            raise FetchError("download does not match the md5 in its x-goog-hash header")
        return Path(tmp), last_modified
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _goog_md5(header: str) -> bytes | None:
    """The md5 from "crc32c=..., md5=<base64>", or None if there is none."""
    for part in header.split(","):
        key, _, value = part.strip().partition("=")
        if key == "md5":
            try:
                return base64.b64decode(value, validate=True)
            except ValueError:
                raise FetchError(f"unreadable x-goog-hash md5: {value!r}") from None
    return None


def refresh(
    directory: Path,
    ecosystems: list[str],
    from_files: dict[str, Path],
    opener: Opener | None = None,
) -> dict:
    """Build a new snapshot: from_files read as given, ecosystems downloaded. An
    ecosystem in neither keeps what the current snapshot has, if it can be read.
    One refresh at a time per folder: SnapshotError if another is running."""
    downloaded: list[Path] = []
    sources: dict[str, tuple[Path, str, str | None]] = {}
    with _refresh_lock(directory):
        try:
            keep: Snapshot | None = Snapshot(directory)
        except (FileNotFoundError, SnapshotError):
            keep = None
        try:
            for ecosystem, path in from_files.items():
                sources[ecosystem] = (path, f"file:{path.name}", None)
            for ecosystem in ecosystems:
                if ecosystem in sources:
                    continue
                try:
                    path, last_modified = download(ecosystem, directory, opener)
                except FetchError as exc:
                    raise SnapshotError(f"could not download {url_for(ecosystem)}: {exc}") from exc
                downloaded.append(path)
                sources[ecosystem] = (path, url_for(ecosystem), last_modified)
            return build(sources, directory, keep)
        finally:
            if keep:
                keep.close()
            for path in downloaded:
                path.unlink(missing_ok=True)


@contextlib.contextmanager
def _refresh_lock(directory: Path) -> Generator[None]:
    """An exclusive lock on LOCK_NAME in directory, so two refreshes never interleave
    their renames or carry over each other's data. The file is left in place."""
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = directory / LOCK_NAME
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if not nofollow and path.is_symlink():  # Windows has no O_NOFOLLOW: check first
        raise SnapshotError(f"{path} is a symlink")
    flags = os.O_RDWR | os.O_CREAT | nofollow | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise SnapshotError(f"{path}: {exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SnapshotError(f"{path} is not a regular file")
        try:
            if sys.platform == "win32":
                import msvcrt

                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise SnapshotError(f"another refresh is running in {directory}") from None
        yield
    finally:
        os.close(fd)  # releases the lock


# Reading a snapshot.


class Snapshot:
    """An open, checked snapshot. Lookups read the index, not the whole file."""

    def __init__(self, directory: Path):
        """FileNotFoundError if neither file is there; SnapshotError if anything about
        it is not as build() wrote it: one file only, a symlink, not a regular file,
        too large, metadata of another shape, a hash mismatch, another schema."""
        self.directory = directory
        db_path, meta_path = directory / DB_NAME, directory / META_NAME
        modes = {path: _lstat_mode(path) for path in (db_path, meta_path)}
        if all(mode is None for mode in modes.values()):
            raise FileNotFoundError(directory)
        for path, mode in modes.items():
            if mode is None:
                raise _Changing(f"{path} is missing")
            if stat.S_ISLNK(mode):
                raise SnapshotError(f"{path} is a symlink")
        try:
            meta = json.loads(_read_regular(meta_path, MAX_META_BYTES))
        except (ValueError, RecursionError) as exc:
            raise SnapshotError(f"{meta_path}: {exc}") from exc
        if not isinstance(meta, dict) or meta.get("schema_version") != SCHEMA_VERSION:
            raise SnapshotError(f"{meta_path}: not a snapshot of schema {SCHEMA_VERSION}")
        try:
            created = datetime.fromisoformat(str(meta["created"]))
            ecosystems, size, sha256 = meta["ecosystems"], meta["size"], meta["sha256"]
        except (KeyError, ValueError) as exc:
            raise SnapshotError(f"{meta_path}: {exc}") from exc
        if not (
            isinstance(ecosystems, dict)
            and all(isinstance(info, dict) for info in ecosystems.values())
            and type(size) is int
            and isinstance(sha256, str)
        ):
            raise SnapshotError(f"{meta_path}: not the metadata of a snapshot")
        # Read once: the bytes hashed are the bytes queried.
        data = _read_regular(db_path, MAX_DB_BYTES)
        if len(data) != size or hashlib.sha256(data).hexdigest() != sha256:
            raise _Changing(f"{db_path} does not match its sha256 in {META_NAME}")
        self._deadline = 0.0
        self._lock = threading.Lock()
        self._db = sqlite3.connect(":memory:", check_same_thread=False)
        try:
            # Locked down before any of it is loaded. These hold across deserialize.
            self._db.execute("PRAGMA trusted_schema = OFF")
            self._db.execute("PRAGMA query_only = ON")
            self._db.execute("PRAGMA cell_size_check = ON")
            self._db.set_progress_handler(self._too_long, 10_000)
            try:
                self._db.deserialize(data)
            except AttributeError:
                raise SnapshotError("this Python's sqlite3 cannot deserialize a database") from None
            except (OverflowError, ValueError) as exc:
                raise SnapshotError(f"{db_path}: {exc}") from exc
            schema = set(self._query("SELECT type, name, sql FROM sqlite_master").fetchall())
            if schema != _SCHEMA:
                raise SnapshotError(f"{db_path}: not the schema of a snapshot")
            row = self._query("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
            if row != (str(SCHEMA_VERSION),):
                raise SnapshotError(f"{db_path}: not a snapshot of schema {SCHEMA_VERSION}")
        except (sqlite3.Error, SnapshotError) as exc:
            self._db.close()
            if isinstance(exc, SnapshotError):
                raise
            raise SnapshotError(f"{db_path}: {exc}") from exc
        self.meta = meta
        self.created = created if created.tzinfo else created.replace(tzinfo=UTC)
        self.ecosystems = ecosystems

    def _too_long(self) -> bool:
        return time.monotonic() > self._deadline  # true stops the query

    def _query(
        self, sql: str, parameters: tuple = (), seconds: float | None = None
    ) -> sqlite3.Cursor:
        self._deadline = time.monotonic() + (QUERY_SECONDS if seconds is None else seconds)
        return self._db.execute(sql, parameters)

    @property
    def created_text(self) -> str:
        return str(self.meta["created"])

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def require(self, ecosystems: set[str]) -> None:
        """SnapshotError if the snapshot has no data for one of these ecosystems."""
        for ecosystem in sorted(ecosystems - self.ecosystems.keys()):
            why = f"it has no {ECOSYSTEMS.get(ecosystem, ecosystem)} advisories"
            raise SnapshotError(_not_consulted(why))

    def rows(self, ecosystem: str) -> Iterator[tuple[str, str, str, str]]:
        """Every advisory row of one ecosystem, to carry into a new snapshot. At most
        MAX_ENTRIES of them, within ROWS_SECONDS from the first to the last."""
        cursor = self._query(
            "SELECT ecosystem, name, id, affected FROM advisory WHERE ecosystem = ?",
            (ecosystem,),
            seconds=ROWS_SECONDS,
        )
        for count, row in enumerate(cursor, 1):
            if count > MAX_ENTRIES:
                raise SnapshotError(f"the OSV snapshot has more than {MAX_ENTRIES} rows to copy")
            if self._too_long():  # the progress handler only runs inside a step
                raise SnapshotError(f"copying the OSV snapshot took longer than {ROWS_SECONDS} s")
            if not all(isinstance(value, str) for value in row):
                raise SnapshotError("the OSV snapshot is damaged: a value is not text")
            yield row

    def age_days(self) -> float:
        return (datetime.now(UTC) - self.created).total_seconds() / 86400

    def lookup(self, ecosystem: str, name: str, version: str) -> list[Finding]:
        """A BKT-OSV-001 finding for each MAL advisory naming name at version. Each
        finding's metadata names the ecosystem, name and version it is for: the
        allowlist matches on those, not on the result it is reported in.
        SnapshotError for an ecosystem the snapshot has no data for: callers check
        that first (State.require), and this stops one that did not."""
        self.require({ecosystem})
        if not version:
            return []
        try:
            with self._lock:
                rows = self._query(
                    "SELECT id, affected FROM advisory WHERE ecosystem = ? AND name = ? "
                    "ORDER BY id",
                    (ecosystem, normalize(ecosystem, name)),
                ).fetchall()
        except sqlite3.Error as exc:
            raise SnapshotError(f"the OSV snapshot could not be read: {exc}") from exc
        found: dict[str, bool] = {}  # advisory id -> matched only by a range not evaluated
        for advisory_id, affected in rows:
            if not (isinstance(advisory_id, str) and isinstance(affected, str)):
                raise SnapshotError("the OSV snapshot is damaged: a value is not text")
            try:
                hit, guessed = matches(ecosystem, version, json.loads(affected))
            except (ValueError, TypeError, AttributeError, RecursionError):
                hit, guessed = True, True  # written by build(), so damage: fail closed
            if hit:
                found[advisory_id] = found.get(advisory_id, True) and guessed
        day = self.created.date().isoformat()
        findings = []
        for advisory_id, guessed in found.items():
            message = (
                f"{name} {version} is a known malicious package: OSV advisory {advisory_id} "
                f"(snapshot of {day})"
            )
            if guessed:
                message += ". A version range in it could not be evaluated, so it counts as a match"
            message += ". Not downloaded or scanned"
            finding = Finding(RULE, message, Severity.CRITICAL, advisory_id)
            finding.metadata = {
                "advisory": advisory_id,
                "ecosystem": ecosystem,
                "name": name,
                "version": version,
                "range_not_evaluated": guessed,
            }
            findings.append(finding)
        return findings


def _lstat_mode(path: Path) -> int | None:
    """The file's mode, not following a link; None if it is not there."""
    try:
        return os.lstat(path).st_mode
    except FileNotFoundError:
        return None
    except OSError as exc:  # a folder that cannot be read: whether it is there is unknown
        raise SnapshotError(f"{path}: {exc}") from exc


def _read_regular(path: Path, limit: int) -> bytes:
    """A regular file's bytes, up to limit. Never through a symlink, and never
    waiting on a FIFO or a device: those are refused."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags | getattr(os, "O_BINARY", 0))
    except FileNotFoundError as exc:  # gone since it was seen: a refresh renaming it
        raise _Changing(f"{path}: {exc}") from exc
    except OSError as exc:
        raise SnapshotError(f"{path}: {exc}") from exc
    try:
        with os.fdopen(fd, "rb") as fh:
            info = os.fstat(fh.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise SnapshotError(f"{path} is not a regular file")
            if info.st_size > limit:
                raise SnapshotError(f"{path} is too large ({info.st_size} bytes)")
            data = fh.read(limit + 1)
    except OSError as exc:
        raise SnapshotError(f"{path}: {exc}") from exc
    if len(data) > limit:
        raise SnapshotError(f"{path} is too large")
    return data


@dataclass
class State:
    """Whether the snapshot is consulted in this run, and what to say about it."""

    status: str  # ok, stale, missing, unreadable or disabled
    snapshot: Snapshot | None = None
    message: str | None = None

    def __enter__(self) -> State:
        return self

    def __exit__(self, *exc_info: object) -> None:
        if self.snapshot:
            self.snapshot.close()

    @property
    def not_consulted(self) -> bool:
        """In use, but missing or unreadable."""
        return self.status in ("missing", "unreadable")

    def require(self, ecosystems: set[str]) -> None:
        """SnapshotError, before anything is read or fetched, if the snapshot is in use
        but cannot be consulted: missing, unreadable, or without one of these ecosystems.
        The run is then an error (exit 2), never a verdict a flag could soften."""
        if self.not_consulted:
            raise SnapshotError(self.message)
        if self.snapshot:
            self.snapshot.require(ecosystems)

    def to_json(self) -> dict:
        snapshot = self.snapshot
        return {
            "status": self.status,
            "created": snapshot.meta["created"] if snapshot else None,
            "age_days": round(snapshot.age_days(), 1) if snapshot else None,
            "message": self.message,
        }

    def lookup(self, ecosystem: str, name: str, version: str) -> list[Finding]:
        return self.snapshot.lookup(ecosystem, name, version) if self.snapshot else []


def enabled_from(flag: bool | None) -> bool | None:
    """--osv / --no-osv, else BUCKTHORN_OSV (1 or 0), else None: on if a snapshot exists."""
    if flag is not None:
        return flag
    value = os.environ.get(ENABLE_ENV, "")
    if value in ("", "1", "0"):
        return {"1": True, "0": False}.get(value)
    raise ValueError(f"{ENABLE_ENV}={value!r}: must be 1 or 0")


def stale_days() -> float:
    value = os.environ.get(STALE_ENV)
    try:
        days = float(value) if value else STALE_DAYS
    except ValueError:
        raise ValueError(f"{STALE_ENV}={value!r}: must be a number of days") from None
    if not math.isfinite(days) or days < 0:
        raise ValueError(f"{STALE_ENV}={value!r}: must be a number of days")
    return days


def consult(flag: bool | None, directory: Path | None = None) -> State:
    """The snapshot for this run. Never touches the network.

    Off (disabled) by --no-osv or BUCKTHORN_OSV=0, or when there is no snapshot
    and none was asked for. In use otherwise: asked for, or a snapshot file is
    there (someone ran `osv refresh`). In use but missing or unreadable, it is
    not consulted, and the caller stops with an error (State.require). A stale
    one is still used. ValueError for a bad BUCKTHORN_OSV or BUCKTHORN_OSV_STALE_DAYS.
    """
    enabled = enabled_from(flag)
    if enabled is False:
        return State("disabled")
    max_age = stale_days()
    directory = directory or default_dir()
    try:
        try:
            snapshot = Snapshot(directory)
        except _Changing:
            snapshot = Snapshot(directory)  # once more: a refresh may be between its renames
    except FileNotFoundError:
        if enabled:
            return State("missing", message=_not_consulted(f"there is none in {directory}"))
        return State("disabled")
    except SnapshotError as exc:
        return State("unreadable", message=_not_consulted(str(exc)))
    age = snapshot.age_days()
    if age > max_age:
        message = (
            f"OSV snapshot is {age:.0f} days old (from {snapshot.meta['created']}): "
            "run `buckthorn osv refresh`"
        )
        return State("stale", snapshot, message)
    return State("ok", snapshot)


def _not_consulted(why: str) -> str:
    return f"OSV snapshot not consulted: {why}; run `buckthorn osv refresh` or pass --no-osv"


def describe(ecosystem: str, info: dict) -> str:
    """One ecosystem of a snapshot, as refresh and status print it."""
    ignored = ", ".join(f"{info.get(k, 0)} {k}" for k in ("withdrawn", "malformed", "oversized"))
    line = (
        f"{ECOSYSTEMS.get(ecosystem, ecosystem)}: {info.get('advisories', 0)} MAL advisories "
        f"(ignored: {ignored}); refreshed {info.get('refreshed')} from {info.get('source')}"
    )
    return line + (f", last modified {info['last_modified']}" if info.get("last_modified") else "")


def status_lines(directory: Path) -> tuple[int, list[str]]:
    """`buckthorn osv status`: 0 and a description, or 1 when missing or unreadable."""
    lines = [f"path: {directory / DB_NAME}"]
    try:
        snapshot = Snapshot(directory)
    except FileNotFoundError:
        return 1, lines + ["status: missing (run `buckthorn osv refresh`)"]
    except SnapshotError as exc:
        return 1, lines + [f"status: unreadable: {exc}"]
    snapshot.close()  # only its metadata is described
    try:
        max_age = stale_days()
    except ValueError as exc:
        return 1, lines + [f"status: {exc}"]
    age = snapshot.age_days()
    lines.append(f"status: {'stale' if age > max_age else 'ok'}")
    lines.append(f"created: {snapshot.meta['created']} ({age:.1f} days ago)")
    for ecosystem, info in sorted(snapshot.ecosystems.items()):
        lines.append(describe(ecosystem, info))
    lines.append("Known malware only (OSV MAL-*). Not a vulnerability scan.")
    return 0, lines
