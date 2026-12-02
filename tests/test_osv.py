"""The optional OSV known-malware snapshot: building it, reading it, and what
guard and check do with it. Every advisory here is synthetic, and no test
reaches the network."""

import base64
import email.message
import hashlib
import http.client
import io
import json
import os
import sqlite3
import sys
import tarfile
import threading
import time
import types
import urllib.request
import zipfile
from pathlib import Path

import pytest

from buckthorn import lock, osv
from buckthorn.cli import _apply_allowlist, main
from buckthorn.findings import Finding, Result, Severity

WHEEL = "example_pkg-1.0-py3-none-any.whl"
FILES = "https://files.pythonhosted.org/packages/aa"
REAL_DOWNLOAD = osv.download  # before the fixture below swaps it out
REAL_OPEN = osv._open
ALL = {"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Downloads of packages and of OSV data both fail loudly, and are counted."""
    calls = {"fetch": [], "osv": []}

    def refuse_fetch(url, max_bytes):
        calls["fetch"].append(url)
        raise lock.FetchError(f"network refused in tests: {url}")

    def refuse_osv(*args, **kwargs):
        calls["osv"].append(args)
        raise AssertionError("OSV was reached outside `osv refresh`")

    monkeypatch.setattr(lock, "fetch_url", refuse_fetch)
    monkeypatch.setattr(osv, "_open", refuse_osv)
    monkeypatch.setattr(osv, "download", refuse_osv)
    return calls


def advisory(adv_id, ecosystem, name, versions=None, ranges=None, **extra):
    affected = {"package": {"ecosystem": ecosystem, "name": name}}
    if versions is not None:
        affected["versions"] = versions
    if ranges is not None:
        affected["ranges"] = ranges
    return {"id": adv_id, "affected": [affected], **extra}


def make_zip(path: Path, entries: dict[str, object]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, value in entries.items():
            zf.writestr(name, value if isinstance(value, bytes | str) else json.dumps(value))
    return path


def snapshot_dir() -> Path:
    return Path(os.environ[osv.DIR_ENV])


def build(tmp_path, pypi=None, npm=None) -> Path:
    """A snapshot in the test's OSV folder, from {file name: advisory} per ecosystem."""
    sources = {}
    for ecosystem, entries in (("pypi", pypi), ("npm", npm)):
        if entries is not None:
            zipped = make_zip(tmp_path / f"{ecosystem}-all.zip", entries)
            sources[ecosystem] = (zipped, f"file:{zipped.name}", None)
    osv.build(sources, snapshot_dir())
    return snapshot_dir()


def malware_pypi(tmp_path):
    entries = {"MAL-2026-1.json": advisory("MAL-2026-1", "PyPI", "Example_Pkg", ranges=[ALL])}
    return build(tmp_path, pypi=entries)


def _json(capsys) -> dict:
    return json.loads(capsys.readouterr().out)


# Building the snapshot.


def test_only_mal_advisories_are_kept(tmp_path):
    entries = {
        "MAL-2026-1.json": advisory("MAL-2026-1", "PyPI", "example-pkg", ["1.0"]),
        # Vulnerability data for the same release: not this snapshot's business.
        "GHSA-aaaa-bbbb-cccc.json": advisory("GHSA-aaaa-bbbb-cccc", "PyPI", "demo-lib", ["2.0"]),
        "PYSEC-2026-9.json": advisory("PYSEC-2026-9", "PyPI", "demo-lib", ["2.0"]),
        # Named like malware, but its id is not: dropped and counted.
        "MAL-2026-2.json": advisory("CVE-2026-0001", "PyPI", "demo-lib", ["2.0"]),
    }
    snapshot = osv.Snapshot(build(tmp_path, pypi=entries))
    assert [f.file_path for f in snapshot.lookup("pypi", "example-pkg", "1.0")] == ["MAL-2026-1"]
    assert snapshot.lookup("pypi", "demo-lib", "2.0") == []
    info = snapshot.ecosystems["pypi"]
    assert (info["advisories"], info["malformed"]) == (1, 1)
    rows = snapshot._db.execute("SELECT DISTINCT id FROM advisory").fetchall()
    assert rows == [("MAL-2026-1",)]


def test_withdrawn_malformed_and_oversized_entries_are_ignored_and_counted(tmp_path, monkeypatch):
    monkeypatch.setattr(osv, "MAX_ENTRY_BYTES", 2000)
    entries = {
        "MAL-2026-1.json": advisory("MAL-2026-1", "PyPI", "example-pkg", ["1.0"]),
        "MAL-2026-2.json": advisory(
            "MAL-2026-2", "PyPI", "demo-lib", ["1.0"], withdrawn="2026-11-01T00:00:00Z"
        ),
        "MAL-2026-3.json": b"{not json",
        "MAL-2026-4.json": [1, 2],
        "MAL-2026-5.json": {"id": "MAL-2026-5", "affected": "everything"},
        "MAL-2026-8.json": {"id": "MAL-2026-8", "affected": 1},
        "MAL-2026-6.json": advisory("MAL-2026-6", "PyPI", "demo-lib", ["1.0"], details="x" * 3000),
        "MAL-2026-7.json": advisory("MAL-2026-7", "npm", "demo-lib", ["1.0"]),  # wrong ecosystem
    }
    snapshot = osv.Snapshot(build(tmp_path, pypi=entries))
    info = snapshot.ecosystems["pypi"]
    assert {k: info[k] for k in ("advisories", "withdrawn", "malformed", "oversized")} == {
        "advisories": 1,
        "withdrawn": 1,
        "malformed": 5,
        "oversized": 1,
    }
    assert snapshot.lookup("pypi", "demo-lib", "1.0") == []


def test_too_many_entries_fails_the_refresh_rather_than_keep_part(tmp_path, monkeypatch):
    malware_pypi(tmp_path)
    before = (snapshot_dir() / osv.DB_NAME).read_bytes()
    monkeypatch.setattr(osv, "MAX_ENTRIES", 1)
    entries = {f"MAL-2026-{n}.json": advisory(f"MAL-2026-{n}", "PyPI", "x", ["1"]) for n in (1, 2)}
    with pytest.raises(osv.SnapshotError, match="more than 1"):
        build(tmp_path, pypi=entries)
    assert (snapshot_dir() / osv.DB_NAME).read_bytes() == before  # the old one is untouched
    assert sorted(p.name for p in snapshot_dir().iterdir()) == [osv.META_NAME, osv.DB_NAME]


def test_snapshot_files_are_private_and_described(tmp_path):
    directory = malware_pypi(tmp_path)
    db, meta_path = directory / osv.DB_NAME, directory / osv.META_NAME
    if sys.platform != "win32":
        assert db.stat().st_mode & 0o777 == 0o600
        assert meta_path.stat().st_mode & 0o777 == 0o600
    meta = json.loads(meta_path.read_text())
    assert meta["schema_version"] == osv.SCHEMA_VERSION
    assert meta["sha256"] == hashlib.sha256(db.read_bytes()).hexdigest()
    assert meta["size"] == db.stat().st_size
    assert meta["created"].endswith("Z")
    assert meta["ecosystems"]["pypi"]["source"] == "file:pypi-all.zip"
    assert sorted(p.name for p in directory.iterdir()) == [osv.META_NAME, osv.DB_NAME]


def test_a_bad_zip_leaves_the_old_snapshot_in_place(tmp_path):
    malware_pypi(tmp_path)
    bad = tmp_path / "bad.zip"
    bad.write_bytes(b"not a zip")
    with pytest.raises(osv.SnapshotError, match="not a zip"):
        osv.build({"pypi": (bad, "file:bad.zip", None)}, snapshot_dir())
    assert osv.Snapshot(snapshot_dir()).lookup("pypi", "example-pkg", "1.0")
    assert sorted(p.name for p in snapshot_dir().iterdir()) == [osv.META_NAME, osv.DB_NAME]


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_a_symlinked_snapshot_path_is_refused_not_followed(tmp_path):
    target = tmp_path / "elsewhere"
    target.write_text("keep me")
    directory = snapshot_dir()
    (directory / osv.DB_NAME).symlink_to(target)
    zipped = make_zip(tmp_path / "all.zip", {})
    with pytest.raises(osv.SnapshotError, match="symlink"):
        osv.build({"pypi": (zipped, "file", None)}, directory)
    assert target.read_text() == "keep me"
    state = osv.consult(None)
    assert state.status == "unreadable" and "symlink" in str(state.message)


# Downloading OSV's all.zip, with a fake opener.


class Response(io.BytesIO):
    def __init__(self, body: bytes, url: str, headers=None):
        super().__init__(body)
        self.url, self.headers = url, email.message.Message()  # as urllib gives them
        for key, value in headers.items() if isinstance(headers, dict) else headers or []:
            self.headers[key] = value  # adds: a key may come twice

    def geturl(self):
        return self.url


class Opener:
    def __init__(self, body: bytes, headers=None, final_url=None):
        self.body, self.headers, self.final_url = body, headers, final_url
        self.requests: list[urllib.request.Request] = []

    def __call__(self, request):
        self.requests.append(request)
        return Response(self.body, self.final_url or request.full_url, self.headers)


def _md5(data: bytes) -> str:
    return base64.b64encode(hashlib.md5(data).digest()).decode()


def _download(tmp_path, opener, ecosystem="npm"):
    return REAL_DOWNLOAD(ecosystem, tmp_path / "dl", opener)  # the real one, a fake opener


def test_download_is_a_plain_get_of_the_fixed_url(tmp_path, monkeypatch):
    body = make_zip(tmp_path / "a.zip", {}).read_bytes()
    opener = Opener(body, {"x-goog-hash": f"crc32c=AAAAAA==, md5={_md5(body)}"})
    path, _ = _download(tmp_path, opener)
    (request,) = opener.requests
    assert request.full_url == "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip"
    assert "?" not in request.full_url
    assert request.get_method() == "GET" and request.data is None
    assert {k.lower() for k in request.headers} == {"user-agent"}
    assert path.read_bytes() == body


def test_download_refuses_a_redirect(tmp_path, monkeypatch):
    opener = Opener(b"x", final_url="https://example.invalid/npm/all.zip")
    with pytest.raises(lock.FetchError, match="redirect"):
        _download(tmp_path, opener)
    assert list((tmp_path / "dl").iterdir()) == []
    with pytest.raises(lock.FetchError, match="redirect"):
        osv._SameHostRedirects().redirect_request(None, None, 302, "", {}, "https://x.invalid/")


def test_download_refuses_another_host(tmp_path, monkeypatch):
    monkeypatch.setattr(osv, "url_for", lambda e: "https://example.invalid/all.zip")
    opener = Opener(b"x")
    with pytest.raises(lock.FetchError, match="not OSV"):
        _download(tmp_path, opener)
    assert opener.requests == []


def test_download_stops_at_the_size_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(osv, "MAX_DOWNLOAD_BYTES", 50)
    with pytest.raises(lock.FetchError, match="larger than 50"):
        _download(tmp_path, Opener(b"x" * 100))
    with pytest.raises(lock.FetchError, match="larger than 50"):
        _download(tmp_path, Opener(b"x", {"Content-Length": "51"}))
    assert list((tmp_path / "dl").iterdir()) == []


def test_download_with_the_wrong_md5_is_rejected(tmp_path, monkeypatch):
    opener = Opener(b"tampered", {"x-goog-hash": f"md5={_md5(b'original')}"})
    with pytest.raises(lock.FetchError, match="md5"):
        _download(tmp_path, opener)
    # As GCS sends it: crc32c and md5 in two headers of one name.
    two = [("x-goog-hash", "crc32c=AAAAAA=="), ("x-goog-hash", f"md5={_md5(b'original')}")]
    with pytest.raises(lock.FetchError, match="md5"):
        _download(tmp_path, Opener(b"tampered", two))
    assert list((tmp_path / "dl").iterdir()) == []
    path, _ = _download(tmp_path, Opener(b"original", two))
    assert path.read_bytes() == b"original"


def test_refresh_downloads_builds_and_cleans_up(tmp_path, monkeypatch):
    body = make_zip(
        tmp_path / "a.zip",
        {"MAL-2026-1.json": advisory("MAL-2026-1", "npm", "@demo/example-pkg", ["1.0.0"])},
    ).read_bytes()
    opener = Opener(body, {"Last-Modified": "Tue, 01 Dec 2026 00:00:00 GMT"})
    monkeypatch.setattr(osv, "download", REAL_DOWNLOAD)
    directory = tmp_path / "snap"
    meta = osv.refresh(directory, ["npm"], {}, opener)
    assert meta["ecosystems"]["npm"]["last_modified"] == "Tue, 01 Dec 2026 00:00:00 GMT"
    assert meta["ecosystems"]["npm"]["source"] == osv.url_for("npm")
    files = sorted(p.name for p in directory.iterdir())
    assert files == [osv.LOCK_NAME, osv.META_NAME, osv.DB_NAME]  # the lock stays, empty
    assert osv.Snapshot(directory).lookup("npm", "@demo/example-pkg", "1.0.0")


def test_refresh_from_file_on_the_command_line(tmp_path, no_network, capsys):
    zipped = make_zip(
        tmp_path / "all.zip",
        {"MAL-2026-1.json": advisory("MAL-2026-1", "PyPI", "example-pkg", ranges=[ALL])},
    )
    assert main(["osv", "refresh", "--from-file", f"pypi={zipped}"]) == 0
    assert "PyPI: 1 MAL advisories" in capsys.readouterr().out
    assert no_network["osv"] == []
    assert main(["osv", "refresh", "--from-file", f"cargo={zipped}"]) == 2
    assert main(["osv", "refresh", "--from-file", "pypi=missing.zip"]) == 2


def test_refreshing_one_ecosystem_keeps_the_other_and_its_age(tmp_path, monkeypatch):
    build(
        tmp_path,
        pypi={"MAL-2026-1.json": advisory("MAL-2026-1", "PyPI", "example-pkg", ["1.0"])},
        npm={"MAL-2026-2.json": advisory("MAL-2026-2", "npm", "demo-lib", ["1.0.0"])},
    )
    meta_path = snapshot_dir() / osv.META_NAME
    meta = json.loads(meta_path.read_text())
    meta["ecosystems"]["npm"]["refreshed"] = "2026-01-01T00:00:00Z"  # an old npm part
    meta_path.write_text(json.dumps(meta))
    newer = make_zip(
        tmp_path / "new.zip",
        {"MAL-2026-3.json": advisory("MAL-2026-3", "PyPI", "demo-lib", ["2.0"])},
    )
    osv.refresh(snapshot_dir(), [], {"pypi": newer})
    snapshot = osv.Snapshot(snapshot_dir())
    assert snapshot.lookup("npm", "demo-lib", "1.0.0")  # kept
    assert snapshot.lookup("pypi", "demo-lib", "2.0")  # new
    assert snapshot.lookup("pypi", "example-pkg", "1.0") == []  # replaced
    assert snapshot.meta["created"] == "2026-01-01T00:00:00Z"
    assert osv.consult(None).status == "stale"


# Matching names and versions.


def rng(kind: str, **events: str) -> dict:
    """One range of the given type, its events in the order given."""
    return {"ranges": [{"type": kind, "events": [{k: v} for k, v in events.items()]}]}


@pytest.mark.parametrize(
    ("ecosystem", "version", "affected", "expected"),
    [
        ("pypi", "1.0", {"versions": ["1.0"]}, (True, False)),
        ("pypi", "1.0.0", {"versions": ["1.0"]}, (True, False)),  # PEP 440 equal
        ("pypi", "1.1", {"versions": ["1.0"]}, (False, False)),
        ("pypi", "9.9", {}, (True, False)),  # no versions, no ranges: every version
        ("pypi", "9.9", {"ranges": [ALL]}, (True, False)),
        ("npm", "0.0.1-alpha", {"ranges": [ALL]}, (True, False)),
        ("pypi", "1.4", rng("ECOSYSTEM", introduced="1.2", fixed="1.5"), (True, False)),
        ("pypi", "1.5", rng("ECOSYSTEM", introduced="1.2", fixed="1.5"), (False, False)),
        ("pypi", "1.1", rng("ECOSYSTEM", introduced="1.2", fixed="1.5"), (False, False)),
        ("pypi", "1.3", rng("ECOSYSTEM", introduced="0", last_affected="1.3"), (True, False)),
        ("pypi", "1.3.1", rng("ECOSYSTEM", introduced="0", last_affected="1.3"), (False, False)),
        (
            "npm",
            "1.0.0-beta.2",
            rng("SEMVER", introduced="1.0.0-beta.1", fixed="1.0.0"),
            (True, False),
        ),
        ("npm", "1.0.0", rng("SEMVER", introduced="1.0.0-beta.1", fixed="1.0.0"), (False, False)),
        ("npm", "1.10.0", rng("SEMVER", introduced="1.2.0", fixed="1.9.0"), (False, False)),
        # Ranges that cannot be evaluated count as a match, and say so.
        ("npm", "1.0.0", rng("GIT", introduced="abc123"), (True, True)),
        ("npm", "1.0.0", rng("SEMVER", introduced="not.a.version"), (True, True)),
        ("pypi", "weird!", rng("ECOSYSTEM", introduced="1.0", fixed="2.0"), (True, True)),
        # A versions list alone never guesses.
        ("pypi", "weird!", {"versions": ["1.0"]}, (False, False)),
        # Events at one version, in any order: fixed, then introduced, then last_affected.
        ("pypi", "2.0", rng("ECOSYSTEM", introduced="2.0", fixed="2.0"), (True, False)),
        ("pypi", "1.5", rng("ECOSYSTEM", last_affected="1.0", introduced="1.0"), (False, False)),
        ("pypi", "1.0", rng("ECOSYSTEM", last_affected="1.0", introduced="1.0"), (True, False)),
        # Events out of order, and a second range.
        ("pypi", "3.5", rng("ECOSYSTEM", fixed="2.0", introduced="1.0"), (False, False)),
        (
            "pypi",
            "3.5",
            {"ranges": [*rng("ECOSYSTEM", introduced="1.0", fixed="2.0")["ranges"], ALL]},
            (True, False),
        ),
        # npm v prefixes and build metadata, PyPI local versions.
        ("npm", "v1.0.0", {"versions": ["1.0.0"]}, (True, False)),
        ("npm", "1.0.0+build.5", rng("SEMVER", introduced="1.0.0", fixed="1.0.1"), (True, False)),
        ("pypi", "1.0+local", rng("ECOSYSTEM", introduced="0", fixed="1.1"), (True, False)),
    ],
)
def test_version_matching(ecosystem, version, affected, expected):
    assert osv.matches(ecosystem, version, affected) == expected


def test_pypi_names_are_normalized_and_npm_names_are_not(tmp_path):
    snapshot = osv.Snapshot(
        build(
            tmp_path,
            pypi={"MAL-2026-1.json": advisory("MAL-2026-1", "PyPI", "Example_Pkg", ranges=[ALL])},
            npm={"MAL-2026-2.json": advisory("MAL-2026-2", "npm", "@demo/Demo-Lib", ["1.0.0"])},
        )
    )
    assert snapshot.lookup("pypi", "example.pkg", "3.0")
    assert snapshot.lookup("pypi", "EXAMPLE--PKG", "3.0")
    assert snapshot.lookup("npm", "@demo/Demo-Lib", "1.0.0")
    assert snapshot.lookup("npm", "@demo/demo-lib", "1.0.0") == []
    assert snapshot.lookup("npm", "Demo-Lib", "1.0.0") == []  # the scope is part of the name


def test_a_guessed_match_says_so_in_the_finding(tmp_path):
    git = [{"type": "GIT", "repo": "https://example.invalid/r", "events": [{"introduced": "a"}]}]
    entries = {"MAL-2026-1.json": advisory("MAL-2026-1", "PyPI", "example-pkg", ranges=git)}
    (finding,) = osv.Snapshot(build(tmp_path, pypi=entries)).lookup("pypi", "example-pkg", "1.0")
    assert finding.rule_id == osv.RULE and finding.severity.value == "critical"
    assert "MAL-2026-1" in finding.message and "known malicious package" in finding.message
    assert "could not be evaluated" in finding.message


def test_lookup_reads_the_index_and_is_quick(tmp_path):
    entries = {
        f"MAL-2026-{n}.json": advisory(f"MAL-2026-{n}", "npm", f"demo-lib-{n}", ["1.0.0"])
        for n in range(5000)
    }
    snapshot = osv.Snapshot(build(tmp_path, npm=entries))
    plan = snapshot._db.execute(
        "EXPLAIN QUERY PLAN SELECT id, affected FROM advisory WHERE ecosystem = ? AND name = ? "
        "ORDER BY id",
        ("npm", "demo-lib-1"),
    ).fetchall()
    assert any("USING INDEX advisory_name" in row[-1] for row in plan), plan
    started = time.monotonic()
    for n in range(100):
        assert snapshot.lookup("npm", f"demo-lib-{n}", "1.0.0")
    assert time.monotonic() - started < 2  # generous: about 1 ms for all 100 on a laptop


# guard.


def test_guard_blocks_known_malware_without_downloading_it(tmp_path, no_network, capsys):
    malware_pypi(tmp_path)
    assert main(["guard", "example-pkg==1.0"]) == 1
    (line,) = capsys.readouterr().out.splitlines()
    assert line.startswith("buckthorn: blocked example-pkg 1.0. BKT-OSV-001 at MAL-2026-1")
    assert "known malicious package" in line and "Not downloaded" in line
    assert no_network["fetch"] == [] and no_network["osv"] == []


def test_guard_blocks_known_malware_in_warn_mode_too(tmp_path, monkeypatch, capsys):
    malware_pypi(tmp_path)
    assert main(["guard", "--mode", "warn", "example-pkg==1.0"]) == 1
    assert main(["guard", "--mode", "warn", "--allow-not-verified", "example-pkg==1.0"]) == 1
    monkeypatch.setenv("BUCKTHORN_GUARD_MODE", "warn")
    capsys.readouterr()
    assert main(["guard", "--json", "example-pkg==1.0"]) == 1
    report = _json(capsys)
    assert report["decision"] == "block" and report["mode"] == "warn"
    assert report["osv"]["status"] == "ok" and report["osv"]["created"]
    (package,) = report["packages"]
    assert package["verdict"] == "flagged" and package["sha256"] is None
    assert [f["rule"] for f in package["findings"]] == ["BKT-OSV-001"]


def fake_pypi(monkeypatch, wheel: Path, name: str, version: str) -> list[str]:
    """PyPI serving one wheel for name==version. Returns the URLs fetched."""
    data = wheel.read_bytes()
    url = f"{FILES}/{wheel.name}"
    digests = {"sha256": hashlib.sha256(data).hexdigest()}
    index = {"urls": [{"filename": wheel.name, "url": url, "digests": digests}]}
    responses = {f"https://pypi.org/pypi/{name}/{version}/json": json.dumps(index).encode()}
    responses[url] = data
    fetched: list[str] = []

    def fetch(u, max_bytes):
        fetched.append(u)
        return responses[u]

    monkeypatch.setattr(lock, "fetch_url", fetch)
    return fetched


def test_only_a_version_pinned_allowlist_entry_overrides_a_hit(
    tmp_path, make_wheel, monkeypatch, capsys
):
    malware_pypi(tmp_path)
    wheel = make_wheel({"example_pkg/__init__.py": "x = 1\n"}, WHEEL)
    fetched = fake_pypi(monkeypatch, wheel, "example-pkg", "1.0")
    allow = tmp_path / "allow.json"
    entry = {"rule": "BKT-OSV-001", "package": "example_pkg", "reason": "our own test fixture"}
    allow.write_text(json.dumps({"allow": [entry]}))
    assert main(["guard", "--allowlist", str(allow), "example-pkg==1.0"]) == 1
    assert fetched == []
    capsys.readouterr()
    allow.write_text(json.dumps({"allow": [entry | {"version": "1.0"}]}))
    # Allowed: fetched and scanned like any other package, so the scan decides.
    assert main(["guard", "--json", "--allowlist", str(allow), "example-pkg==1.0"]) == 0
    assert fetched[-1].endswith(WHEEL)
    (package,) = _json(capsys)["packages"]
    assert [a["rule"] for a in package["allowed"]] == ["BKT-OSV-001"]
    assert package["findings"] == [] and package["sha256"]
    # A scan finding in it still counts.
    bad = make_wheel({"example_pkg.pth": "import os\n"}, WHEEL)
    fake_pypi(monkeypatch, bad, "example-pkg", "1.0")
    assert main(["guard", "--allowlist", str(allow), "example-pkg==1.0"]) == 1


def test_check_honours_the_same_allowlist_entry(tmp_path, make_wheel, monkeypatch, capsys):
    malware_pypi(tmp_path)
    wheel = make_wheel({"example_pkg/__init__.py": "x = 1\n"}, WHEEL)
    fetched = fake_pypi(monkeypatch, wheel, "example-pkg", "1.0")
    sha = hashlib.sha256(wheel.read_bytes()).hexdigest()
    requirements = _requirements(tmp_path, f"example-pkg==1.0 --hash=sha256:{sha}")
    allow = tmp_path / "allow.json"
    entry = {"rule": "BKT-OSV-001", "package": "example-pkg", "version": "1.0", "reason": "ok"}
    allow.write_text(json.dumps({"allow": [entry]}))
    assert main(["check", "--format", "json", "--allowlist", str(allow), str(requirements)]) == 0
    (artifact,) = _json(capsys)["artifacts"]
    assert artifact["path"] == WHEEL and artifact["verdict"] == "clean"
    assert [a["rule_id"] for a in artifact["allowed"]] == ["BKT-OSV-001"]
    assert fetched


def test_a_miss_is_unchanged(tmp_path, make_wheel, monkeypatch, capsys):
    malware_pypi(tmp_path)
    wheel = make_wheel({"demo_lib/__init__.py": "x = 1\n"}, "demo_lib-2.0-py3-none-any.whl")
    fake_pypi(monkeypatch, wheel, "demo-lib", "2.0")
    assert main(["guard", "demo-lib==2.0"]) == 0
    assert capsys.readouterr().out == ""
    # Not the release the advisory names: also unchanged.
    assert main(["guard", "--no-osv", "demo-lib==2.0"]) == 0


# check.


def _requirements(tmp_path, line="example-pkg==1.0 --hash=sha256:" + "a" * 64):
    path = tmp_path / "requirements.txt"
    path.write_text(line + "\n")
    return path


def test_check_flags_a_lockfile_pin_without_fetching_it(tmp_path, no_network, capsys):
    malware_pypi(tmp_path)
    assert main(["check", str(_requirements(tmp_path))]) == 1
    out = capsys.readouterr().out
    assert "example-pkg==1.0: flagged" in out and "BKT-OSV-001" in out
    assert no_network["fetch"] == [] and no_network["osv"] == []
    # A pin with no hash is still known malware.
    assert main(["check", str(_requirements(tmp_path, "Example.Pkg==1.0"))]) == 1


def test_check_reads_uv_and_npm_lockfiles_too(tmp_path, no_network, capsys):
    build(
        tmp_path,
        pypi={"MAL-2026-1.json": advisory("MAL-2026-1", "PyPI", "example-pkg", ["1.0"])},
        npm={"MAL-2026-2.json": advisory("MAL-2026-2", "npm", "@demo/demo-lib", ranges=[ALL])},
    )
    uv = tmp_path / "uv.lock"
    uv.write_text(
        '[[package]]\nname = "example-pkg"\nversion = "1.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
        f'sdist = {{ url = "{FILES}/example_pkg-1.0.tar.gz", hash = "sha256:{"b" * 64}" }}\n'
        '[[package]]\nname = "example-pkg-fork"\nversion = "1.0"\n'
        'source = { git = "https://example.invalid/fork" }\n'
    )
    assert main(["check", "--format", "json", str(uv)]) == 1
    report = _json(capsys)
    flagged = [a["path"] for a in report["artifacts"] if a["verdict"] == "flagged"]
    assert flagged == ["example-pkg==1.0"]
    lockfile = tmp_path / "package-lock.json"
    integrity = "sha512-" + base64.b64encode(b"x" * 64).decode()
    lockfile.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app"},
                    "node_modules/@demo/demo-lib": {
                        "version": "2.0.0",
                        "resolved": "https://registry.npmjs.org/@demo/demo-lib/-/demo-lib-2.0.0.tgz",
                        "integrity": integrity,
                    },
                },
            }
        )
    )
    assert main(["check", "--format", "sarif", str(lockfile)]) == 1
    sarif = _json(capsys)
    assert [r["ruleId"] for r in sarif["runs"][0]["results"]] == ["BKT-OSV-001"]
    assert no_network["fetch"] == [] and no_network["osv"] == []


def test_mirrors_and_other_indexes_are_looked_up_git_is_not(tmp_path, no_network, capsys):
    build(
        tmp_path,
        pypi={"MAL-2026-1.json": advisory("MAL-2026-1", "PyPI", "example-pkg", ["1.0"])},
        npm={"MAL-2026-2.json": advisory("MAL-2026-2", "npm", "demo-lib", ranges=[ALL])},
    )
    uv = tmp_path / "uv.lock"
    uv.write_text(
        '[[package]]\nname = "example-pkg"\nversion = "1.0"\n'
        'source = { registry = "https://mirror.example.invalid/simple" }\n'
    )
    assert main(["check", "--format", "json", str(uv)]) == 1
    (artifact,) = _json(capsys)["artifacts"]
    assert artifact["verdict"] == "flagged"
    uv.write_text(
        '[[package]]\nname = "example-pkg"\nversion = "1.0"\n'
        'source = { git = "https://example.invalid/our-fork" }\n'
    )
    assert main(["check", "--format", "json", str(uv)]) == 1
    (artifact,) = _json(capsys)["artifacts"]
    assert artifact["verdict"] == "not_verified"  # someone else's package of that name
    lockfile = tmp_path / "package-lock.json"
    entry = {
        "version": "1.0.0",
        "resolved": "https://npm-mirror.example.invalid/demo-lib/-/demo-lib-1.0.0.tgz",
        "integrity": "sha512-" + base64.b64encode(b"x" * 64).decode(),
    }
    packages = {"": {"name": "app"}, "node_modules/demo-lib": entry}
    lockfile.write_text(json.dumps({"lockfileVersion": 3, "packages": packages}))
    assert main(["guard", "--mode", "warn", "--allow-not-verified", str(lockfile)]) == 1
    assert "BKT-OSV-001" in capsys.readouterr().out
    entry["resolved"] = "git+ssh://git@example.invalid/demo-lib.git#abc"
    lockfile.write_text(json.dumps({"lockfileVersion": 3, "packages": packages}))
    assert main(["guard", "--mode", "warn", "--allow-not-verified", str(lockfile)]) == 3
    assert no_network["fetch"] == []


def test_allowlisted_malware_with_nothing_scanned_is_never_clean(tmp_path, capsys):
    malware_pypi(tmp_path)
    allow = tmp_path / "allow.json"
    entry = {"rule": "BKT-OSV-001", "package": "example-pkg", "version": "1.0", "reason": "ok"}
    allow.write_text(json.dumps({"allow": [entry]}))
    uv = tmp_path / "uv.lock"
    # Only a wheel for a platform this test is surely not on, and then no files at all.
    wheel = "example_pkg-1.0-cp27-cp27m-win_amd64_never.whl"
    for files in (
        f'wheels = [{{ url = "{FILES}/{wheel}", hash = "sha256:{"c" * 64}" }}]\n',
        "",
    ):
        uv.write_text(
            '[[package]]\nname = "example-pkg"\nversion = "1.0"\n'
            'source = { registry = "https://pypi.org/simple" }\n' + files
        )
        assert main(["guard", "--json", "--allowlist", str(allow), str(uv)]) == 1
        report = _json(capsys)
        assert report["decision"] == "block"
        (package,) = report["packages"]
        assert package["verdict"] == "not_verified"
        assert [a["rule"] for a in package["allowed"]] == ["BKT-OSV-001"]


def test_write_allowlist_never_accepts_known_malware(tmp_path, capsys):
    malware_pypi(tmp_path)
    out = tmp_path / "allow.json"
    assert main(["check", str(_requirements(tmp_path)), "--write-allowlist", str(out)]) == 1
    assert json.loads(out.read_text()) == {"allow": []}


# Missing, stale, unreadable and disabled.


def test_no_snapshot_and_not_asked_for_is_exactly_as_before(tmp_path, capsys):
    assert main(["check", str(_requirements(tmp_path))]) == 1  # the fetch fails: not_verified
    assert "OSV" not in capsys.readouterr().out
    assert main(["check", "--format", "json", str(_requirements(tmp_path))]) == 1
    assert _json(capsys)["osv"]["status"] == "disabled"


def test_an_unreadable_snapshot_says_why(tmp_path, capsys):
    directory = malware_pypi(tmp_path)
    db = directory / osv.DB_NAME
    data = bytearray(db.read_bytes())
    data[-1] ^= 1
    db.write_bytes(bytes(data))
    assert main(["guard", "--json", "example-pkg==1.0"]) == 1
    report = _json(capsys)
    assert report["osv"]["status"] == "unreadable"
    assert "sha256" in report["osv"]["message"]
    assert main(["guard", "example-pkg==1.0"]) == 1
    assert capsys.readouterr().err.startswith("buckthorn: OSV snapshot not consulted:")


def test_a_stale_snapshot_is_used_with_a_notice(tmp_path, monkeypatch, capsys):
    malware_pypi(tmp_path)
    monkeypatch.setenv(osv.STALE_ENV, "0")
    assert main(["guard", "example-pkg==1.0"]) == 1
    captured = capsys.readouterr()
    assert captured.err.startswith("buckthorn: OSV snapshot is 0 days old")
    assert "BKT-OSV-001" in captured.out
    assert main(["check", "--format", "json", str(_requirements(tmp_path))]) == 1
    assert _json(capsys)["osv"]["status"] == "stale"


def test_disabled_by_flag_or_env_even_with_a_snapshot(tmp_path, monkeypatch, capsys):
    malware_pypi(tmp_path)
    assert main(["guard", "--no-osv", "--json", "example-pkg==1.0"]) == 1  # the fetch fails
    report = _json(capsys)
    assert report["osv"]["status"] == "disabled"
    assert report["packages"][0]["verdict"] == "not_verified"
    monkeypatch.setenv(osv.ENABLE_ENV, "0")
    assert main(["check", "--format", "json", str(_requirements(tmp_path))]) == 1
    report = _json(capsys)
    assert report["osv"]["status"] == "disabled"
    assert report["verdict"] == "not_verified"
    monkeypatch.setenv(osv.ENABLE_ENV, "yes")
    assert main(["guard", "example-pkg==1.0"]) == 2
    monkeypatch.setenv(osv.STALE_ENV, "soon")
    assert osv.consult(False).status == "disabled"  # off: its settings are not read
    assert main(["guard", "--osv", "example-pkg==1.0"]) == 2


def test_a_query_that_fails_is_an_error_not_an_allow(tmp_path, monkeypatch, capsys):
    malware_pypi(tmp_path)

    def broken(self, ecosystem, name, version):
        raise osv.SnapshotError("the OSV snapshot could not be read: disk I/O error")

    monkeypatch.setattr(osv.Snapshot, "lookup", broken)
    assert main(["guard", "example-pkg==1.0"]) == 2
    assert main(["check", str(_requirements(tmp_path))]) == 2


# osv status.


def test_status_describes_the_snapshot(tmp_path, capsys):
    assert main(["osv", "status"]) == 1
    assert "status: missing" in capsys.readouterr().out
    directory = malware_pypi(tmp_path)
    assert main(["osv", "status"]) == 0
    out = capsys.readouterr().out
    assert f"path: {directory / osv.DB_NAME}" in out
    assert "status: ok" in out and "PyPI: 1 MAL advisories" in out
    assert "from file:pypi-all.zip" in out and "Not a vulnerability scan" in out
    with sqlite3.connect(directory / osv.DB_NAME) as db:
        db.execute("DELETE FROM advisory")
    assert main(["osv", "status"]) == 1
    assert "status: unreadable" in capsys.readouterr().out


# Review fixes: every name that can reach a download is looked up.

REGISTRY = "https://registry.npmjs.org"


def _tgz(name: str, version: str, files: dict[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    members = {"package/package.json": json.dumps({"name": name, "version": version})}
    members |= {f"package/{k}": v for k, v in (files or {}).items()}
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for member, text in members.items():
            data = text.encode()
            info = tarfile.TarInfo(member)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _integrity(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


def serve(monkeypatch, files: dict[str, bytes]) -> list[str]:
    """Package downloads answered from files. Returns the URLs fetched."""
    fetched: list[str] = []

    def fetch(url, max_bytes):
        fetched.append(url)
        if url not in files:
            raise lock.FetchError(f"404 {url}")
        return files[url]

    monkeypatch.setattr(lock, "fetch_url", fetch)
    return fetched


def _package_lock(tmp_path, packages: dict, name: str = "package-lock.json") -> Path:
    path = tmp_path / name
    data = {"lockfileVersion": 3, "packages": {"": {"name": "app"}} | packages}
    path.write_text(json.dumps(data))
    return path


def _osv_rules(report: dict) -> list[tuple[str, str]]:
    """(package path, advisory) for each BKT-OSV-001 left in a guard report."""
    return [
        (p["path"], f["path"])
        for p in report["packages"]
        for f in p["findings"]
        if f["rule"] == osv.RULE
    ]


UV_SOURCE = 'source = { registry = "https://pypi.org/simple" }\n'


def _uv_wheel(header: str, sha: str) -> str:
    return (
        "[[package]]\n"
        + header
        + UV_SOURCE
        + "wheels = [{ url = "
        + json.dumps(f"{FILES}/{WHEEL}")
        + ", hash = "
        + json.dumps(f"sha256:{sha}")
        + " }]\n"
    )


@pytest.mark.parametrize(
    "header",
    [
        'name = "demo-lib"\nversion = "2.0"\n',  # claims another package
        'name = "demo-lib"\n',  # no version at all
        'name = "example-pkg"\n',  # the right name, no version
    ],
    ids=["spoofed", "demo-no-version", "no-version"],
)
def test_uv_lock_file_names_are_looked_up_before_fetching(
    tmp_path, make_wheel, monkeypatch, capsys, header
):
    malware_pypi(tmp_path)
    wheel = make_wheel({"example_pkg/__init__.py": "x = 1\n"}, WHEEL)
    sha = hashlib.sha256(wheel.read_bytes()).hexdigest()
    fetched = serve(monkeypatch, {f"{FILES}/{WHEEL}": wheel.read_bytes()})
    uv = tmp_path / "uv.lock"
    uv.write_text(_uv_wheel(header, sha))
    assert main(["guard", "--json", str(uv)]) == 1
    report = _json(capsys)
    assert report["decision"] == "block"
    assert ("example_pkg==1.0", "MAL-2026-1") in _osv_rules(report)
    assert fetched == []


def test_a_uv_lock_file_of_another_package_is_a_gap_not_fetched(tmp_path, make_wheel, monkeypatch):
    wheel = make_wheel({"example_pkg/__init__.py": "x = 1\n"}, WHEEL)
    sha = hashlib.sha256(wheel.read_bytes()).hexdigest()
    fetched = serve(monkeypatch, {f"{FILES}/{WHEEL}": wheel.read_bytes()})
    uv = tmp_path / "uv.lock"
    uv.write_text(_uv_wheel('name = "demo-lib"\nversion = "2.0"\n', sha))
    (result,) = lock.check(uv)
    assert result.verdict == "not_verified"
    assert "example_pkg 1.0" in result.findings[0].message
    assert fetched == []
    # The same file under its own name, in PEP 503 and PEP 440 spelling, is fetched.
    uv.write_text(_uv_wheel('name = "Example.Pkg"\nversion = "1.0.0"\n', sha))
    (result,) = lock.check(uv)
    assert result.verdict == "clean" and fetched


def test_an_uppercase_scheme_is_still_looked_up(tmp_path, no_network, capsys):
    build(
        tmp_path, npm={"MAL-2026-2.json": advisory("MAL-2026-2", "npm", "demo-lib", ranges=[ALL])}
    )
    entry = {
        "version": "1.0.0",
        "resolved": "HTTPS://registry.npmjs.org/demo-lib/-/demo-lib-1.0.0.tgz",
        "integrity": _integrity(b"x"),
    }
    lockfile = _package_lock(tmp_path, {"node_modules/demo-lib": entry})
    assert main(["check", str(lockfile)]) == 1
    assert "BKT-OSV-001" in capsys.readouterr().out
    assert no_network["fetch"] == []


def test_a_bundled_dependency_is_looked_up(tmp_path, monkeypatch, capsys):
    build(
        tmp_path, npm={"MAL-2026-2.json": advisory("MAL-2026-2", "npm", "demo-lib", ranges=[ALL])}
    )
    parent = _tgz("parent-pkg", "1.0.0", {"node_modules/demo-lib/package.json": "{}"})
    url = f"{REGISTRY}/parent-pkg/-/parent-pkg-1.0.0.tgz"
    serve(monkeypatch, {url: parent})
    lockfile = _package_lock(
        tmp_path,
        {
            "node_modules/parent-pkg": {
                "version": "1.0.0",
                "resolved": url,
                "integrity": _integrity(parent),
            },
            "node_modules/parent-pkg/node_modules/demo-lib": {"version": "1.0.0"},
        },
    )
    assert main(["guard", "--json", str(lockfile)]) == 1
    assert ("demo-lib-1.0.0.tgz", "MAL-2026-2") in _osv_rules(_json(capsys))


@pytest.mark.parametrize(
    ("lock_name", "lock_version", "allowed"),
    [
        ("demo-lib", "1.0.0", ("demo-lib", "1.0.0")),  # the allowlisted name, another tarball
        ("other-pkg", "1.0.0", ("other-pkg", "1.0.0")),  # the allowlisted version, another one
    ],
    ids=["other-name", "other-version"],
)
def test_a_hit_is_never_named_for_another_package(
    tmp_path, monkeypatch, capsys, lock_name, lock_version, allowed
):
    build(
        tmp_path, npm={"MAL-2026-3.json": advisory("MAL-2026-3", "npm", "other-pkg", ranges=[ALL])}
    )
    tarball = _tgz("other-pkg", "2.0.0")
    url = f"{REGISTRY}/other-pkg/-/other-pkg-2.0.0.tgz"
    fetched = serve(monkeypatch, {url: tarball})
    entry = {"version": lock_version, "resolved": url, "integrity": _integrity(tarball)}
    lockfile = _package_lock(tmp_path, {f"node_modules/{lock_name}": entry})
    allow = tmp_path / "allow.json"
    pinned = {"rule": osv.RULE, "package": allowed[0], "version": allowed[1], "reason": "ok"}
    allow.write_text(json.dumps({"allow": [pinned]}))
    assert main(["guard", "--json", "--allowlist", str(allow), str(lockfile)]) == 1
    report = _json(capsys)
    assert ("other-pkg-2.0.0.tgz", "MAL-2026-3") in _osv_rules(report)
    assert fetched == []


def test_two_entries_of_one_name_report_each_hit(tmp_path, monkeypatch, capsys):
    build(
        tmp_path,
        npm={
            "MAL-2026-2.json": advisory("MAL-2026-2", "npm", "demo-lib", ranges=[ALL]),
            "MAL-2026-3.json": advisory("MAL-2026-3", "npm", "other-pkg", ranges=[ALL]),
        },
    )
    serve(monkeypatch, {})
    honest = f"{REGISTRY}/demo-lib/-/demo-lib-1.0.0.tgz"
    other = f"{REGISTRY}/other-pkg/-/other-pkg-3.0.0.tgz"
    lockfile = _package_lock(
        tmp_path,
        {
            "node_modules/demo-lib": {
                "version": "1.0.0",
                "resolved": honest,
                "integrity": _integrity(b"a"),
            },
            "node_modules/x/node_modules/demo-lib": {
                "version": "1.0.0",
                "resolved": other,
                "integrity": _integrity(b"b"),
            },
        },
    )
    assert main(["guard", "--json", str(lockfile)]) == 1
    hits = _osv_rules(_json(capsys))
    assert ("demo-lib-1.0.0.tgz", "MAL-2026-2") in hits
    assert ("other-pkg-3.0.0.tgz", "MAL-2026-3") in hits


def test_poetry_shrinkwrap_and_aliases_are_looked_up(tmp_path, no_network, capsys):
    build(
        tmp_path,
        pypi={"MAL-2026-1.json": advisory("MAL-2026-1", "PyPI", "example-pkg", ["1.0"])},
        npm={"MAL-2026-2.json": advisory("MAL-2026-2", "npm", "demo-lib", ranges=[ALL])},
    )
    poetry = tmp_path / "poetry.lock"
    poetry.write_text(
        '[[package]]\nname = "example-pkg"\nversion = "1.0"\n'
        "files = [{ file = "
        + json.dumps("example_pkg-1.0.tar.gz")
        + ", hash = "
        + json.dumps("sha256:" + "b" * 64)
        + " }]\n"
    )
    assert main(["check", str(poetry)]) == 1
    assert "BKT-OSV-001" in capsys.readouterr().out
    url = f"{REGISTRY}/demo-lib/-/demo-lib-1.0.0.tgz"
    entry = {"version": "1.0.0", "resolved": url, "integrity": _integrity(b"x")}
    shrinkwrap = _package_lock(tmp_path, {"node_modules/demo-lib": entry}, "npm-shrinkwrap.json")
    assert main(["check", str(shrinkwrap)]) == 1
    assert "BKT-OSV-001" in capsys.readouterr().out
    # An alias: installed as my-alias, fetched as demo-lib; and the other way round.
    alias = _package_lock(tmp_path, {"node_modules/my-alias": entry | {"name": "demo-lib"}})
    assert main(["check", str(alias)]) == 1
    assert "BKT-OSV-001" in capsys.readouterr().out
    folder = _package_lock(
        tmp_path, {"node_modules/demo-lib": {"name": "my-alias", "version": "1.0.0"}}
    )
    assert main(["check", str(folder)]) == 1
    assert "BKT-OSV-001" in capsys.readouterr().out
    assert no_network["fetch"] == []


# Review fixes: the allowlist clears a hit only for the package and version it names.


def _hit(ecosystem: str, name: str, release: str, advisory_id: str = "MAL-2026-1"):
    finding = Finding(osv.RULE, "known malware", Severity.CRITICAL, advisory_id)
    finding.metadata = {
        "advisory": advisory_id,
        "ecosystem": ecosystem,
        "name": name,
        "version": release,
        "range_not_evaluated": False,
    }
    return finding


@pytest.mark.parametrize(
    ("path", "hit", "entry", "allowed"),
    [
        # An empty version is never a pin.
        ("example-pkg==", ("pypi", "example-pkg", ""), {"version": ""}, False),
        # The advisory id is not cut down like a file in a version folder.
        (
            "example-pkg==1",
            ("pypi", "example-pkg", "1"),
            {"version": "1", "file": "MAL-2026-1"},
            True,
        ),
        # npm names are exact, even on a result named like a PyPI pin.
        ("demo-lib==1.0.0", ("npm", "demo-lib", "1.0.0"), {"package": "Demo_Lib"}, False),
        ("demo-lib==1.0.0", ("npm", "demo-lib", "1.0.0"), {}, True),
        # The result's name is not the hit's.
        ("demo-lib-1.0.0.tgz", ("npm", "other-pkg", "2.0.0"), {"package": "demo-lib"}, False),
        ("example-pkg==1.0", ("pypi", "Example_Pkg", "1.0"), {"package": "example-pkg"}, True),
    ],
    ids=["empty-version", "advisory-file", "npm-case", "npm-exact", "other-hit", "pep503"],
)
def test_the_allowlist_matches_the_hit_not_the_result(path, hit, entry, allowed):
    ecosystem, name, release = hit
    pinned = {"rule": osv.RULE, "package": name, "version": release, "reason": "ok"} | entry
    if path.endswith(".tgz"):
        pinned["version"] = "1.0.0"  # the result's version, not the hit's
    result = Result(path, "", [_hit(ecosystem, name, release)])
    _apply_allowlist([result], [pinned])
    assert bool(result.allowed) is allowed


# Review fixes: a snapshot in use that cannot be read fails closed.


def _clean_wheel(make_wheel, monkeypatch):
    wheel = make_wheel({"example_pkg/__init__.py": "x = 1\n"}, WHEEL)
    return fake_pypi(monkeypatch, wheel, "example-pkg", "1.0")


@pytest.mark.parametrize("how", [["--osv"], []], ids=["flag", "env"])
def test_asked_for_but_missing_fails_closed(tmp_path, make_wheel, monkeypatch, capsys, how):
    if not how:
        monkeypatch.setenv(osv.ENABLE_ENV, "1")
    fetched = _clean_wheel(make_wheel, monkeypatch)
    assert main(["guard", *how, "--json", "example-pkg==1.0"]) == 1
    report = _json(capsys)
    assert report["osv"]["status"] == "missing"
    (package,) = report["packages"]
    assert package["verdict"] == "not_verified"
    assert "OSV snapshot not consulted" in package["reason"]
    assert "buckthorn osv refresh" in package["reason"] and "--no-osv" in package["reason"]
    assert main(["guard", *how, "--allow-not-verified", "example-pkg==1.0"]) == 3
    sha = hashlib.sha256((tmp_path / WHEEL).read_bytes()).hexdigest()
    requirements = _requirements(tmp_path, f"example-pkg==1.0 --hash=sha256:{sha}")
    assert main(["check", *how, str(requirements)]) == 1
    assert "OSV snapshot not consulted" in capsys.readouterr().out
    assert fetched == []
    # Turned off, it is as before: fetched, scanned, allowed.
    assert main(["guard", "--no-osv", "example-pkg==1.0"]) == 0
    assert fetched


@pytest.mark.parametrize("damage", ["tampered", "no-db", "no-meta", "bad-schema"])
def test_an_unreadable_snapshot_fails_closed(tmp_path, make_wheel, monkeypatch, capsys, damage):
    directory = malware_pypi(tmp_path)
    db, meta = directory / osv.DB_NAME, directory / osv.META_NAME
    if damage == "tampered":
        data = bytearray(db.read_bytes())
        data[-1] ^= 1
        db.write_bytes(bytes(data))
    elif damage == "no-db":
        db.unlink()
    elif damage == "no-meta":
        meta.unlink()
    else:
        meta.write_text('{"schema_version": 99}')
    fetched = _clean_wheel(make_wheel, monkeypatch)
    assert main(["guard", "--json", "example-pkg==1.0"]) == 1
    report = _json(capsys)
    assert report["osv"]["status"] == "unreadable"
    (package,) = report["packages"]
    assert package["verdict"] == "not_verified"
    assert package["reason"].startswith("not fully read (BKT-LOCK-002): OSV snapshot not consulted")
    assert fetched == []
    assert main(["guard", "--no-osv", "example-pkg==1.0"]) == 0


def test_an_unreadable_snapshot_folder_fails_closed(tmp_path, capsys):
    if sys.platform == "win32" or os.geteuid() == 0:
        pytest.skip("needs POSIX permissions and a non-root user")
    directory = malware_pypi(tmp_path)
    directory.chmod(0)
    try:
        assert main(["check", "--format", "json", str(_requirements(tmp_path))]) == 1
        assert _json(capsys)["osv"]["status"] == "unreadable"
    finally:
        directory.chmod(0o700)


# Review fixes: hostile zips, snapshots and responses.


def _member_offsets(data: bytes, name: str) -> tuple[int, int]:
    """(local header, central directory record) offsets of one zip member."""
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        local = zf.getinfo(name).header_offset
    central = data.index(b"PK\x01\x02")
    while data[central + 46 : central + 46 + len(name)] != name.encode():
        central = data.index(b"PK\x01\x02", central + 1)
    return local, central


def _good_and(entries: dict) -> dict:
    return {"MAL-2026-1.json": advisory("MAL-2026-1", "PyPI", "example-pkg", ["1.0"])} | entries


def test_a_corrupt_deflate_stream_is_counted_not_a_crash(tmp_path):
    path = make_zip(tmp_path / "all.zip", _good_and({"MAL-2026-2.json": "{}" * 50}))
    data = bytearray(path.read_bytes())
    local, _ = _member_offsets(bytes(data), "MAL-2026-2.json")
    name_len = int.from_bytes(data[local + 26 : local + 28], "little")
    extra_len = int.from_bytes(data[local + 28 : local + 30], "little")
    data[local + 30 + name_len + extra_len] = 0xFF  # an invalid deflate block type
    path.write_bytes(bytes(data))
    osv.build({"pypi": (path, "file", None)}, snapshot_dir())
    info = osv.Snapshot(snapshot_dir()).ecosystems["pypi"]
    assert (info["advisories"], info["malformed"]) == (1, 1)


def test_entries_that_lie_or_will_not_decode_are_counted(tmp_path):
    entries = _good_and(
        {
            "MAL-2026-2.json": b"\xff\xfe not utf-8",
            "MAL-2026-3.json": advisory("MAL-2026-3", "PyPI", "demo-lib", ["1.0"]),
            "MAL-2026-4.json": advisory("MAL-2026-4", "PyPI", "demo-lib", ["2.0"]),
        }
    )
    path = make_zip(tmp_path / "all.zip", entries)
    data = bytearray(path.read_bytes())
    # MAL-2026-3: the directory says it is 10 bytes; MAL-2026-4: that it is encrypted.
    _, central = _member_offsets(bytes(data), "MAL-2026-3.json")
    data[central + 24 : central + 28] = (10).to_bytes(4, "little")
    local, central = _member_offsets(bytes(data), "MAL-2026-4.json")
    data[local + 6] |= 1
    data[central + 8] |= 1
    path.write_bytes(bytes(data))
    osv.build({"pypi": (path, "file", None)}, snapshot_dir())
    snapshot = osv.Snapshot(snapshot_dir())
    assert snapshot.ecosystems["pypi"]["malformed"] == 3
    assert snapshot.lookup("pypi", "demo-lib", "1.0") == []


def test_an_entry_too_deep_to_write_is_kept_as_a_guessed_match(tmp_path, monkeypatch):
    def deep(*args, **kwargs):
        raise RecursionError("maximum recursion depth exceeded")

    path = make_zip(tmp_path / "all.zip", _good_and({}))
    fake = types.SimpleNamespace(loads=json.loads, dumps=deep, dump=json.dump)
    monkeypatch.setattr(osv, "json", fake)
    osv.build({"pypi": (path, "file", None)}, snapshot_dir())
    monkeypatch.setattr(osv, "json", json)
    (finding,) = osv.Snapshot(snapshot_dir()).lookup("pypi", "example-pkg", "9.9")
    assert finding.metadata["range_not_evaluated"] is True


def test_member_and_byte_totals_are_capped(tmp_path, monkeypatch):
    path = make_zip(tmp_path / "all.zip", _good_and({"README": "x", "GHSA-1.json": "{}"}))
    monkeypatch.setattr(osv, "MAX_MEMBERS", 2)
    with pytest.raises(osv.SnapshotError, match="more than 2 members"):
        osv.build({"pypi": (path, "file", None)}, snapshot_dir())
    monkeypatch.setattr(osv, "MAX_MEMBERS", 100)
    monkeypatch.setattr(osv, "MAX_UNCOMPRESSED_BYTES", 10)
    with pytest.raises(osv.SnapshotError, match="more than 10 bytes"):
        osv.build({"pypi": (path, "file", None)}, snapshot_dir())


def test_a_zip_with_nothing_kept_fails_the_refresh(tmp_path):
    malware_pypi(tmp_path)
    before = (snapshot_dir() / osv.DB_NAME).read_bytes()
    moved: dict[str, object] = {"PyPI/MAL-2026-1.json": advisory("MAL-2026-1", "PyPI", "x", ["1"])}
    damaged: dict[str, object] = {"MAL-2026-1.json": b"{not json"}
    withdrawn: dict[str, object] = {
        "MAL-2026-1.json": advisory("MAL-2026-1", "PyPI", "x", ["1"], withdrawn="2026")
    }
    for entries in (moved, damaged, withdrawn, {}):
        path = make_zip(tmp_path / "all.zip", entries)
        with pytest.raises(osv.SnapshotError, match="no MAL advisories"):
            osv.build({"pypi": (path, "file", None)}, snapshot_dir())
    assert (snapshot_dir() / osv.DB_NAME).read_bytes() == before


def test_an_ecosystem_the_snapshot_lacks_is_not_fetched_as_if_looked_up(
    tmp_path, no_network, capsys
):
    malware_pypi(tmp_path)  # PyPI only
    url = f"{REGISTRY}/demo-lib/-/demo-lib-1.0.0.tgz"
    entry = {"version": "1.0.0", "resolved": url, "integrity": _integrity(b"x")}
    lockfile = _package_lock(tmp_path, {"node_modules/demo-lib": entry})
    assert main(["guard", "--json", str(lockfile)]) == 1
    (package,) = _json(capsys)["packages"]
    assert package["verdict"] == "not_verified" and "no npm advisories" in package["reason"]
    assert no_network["fetch"] == []


def test_ecosystem_case_duplicates_and_odd_ranges(tmp_path):
    entries = {
        "MAL-2026-1.json": advisory("MAL-2026-1", "pypi", "example-pkg", ["1.0"]),
        "MAL-2026-2.json": {
            "id": "MAL-2026-2",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "demo-lib"}, "ranges": "?"}],
        },
    }
    path = make_zip(tmp_path / "all.zip", entries)
    with zipfile.ZipFile(path, "a") as zf, pytest.warns(UserWarning, match="Duplicate"):
        zf.writestr("MAL-2026-1.json", json.dumps(entries["MAL-2026-1.json"]))
    osv.build({"pypi": (path, "file", None)}, snapshot_dir())
    snapshot = osv.Snapshot(snapshot_dir())
    assert snapshot.lookup("pypi", "example-pkg", "1.0")
    (guessed,) = snapshot.lookup("pypi", "demo-lib", "3.0")
    assert guessed.metadata["range_not_evaluated"] is True
    count = snapshot._db.execute("SELECT count(*) FROM advisory WHERE id = 'MAL-2026-1'")
    assert count.fetchone() == (1,)


@pytest.mark.skipif(sys.platform == "win32", reason="no FIFOs on Windows")
@pytest.mark.parametrize("which", [osv.DB_NAME, osv.META_NAME])
def test_a_fifo_in_place_of_the_snapshot_is_refused_without_blocking(tmp_path, which):
    directory = malware_pypi(tmp_path)
    (directory / which).unlink()
    os.mkfifo(directory / which)
    found: dict = {}
    thread = threading.Thread(target=lambda: found.update(state=osv.consult(None)), daemon=True)
    thread.start()
    thread.join(10)
    assert not thread.is_alive(), "consult blocked on a FIFO"
    assert found["state"].status == "unreadable"


def _rewrite_meta(directory: Path, **changes) -> None:
    meta_path = directory / osv.META_NAME
    meta = json.loads(meta_path.read_text()) | changes
    db = directory / osv.DB_NAME
    meta["sha256"] = hashlib.sha256(db.read_bytes()).hexdigest()
    meta["size"] = db.stat().st_size
    meta_path.write_text(json.dumps(meta))


def test_odd_metadata_is_unreadable_not_a_crash(tmp_path, capsys):
    directory = malware_pypi(tmp_path)
    _rewrite_meta(directory, ecosystems=[["pypi", "x"]])
    assert osv.consult(None).status == "unreadable"
    assert main(["osv", "status"]) == 1
    capsys.readouterr()
    _rewrite_meta(directory, ecosystems={"pypi": {}}, padding="x" * (2 << 20))
    state = osv.consult(None)
    assert state.status == "unreadable" and "too large" in str(state.message)


def _hostile_db(directory: Path, statements: list[str]) -> None:
    db_path = directory / osv.DB_NAME
    db_path.unlink()
    db = sqlite3.connect(db_path)
    for statement in statements:
        db.execute(statement)
    db.commit()
    db.close()
    _rewrite_meta(directory)


META_TABLE = "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
SCHEMA_ROW = "INSERT INTO meta VALUES ('schema_version', '1')"


def test_a_database_with_a_view_or_another_schema_is_refused(tmp_path):
    directory = malware_pypi(tmp_path)
    _hostile_db(
        directory,
        [
            META_TABLE,
            SCHEMA_ROW,
            "CREATE TABLE real (ecosystem TEXT, name TEXT, id TEXT, affected TEXT)",
            "CREATE VIEW advisory AS SELECT * FROM real",
        ],
    )
    state = osv.consult(None)
    assert state.status == "unreadable" and "schema" in str(state.message)
    _hostile_db(
        directory,
        [
            META_TABLE,
            SCHEMA_ROW,
            "CREATE TABLE advisory (ecosystem TEXT NOT NULL, name TEXT NOT NULL, "
            "id TEXT NOT NULL, affected TEXT NOT NULL)",
            "CREATE TRIGGER t AFTER INSERT ON advisory BEGIN SELECT 1; END",
        ],
    )
    assert osv.consult(None).status == "unreadable"


def test_a_value_of_the_wrong_type_is_an_error_not_a_crash(tmp_path, capsys):
    directory = malware_pypi(tmp_path)
    db = sqlite3.connect(directory / osv.DB_NAME)
    db.execute("UPDATE advisory SET id = X'00'")
    db.commit()
    db.close()
    _rewrite_meta(directory)
    assert main(["guard", "example-pkg==1.0"]) == 2
    assert "damaged" in capsys.readouterr().err


def test_affected_json_too_deep_to_read_counts_as_a_guessed_match(tmp_path):
    directory = malware_pypi(tmp_path)
    db = sqlite3.connect(directory / osv.DB_NAME)
    db.execute("UPDATE advisory SET affected = ?", ("[" * 100_000 + "]" * 100_000,))
    db.commit()
    db.close()
    _rewrite_meta(directory)
    (finding,) = osv.Snapshot(directory).lookup("pypi", "example-pkg", "1.0")
    assert finding.metadata["range_not_evaluated"] is True


def test_the_database_read_is_the_one_hashed(tmp_path, monkeypatch):
    directory = malware_pypi(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    zipped = make_zip(
        tmp_path / "other.zip",
        {"MAL-2026-2.json": advisory("MAL-2026-2", "npm", "demo-lib", ["1.0.0"])},
    )
    osv.build({"npm": (zipped, "file", None)}, elsewhere)
    real = osv._sha256

    def hash_then_swap(path):
        digest = real(path)
        if (elsewhere / osv.DB_NAME).exists():
            os.replace(elsewhere / osv.DB_NAME, path)
        return digest

    monkeypatch.setattr(osv, "_sha256", hash_then_swap)
    snapshot = osv.Snapshot(directory)
    assert snapshot.lookup("pypi", "example-pkg", "1.0")
    # Read once into memory: no file is held open.
    assert snapshot._db.execute("PRAGMA database_list").fetchone()[2] == ""


@pytest.mark.skipif(sys.platform == "win32", reason="the lock is tested with fcntl")
def test_a_second_refresh_at_once_is_refused(tmp_path):
    import fcntl

    zipped = make_zip(tmp_path / "all.zip", _good_and({}))
    with open(snapshot_dir() / ".osv-refresh.lock", "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(osv.SnapshotError, match="another refresh"):
            osv.refresh(snapshot_dir(), [], {"pypi": zipped})
    osv.refresh(snapshot_dir(), [], {"pypi": zipped})


class _Truncated(Response):
    def read(self, size: int | None = -1, /) -> bytes:
        raise http.client.IncompleteRead(b"partial", 10)


def test_download_fails_cleanly_when_cut_short(tmp_path, monkeypatch):
    with pytest.raises(lock.FetchError):
        _download(tmp_path, lambda request: _Truncated(b"", request.full_url))
    with pytest.raises(lock.FetchError, match="10 of 100 bytes"):
        _download(tmp_path, Opener(b"x" * 10, {"Content-Length": "100"}))
    monkeypatch.setattr(osv, "MAX_DOWNLOAD_SECONDS", -1)
    with pytest.raises(lock.FetchError, match="took longer"):
        _download(tmp_path, Opener(b"x" * 10))
    assert list((tmp_path / "dl").iterdir()) == []


def test_open_refuses_redirects_with_a_timeout(monkeypatch):
    seen: dict = {}

    class FakeOpener:
        def open(self, request, timeout):
            seen["timeout"] = timeout
            return "response"

    def build_opener(*handlers):
        seen["handlers"] = handlers
        return FakeOpener()

    monkeypatch.setattr(osv.urllib.request, "build_opener", build_opener)
    assert REAL_OPEN(urllib.request.Request(osv.url_for("pypi"))) == "response"
    assert seen["handlers"] == (osv._SameHostRedirects,) and seen["timeout"] > 0


@pytest.mark.parametrize("value", ["nan", "inf", "-1"])
def test_a_stale_days_that_is_not_a_number_of_days_is_an_error(tmp_path, monkeypatch, value):
    malware_pypi(tmp_path)
    monkeypatch.setenv(osv.STALE_ENV, value)
    assert main(["guard", "example-pkg==1.0"]) == 2


def test_sarif_notice_is_escaped(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv(osv.DIR_ENV, str(tmp_path / "osv\x1b[2J"))
    directory = malware_pypi(tmp_path)
    (directory / osv.DB_NAME).write_bytes(b"tampered")
    assert main(["check", "--format", "sarif", str(_requirements(tmp_path))]) == 1
    err = capsys.readouterr().err
    assert "OSV snapshot" in err and "\x1b" not in err


def test_guard_says_nothing_on_stdout_when_it_allows(tmp_path, make_wheel, monkeypatch, capsys):
    malware_pypi(tmp_path)
    monkeypatch.setenv(osv.STALE_ENV, "0")
    wheel = make_wheel({"demo_lib/__init__.py": "x = 1\n"}, "demo_lib-2.0-py3-none-any.whl")
    fake_pypi(monkeypatch, wheel, "demo-lib", "2.0")
    assert main(["guard", "demo-lib==2.0"]) == 0
    captured = capsys.readouterr()
    assert captured.out == "" and "OSV snapshot is 0 days old" in captured.err


@pytest.mark.parametrize(
    "spec",
    ["example-pkg===1.0", "example-pkg[extra]==1.0", 'example-pkg==1.0; python_version > "3"'],
)
def test_guard_looks_up_every_exact_pin(tmp_path, no_network, spec):
    malware_pypi(tmp_path)
    assert main(["guard", "--mode", "warn", spec]) == 1
    assert no_network["fetch"] == []
