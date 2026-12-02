import hashlib
import json

import pytest
from packaging.requirements import Requirement

from buckthorn import guard, lock, mcp_config
from buckthorn.cli import InputError, main

SHADOW = "import sys; sys.modules['collections'] = None\n"
WHEEL = "example_pkg-1.0-py3-none-any.whl"
HOST = "https://files.pythonhosted.org/packages/aa"


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """No test reaches the network; one that needs PyPI installs a fake."""

    def refuse(url, max_bytes):
        raise lock.FetchError(f"network refused in tests: {url}")

    monkeypatch.setattr(lock, "fetch_url", refuse)
    monkeypatch.delenv(guard.MODE_ENV, raising=False)


class FakePyPI:
    def __init__(self):
        self.responses: dict[str, bytes] = {}

    def add(self, name, version, filename, data):
        url = f"{HOST}/{filename}"
        self.responses[url] = data
        entry = {"filename": filename, "url": url, "digests": {"sha256": _sha(data)}}
        api = f"https://pypi.org/pypi/{name}/{version}/json"
        self.responses[api] = json.dumps({"urls": [entry]}).encode()

    def __call__(self, url, max_bytes):
        if url not in self.responses:
            raise lock.FetchError(f"404 {url}")
        return self.responses[url]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(capsys) -> dict:
    return json.loads(capsys.readouterr().out)


# The decision table, every row.
@pytest.mark.parametrize(
    ("verdict", "mode", "allow_not_verified", "expected"),
    [
        ("clean", "block", False, "allow"),
        ("clean", "block", True, "allow"),
        ("clean", "warn", False, "allow"),
        ("clean", "warn", True, "allow"),
        ("flagged", "block", False, "block"),
        ("flagged", "block", True, "block"),
        ("flagged", "warn", False, "warn"),
        ("flagged", "warn", True, "warn"),
        ("not_verified", "block", False, "block"),
        ("not_verified", "block", True, "warn"),
        ("not_verified", "warn", False, "warn"),
        ("not_verified", "warn", True, "warn"),
        ("something-new", "block", False, "block"),
        ("something-new", "warn", True, "block"),
    ],
)
def test_decision_table(verdict, mode, allow_not_verified, expected):
    assert guard.decide(verdict, mode, allow_not_verified) == expected


def test_mode_is_block_by_default_and_env_or_flag_can_change_it(monkeypatch):
    assert guard.resolve_mode(None) == "block"
    monkeypatch.setenv(guard.MODE_ENV, "warn")
    assert guard.resolve_mode(None) == "warn"
    assert guard.resolve_mode("block") == "block"
    monkeypatch.setenv(guard.MODE_ENV, "allow")
    with pytest.raises(InputError, match=guard.MODE_ENV):
        guard.resolve_mode(None)
    with pytest.raises(InputError, match="--mode"):
        guard.resolve_mode("allow")


def test_run_refuses_no_targets_and_an_unknown_mode():
    with pytest.raises(InputError):
        guard.run([])
    with pytest.raises(InputError):
        guard.run(["example-pkg==1.0"], mode="allow")


def test_clean_wheel_is_allowed_silently(make_wheel, capsys):
    path = make_wheel({"example_pkg/__init__.py": "x = 1\n"}, WHEEL)
    assert main(["guard", str(path)]) == 0
    assert capsys.readouterr().out == ""


def test_verbose_says_how_many_were_checked(make_wheel, capsys):
    path = make_wheel({"example_pkg/__init__.py": "x = 1\n"}, WHEEL)
    assert main(["guard", "-v", str(path)]) == 0
    assert capsys.readouterr().out.startswith("buckthorn: checked 1 package in ")


def test_flagged_wheel_is_blocked_with_one_line(make_wheel, capsys):
    path = make_wheel({"example_pkg.pth": SHADOW}, WHEEL)
    assert main(["guard", str(path)]) == 1
    (line,) = capsys.readouterr().out.splitlines()
    assert line.startswith("buckthorn: blocked example_pkg 1.0. BKT-PTH-002 at example_pkg.pth")
    assert "install" not in line  # a local file: nothing to say about installing


def test_warn_mode_by_flag_or_env_exits_3(make_wheel, monkeypatch, capsys):
    path = make_wheel({"example_pkg.pth": SHADOW}, WHEEL)
    assert main(["guard", "--mode", "warn", str(path)]) == 3
    assert capsys.readouterr().out.startswith("buckthorn: warning on example_pkg 1.0.")
    monkeypatch.setenv(guard.MODE_ENV, "warn")
    assert main(["guard", str(path)]) == 3
    assert main(["guard", "--mode", "block", str(path)]) == 1


def test_a_bad_mode_in_the_env_is_an_input_error(make_wheel, monkeypatch, capsys):
    monkeypatch.setenv(guard.MODE_ENV, "off")
    path = make_wheel({"example_pkg/__init__.py": ""}, WHEEL)
    assert main(["guard", str(path)]) == 2
    assert guard.MODE_ENV in capsys.readouterr().err


def test_not_verified_blocks_and_allow_not_verified_only_warns(tmp_path, capsys):
    path = tmp_path / WHEEL
    path.write_bytes(b"not a zip")
    assert main(["guard", str(path)]) == 1
    assert "not fully read" in capsys.readouterr().out
    assert main(["guard", "--allow-not-verified", str(path)]) == 3
    assert main(["guard", "--allow-not-verified", "--mode", "warn", str(path)]) == 3


def test_sdist_is_read_as_scan_reads_it(make_sdist, capsys):
    clean = make_sdist({"setup.py": "from setuptools import setup\nsetup()\n"})
    assert main(["guard", str(clean)]) == 0


def test_overall_decision_is_the_most_severe(make_wheel, capsys):
    clean = make_wheel({"example_pkg/__init__.py": ""}, WHEEL)
    flagged = make_wheel({"other_pkg.pth": SHADOW}, "other_pkg-2.0-py3-none-any.whl")
    assert main(["guard", "--json", str(clean), str(flagged)]) == 1
    report = _json(capsys)
    assert report["decision"] == "block"
    assert [p["decision"] for p in report["packages"]] == ["allow", "block"]
    assert {k: report["summary"][k] for k in ("checked", "allow", "warn", "block")} == {
        "checked": 2,
        "allow": 1,
        "warn": 0,
        "block": 1,
    }


def test_json_schema_is_stable(make_wheel, capsys):
    path = make_wheel({"example_pkg.pth": SHADOW}, WHEEL)
    assert main(["guard", "--json", str(path)]) == 1
    report = _json(capsys)
    assert report["schema_version"] == 1
    assert set(report) == {
        "schema_version",
        "tool",
        "version",
        "decision",
        "reason",
        "mode",
        "allow_not_verified",
        "osv",
        "packages",
        "summary",
    }
    assert report["osv"]["status"] == "disabled"
    (package,) = report["packages"]
    assert set(package) == {
        "name",
        "version",
        "input",
        "source",
        "resolved_from",
        "required_by",
        "path",
        "sha256",
        "verdict",
        "decision",
        "reason",
        "findings",
        "allowed",
    }
    assert report["tool"] == "buckthorn"
    assert report["reason"] == package["reason"]
    assert package["reason"].startswith("BKT-PTH-002")
    assert (package["name"], package["version"], package["source"]) == (
        "example_pkg",
        "1.0",
        "file",
    )
    assert package["sha256"] == _sha(path.read_bytes())
    assert (package["verdict"], package["decision"]) == ("flagged", "block")
    assert set(package["findings"][0]) == {"rule", "severity", "path", "line", "message"}
    assert package["findings"][0]["rule"] == "BKT-PTH-002"
    assert set(report["summary"]) == {"checked", "allow", "warn", "block", "seconds"}


def test_allowlist_is_honoured_as_scan_honours_it(make_wheel, tmp_path, capsys):
    path = make_wheel({"example_pkg.pth": SHADOW}, WHEEL)
    allow = tmp_path / "allow.json"
    entry = {"rule": "BKT-PTH-002", "package": "example-pkg", "reason": "reviewed"}
    allow.write_text(json.dumps({"allow": [entry]}))
    assert main(["guard", "--allowlist", str(allow), str(path)]) == 0
    assert main(["guard", "--format", "json", "--allowlist", str(allow), str(path)]) == 0
    report = _json(capsys)
    assert report["reason"] is None
    (package,) = report["packages"]
    assert package["findings"] == []
    assert [(a["rule"], a["reason"]) for a in package["allowed"]] == [("BKT-PTH-002", "reviewed")]


def test_missing_file_is_an_input_error(tmp_path, capsys):
    assert main(["guard", str(tmp_path / "nope.whl")]) == 2
    assert "nope.whl" in capsys.readouterr().err


def test_pinned_spec_is_fetched_hash_checked_and_scanned(make_wheel, monkeypatch, capsys):
    pypi = FakePyPI()
    data = make_wheel({"example_pkg.pth": SHADOW}, WHEEL).read_bytes()
    pypi.add("example-pkg", "1.0", WHEEL, data)
    monkeypatch.setattr(lock, "fetch_url", pypi)
    assert main(["guard", "example-pkg==1.0"]) == 1
    line = capsys.readouterr().out.strip()
    assert line.startswith("buckthorn: blocked example-pkg 1.0. BKT-PTH-002")
    assert line.endswith("Buckthorn did not install it.")
    assert main(["guard", "--json", "example-pkg==1.0"]) == 1
    (package,) = _json(capsys)["packages"]
    assert (package["name"], package["version"], package["source"]) == (
        "example-pkg",
        "1.0",
        "pypi",
    )
    assert package["sha256"] == _sha(data)


def test_clean_pinned_spec_is_allowed(make_wheel, monkeypatch, capsys):
    pypi = FakePyPI()
    pypi.add("example-pkg", "1.0", WHEEL, make_wheel({"example_pkg/a.py": ""}, WHEEL).read_bytes())
    monkeypatch.setattr(lock, "fetch_url", pypi)
    assert main(["guard", "example-pkg==1.0"]) == 0


def test_tampered_download_is_blocked(make_wheel, monkeypatch, capsys):
    pypi = FakePyPI()
    pypi.add("example-pkg", "1.0", WHEEL, make_wheel({"example_pkg/a.py": ""}, WHEEL).read_bytes())
    pypi.responses[f"{HOST}/{WHEEL}"] = b"something else"
    monkeypatch.setattr(lock, "fetch_url", pypi)
    assert main(["guard", "--json", "example-pkg==1.0"]) == 1
    (package,) = _json(capsys)["packages"]
    assert package["findings"][0]["rule"] == "BKT-LOCK-001"


@pytest.mark.parametrize("spec", ["example-pkg", "example-pkg>=1.0", "example-pkg==1.*"])
def test_unpinned_spec_is_not_verified_never_allowed(spec, capsys):
    assert main(["guard", "--json", "--allow-not-verified", spec]) == 3
    report = _json(capsys)
    (package,) = report["packages"]
    assert (package["name"], package["version"]) == ("example-pkg", None)
    assert (package["verdict"], package["decision"]) == ("not_verified", "warn")
    assert "not pinned" in package["reason"]
    assert main(["guard", spec]) == 1


def test_fetch_error_is_not_verified(capsys):
    # The autouse fixture refuses every fetch, as an outage or a timeout would.
    assert main(["guard", "--json", "example-pkg==1.0"]) == 1
    (package,) = _json(capsys)["packages"]
    assert (package["verdict"], package["decision"]) == ("not_verified", "block")
    assert "could not fetch" in package["reason"]


def test_lockfile_is_checked_as_check_checks_it(tmp_path, make_wheel, monkeypatch, capsys):
    pypi = FakePyPI()
    data = make_wheel({"example_pkg.pth": SHADOW}, WHEEL).read_bytes()
    pypi.add("example-pkg", "1.0", WHEEL, data)
    monkeypatch.setattr(lock, "fetch_url", pypi)
    req = tmp_path / "requirements.txt"
    req.write_text(f"example-pkg==1.0 --hash=sha256:{_sha(data)}\n")
    assert main(["guard", "--json", str(req)]) == 1
    (package,) = _json(capsys)["packages"]
    assert (package["source"], package["input"]) == ("lockfile", str(req))
    assert (package["name"], package["verdict"]) == ("example_pkg", "flagged")


def test_unknown_lockfile_is_an_input_error(tmp_path, capsys):
    path = tmp_path / "Pipfile.lock"
    path.write_text("{}")
    assert main(["guard", str(path)]) == 2


@pytest.mark.parametrize("planted", ["example-pkg==1.0", "example-pkg"])
@pytest.mark.parametrize("kind", ["file", "dir"])
def test_a_file_named_like_a_spec_is_never_read(planted, kind, tmp_path, monkeypatch, capsys):
    # An empty MCP config or an empty folder would pass; the spec must go to PyPI.
    monkeypatch.chdir(tmp_path)
    if kind == "file":
        (tmp_path / planted).write_text('{"mcpServers": {}}')
    else:
        (tmp_path / planted).mkdir()
    asked = []

    def pypi(url, max_bytes):
        asked.append(url)
        raise lock.FetchError("404")

    monkeypatch.setattr(lock, "fetch_url", pypi)
    assert main(["guard", "--json", planted]) == 1
    (package,) = _json(capsys)["packages"]
    assert (package["source"], package["verdict"]) == ("pypi", "not_verified")
    assert asked == (["https://pypi.org/pypi/example-pkg/1.0/json"] if "==" in planted else [])


@pytest.mark.parametrize("name", ["uv.lock", "requirements.txt", "./example-dir"])
def test_a_missing_local_target_is_an_input_error(name, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["guard", name]) == 2
    assert "no such file" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("requirements.txt", "# nothing pinned\n--index-url https://example.invalid/simple\n"),
        ("example.mcp.json", '{"mcpServers": {}}'),
    ],
)
def test_a_target_with_nothing_to_check_is_blocked(name, text, tmp_path, capsys):
    path = tmp_path / name
    path.write_text(text)
    assert main(["guard", "--json", str(path)]) == 1
    report = _json(capsys)
    (package,) = report["packages"]
    assert (package["verdict"], package["decision"]) == ("not_verified", "block")
    assert f"nothing to check in {path}" in report["reason"]


def test_an_unexpected_os_error_is_exit_2_with_json(make_wheel, tmp_path, monkeypatch, capsys):
    pypi = FakePyPI()
    pypi.add("example-pkg", "1.0", WHEEL, make_wheel({"example_pkg/a.py": ""}, WHEEL).read_bytes())
    monkeypatch.setattr(lock, "fetch_url", pypi)
    not_a_dir = tmp_path / "cache"
    not_a_dir.write_text("")
    args = ["guard", "--json", "--cache-dir", str(not_a_dir), "example-pkg==1.0"]

    def broken(*_args, **_kwargs):
        raise PermissionError("unreadable")

    monkeypatch.setattr(guard, "run", broken)
    assert main(args) == 2
    captured = capsys.readouterr()
    assert captured.err.startswith("buckthorn: ")
    report = json.loads(captured.out)
    assert report["schema_version"] == 1
    assert report["error"]


def test_a_cache_dir_that_is_a_file_is_a_gap_that_blocks(make_wheel, tmp_path, monkeypatch, capsys):
    # The cache cannot be written: the release is not verified, so it blocks (exit 1), never allows.
    pypi = FakePyPI()
    pypi.add("example-pkg", "1.0", WHEEL, make_wheel({"example_pkg/a.py": ""}, WHEEL).read_bytes())
    monkeypatch.setattr(lock, "fetch_url", pypi)
    not_a_dir = tmp_path / "cache"
    not_a_dir.write_text("")
    args = ["guard", "--json", "--cache-dir", str(not_a_dir), "example-pkg==1.0"]
    assert main(args) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["decision"] == "block"
    assert "could not store cache entry" in report["reason"]


@pytest.mark.parametrize(
    "spec", ["example-pkg @ https://example.invalid/a.whl", "example-pkg@ file:///tmp/a.whl"]
)
def test_a_direct_url_is_not_verified_with_its_own_reason(spec, capsys):
    assert main(["guard", "--json", spec]) == 1
    (package,) = _json(capsys)["packages"]
    assert (package["source"], package["verdict"]) == ("pypi", "not_verified")
    assert "a direct URL, not a PyPI release" in package["reason"]


@pytest.mark.parametrize("spec", ["example-pkg[extra]==1.0", "example-pkg == 1.0"])
def test_extras_and_spaces_still_fetch_the_pinned_release(spec, make_wheel, monkeypatch, capsys):
    pypi = FakePyPI()
    pypi.add(
        "example-pkg", "1.0", WHEEL, make_wheel({"example_pkg.pth": SHADOW}, WHEEL).read_bytes()
    )
    monkeypatch.setattr(lock, "fetch_url", pypi)
    assert main(["guard", "--json", spec]) == 1
    (package,) = _json(capsys)["packages"]
    assert (package["name"], package["version"], package["verdict"]) == (
        "example-pkg",
        "1.0",
        "flagged",
    )


def test_progress_stays_off_stderr_unless_verbose(tmp_path, make_wheel, monkeypatch, capsys):
    pypi = FakePyPI()
    data = make_wheel({"example_pkg/a.py": ""}, WHEEL).read_bytes()
    pypi.add("example-pkg", "1.0", WHEEL, data)
    monkeypatch.setattr(lock, "fetch_url", pypi)
    req = tmp_path / "requirements.txt"
    req.write_text(f"example-pkg==1.0 --hash=sha256:{_sha(data)}\n")
    assert main(["guard", str(req)]) == 0
    assert capsys.readouterr() == ("", "")
    assert main(["guard", "--json", "-v", str(req)]) == 0
    captured = capsys.readouterr()
    assert WHEEL in captured.err
    json.loads(captured.out)


def test_double_dash_keeps_a_token_from_becoming_an_option(capsys):
    assert main(["guard", "--", "--mode=warn"]) == 2
    assert "--mode=warn" in capsys.readouterr().err


def _index(pypi, name, releases):
    """PyPI's project JSON, for --resolve-unpinned: {version: [file entry, ...]}."""
    document = {"releases": releases}
    pypi.responses[f"https://pypi.org/pypi/{name}/json"] = json.dumps(document).encode()


def _entry(pypi, release, data, yanked=False):
    filename = f"example_pkg-{release}-py3-none-any.whl"
    pypi.add("example-pkg", release, filename, data)
    return {
        "filename": filename,
        "url": f"{HOST}/{filename}",
        "digests": {"sha256": _sha(data)},
        "yanked": yanked,
    }


def test_resolve_unpinned_checks_the_newest_release_the_spec_allows(
    make_wheel, monkeypatch, capsys
):
    pypi = FakePyPI()
    clean = make_wheel({"example_pkg/a.py": ""}, WHEEL).read_bytes()
    flagged = make_wheel({"example_pkg.pth": SHADOW}, WHEEL).read_bytes()
    releases = {
        "1.0": [_entry(pypi, "1.0", clean)],
        "1.1": [_entry(pypi, "1.1", flagged)],
        "1.2": [_entry(pypi, "1.2", clean, yanked=True)],
        "2.0b1": [_entry(pypi, "2.0b1", clean)],
    }
    _index(pypi, "example-pkg", releases)
    monkeypatch.setattr(lock, "fetch_url", pypi)
    # Not the yanked 1.2, not the pre-release 2.0b1: 1.1, as a plain install picks.
    assert main(["guard", "--json", "--resolve-unpinned", "example-pkg"]) == 1
    (package,) = _json(capsys)["packages"]
    assert (package["version"], package["resolved_from"]) == ("1.1", "example-pkg")
    assert main(["guard", "--resolve-unpinned", "example-pkg<1.1"]) == 0
    capsys.readouterr()
    assert main(["guard", "--resolve-unpinned", "example-pkg>=1.0"]) == 1
    assert "1.1 is the newest release example-pkg>=1.0 allows now" in capsys.readouterr().out
    # A pinned spec resolves nothing.
    assert main(["guard", "--json", "--resolve-unpinned", "example-pkg==1.0"]) == 0
    (package,) = _json(capsys)["packages"]
    assert package["resolved_from"] is None


def test_resolve_unpinned_with_nothing_matching_is_not_verified(monkeypatch, capsys):
    pypi = FakePyPI()
    _index(pypi, "example-pkg", {})
    monkeypatch.setattr(lock, "fetch_url", pypi)
    assert main(["guard", "--json", "--resolve-unpinned", "example-pkg>=9"]) == 1
    (package,) = _json(capsys)["packages"]
    assert package["verdict"] == "not_verified"
    assert "no release on PyPI matches" in package["reason"]


def test_write_allowlist_accepts_a_pinned_release_for_next_time(
    make_wheel, tmp_path, monkeypatch, capsys
):
    pypi = FakePyPI()
    data = make_wheel({"example_pkg.pth": SHADOW}, WHEEL).read_bytes()
    pypi.add("example-pkg", "1.0", WHEEL, data)
    monkeypatch.setattr(lock, "fetch_url", pypi)
    allow = tmp_path / "buckthorn-allow.json"
    assert main(["guard", "example-pkg==1.0", "--write-allowlist", str(allow)]) == 0
    (entry,) = json.loads(allow.read_text())["allow"]
    assert (entry["rule"], entry["version"]) == ("BKT-PTH-002", "1.0")
    assert main(["guard", "example-pkg==1.0", "--allowlist", str(allow)]) == 0
    assert main(["guard", "example-pkg==1.0"]) == 1


def test_triple_equals_is_a_pin():
    assert guard._pinned("example-pkg===1.0") == "1.0"
    assert guard._pinned("example-pkg==1.*") == ""


def _two_wheels(pypi, make_wheel, first: dict, second: dict) -> None:
    """Release 1.0 with a clean wheel listed first and a flagged one second."""
    clean = make_wheel({"example_pkg/a.py": ""}, WHEEL).read_bytes()
    flagged_name = "example_pkg-1.0-1-py3-none-any.whl"
    flagged = make_wheel({"example_pkg.pth": SHADOW}, flagged_name).read_bytes()
    entries = []
    for filename, data, extra in ((WHEEL, clean, first), (flagged_name, flagged, second)):
        pypi.responses[f"{HOST}/{filename}"] = data
        entries.append(
            {"filename": filename, "url": f"{HOST}/{filename}", "digests": {"sha256": _sha(data)}}
            | extra
        )
    api = "https://pypi.org/pypi/example-pkg/1.0/json"
    pypi.responses[api] = json.dumps({"urls": entries}).encode()
    _index(pypi, "example-pkg", {"1.0": entries})


def test_requires_python_filtering_is_opt_in(make_wheel):
    pypi = FakePyPI()
    _two_wheels(pypi, make_wheel, {"requires_python": ">=99"}, {"requires_python": ">=3"})
    # Off by default, so diff, the MCP server and MCP configs pick as before.
    assert lock.scan_release("example-pkg", "1.0", fetch=pypi).verdict == "clean"
    result = lock.scan_release("example-pkg", "1.0", fetch=pypi, match_python=True)
    assert result.verdict == "flagged"  # the file pip would install here, not the clean one


@pytest.mark.parametrize(
    "argv", [["guard", "example-pkg==1.0"], ["guard", "--resolve-unpinned", "example-pkg"]]
)
def test_guard_scans_the_file_this_python_would_install(make_wheel, monkeypatch, argv):
    pypi = FakePyPI()
    _two_wheels(pypi, make_wheel, {"requires_python": ">=99"}, {"requires_python": ">=3"})
    monkeypatch.setattr(lock, "fetch_url", pypi)
    assert main(argv) == 1


def test_a_resolved_version_skips_yanked_files_and_a_pin_does_not(make_wheel, monkeypatch):
    pypi = FakePyPI()
    _two_wheels(pypi, make_wheel, {"yanked": True}, {})
    monkeypatch.setattr(lock, "fetch_url", pypi)
    assert main(["guard", "--resolve-unpinned", "example-pkg"]) == 1
    assert main(["guard", "example-pkg==1.0"]) == 0


DEP_WHEEL = "demo_lib-1.2-py3-none-any.whl"


def _with_extras(pypi, make_wheel, requires_dist, dep_files):
    """example-pkg 1.0 (clean) with this Requires-Dist, and demo-lib 1.2 holding dep_files."""
    clean = make_wheel({"example_pkg/a.py": ""}, WHEEL).read_bytes()
    pypi.add("example-pkg", "1.0", WHEEL, clean)
    api = "https://pypi.org/pypi/example-pkg/1.0/json"
    document = json.loads(pypi.responses[api]) | {"info": {"requires_dist": requires_dist}}
    pypi.responses[api] = json.dumps(document).encode()
    data = make_wheel(dep_files, DEP_WHEEL).read_bytes()
    pypi.add("demo-lib", "1.2", DEP_WHEEL, data)
    entry = {"filename": DEP_WHEEL, "url": f"{HOST}/{DEP_WHEEL}", "digests": {"sha256": _sha(data)}}
    _index(pypi, "demo-lib", {"1.2": [entry]})


def test_extras_check_the_direct_dependencies_they_add(make_wheel, monkeypatch, capsys):
    pypi = FakePyPI()
    requires = ['demo-lib>=1; extra == "fast"', "base-lib", 'other-lib; extra == "slow"']
    _with_extras(pypi, make_wheel, requires, {"demo_lib.pth": SHADOW})
    monkeypatch.setattr(lock, "fetch_url", pypi)  # base-lib and other-lib are not served
    assert main(["guard", "--json", "--resolve-unpinned", "example-pkg[fast]==1.0"]) == 1
    package, dep = _json(capsys)["packages"]
    assert (package["name"], package["decision"], package["required_by"]) == (
        "example-pkg",
        "allow",
        None,
    )
    assert (dep["name"], dep["version"], dep["input"]) == ("demo-lib", "1.2", "demo-lib>=1")
    assert (dep["required_by"], dep["resolved_from"]) == ("example-pkg[fast]==1.0", "demo-lib>=1")
    assert dep["decision"] == "block"
    assert main(["guard", "--resolve-unpinned", "example-pkg[fast]==1.0"]) == 1
    assert "A dependency of example-pkg[fast]==1.0." in capsys.readouterr().out
    # Without --resolve-unpinned the dependency is unpinned, so not_verified.
    assert main(["guard", "--json", "example-pkg[fast]==1.0"]) == 1
    assert _json(capsys)["packages"][1]["verdict"] == "not_verified"
    # No extras asked for: only the package.
    assert main(["guard", "--json", "--resolve-unpinned", "example-pkg==1.0"]) == 0
    assert len(_json(capsys)["packages"]) == 1


def test_extras_that_ask_for_the_package_own_extras_are_followed(make_wheel, monkeypatch, capsys):
    pypi = FakePyPI()
    requires = ['example-pkg[fast]; extra == "all"', 'demo-lib; extra == "fast"']
    _with_extras(pypi, make_wheel, requires, {"demo_lib.pth": SHADOW})
    monkeypatch.setattr(lock, "fetch_url", pypi)
    assert main(["guard", "--json", "--resolve-unpinned", "example-pkg[all]==1.0"]) == 1
    package, dep = _json(capsys)["packages"]
    assert (dep["name"], dep["required_by"]) == ("demo-lib", "example-pkg[all]==1.0")


def test_more_extra_dependencies_than_the_cap_is_too_many(make_wheel, monkeypatch, capsys):
    pypi = FakePyPI()
    _with_extras(pypi, make_wheel, ['demo-lib; extra == "fast"'], {"demo_lib/a.py": ""})
    monkeypatch.setattr(lock, "fetch_url", pypi)
    argv = ["guard", "--json", "--resolve-unpinned", "example-pkg[fast]==1.0"]
    assert main([*argv, "--max-extra-deps", "0"]) == 2
    error = json.loads(capsys.readouterr().out)
    assert error["too_many"] is True
    assert "more than the 0 checked at once" in error["error"]
    assert main([*argv, "--max-extra-deps", "1"]) == 0


@pytest.mark.parametrize(
    "requires",
    [
        ['demo-lib; extra == "fast" and nonsense'],
        ['demo-lib @ https://example.invalid/d.whl; extra == "fast"'],
        # pip joins the two ranges; checking each alone could miss the version it picks.
        ['demo-lib<2; extra == "fast"', 'demo-lib!=1.9; extra == "fast"'],
    ],
    ids=["bad-marker", "url", "twice"],
)
def test_extra_dependencies_that_cannot_be_read_block(make_wheel, monkeypatch, capsys, requires):
    pypi = FakePyPI()
    _with_extras(pypi, make_wheel, requires, {"demo_lib/a.py": ""})
    monkeypatch.setattr(lock, "fetch_url", pypi)
    assert main(["guard", "--json", "--resolve-unpinned", "example-pkg[fast]==1.0"]) == 1
    (package,) = _json(capsys)["packages"]
    assert package["verdict"] == "not_verified"
    assert "the dependencies its extras add could not be read" in json.dumps(package)


def test_extra_metadata_from_a_file_is_read_from_the_file_guard_picks(monkeypatch, tmp_path):
    seen = []

    def scan_release(name, version, fetch, cache_dir, **kwargs):
        seen.append(kwargs)
        raise lock.FetchError("not served")

    monkeypatch.setattr(lock, "_scan_release", scan_release)
    resolver = mcp_config._Resolver(lock.fetch_url, tmp_path, match_python=True, skip_yanked=True)
    with pytest.raises(mcp_config._SkipVersion):
        resolver._requires_from_artifact("example-pkg", "1.0")
    assert (seen[0]["match_python"], seen[0]["skip_yanked"]) == (True, True)
    built = []

    class Recording(mcp_config._Resolver):
        def __init__(self, *args, **kwargs):
            built.append(kwargs)
            super().__init__(*args, **kwargs)

        def _dependency_strings(self, name, version):
            return ['demo-lib; extra == "fast"'], None

    monkeypatch.setattr(mcp_config, "_Resolver", Recording)
    requirement = Requirement("example-pkg[fast]")
    assert guard._extra_deps(requirement, "1.0", None, skip_yanked=True) == (["demo-lib"], None)
    assert built == [{"match_python": True, "skip_yanked": True}]


def test_a_package_asked_for_in_different_ways_across_targets_is_not_verified(
    make_wheel, monkeypatch, capsys
):
    pypi = FakePyPI()
    _with_extras(pypi, make_wheel, ['demo-lib>=1; extra == "fast"'], {"demo_lib/a.py": ""})
    monkeypatch.setattr(lock, "fetch_url", pypi)
    argv = ["guard", "--json", "--resolve-unpinned", "example-pkg[fast]==1.0"]
    # demo-lib==1.2 as a target, demo-lib>=1 from the extras: pip joins them.
    assert main([*argv, "demo-lib==1.2"]) == 1
    joined = [p for p in _json(capsys)["packages"] if p["name"] == "demo-lib"]
    assert len(joined) == 2
    assert all(p["verdict"] == "not_verified" for p in joined)
    assert "asked for in 2 different ways" in joined[0]["reason"]
    # The same constraint twice is one way: checked as usual.
    assert main([*argv, "demo-lib>=1"]) == 0
