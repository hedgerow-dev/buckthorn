"""--min-age: a release younger than the hold is not fetched, and is flagged.

Every registry here is a fake: nothing is fetched from the network.
"""

import base64
import datetime
import hashlib
import io
import json
import tarfile
import time

import pytest

from buckthorn import lock
from buckthorn.cli import main

WHEEL = "example_pkg-1.0-py3-none-any.whl"
FILES = "https://files.pythonhosted.org/packages/aa"
HOUR = 3600.0


def _iso(seconds_ago: float) -> str:
    when = datetime.datetime.fromtimestamp(time.time() - seconds_ago, datetime.UTC)
    return when.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def fake_pypi(monkeypatch, wheel, age: float | None) -> list[str]:
    """PyPI serving one wheel of example-pkg 1.0, uploaded age seconds ago (None:
    no upload time). Returns the URLs fetched."""
    data = wheel.read_bytes()
    url = f"{FILES}/{wheel.name}"
    entry = {
        "filename": wheel.name,
        "url": url,
        "digests": {"sha256": hashlib.sha256(data).hexdigest()},
    }
    if age is not None:
        entry["upload_time_iso_8601"] = _iso(age)
    index = json.dumps({"urls": [entry]}).encode()
    responses = {"https://pypi.org/pypi/example-pkg/1.0/json": index, url: data}
    fetched: list[str] = []

    def fetch(u, max_bytes):
        fetched.append(u)
        if u not in responses:
            raise lock.FetchError(f"404 {u}")
        return responses[u]

    monkeypatch.setattr(lock, "fetch_url", fetch)
    return fetched


def fake_npm(monkeypatch, age: float) -> tuple[list[str], str]:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        body = json.dumps({"name": "demo-lib", "version": "1.0.0"}).encode()
        info = tarfile.TarInfo("package/package.json")
        info.size = len(body)
        tf.addfile(info, io.BytesIO(body))
    data = buf.getvalue()
    tarball = "https://registry.npmjs.org/demo-lib/-/demo-lib-1.0.0.tgz"
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()
    document = {
        "versions": {"1.0.0": {"dist": {"tarball": tarball, "integrity": integrity}}},
        "dist-tags": {"latest": "1.0.0"},
        "time": {"1.0.0": _iso(age)},
    }
    responses = {
        "https://registry.npmjs.org/demo-lib": json.dumps(document).encode(),
        tarball: data,
    }
    fetched: list[str] = []

    def fetch(u, max_bytes):
        fetched.append(u)
        return responses[u]

    monkeypatch.setattr(lock, "fetch_url", fetch)
    return fetched, tarball


def _report(capsys) -> dict:
    return json.loads(capsys.readouterr().out)


@pytest.mark.parametrize(
    "text, seconds",
    [
        ("48h", 48 * HOUR),
        ("7d", 7 * 24 * HOUR),
        ("90m", 90 * 60.0),
        ("0", 0.0),
        (" 2D ", 48 * HOUR),
    ],
)
def test_a_hold_is_read_in_minutes_hours_or_days(text, seconds):
    assert lock.parse_min_age(text) == seconds


@pytest.mark.parametrize("text", ["7", "7x", "-1d", "d", "1.5d", "", "3651d", "999999999d"])
def test_anything_else_is_an_error(text):
    with pytest.raises(ValueError):
        lock.parse_min_age(text)


def test_guard_blocks_a_release_younger_than_the_hold_without_fetching_it(
    make_wheel, monkeypatch, capsys
):
    wheel = make_wheel({"example_pkg/__init__.py": "x = 1\n"}, WHEEL)
    fetched = fake_pypi(monkeypatch, wheel, age=5 * HOUR)
    assert main(["guard", "--json", "--min-age", "48h", "example-pkg==1.0"]) == 1
    (package,) = _report(capsys)["packages"]
    assert package["decision"] == "block"
    assert [f["rule"] for f in package["findings"]] == ["BKT-LOCK-005"]
    message = package["findings"][0]["message"]
    assert "5 hours ago" in message and "passes the hold at" in message and "UTC" in message
    assert not any(u.endswith(WHEEL) for u in fetched)


def test_warn_mode_warns(make_wheel, monkeypatch):
    fake_pypi(monkeypatch, make_wheel({"example_pkg/__init__.py": ""}, WHEEL), age=HOUR)
    assert main(["guard", "--mode", "warn", "--min-age", "48h", "example-pkg==1.0"]) == 3


def test_a_release_older_than_the_hold_is_scanned_as_usual(make_wheel, monkeypatch, capsys):
    wheel = make_wheel({"example_pkg/__init__.py": "x = 1\n"}, WHEEL)
    fetched = fake_pypi(monkeypatch, wheel, age=3 * 24 * HOUR)
    assert main(["guard", "--json", "--min-age", "48h", "example-pkg==1.0"]) == 0
    (package,) = _report(capsys)["packages"]
    assert package["decision"] == "allow" and package["findings"] == []
    assert fetched[-1].endswith(WHEEL)


def test_an_unknown_release_time_is_not_verified(make_wheel, monkeypatch, capsys):
    fake_pypi(monkeypatch, make_wheel({"example_pkg/__init__.py": ""}, WHEEL), age=None)
    assert main(["guard", "--json", "--min-age", "48h", "example-pkg==1.0"]) == 1
    (package,) = _report(capsys)["packages"]
    assert package["verdict"] == "not_verified"
    assert "release time" in package["findings"][0]["message"]


def test_without_a_hold_nothing_changes(make_wheel, monkeypatch, capsys):
    fake_pypi(monkeypatch, make_wheel({"example_pkg/__init__.py": ""}, WHEEL), age=60.0)
    assert main(["guard", "--json", "example-pkg==1.0"]) == 0
    assert _report(capsys)["packages"][0]["findings"] == []


def test_the_hold_can_come_from_the_environment(make_wheel, monkeypatch):
    # As the Claude Code hook runs guard: it passes its environment on.
    fake_pypi(monkeypatch, make_wheel({"example_pkg/__init__.py": ""}, WHEEL), age=HOUR)
    monkeypatch.setenv("BUCKTHORN_MIN_AGE", "7d")
    assert main(["guard", "example-pkg==1.0"]) == 1
    assert main(["guard", "--min-age", "0", "example-pkg==1.0"]) == 0  # the flag wins


def test_a_bad_hold_is_an_input_error(capsys):
    assert main(["guard", "--min-age", "soon", "example-pkg==1.0"]) == 2
    assert "--min-age" in capsys.readouterr().err


def test_an_allowlist_entry_for_that_version_lets_it_be_scanned(
    tmp_path, make_wheel, monkeypatch, capsys
):
    wheel = make_wheel({"example_pkg/__init__.py": "x = 1\n"}, WHEEL)
    fetched = fake_pypi(monkeypatch, wheel, age=HOUR)
    allow = tmp_path / "allow.json"
    entry = {"rule": "BKT-LOCK-005", "package": "Example_Pkg", "reason": "security fix, read it"}
    allow.write_text(json.dumps({"allow": [entry]}))
    assert main(["guard", "--min-age", "48h", "--allowlist", str(allow), "example-pkg==1.0"]) == 1
    capsys.readouterr()
    allow.write_text(json.dumps({"allow": [entry | {"version": "1.0"}]}))
    assert (
        main(["guard", "--json", "--min-age", "48h", "--allowlist", str(allow), "example-pkg==1.0"])
        == 0
    )
    (package,) = _report(capsys)["packages"]
    assert [a["rule"] for a in package["allowed"]] == ["BKT-LOCK-005"]
    assert fetched[-1].endswith(WHEEL)  # scanned: the scan still decides
    bad = make_wheel({"example_pkg.pth": "import os\n"}, WHEEL)
    fake_pypi(monkeypatch, bad, age=HOUR)
    assert main(["guard", "--min-age", "48h", "--allowlist", str(allow), "example-pkg==1.0"]) == 1


def test_guard_holds_an_npm_release_by_its_registry_time(monkeypatch, capsys):
    fetched, tarball = fake_npm(monkeypatch, age=2 * HOUR)
    assert main(["guard", "--json", "--min-age", "48h", "npm:demo-lib@1.0.0"]) == 1
    (package,) = _report(capsys)["packages"]
    assert [f["rule"] for f in package["findings"]] == ["BKT-LOCK-005"]
    assert tarball not in fetched


def test_check_holds_a_lockfile_pin(tmp_path, make_wheel, monkeypatch, capsys):
    wheel = make_wheel({"example_pkg/__init__.py": ""}, WHEEL)
    fetched = fake_pypi(monkeypatch, wheel, age=HOUR)
    sha = hashlib.sha256(wheel.read_bytes()).hexdigest()
    requirements = tmp_path / "requirements.txt"
    requirements.write_text(f"example-pkg==1.0 --hash=sha256:{sha}\n")
    assert main(["check", "--format", "json", "--min-age", "7d", str(requirements)]) == 1
    (artifact,) = _report(capsys)["artifacts"]
    assert [f["rule_id"] for f in artifact["findings"]] == ["BKT-LOCK-005"]
    assert not any(u.endswith(WHEEL) for u in fetched)


def test_check_does_not_hold_an_npm_lockfile_pin(tmp_path, monkeypatch, capsys):
    fetched, tarball = fake_npm(monkeypatch, age=HOUR)
    lockfile = tmp_path / "package-lock.json"
    document = json.loads(lock.fetch_url("https://registry.npmjs.org/demo-lib", 1 << 20))
    integrity = document["versions"]["1.0.0"]["dist"]["integrity"]
    lockfile.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app"},
                    "node_modules/demo-lib": {
                        "version": "1.0.0",
                        "resolved": tarball,
                        "integrity": integrity,
                    },
                },
            }
        )
    )
    # npm gives a release time only in its whole registry document: not held.
    assert main(["check", "--format", "json", "--min-age", "7d", str(lockfile)]) == 0
    out = capsys.readouterr()
    rules = [f["rule_id"] for a in json.loads(out.out)["artifacts"] for f in a["findings"]]
    assert "BKT-LOCK-005" not in rules
    assert "not applied to npm lockfiles" in out.err
    assert tarball in fetched


def test_an_unpinned_spec_resolves_to_the_newest_release_old_enough(
    make_wheel, monkeypatch, capsys
):
    old = make_wheel({"example_pkg/__init__.py": ""}, "example_pkg-0.9-py3-none-any.whl")
    fetched = fake_pypi(monkeypatch, make_wheel({"example_pkg/__init__.py": ""}, WHEEL), age=HOUR)
    serving = lock.fetch_url
    data = old.read_bytes()
    url = f"{FILES}/{old.name}"
    entry = {
        "filename": old.name,
        "url": url,
        "digests": {"sha256": hashlib.sha256(data).hexdigest()},
        "upload_time_iso_8601": _iso(30 * 24 * HOUR),
    }
    project = {
        "releases": {
            "0.9": [entry],
            "1.0": [
                {"filename": WHEEL, "url": f"{FILES}/{WHEEL}", "upload_time_iso_8601": _iso(HOUR)}
            ],
        }
    }
    extra = {
        "https://pypi.org/pypi/example-pkg/json": json.dumps(project).encode(),
        "https://pypi.org/pypi/example-pkg/0.9/json": json.dumps({"urls": [entry]}).encode(),
        url: data,
    }

    def fetch(u, max_bytes):
        if u in extra:
            fetched.append(u)
            return extra[u]
        return serving(u, max_bytes)

    monkeypatch.setattr(lock, "fetch_url", fetch)
    args = ["guard", "--json", "--resolve-unpinned", "--min-age", "7d", "example-pkg>=0.5"]
    assert main(args) == 0
    (package,) = _report(capsys)["packages"]
    assert package["version"] == "0.9"
    assert not any(u.endswith(WHEEL) for u in fetched)


def test_write_allowlist_never_accepts_a_held_release(tmp_path, make_wheel, monkeypatch, capsys):
    fetched = fake_pypi(monkeypatch, make_wheel({"example_pkg/__init__.py": ""}, WHEEL), age=HOUR)
    out = tmp_path / "allow.json"
    args = [
        "guard",
        "--json",
        "--min-age",
        "48h",
        "--write-allowlist",
        str(out),
        "example-pkg==1.0",
    ]
    assert main(args) == 1
    assert _report(capsys)["decision"] == "block"
    assert "BKT-LOCK-005" not in out.read_text()
    assert not any(u.endswith(WHEEL) for u in fetched)


def test_an_allowlisted_known_malware_hit_does_not_lift_the_hold():
    from buckthorn import osv
    from buckthorn.cli import _known_malware
    from buckthorn.findings import Finding, Severity

    meta = {"ecosystem": "pypi", "name": "x", "version": "1.0"}

    class State:
        def lookup(self, ecosystem, name, version):
            return [Finding(osv.RULE, "MAL-1", Severity.CRITICAL, "x==1.0", dict(meta))]

    def hold(ecosystem, name, version):
        return [Finding("BKT-LOCK-005", "too new", Severity.MEDIUM, "x==1.0", dict(meta))]

    allow = [{"rule": osv.RULE, "package": "x", "version": "1.0", "reason": "ours"}]
    found = _known_malware(State(), allow, hold)("pypi", "x", "1.0")
    assert [f.rule_id for f in found] == [osv.RULE, "BKT-LOCK-005"]
    assert lock.stops_download(found)  # the hold's finding is not allowlisted


def test_a_file_added_today_to_an_old_release_is_held(make_wheel, monkeypatch):
    wheel = make_wheel({"example_pkg/__init__.py": ""}, WHEEL)
    fake_pypi(monkeypatch, wheel, age=HOUR)
    serving = lock.fetch_url

    def fetch(u, max_bytes):
        data = serving(u, max_bytes)
        if u.endswith("/1.0/json"):
            index = json.loads(data)
            old = dict(index["urls"][0], filename="example_pkg-1.0.tar.gz")
            old["upload_time_iso_8601"] = _iso(400 * 24 * HOUR)
            index["urls"].append(old)
            return json.dumps(index).encode()
        return data

    monkeypatch.setattr(lock, "fetch_url", fetch)
    assert main(["guard", "--min-age", "7d", "example-pkg==1.0"]) == 1


def test_guard_does_not_hold_an_npm_lockfile(tmp_path, monkeypatch, capsys):
    fetched, tarball = fake_npm(monkeypatch, age=HOUR)
    document = json.loads(lock.fetch_url("https://registry.npmjs.org/demo-lib", 1 << 20))
    integrity = document["versions"]["1.0.0"]["dist"]["integrity"]
    lockfile = tmp_path / "package-lock.json"
    pin = {"version": "1.0.0", "resolved": tarball, "integrity": integrity}
    lockfile.write_text(
        json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/demo-lib": pin}})
    )
    assert main(["guard", "--min-age", "7d", str(lockfile)]) == 0
    assert "not applied to npm lockfiles" in capsys.readouterr().err
