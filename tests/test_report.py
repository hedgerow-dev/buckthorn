import json

import pytest

from buckthorn.cli import main

SHADOW = "import sys; sys.modules['collections'] = None\n"


def _allowlist(tmp_path, entries):
    path = tmp_path / "allow.json"
    path.write_text(json.dumps({"allow": entries}))
    return path


@pytest.fixture
def setuptools_like(make_wheel):
    return make_wheel(
        {"distutils-precedence.pth": "import os; os.environ.get('X')\n"},
        "setuptools-80.0-py3-none-any.whl",
    )


def test_allowlisted_finding_no_longer_fails(tmp_path, setuptools_like, capsys):
    allow = _allowlist(
        tmp_path,
        [
            {
                "rule": "BKT-PTH-001",
                "package": "setuptools",
                "file": "distutils-precedence.pth",
                "reason": "setuptools' distutils shim",
            }
        ],
    )
    assert main(["scan", str(setuptools_like)]) == 1
    capsys.readouterr()
    assert main(["scan", "--allowlist", str(allow), str(setuptools_like)]) == 0
    out = capsys.readouterr().out
    assert "BKT-PTH-001" not in out
    assert "1 finding allowed by the allowlist" in out


def test_json_lists_what_was_allowed_and_why(tmp_path, setuptools_like, capsys):
    allow = _allowlist(
        tmp_path, [{"rule": "BKT-PTH-001", "package": "setuptools", "reason": "shim"}]
    )
    main(["scan", "--format", "json", "--allowlist", str(allow), str(setuptools_like)])
    (artifact,) = json.loads(capsys.readouterr().out)["artifacts"]
    assert artifact["findings"] == []
    assert artifact["allowed"][0]["rule_id"] == "BKT-PTH-001"
    assert artifact["allowed"][0]["reason"] == "shim"


@pytest.mark.parametrize(
    "entry",
    [
        {"rule": "BKT-PTH-002", "package": "setuptools", "reason": "x"},  # other rule
        {"rule": "BKT-PTH-001", "package": "other", "reason": "x"},  # other package
        {"rule": "BKT-PTH-001", "package": "setuptools", "file": "x.pth", "reason": "x"},
        {"rule": "BKT-PTH-001", "package": "setuptools", "version": "79.0", "reason": "x"},
    ],
)
def test_entries_that_do_not_match_do_not_allow(tmp_path, setuptools_like, entry):
    assert (
        main(["scan", "--allowlist", str(_allowlist(tmp_path, [entry])), str(setuptools_like)]) == 1
    )


def test_package_names_are_normalised(tmp_path, make_wheel):
    wheel = make_wheel({"x.pth": "import os\n"}, "my_pkg-1.0-py3-none-any.whl")
    allow = _allowlist(tmp_path, [{"rule": "BKT-PTH-001", "package": "My.Pkg", "reason": "ok"}])
    assert main(["scan", "--allowlist", str(allow), str(wheel)]) == 0


def test_file_patterns_and_version_folders(tmp_path, make_sdist):
    sdist = make_sdist({"setup.py": "import os\nos.system('make')\n"}, "pkg-2.0.tar.gz")
    allow = _allowlist(
        tmp_path,
        [{"rule": "BKT-INSTALL-002", "package": "pkg", "file": "*/setup.py", "reason": "builds C"}],
    )
    assert main(["scan", "--allowlist", str(allow), str(sdist)]) == 0


@pytest.mark.parametrize(
    "entry",
    [
        {"rule": "BKT-PTH-001", "package": "setuptools"},  # no reason
        {"rule": "BKT-PTH-001", "package": "setuptools", "reason": "  "},
        {"package": "setuptools", "reason": "x"},  # no rule
        {"rule": "BKT-PTH-001", "reason": "x"},  # no package
    ],
)
def test_bad_allowlist_entries_are_an_error(tmp_path, setuptools_like, entry, capsys):
    assert (
        main(["scan", "--allowlist", str(_allowlist(tmp_path, [entry])), str(setuptools_like)]) == 2
    )
    assert "allowlist" in capsys.readouterr().err


def test_coverage_gaps_cannot_be_allowlisted(tmp_path, capsys):
    bad = tmp_path / "pkg-1.0-py3-none-any.whl"
    bad.write_bytes(b"nope")
    allow = _allowlist(tmp_path, [{"rule": "BKT-SKIP-001", "package": "pkg", "reason": "x"}])
    assert main(["scan", "--allowlist", str(allow), str(bad)]) == 2


def test_sarif_output(make_wheel, capsys):
    wheel = make_wheel({"pkg.pth": SHADOW})
    assert main(["scan", "--format", "sarif", str(wheel)]) == 1
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    (run,) = sarif["runs"]
    assert run["tool"]["driver"]["name"] == "buckthorn"
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == ["BKT-PTH-002"]
    (result,) = run["results"]
    assert result["ruleId"] == "BKT-PTH-002"
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == str(wheel)
    assert "pkg.pth" in result["message"]["text"]


def test_sarif_leaves_out_info_notes(make_wheel, capsys):
    elf = b"\x7fELF\x02\x01\x01" + b"\x00" * 57
    main(["scan", "--format", "sarif", str(make_wheel({"pkg/helper": elf}))])
    assert json.loads(capsys.readouterr().out)["runs"][0]["results"] == []


def test_output_writes_the_report_to_a_file(tmp_path, make_wheel, capsys):
    out = tmp_path / "report.sarif"
    assert (
        main(
            [
                "scan",
                "--format",
                "sarif",
                "--output",
                str(out),
                str(make_wheel({"pkg.pth": SHADOW})),
            ]
        )
        == 1
    )
    assert json.loads(out.read_text())["version"] == "2.1.0"
    assert str(out) in capsys.readouterr().out


def test_precommit_hook_files_pattern_matches_what_check_reads():
    import re
    from pathlib import Path

    text = (Path(__file__).parent.parent / ".pre-commit-hooks.yaml").read_text()
    pattern = re.search(r"files: '([^']+)'", text)[1]
    for name in [
        "uv.lock",
        "poetry.lock",
        "requirements.txt",
        "requirements-dev.txt",
        "sub/uv.lock",
        "package-lock.json",
        "web/npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "src/App/packages.lock.json",
        "packages.config",
    ]:
        assert re.search(pattern, name), name
    for name in [
        "Pipfile.lock",
        "requirements.in.bak",
        "notes.txt",
        "uv.lock.orig",
        "package.json",
        "packages.config.bak",
        "App.csproj",
    ]:
        assert not re.search(pattern, name), name


def test_precommit_file_names_cannot_be_read_as_options(tmp_path, monkeypatch, capsys):
    """A repo folder named --write-allowlist=x would otherwise turn x/uv.lock into an option."""
    import re
    from pathlib import Path

    text = (Path(__file__).parent.parent / ".pre-commit-hooks.yaml").read_text()
    entry = re.search(r"entry: (.+)", text)[1].split()
    assert entry == ["buckthorn", "check", "--"]
    monkeypatch.chdir(tmp_path)
    assert main([*entry[1:], "--write-allowlist=x/uv.lock"]) == 2
    assert not (tmp_path / "x").exists()
    assert "--write-allowlist=x" in capsys.readouterr().err  # x\\uv.lock on Windows


def test_json_report_carries_a_schema_version(make_wheel, capsys):
    main(["scan", "--format", "json", str(make_wheel({}))])
    assert json.loads(capsys.readouterr().out)["schema_version"] == 1


def _sarif_results(wheel, capsys):
    main(["scan", "--format", "sarif", str(wheel)])
    return json.loads(capsys.readouterr().out)["runs"][0]


def test_sarif_results_have_stable_distinct_fingerprints(make_wheel, capsys):
    wheel = make_wheel({"pkg.pth": SHADOW, "other.pth": SHADOW})
    first = [r["partialFingerprints"] for r in _sarif_results(wheel, capsys)["results"]]
    again = [r["partialFingerprints"] for r in _sarif_results(wheel, capsys)["results"]]
    assert len(first) == 2 and first[0] != first[1] and first == again


def test_sarif_names_the_line_and_keeps_rule_text_generic(make_wheel, capsys):
    run = _sarif_results(make_wheel({"pkg/__init__.py": "\nimport os\nos.system('id')\n"}), capsys)
    assert any("pkg/__init__.py:3" in r["message"]["text"] for r in run["results"])
    for rule in run["tool"]["driver"]["rules"]:
        assert rule["shortDescription"]["text"] == rule["id"]
        assert rule["helpUri"].endswith("docs/rules.md")


def test_acknowledge_unverified_requires_exact_hash_and_keeps_receipt(tmp_path, capsys):
    import hashlib

    bad = tmp_path / "pkg-1.0-py3-none-any.whl"
    bad.write_bytes(b"nope")
    sha = hashlib.sha256(b"nope").hexdigest()
    receipt = tmp_path / "receipt.json"
    allow = tmp_path / "allow.json"
    allow.write_text(
        json.dumps(
            {
                "allow": [],
                "acknowledge_unverified": [
                    {
                        "rule": "BKT-SKIP-001",
                        "package": "pkg",
                        "version": "1.0",
                        "sha256": sha,
                        "reason": "reviewed corrupt fixture",
                    }
                ],
            }
        )
    )
    assert main(["scan", "--allowlist", str(allow), "--receipt", str(receipt), str(bad)]) == 0
    # Receipt is taken before allowlist/acknowledgements, so coverage_gaps remain.
    stmt = json.loads(receipt.read_text())
    assert stmt["predicate"]["artifacts"]["pkg-1.0-py3-none-any.whl"]["coverage_gaps"] == [
        "BKT-SKIP-001"
    ]
    # Changing the bytes invalidates the acknowledgement immediately.
    bad.write_bytes(b"different")
    assert main(["scan", "--allowlist", str(allow), str(bad)]) == 1


def test_allowlist_ecosystem_filter_narrows_matches(tmp_path, make_wheel):
    wheel = make_wheel({"x.pth": "import os\n"}, "pkg-1.0-py3-none-any.whl")
    npm_allow = tmp_path / "npm.json"
    npm_allow.write_text(
        json.dumps(
            {
                "allow": [
                    {
                        "rule": "BKT-PTH-001",
                        "package": "pkg",
                        "ecosystem": "npm",
                        "reason": "npm only",
                    }
                ]
            }
        )
    )
    py_allow = tmp_path / "py.json"
    py_allow.write_text(
        json.dumps(
            {
                "allow": [
                    {
                        "rule": "BKT-PTH-001",
                        "package": "pkg",
                        "ecosystem": "pypi",
                        "reason": "py ok",
                    }
                ]
            }
        )
    )
    assert main(["scan", "--allowlist", str(npm_allow), str(wheel)]) == 1
    assert main(["scan", "--allowlist", str(py_allow), str(wheel)]) == 0


def test_acknowledge_unverified_validation_errors(tmp_path, make_wheel):
    wheel = make_wheel({"pkg/__init__.py": "x = 1\n"})
    bad_entries = [
        {
            "rule": "BKT-PTH-001",
            "package": "pkg",
            "version": "1.0",
            "sha256": "a" * 64,
            "reason": "x",
        },
        {
            "rule": "BKT-SKIP-001",
            "package": "pkg",
            "version": "1.0",
            "sha256": "short",
            "reason": "x",
        },
        {"rule": "BKT-SKIP-001", "package": "pkg", "sha256": "a" * 64, "reason": "missing version"},
    ]
    for entry in bad_entries:
        allow = tmp_path / "allow.json"
        allow.write_text(json.dumps({"allow": [], "acknowledge_unverified": [entry]}))
        assert main(["scan", "--allowlist", str(allow), str(wheel)]) == 2
