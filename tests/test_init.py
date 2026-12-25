import json
import os
import re
import sys
from pathlib import Path

import pytest

from buckthorn import init
from buckthorn.cli import main

HASHED = "example-pkg==1.0 --hash=sha256:" + "a" * 64 + "\n"
WORKFLOW = ".github/workflows/buckthorn.yml"


def _repo(tmp_path: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    return tmp_path


def _snapshot(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def test_release_pins_are_full_shas():
    assert init.RELEASE == "v0.6.0"
    assert init.RELEASE_SHA == "81445d6c82b30c3293c4207a66a8cec385443651"
    assert re.fullmatch(r"[0-9a-f]{40}", init.RELEASE_SHA)
    for pin in (init.CHECKOUT, init.UPLOAD_SARIF):
        assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40} # v[\d.]+", pin), pin


def test_finds_supported_lockfiles_and_skips_vendored_and_unsupported(tmp_path):
    root = _repo(
        tmp_path,
        {
            "uv.lock": "",
            "requirements-dev.txt": HASHED,
            "web/package-lock.json": "{}",
            "web/npm-shrinkwrap.json": "{}",
            "api/poetry.lock": "",
            "node_modules/x/package-lock.json": "{}",
            ".venv/lib/requirements.txt": HASHED,
            "venv/requirements.txt": HASHED,
            "lib/site-packages/x/uv.lock": "",
            ".git/uv.lock": "",
            "src/App/packages.lock.json": "{}",
            "src/App/packages.config": "",
            "yarn.lock": "",
            "pnpm-lock.yaml": "",
            "bun.lock": "",
            "tests/fixtures/requirements.txt": "",
            "c++/uv.lock": "",  # + is a glob operator in a paths filter
            "notes.txt": "",
        },
    )
    found, skipped = init.find_lockfiles(root)
    assert found == [
        "pnpm-lock.yaml",
        "requirements-dev.txt",
        "uv.lock",
        "yarn.lock",
        "api/poetry.lock",
        "web/npm-shrinkwrap.json",
        "web/package-lock.json",
    ]
    assert sorted(rel for rel, _ in skipped) == [
        "bun.lock",
        "c++/uv.lock",
        "src/App/packages.config",
        "src/App/packages.lock.json",
    ]
    assert "unusual characters" in dict(skipped)["c++/uv.lock"]
    assert "not read by the released Action" in dict(skipped)["bun.lock"]


def test_nuget_lockfiles_never_reach_the_workflow(tmp_path, capsys):
    root = _repo(tmp_path, {"uv.lock": "", "App/packages.lock.json": "{}"})
    assert main(["init", str(root)]) == 0
    text = (root / WORKFLOW).read_text()
    assert "packages.lock.json" not in text
    assert "skipped App/packages.lock.json" in capsys.readouterr().out


def test_no_supported_lockfile_writes_nothing_and_exits_2(tmp_path, capsys):
    root = _repo(tmp_path, {"bun.lock": "", ".pre-commit-config.yaml": "repos:\n"})
    before = _snapshot(root)
    assert main(["init", str(root)]) == 2
    assert _snapshot(root) == before
    assert "no lockfile the Action reads" in capsys.readouterr().err


def test_not_a_folder_exits_2(tmp_path):
    assert main(["init", str(tmp_path / "missing")]) == 2


def test_workflow_content(tmp_path):
    root = _repo(tmp_path, {"uv.lock": "", "web/package-lock.json": "{}"})
    assert main(["init", str(root), "--branch", "trunk"]) == 0
    text = (root / WORKFLOW).read_text()
    uses = re.findall(r"uses: (\S+)( # \S+)?", text)
    assert len(uses) == 3
    for ref, comment in uses:
        assert re.search(r"@[0-9a-f]{40}$", ref) and comment, ref
    assert f"hedgerow-dev/buckthorn@{init.RELEASE_SHA} # v0.6.0" in text
    assert "actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0" in text
    for trigger in ("pull_request:", "push:", "schedule:", "- cron:"):
        assert trigger in text
    assert 'branches: ["trunk"]' in text
    # Each trigger's paths filter is the lockfiles and the workflow itself.
    paths = "".join(f'      - "{p}"\n' for p in ("uv.lock", "web/package-lock.json", WORKFLOW))
    assert text.count(paths) == 2
    assert '          - "uv.lock"\n          - "web/package-lock.json"\n' in text  # the matrix
    assert "permissions:\n  contents: read\n" in text
    assert text.count("security-events: write") == 1
    assert text.count(": write") == 1
    assert "if: ${{ !cancelled()" in text
    assert "run:" not in text
    assert "allow-not-verified" not in text
    assert '          cache: "true"\n' in text
    assert '          min-age: "7d"\n' in text


def test_push_branch_defaults_to_origin_head(tmp_path):
    root = _repo(
        tmp_path, {"uv.lock": "", ".git/refs/remotes/origin/HEAD": "ref: refs/remotes/origin/dev\n"}
    )
    assert main(["init", str(root)]) == 0
    assert 'branches: ["dev"]' in (root / WORKFLOW).read_text()


def test_second_run_changes_nothing(tmp_path, capsys):
    root = _repo(tmp_path, {"uv.lock": "", ".pre-commit-config.yaml": "repos:\n"})
    assert main(["init", str(root)]) == 0
    before = _snapshot(root)
    capsys.readouterr()
    assert main(["init", str(root)]) == 0
    assert _snapshot(root) == before
    assert "already set up" in capsys.readouterr().out


def test_dry_run_writes_nothing(tmp_path, capsys):
    config = "repos:\n  - repo: https://github.com/example/other\n    rev: v1.0.0\n"
    root = _repo(tmp_path, {"uv.lock": "", ".pre-commit-config.yaml": config})
    before = _snapshot(root)
    assert main(["init", str(root), "--dry-run"]) == 0
    assert _snapshot(root) == before
    out = capsys.readouterr().out
    assert f"would write {WORKFLOW}" in out
    assert "+  - repo: https://github.com/hedgerow-dev/buckthorn" in out


def test_hand_edited_workflow_needs_force(tmp_path, capsys):
    root = _repo(
        tmp_path, {"uv.lock": "", WORKFLOW: "name: mine\n", ".pre-commit-config.yaml": "repos:\n"}
    )
    before = _snapshot(root)
    assert main(["init", str(root)]) == 1
    assert _snapshot(root) == before  # not even the pre-commit config
    out = capsys.readouterr().out
    assert "-name: mine" in out and "--force" in out
    assert main(["init", str(root), "--force"]) == 0
    assert "hedgerow-dev/buckthorn@" in (root / WORKFLOW).read_text()


def test_precommit_not_created(tmp_path, capsys):
    root = _repo(tmp_path, {"uv.lock": ""})
    assert main(["init", str(root)]) == 0
    assert not (root / ".pre-commit-config.yaml").exists()
    assert "- id: buckthorn-check" in capsys.readouterr().out


def test_precommit_entry_added(tmp_path):
    config = (
        "default_stages: [pre-commit]\n"
        "repos:\n"
        "- repo: https://github.com/example/other\n"
        "  rev: v1.0.0\n"
        "  hooks:\n"
        "  - id: other\n"
        "\n"
        "ci:\n"
        "  autofix_prs: false\n"
    )
    root = _repo(tmp_path, {"uv.lock": "", ".pre-commit-config.yaml": config})
    assert main(["init", str(root)]) == 0
    assert (root / ".pre-commit-config.yaml").read_text() == (
        "default_stages: [pre-commit]\n"
        "repos:\n"
        "- repo: https://github.com/example/other\n"
        "  rev: v1.0.0\n"
        "  hooks:\n"
        "  - id: other\n"
        "- repo: https://github.com/hedgerow-dev/buckthorn\n"
        f"  rev: {init.RELEASE_SHA}  # frozen: v0.6.0\n"
        "  hooks:\n"
        "    - id: buckthorn-check\n"
        "\n"
        "ci:\n"
        "  autofix_prs: false\n"
    )


def test_precommit_rev_updated_in_place(tmp_path):
    config = (
        "repos:\n"
        "  - repo: https://github.com/hedgerow-dev/buckthorn  # supply chain\n"
        "    rev: v0.2.0\n"
        "    hooks:\n"
        "      - id: buckthorn-check\n"
        "  - repo: https://github.com/example/other\n"
        "    rev: v1.0.0\n"
        "    hooks:\n"
        "      - id: other\n"
    )
    root = _repo(tmp_path, {"uv.lock": "", ".pre-commit-config.yaml": config})
    assert main(["init", str(root)]) == 0
    assert (root / ".pre-commit-config.yaml").read_text() == config.replace(
        "rev: v0.2.0", f"rev: {init.RELEASE_SHA}  # frozen: v0.6.0"
    )


@pytest.mark.parametrize(
    "config", ["repos: []\n", "repos:\n  - {repo: https://github.com/hedgerow-dev/buckthorn}\n"]
)
def test_precommit_left_alone_when_shape_is_unusual(tmp_path, config, capsys):
    root = _repo(tmp_path, {"uv.lock": "", ".pre-commit-config.yaml": config})
    assert main(["init", str(root)]) == 0
    assert (root / ".pre-commit-config.yaml").read_text() == config
    assert "not changed" in capsys.readouterr().out


@pytest.mark.skipif(not hasattr(os, "symlink") or os.name == "nt", reason="needs symlinks")
@pytest.mark.parametrize("link", [WORKFLOW, ".github", ".pre-commit-config.yaml"])
def test_refuses_to_write_through_a_symlink(tmp_path, link, capsys):
    root = _repo(tmp_path / "repo", {"uv.lock": ""})
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "workflows").mkdir()
    target = outside if link == ".github" else outside / "file"
    (root / link).parent.mkdir(parents=True, exist_ok=True)
    (root / link).symlink_to(target)
    assert main(["init", str(root)]) == 2
    assert "symlink" in capsys.readouterr().err
    assert not (outside / "file").exists()
    assert not (outside / "workflows" / "buckthorn.yml").exists()


def test_unhashed_requirements_are_listed_with_a_note(tmp_path, capsys):
    root = _repo(tmp_path, {"requirements.txt": "example-pkg==1.0\nother-pkg>=2\n" + HASHED})
    assert main(["init", str(root)]) == 0
    out = capsys.readouterr().out
    assert "found requirements.txt" in out
    assert "2 lines will be reported as not checked" in out
    assert '"requirements.txt"' in (root / WORKFLOW).read_text()


def test_help_documents_exit_codes(capsys):
    with pytest.raises(SystemExit):
        main(["init", "--help"])
    out = capsys.readouterr().out
    assert "exit codes" in out and "2 bad input" in out


def test_action_cache_input_saves_downloads_only():
    """Off by default; when on, the path reaches the script through env, never spliced in."""
    text = (Path(__file__).parent.parent / "action.yml").read_text()
    assert re.search(r"  cache:\n(.*\n)*?    default: \"false\"", text)
    assert re.search(r"uses: actions/cache@[0-9a-f]{40} # v[\d.]+", text)
    assert "CACHE_DIR: ${{ inputs.cache == 'true'" in text
    assert 'args+=(--cache-dir "$CACHE_DIR")' in text
    for script in re.findall(r"run: \|\n((?:        .*\n|\n)*)", text):
        assert "${{" not in script


def test_precommit_crlf_line_ends_kept(tmp_path):
    config = "repos:\r\n  - repo: https://github.com/example/other\r\n    rev: v1.0.0\r\n"
    (tmp_path / "uv.lock").write_text("")
    (tmp_path / ".pre-commit-config.yaml").write_bytes(config.encode())
    assert main(["init", str(tmp_path)]) == 0
    written = (tmp_path / ".pre-commit-config.yaml").read_bytes().decode()
    assert written.startswith(config)
    assert "\n" not in written.replace("\r\n", "")


def test_unreadable_precommit_config_exits_2(tmp_path):
    root = _repo(tmp_path, {"uv.lock": ""})
    (root / ".pre-commit-config.yaml").write_bytes(b"repos:\n  # caf\xe9\n")
    assert main(["init", str(root)]) == 2
    assert not (root / WORKFLOW).exists()


def test_sarif_upload_never_fails_the_build(tmp_path):
    root = _repo(tmp_path, {"uv.lock": ""})
    assert main(["init", str(root)]) == 0
    text = (root / WORKFLOW).read_text()
    step = text[text.index("upload-sarif@") :]
    assert (
        "if: ${{ !cancelled() && (github.event_name != 'pull_request' || "
        "github.event.pull_request.head.repo.full_name == github.repository) && "
        "hashFiles('buckthorn.sarif') != '' }}\n        continue-on-error: true\n"
    ) in step


def test_paths_that_read_as_options_or_hide_spaces_are_skipped(tmp_path):
    names = [" b/uv.lock", "-h/uv.lock", "a /uv.lock"]
    if sys.platform == "win32":
        names.remove("a /uv.lock")  # Windows cannot make a name ending in a space
    root = _repo(tmp_path, {**dict.fromkeys(names, ""), "ok/uv.lock": ""})
    found, skipped = init.find_lockfiles(root)
    assert found == ["ok/uv.lock"]
    assert sorted(rel for rel, _ in skipped) == names
    assert all("starts with -" in why for _, why in skipped)


def test_action_passes_the_lockfile_last_after_double_dash():
    text = (Path(__file__).parent.parent / "action.yml").read_text()
    assert 'args=(check --format sarif --output "$OUTPUT")' in text
    assert 'args=(diff --format sarif --output "$OUTPUT")' in text
    assert re.search(r'args\+=\(-- "\$LOCKFILE"\)\n\s*buckthorn "\$\{args\[@\]\}"', text)
    assert 'buckthorn "${args[@]}" -- "$BASE_LOCKFILE" "$LOCKFILE"' in text
    assert text.count('"$LOCKFILE"') == 2  # once per branch, both after --
    assert text.count('"$BASE_LOCKFILE" "$LOCKFILE"') == 1  # only after -- in diff branch


def test_check_reads_a_dash_path_after_double_dash(tmp_path):
    # Without --, argparse takes -h as --help and exits 0 having checked nothing.
    assert main(["check", "--format", "sarif", "--output", str(tmp_path / "o"), "--", "-h"]) == 2


def test_action_cache_key_and_folder_per_lockfile():
    text = (Path(__file__).parent.parent / "action.yml").read_text()
    step = text[text.index("- name: Restore downloaded artifacts") :]
    step = step[: step.index("- name: Check the lockfile")]
    assert "if: ${{ inputs.cache == 'true' && hashFiles(inputs.lockfile) != '' }}" in step
    assert "path: ${{ runner.temp }}/buckthorn-cache/${{ hashFiles(inputs.lockfile) }}" in step
    key = re.search(r"key: (.*)", step)
    assert key
    for part in (
        "runner.os",
        "runner.arch",
        "inputs.all-files",
        "inputs.python-version",
        "hashFiles('.python-version')",
        "hashFiles(inputs.lockfile)",
    ):
        assert part in key[1], part
    assert "restore-keys" not in step
    assert "format('{0}/buckthorn-cache/{1}', runner.temp, hashFiles(inputs.lockfile))" in text


OTHER = "  - repo: https://github.com/example/other\n    rev: v1.0.0\n"


@pytest.mark.parametrize(
    "config",
    [
        "repos:\n",  # null, not a list
        "repos:\n  -\n    repo: https://github.com/example/other\n",  # a lone - item
        "repos:\n" + OTHER + "  -\n    repo: https://github.com/example/third\n",
        "repos:\n  []\n",  # a flow sequence on the next line
        "repos:\n  [\n    {repo: local},\n  ]\n",
        "repos:\n" + OTHER + "    hooks: []\n  key: odd\n",  # a key level with the items
    ],
)
def test_precommit_unusual_list_shapes_left_alone(tmp_path, config, capsys):
    root = _repo(tmp_path, {"uv.lock": "", ".pre-commit-config.yaml": config})
    assert main(["init", str(root)]) == 0
    assert (root / ".pre-commit-config.yaml").read_text() == config
    out = capsys.readouterr().out
    assert "not changed" in out and "- id: buckthorn-check" in out


@pytest.mark.parametrize("marker", ["---", "...", "--- # next"])
def test_precommit_entry_stops_at_a_document_marker(marker):
    config = "repos:\n" + OTHER + marker + "\nother: 1\n"
    assert init.update_precommit(config)[0] == (
        "repos:\n" + OTHER + init.precommit_entry("  ", "\n") + marker + "\nother: 1\n"
    )


def test_precommit_entry_stops_at_a_less_indented_line():
    config = "repos:\n" + OTHER + "# note\nci:\n  x: 1\n"
    assert init.update_precommit(config)[0] == (
        "repos:\n" + OTHER + init.precommit_entry("  ", "\n") + "# note\nci:\n  x: 1\n"
    )


@pytest.mark.parametrize(
    "hooks",
    [
        "      # - id: buckthorn-check\n",
        "      - id: buckthorn-check-old\n",
        "      - id: other  # id: buckthorn-check\n",
    ],
)
def test_precommit_hook_id_must_really_be_listed(hooks):
    config = f"repos:\n  - repo: {init.REPO_URL}\n    rev: v0.2.0\n    hooks:\n{hooks}"
    updated, note = init.update_precommit(config)
    assert updated is not None and "does not list the buckthorn-check hook" in note


@pytest.mark.parametrize(
    "hooks", ["      - id: buckthorn-check\n", "      - id: 'buckthorn-check'  # ok\n"]
)
def test_precommit_hook_id_found(hooks):
    config = f"repos:\n  - repo: {init.REPO_URL}\n    rev: v0.2.0\n    hooks:\n{hooks}"
    assert init.update_precommit(config)[1] == ""


def test_precommit_two_buckthorn_entries_left_alone(tmp_path, capsys):
    entry = f"  - repo: {init.REPO_URL}\n    rev: v0.2.0\n    hooks:\n      - id: buckthorn-check\n"
    config = "repos:\n" + entry + entry
    root = _repo(tmp_path, {"uv.lock": "", ".pre-commit-config.yaml": config})
    assert main(["init", str(root)]) == 0
    assert (root / ".pre-commit-config.yaml").read_text() == config
    assert "more than once" in capsys.readouterr().out


@pytest.mark.parametrize("branch", ["", "-x", "a..b", "feat branch", "x;y", "naïve"])
def test_bad_branch_exits_2_and_writes_nothing(tmp_path, branch, capsys):
    root = _repo(tmp_path, {"uv.lock": ""})
    before = _snapshot(root)
    assert main(["init", str(root), f"--branch={branch}"]) == 2
    assert _snapshot(root) == before
    assert "--branch" in capsys.readouterr().err


@pytest.mark.parametrize(
    "head", [b"\xff\xfe", b"ref: refs/remotes/origin/-x\n", b"ref: refs/remotes/origin/a..b\n"]
)
def test_unusable_origin_head_falls_back_to_main(tmp_path, head):
    (tmp_path / ".git/refs/remotes/origin").mkdir(parents=True)
    (tmp_path / ".git/refs/remotes/origin/HEAD").write_bytes(head)
    assert init._branch(tmp_path) == "main"


@pytest.mark.skipif(not hasattr(os, "symlink") or os.name == "nt", reason="needs symlinks")
def test_symlinked_origin_head_is_ignored(tmp_path):
    (tmp_path / "elsewhere").write_text("ref: refs/remotes/origin/dev\n")
    (tmp_path / ".git/refs/remotes/origin").mkdir(parents=True)
    (tmp_path / ".git/refs/remotes/origin/HEAD").symlink_to(tmp_path / "elsewhere")
    assert init._branch(tmp_path) == "main"


def test_crlf_workflow_kept_and_force_diff_shows_only_real_changes(tmp_path, capsys):
    root = _repo(tmp_path, {"uv.lock": ""})
    assert main(["init", str(root)]) == 0
    crlf = (root / WORKFLOW).read_bytes().replace(b"\n", b"\r\n")
    (root / WORKFLOW).write_bytes(crlf)
    capsys.readouterr()
    assert main(["init", str(root)]) == 0  # same content, CRLF: nothing to do
    assert (root / WORKFLOW).read_bytes() == crlf
    assert "already set up" in capsys.readouterr().out
    (root / WORKFLOW).write_bytes(crlf.replace(b"name: Buckthorn", b"name: Mine"))
    assert main(["init", str(root), "--force"]) == 0
    assert (root / WORKFLOW).read_bytes() == crlf
    changed = [
        line.rstrip("\r")
        for line in capsys.readouterr().out.splitlines()
        if line[:1] in "+-" and not line.startswith(("+++", "---"))
    ]
    assert changed == ["-name: Mine", "+name: Buckthorn"]


@pytest.mark.skipif(not hasattr(os, "symlink") or os.name == "nt", reason="needs symlinks")
def test_symlink_planted_after_the_first_check_is_refused(tmp_path, monkeypatch, capsys):
    config = "repos:\n" + OTHER
    root = _repo(tmp_path / "repo", {"uv.lock": "", ".pre-commit-config.yaml": config})
    outside = tmp_path / "outside"
    outside.write_text("mine\n")
    real = init._diff

    def plant(path, old, new):  # runs after the first check, just before the write
        if path == init.PRECOMMIT:
            (root / path).unlink()
            (root / path).symlink_to(outside)
        return real(path, old, new)

    monkeypatch.setattr(init, "_diff", plant)
    assert main(["init", str(root)]) == 2
    assert "symlink" in capsys.readouterr().err
    assert outside.read_text() == "mine\n"
    assert (root / ".pre-commit-config.yaml").is_symlink()


# --- init --claude-hook ------------------------------------------------------------------------


def _handler(timeout: int) -> dict:
    return {
        "type": "command",
        "command": "buckthorn hook claude",
        "timeout": timeout,
        "onFailure": "block",
    }


HOOK_GROUPS = [
    {"matcher": "Bash", "hooks": [_handler(120)]},
    {"matcher": "Edit|Write|MultiEdit|NotebookEdit", "hooks": [_handler(30)]},
]


def _hook_settings(root: Path) -> dict:
    return json.loads((root / ".claude" / "settings.json").read_text())


def test_claude_hook_installs_the_hook_too(tmp_path):
    root = _repo(tmp_path, {"uv.lock": ""})
    assert main(["init", str(root), "--claude-hook"]) == 0
    assert (root / WORKFLOW).is_file()
    assert _hook_settings(root) == {"hooks": {"PreToolUse": HOOK_GROUPS}}


def test_claude_hook_is_idempotent(tmp_path, capsys):
    root = _repo(tmp_path, {"uv.lock": ""})
    assert main(["init", str(root), "--claude-hook"]) == 0
    before = _snapshot(root)
    capsys.readouterr()
    assert main(["init", str(root), "--claude-hook"]) == 0
    out = capsys.readouterr().out
    assert "already set up" in out and "the hook is already set up" in out
    assert _snapshot(root) == before


def test_claude_hook_dry_run_writes_nothing(tmp_path, capsys):
    root = _repo(tmp_path, {"uv.lock": ""})
    before = _snapshot(root)
    assert main(["init", str(root), "--claude-hook", "--dry-run"]) == 0
    assert _snapshot(root) == before
    assert not (root / ".claude").exists()
    assert '"matcher": "Edit|Write|MultiEdit|NotebookEdit"' in capsys.readouterr().out


def test_claude_hook_without_a_lockfile_is_a_note(tmp_path, capsys):
    root = _repo(tmp_path, {"README.md": ""})
    assert main(["init", str(root), "--claude-hook"]) == 0
    assert "no lockfile the Action reads, so no workflow was written" in capsys.readouterr().out
    assert not (root / WORKFLOW).exists()
    assert _hook_settings(root) == {"hooks": {"PreToolUse": HOOK_GROUPS}}
    assert main(["init", str(root)]) == 2  # without it, init behaves as before


def test_claude_hook_upgrades_a_bash_only_entry(tmp_path):
    root = _repo(tmp_path, {"uv.lock": ""})
    old = {"model": "x", "hooks": {"PreToolUse": HOOK_GROUPS[:1]}}
    (root / ".claude").mkdir()
    (root / ".claude" / "settings.json").write_text(json.dumps(old))
    assert main(["init", str(root), "--claude-hook"]) == 0
    assert _hook_settings(root) == {"model": "x", "hooks": {"PreToolUse": HOOK_GROUPS}}


def test_claude_hook_with_a_bad_branch_writes_nothing(tmp_path):
    root = _repo(tmp_path, {"uv.lock": ""})
    before = _snapshot(root)
    assert main(["init", str(root), "--claude-hook", "--branch", "bad..name"]) == 2
    assert _snapshot(root) == before
    assert not (root / ".claude").exists()


def test_claude_hook_exit_code_is_the_worse_part(tmp_path):
    root = _repo(tmp_path / "a", {"uv.lock": ""})
    (root / ".claude").mkdir()
    (root / ".claude" / "settings.json").write_text("{not json")
    assert main(["init", str(root), "--claude-hook"]) == 2
    assert (root / WORKFLOW).is_file()  # the workflow part still ran
    other = _repo(tmp_path / "b", {"uv.lock": "", WORKFLOW: "edited by hand\n"})
    assert main(["init", str(other), "--claude-hook"]) == 1
    assert _hook_settings(other)["hooks"]["PreToolUse"] == HOOK_GROUPS


@pytest.mark.skipif(not hasattr(os, "symlink") or os.name == "nt", reason="needs symlinks")
def test_claude_hook_is_not_written_when_init_fails_on_bad_input(tmp_path, capsys):
    root = _repo(tmp_path / "repo", {"uv.lock": ""})
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / ".github").symlink_to(outside)  # init refuses to write through it: bad input
    assert main(["init", str(root), "--claude-hook"]) == 2
    assert "symlink" in capsys.readouterr().err
    assert not (root / ".claude").exists()


def test_the_workflow_holds_releases_a_week_once_the_pinned_action_can(monkeypatch):
    monkeypatch.setattr(init, "RELEASE", "v0.6.0")
    text = init.workflow(["uv.lock"], "main")
    assert '          cache: "true"\n          # Hold back' in text
    assert '          min-age: "7d"\n' in text
