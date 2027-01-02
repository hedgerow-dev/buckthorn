"""Command line: buckthorn scan <artifacts>, check <lockfile or MCP config>, diff, env <venv>,
hf <repo>, guard, osv refresh|status.

Exit codes: 0 clean, 1 flagged (or not_verified, unless --allow-not-verified),
2 a usage or input error. guard: 0 allow, 1 block, 2 a usage or input error, 3 warn.
hook install/uninstall: 0 done or nothing to do, 1 a different entry is there, 2 bad input.
hook claude: always 0, with its decision on stdout.
"""

from __future__ import annotations

import argparse
import contextlib
import fnmatch
import glob
import hashlib
import io
import json
import os
import posixpath
import re
import sys
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path

from buckthorn import hf, init, lock, mcp_config, osv
from buckthorn import scan as scan_mod
from buckthorn.env import scan_env
from buckthorn.findings import COVERAGE_RULE_IDS, Finding, Result, Severity, new_findings
from buckthorn.scan import CALL_TIME, SCAN_SUFFIXES, scan_artifact, split_artifact_name

_SEVERITY_ORDER = list(Severity)


class InputError(Exception):
    """Bad input from the caller: reported on stderr, exit code 2."""


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if argv[:1] == ["proxy"]:
        return _proxy_command(argv[1:])
    # A name the console cannot encode (cp1252 on Windows) is escaped, not a crash.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(
        prog="buckthorn",
        description=(
            "Static checks for Python, npm, NuGet, VS Code extensions, MCP configs and "
            "Hugging Face remote code. Nothing is installed, imported or run."
        ),
    )
    parser.add_argument("--version", action="version", version=f"buckthorn {version('buckthorn')}")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser(
        "scan",
        help="scan wheels, sdists, npm tarballs, NuGet, VS Code extensions or model folders",
    )
    scan.add_argument(
        "target",
        type=Path,
        nargs="+",
        help="a .whl, .tar.gz, .tgz, .zip, .nupkg or .vsix, or a folder",
    )
    _add_report_arguments(scan)
    check = sub.add_parser(
        "check",
        help="fetch every artifact a lockfile pins, or the PyPI packages an MCP config "
        "would install, from PyPI, check each hash, scan them",
    )
    check.add_argument(
        "lockfile",
        type=Path,
        nargs="+",
        help="requirements.txt with hashes, uv.lock, poetry.lock, package-lock.json, "
        "npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, packages.lock.json, packages.config, "
        "or an agent's MCP config (.mcp.json, mcp.json, claude_desktop_config.json)",
    )
    check.add_argument(
        "--cache-dir",
        type=Path,
        metavar="DIR",
        help="keep downloads here between runs (default: a temporary folder, removed after)",
    )
    check.add_argument(
        "--all-files",
        action="store_true",
        help="check every pinned file, not only the one this machine would install",
    )
    check.add_argument(
        "--offline",
        action="store_true",
        help="do not contact PyPI, npm or NuGet; report uncached registry checks as "
        "not_verified and exit 0 unless a local finding flags",
    )
    _add_osv_arguments(check)
    _add_min_age_argument(check)
    _add_report_arguments(check)
    diff = sub.add_parser("diff", help="report only what an upgrade or lockfile change adds")
    diff.add_argument(
        "old",
        help=(
            "old artifact, lockfile, or spec (name==version, npm:name@version, nuget:Id==version)"
        ),
    )
    diff.add_argument("new", help="new artifact, lockfile, or package spec, the same way")
    diff.add_argument("--cache-dir", type=Path, metavar="DIR", help="keep downloads here")
    diff.add_argument(
        "--all-files",
        action="store_true",
        help="for lockfile diffs, check every pinned file, not only this machine's",
    )
    _add_report_arguments(diff)
    env = sub.add_parser("env", help="scan an installed environment or IDE extensions folder")
    env.add_argument(
        "path",
        type=Path,
        help="a virtualenv, site-packages folder, or VS Code / Cursor extensions folder",
    )
    _add_report_arguments(env)
    hub = sub.add_parser(
        "hf", help="read the code a Hugging Face model repo runs at load with trust_remote_code"
    )
    hub.add_argument("repo", nargs="+", help="org/name, or org/name@commit to pin it")
    _add_report_arguments(hub)
    sub.add_parser("mcp", help="run a stdio MCP server so a coding agent can check packages")
    setup = sub.add_parser(
        "init",
        help="turn on the GitHub Action (and an existing pre-commit config) for a repo's lockfiles",
        description="Write .github/workflows/buckthorn.yml to run the Buckthorn Action on each "
        "lockfile it reads, and add the hook to an existing .pre-commit-config.yaml.",
        epilog="exit codes: 0 set up or already set up, 1 the workflow file differs from "
        "what init writes and --force was not given (nothing written), 2 bad input, no "
        "supported lockfile, or a symlink in the way. An existing pre-commit hook's rev "
        "is updated in place.",
    )
    setup.add_argument(
        "path", type=Path, nargs="?", default=Path("."), help="the repo root (default: here)"
    )
    setup.add_argument("--force", action="store_true", help="replace a workflow that differs")
    setup.add_argument("--dry-run", action="store_true", help="show the changes, write nothing")
    setup.add_argument(
        "--branch", help="default branch for the push trigger (default: origin's HEAD, else main)"
    )
    setup.add_argument(
        "--claude-hook",
        action="store_true",
        help="also add the Claude Code hook to .claude/settings.json (as buckthorn hook "
        "install); then no lockfile is not an error, and the exit code is the worse of the two",
    )
    guard = sub.add_parser(
        "guard",
        help="allow, warn or block packages, from what scan and check find",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="exit codes:\n"
        "  0  allow: nothing flagged\n"
        "  1  block: flagged or not_verified, in block mode (the default)\n"
        "  2  a usage or input error\n"
        "  3  warn: flagged or not_verified in warn mode, or not_verified with "
        "--allow-not-verified\n\n"
        "Pass a folder as ./dir: a bare name is always a package spec. Put -- before\n"
        'targets you did not write, so none can become an option: buckthorn guard -- "$spec"',
    )
    guard.add_argument(
        "target",
        nargs="+",
        help="a wheel, sdist or ./folder (as scan), a lockfile or MCP config (as check), "
        "name==version from PyPI, or npm:name@version (or @tag) from the npm registry",
    )
    guard.add_argument(
        "--mode",
        choices=("block", "warn"),
        help="what a flagged or not_verified package does (default: $BUCKTHORN_GUARD_MODE, "
        "else block)",
    )
    guard.add_argument(
        "--allow-not-verified",
        action="store_true",
        help="warn, not block, when something could not be fully read. Never allows it",
    )
    guard.add_argument(
        "--allowlist",
        type=Path,
        metavar="FILE",
        help="JSON file of findings you have reviewed and accept, each with a reason",
    )
    guard.add_argument(
        "--write-allowlist",
        type=Path,
        metavar="FILE",
        help="accept every finding of this run: write it to FILE (with any --allowlist "
        "entries), pinned to its version. Review the file before you commit it",
    )
    guard.add_argument(
        "--resolve-unpinned",
        action="store_true",
        help="check a spec without ==version at the newest release on PyPI it allows "
        "(default: not_verified). A later release could differ",
    )
    guard.add_argument(
        "--max-extra-deps",
        type=int,
        metavar="N",
        help="an input error (JSON: too_many) when extras add more than N dependencies in all",
    )
    guard.add_argument("--cache-dir", type=Path, metavar="DIR", help="keep downloads here")
    _add_osv_arguments(guard)
    _add_min_age_argument(guard)
    guard.add_argument("--json", action="store_true", help="print the decision as JSON")
    guard.add_argument("-f", "--format", choices=("text", "json"), default="text")
    guard.add_argument("-v", "--verbose", action="store_true", help="say what was checked")
    hook = sub.add_parser(
        "hook", help="a Claude Code hook that checks pip and uv installs before they run"
    )
    hook_sub = hook.add_subparsers(dest="hook_command", required=True)
    claude = hook_sub.add_parser(
        "claude", help="read a PreToolUse event on stdin and answer it (Claude Code runs this)"
    )
    claude.add_argument("--mode", choices=("block", "warn"), help="passed to guard")
    claude.add_argument("--allow-not-verified", action="store_true", help="passed to guard")
    hook_install = hook_sub.add_parser(
        "install", help="add the hook to this project's .claude/settings.json"
    )
    hook_install.add_argument("--mode", choices=("block", "warn"), help="put --mode in the hook")
    hook_install.add_argument("--force", action="store_true", help="replace a different entry")
    hook_uninstall = hook_sub.add_parser("uninstall", help="remove the hook, and nothing else")
    for p in (hook_install, hook_uninstall):
        p.add_argument(
            "--settings",
            type=Path,
            metavar="PATH",
            help="settings file (default: .claude/settings.json in $CLAUDE_PROJECT_DIR, "
            "else the nearest folder up with a .git, else here)",
        )
        p.add_argument("--dry-run", action="store_true", help="show the change, write nothing")
    snapshot = sub.add_parser(
        "osv", help="an optional, offline snapshot of OSV's known malicious packages (MAL-*)"
    )
    snapshot_sub = snapshot.add_subparsers(dest="osv_command", required=True)
    refresh = snapshot_sub.add_parser(
        "refresh",
        help="download OSV's malicious-package advisories and build the snapshot. "
        "The only command that reaches OSV; nothing about you or your project is sent",
    )
    refresh.add_argument(
        "--ecosystem",
        action="append",
        choices=sorted(osv.ECOSYSTEMS),
        help="pypi or npm; repeat for both (default: both)",
    )
    refresh.add_argument(
        "--from-file",
        action="append",
        default=[],
        metavar="ECOSYSTEM=PATH",
        help="build from a local all.zip instead of downloading it, for air-gapped machines",
    )
    status = snapshot_sub.add_parser("status", help="say where the snapshot is and how old it is")
    for each in (refresh, status):
        each.add_argument(
            "--dir",
            type=Path,
            metavar="DIR",
            help=f"where the snapshot is (default: ${osv.DIR_ENV}, else your user cache "
            f"folder). guard and check read ${osv.DIR_ENV}, so set that to move it for good",
        )
    sub.add_parser(
        "proxy",
        help="run a zero-telemetry localhost proxy for PyPI, npm and Hugging Face Hub",
    )
    args = parser.parse_args(argv)
    if args.command == "guard":
        return _guard(args)
    if args.command == "hook":
        from buckthorn import hook as hook_module  # builds on guard, which builds on this

        return hook_module.command(args)
    if args.command == "init":
        return init.run(
            args.path,
            force=args.force,
            dry_run=args.dry_run,
            branch=args.branch,
            claude_hook=args.claude_hook,
        )
    if args.command == "osv":
        return _osv(args)
    if args.command == "mcp":
        # The SDK is an optional extra, imported here and nowhere else: every other
        # command must work without it.
        try:
            import mcp  # noqa: F401
        except ImportError:
            print('buckthorn: the MCP server needs: pip install "buckthorn[mcp]"', file=sys.stderr)
            return 2
        from buckthorn.mcp_server import serve

        serve()
        return 0
    call_time_ctx = scan_mod.with_call_time(True) if args.call_time else contextlib.nullcontext()
    try:
        allow, ack = _load_allowlist_file(args.allowlist) if args.allowlist else ([], [])
        with call_time_ctx:
            if args.command == "check":
                with _osv_state(args.osv) as args.osv_state:
                    args.osv_state.require(
                        {e for path in args.lockfile for e in lock.ecosystems(path)}
                    )
                    if args.offline:
                        hold = None
                        if args.min_age:
                            _min_age(args.min_age)
                            print(
                                "buckthorn: --offline: release-age hold skipped (network disabled)",
                                file=sys.stderr,
                            )
                    else:
                        hold = _hold(args.min_age)
                    held = _known_malware(args.osv_state, allow, hold)
                    unheld = _known_malware(args.osv_state, allow)
                    results = []
                    for path in args.lockfile:
                        # npm gives a release's time only in its whole registry document
                        # (tens of MB for some), so npm lockfile pins are not held.
                        npm = path.name in lock.NPM_LOCKFILES
                        if hold and npm:
                            note = "the release-age hold is not applied to npm lockfiles"
                            print(_printable(f"buckthorn: {path}: {note}"), file=sys.stderr)
                        results += _check_lockfile(
                            path,
                            args.cache_dir,
                            args.all_files,
                            known_malware=unheld if npm else held,
                            held=bool(hold),
                            offline=args.offline,
                        )
            elif args.command == "diff":
                old_p, new_p = Path(args.old), Path(args.new)
                if (
                    old_p.is_file()
                    and new_p.is_file()
                    and lock.is_lockfile(old_p)
                    and lock.is_lockfile(new_p)
                ):
                    try:
                        results = lock.diff_lockfiles(
                            old_p, new_p, cache_dir=args.cache_dir, all_files=args.all_files
                        )
                    except (ValueError, UnicodeDecodeError, OSError) as exc:
                        raise InputError(f"{new_p}: {exc}") from exc
                    for r in results:
                        r.source = str(new_p)
                else:
                    results = [_diff(args.old, args.new, args.cache_dir)]
            elif args.command == "env":
                results = _env(args.path)
            elif args.command == "hf":
                results = [_hf(spec) for spec in args.repo]
            else:
                results = [scan_file(path) for path in artifacts(args.target)]
    except (InputError, osv.SnapshotError) as exc:
        print(_printable(f"buckthorn: {exc}"), file=sys.stderr)
        osv_state = getattr(args, "osv_state", None)
        if isinstance(exc, osv.SnapshotError) and osv_state and args.format == "json":
            error = {"schema_version": 1, "tool": "buckthorn", "version": version("buckthorn")}
            print(json.dumps(error | {"error": str(exc), "osv": osv_state.to_json()}, indent=2))
        return 2
    if args.receipt:
        try:
            statement = _receipt(results, args.command)
        except InputError as exc:
            print(f"buckthorn: {exc}", file=sys.stderr)
            return 2
        try:
            _write(args.receipt, json.dumps(statement, indent=2))
        except OSError as exc:
            print(f"buckthorn: could not write {args.receipt}: {exc}", file=sys.stderr)
            return 2
    _apply_allowlist(results, allow, ack)
    if args.write_allowlist:
        accepted = _baseline(results)
        try:
            payload: dict[str, object] = {"allow": allow + accepted}
            if ack:
                payload["acknowledge_unverified"] = ack
            text = json.dumps(payload, indent=2) + "\n"
            _write(args.write_allowlist, text)
        except OSError as exc:
            print(f"buckthorn: could not write {args.write_allowlist}: {exc}", file=sys.stderr)
            return 2
        _apply_allowlist(results, accepted)
        left = sum(
            f.severity != Severity.INFO and f.rule_id not in COVERAGE_RULE_IDS
            for r in results
            for f in r.findings
        )
        if left:
            print(
                f"buckthorn: {left} finding{'s' if left > 1 else ''} not tied to a package "
                "version could not be accepted and still count",
                file=sys.stderr,
            )
    return _report(results, args)


def _guard(args: argparse.Namespace) -> int:
    from buckthorn import guard  # guard builds on this module's readers

    as_json = args.json or args.format == "json"
    osv_state = None
    try:
        mode = guard.resolve_mode(args.mode)
        allowlist = _load_allowlist(args.allowlist) if args.allowlist else []
        osv_state = _osv_state(args.osv)
        with osv_state:
            report = guard.run(
                args.target,
                mode=mode,
                allow_not_verified=args.allow_not_verified,
                allowlist=allowlist,
                cache_dir=args.cache_dir,
                verbose=args.verbose,
                resolve_unpinned=args.resolve_unpinned,
                write_allowlist=args.write_allowlist,
                max_extra_deps=args.max_extra_deps,
                osv_state=osv_state,
                min_age=_min_age(args.min_age),
            )
    # An unreadable file, a bad --cache-dir, an OSV snapshot in use that cannot be
    # consulted or that fails mid-query.
    except (InputError, OSError, ValueError, osv.SnapshotError) as exc:
        print(_printable(f"buckthorn: {exc}"), file=sys.stderr)
        if as_json:
            error = {"schema_version": guard.SCHEMA_VERSION, "error": str(exc)}
            if isinstance(exc, guard.TooMany):
                error["too_many"] = True
            print(json.dumps(error | ({"osv": osv_state.to_json()} if osv_state else {})))
        return 2
    if report["osv"]["message"] and not as_json:  # on stderr: stdout stays empty on allow
        print(_printable(f"buckthorn: {report['osv']['message']}"), file=sys.stderr)
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        for line in guard.text_lines(report, args.verbose):
            print(line)
    return guard.EXIT_CODES[report["decision"]]


def _osv_state(flag: bool | None) -> osv.State:
    try:
        return osv.consult(flag)
    except ValueError as exc:  # a bad BUCKTHORN_OSV or BUCKTHORN_OSV_STALE_DAYS
        raise InputError(str(exc)) from exc


def _known_malware(
    state: osv.State, allow: list[dict[str, str]], hold: lock.KnownMalware | None = None
) -> lock.KnownMalware:
    """state.lookup, then the release-age hold if there is one, with each finding an
    allowlist entry covers marked "allowlisted", so that package is fetched and
    scanned like any other (the allowlist then moves it aside)."""

    def mark(found: list[Finding]) -> list[Finding]:
        for finding in found:
            if any(_osv_allows(finding, e) for e in allow):
                finding.metadata["allowlisted"] = True
        return found

    def lookup(ecosystem: str, name: str, version: str) -> list[Finding]:
        found = mark(state.lookup(ecosystem, name, version))
        # Known malware is not asked about further. Allowlisted known malware is: an
        # entry for the OSV hit does not cover the hold.
        if hold and not lock.stops_download(found):
            found = found + mark(hold(ecosystem, name, version))
        return found

    return lookup


def _osv_allows(finding: Finding, entry: dict[str, str]) -> bool:
    """Whether an allowlist entry covers a known-malware hit or a release-age hold:
    the exact package and version it was looked up for (its metadata), whatever
    result carries it. An entry with no version never covers one."""
    meta = finding.metadata
    ecosystem, name, release = meta.get("ecosystem"), meta.get("name"), meta.get("version")
    if not (ecosystem in osv.ECOSYSTEMS and isinstance(name, str) and isinstance(release, str)):
        return False
    return (
        entry["rule"] == finding.rule_id
        and finding.rule_id in (osv.RULE, lock.AGE_RULE)
        and bool(name and release)
        and osv.normalize(ecosystem, entry["package"]) == osv.normalize(ecosystem, name)
        and entry.get("version") == release
        and fnmatch.fnmatchcase(finding.file_path, entry.get("file", "*"))
    )


def _osv(args: argparse.Namespace) -> int:
    directory = args.dir or osv.default_dir()
    if args.osv_command == "status":
        code, lines = osv.status_lines(directory)
        for line in lines:
            print(_printable(line))
        return code
    from_files: dict[str, Path] = {}
    for value in args.from_file:
        ecosystem, sep, path = value.partition("=")
        if not sep or ecosystem.lower() not in osv.ECOSYSTEMS or not path:
            message = f"--from-file {value}: give ECOSYSTEM=PATH, with ECOSYSTEM pypi or npm"
            print(f"buckthorn: {message}", file=sys.stderr)
            return 2
        if not Path(path).is_file():
            print(f"buckthorn: --from-file {value}: no such file", file=sys.stderr)
            return 2
        from_files[ecosystem.lower()] = Path(path)
    ecosystems = args.ecosystem or ([] if from_files else sorted(osv.ECOSYSTEMS))
    try:
        meta = osv.refresh(directory, ecosystems, from_files)
    except (osv.SnapshotError, OSError) as exc:
        print(_printable(f"buckthorn: {exc}"), file=sys.stderr)
        return 2
    print(f"OSV snapshot written to {_printable(str(directory / osv.DB_NAME))}")
    for ecosystem, info in sorted(meta["ecosystems"].items()):
        print(_printable(osv.describe(ecosystem, info)))
    return 0


def _proxy_command(argv: list[str]) -> int:
    from buckthorn import proxy as proxy_mod

    subcmd = argv[0] if argv and argv[0] in ("env", "run") else "serve"
    rest = argv[1:] if subcmd in ("env", "run") else argv
    if subcmd == "env":
        parser = argparse.ArgumentParser(
            prog="buckthorn proxy env",
            description="Print shell exports for an already-running buckthorn proxy.",
        )
        parser.add_argument("--url", default="http://127.0.0.1:8787")
        args = parser.parse_args(rest)
        print(proxy_mod.format_env_exports(args.url), end="")
        return 0

    if "--" in rest:
        split = rest.index("--")
        flag_args, cmd = rest[:split], rest[split + 1 :]
    else:
        flag_args, cmd = rest, []

    prog = "buckthorn proxy run" if subcmd == "run" else "buckthorn proxy"
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Local zero-telemetry proxy for PyPI, npm and Hugging Face Hub.",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0 if subcmd == "run" else 8787)
    parser.add_argument("--allow-non-loopback", action="store_true")
    parser.add_argument("--max-bytes", default="50M")
    parser.add_argument("--cache-dir", type=Path, default=None)
    parser.add_argument("--cache-max-bytes", default="512M")
    _add_min_age_argument(parser)
    _add_osv_arguments(parser)
    parser.add_argument("--allowlist", type=Path, default=None)
    hayward_group = parser.add_mutually_exclusive_group()
    hayward_group.add_argument(
        "--hayward",
        dest="hayward",
        action="store_true",
        default=None,
        help="require Hayward for Hugging Face model files",
    )
    hayward_group.add_argument(
        "--no-hayward",
        dest="hayward",
        action="store_false",
        help="skip loading Hayward (HF model files will fail closed)",
    )
    args = parser.parse_args(flag_args)
    if subcmd == "run" and not cmd:
        print("buckthorn proxy run: missing command after --", file=sys.stderr)
        return 2
    try:
        max_bytes = proxy_mod.parse_byte_size(args.max_bytes)
        cache_max_bytes = proxy_mod.parse_byte_size(args.cache_max_bytes)
        min_age_s = int(_min_age(args.min_age)[0])
        allow, ack = _load_allowlist_file(args.allowlist) if args.allowlist else ([], [])
    except (ValueError, InputError) as exc:
        print(_printable(f"buckthorn proxy: {exc}"), file=sys.stderr)
        return 2

    enable_hayward = args.hayward is not False
    if args.hayward is True:
        try:
            import hayward  # noqa: F401
        except ImportError:
            print("buckthorn proxy: --hayward requires hayward to be installed", file=sys.stderr)
            return 2

    try:
        with _osv_state(args.osv) as state:
            snap = state.snapshot if state.status == "ok" else None
            config = proxy_mod.ProxyConfig(
                max_bytes=max_bytes,
                cache_dir=args.cache_dir,
                cache_max_bytes=cache_max_bytes,
                min_age_seconds=min_age_s,
                enable_hayward=enable_hayward,
                osv_snapshot=snap,
                allow_entries=allow,
                ack_entries=ack,
            )
            if subcmd == "run":
                return proxy_mod.run_wrapped_command(
                    cmd, config, host=args.host, allow_non_loopback=args.allow_non_loopback
                )
            server, _state, base_url = proxy_mod.start_server(
                config,
                host=args.host,
                port=args.port,
                allow_non_loopback=args.allow_non_loopback,
            )
            print(f"buckthorn proxy listening on {base_url}", file=sys.stderr)
            print(proxy_mod.format_env_exports(base_url), end="", file=sys.stderr, flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                return 0
            finally:
                server.server_close()
            return 0
    except (ValueError, osv.SnapshotError) as exc:
        print(_printable(f"buckthorn proxy: {exc}"), file=sys.stderr)
        return 2


def json_report(results: list[Result], osv_state: osv.State | None = None) -> dict:
    """The --format json report; the MCP tools return the same. check adds osv_state."""
    report = {
        "schema_version": 1,  # raised when a key changes meaning or goes away
        "tool": "buckthorn",
        "version": version("buckthorn"),
        "verdict": _overall(results),
        "artifacts": [
            {
                "path": r.path,
                "sha256": r.sha256,
                "verdict": r.verdict,
                "findings": [f.to_dict() for f in _ordered(r.findings)],
                "allowed": [f.to_dict() | {"reason": why} for f, why in r.allowed],
            }
            for r in results
        ],
    }
    if osv_state is not None:
        report["osv"] = osv_state.to_json()
    return report


RECEIPT_PREDICATE = "https://hedgerow.dev/buckthorn/scan-receipt/v1"


def _receipt(results: list[Result], command: str) -> dict:
    """An in-toto Statement of what the scanner found in each artifact, by hash.

    Same shape as Hayward's receipts. Taken before the allowlist, so acceptance
    decisions stay apart from what was seen. Only artifacts whose bytes were read
    are subjects: a pin that was never downloaded names a hash nobody looked at.
    InputError for diff (it reports what is new, not what an artifact holds), env
    (installed files have no artifact hash), and two artifacts with one name.
    """
    if command in ("diff", "env", "hf"):
        raise InputError(f"--receipt is for scan and check, not {command}")
    if any(Path(r.path).is_dir() for r in results):  # a model folder has no artifact hash
        raise InputError("--receipt is for wheels and sdists, not a model folder")
    subjects, artifacts = [], {}
    for r in results:
        never_read = any(f.rule_id in ("BKT-LOCK-002", "BKT-LOCK-003") for f in r.findings)
        if not r.sha256 or never_read:
            continue
        name = Path(r.path).name
        if name in artifacts:
            if {"name": name, "digest": {"sha256": r.sha256}} in subjects:
                continue  # one artifact reached twice, as two MCP servers running one package
            raise InputError(f"two artifacts are named {name}; a receipt needs unique names")
        subjects.append({"name": name, "digest": {"sha256": r.sha256}})
        artifacts[name] = {
            "verdict": r.verdict,
            "rules": sorted({f.rule_id for f in r.findings if f.rule_id not in COVERAGE_RULE_IDS}),
            "coverage_gaps": sorted(
                {f.rule_id for f in r.findings if f.rule_id in COVERAGE_RULE_IDS}
            ),
        }
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects,
        "predicateType": RECEIPT_PREDICATE,
        "predicate": {
            "scanner": {"name": "buckthorn", "version": version("buckthorn")},
            "scanned": datetime.now(UTC).isoformat(timespec="seconds"),
            "note": "Analysis evidence: what Buckthorn found in each artifact, identified by "
            "hash. It is not a safety certificate.",
            "artifacts": artifacts,
        },
    }


_ECOSYSTEMS = frozenset({"pypi", "npm", "nuget", "vsix", "hf"})
_SHA256_HEX = re.compile(r"^[0-9a-fA-F]{64}$")


def _ecosystem_of(path: str) -> str:
    lower = path.lower()
    if lower.endswith(".tgz"):
        return "npm"
    if lower.endswith(".nupkg"):
        return "nuget"
    if lower.endswith(".vsix"):
        return "vsix"
    if "@" in path and not path.startswith("@") and not lower.endswith(SCAN_SUFFIXES):
        return "hf"
    return "pypi"


def _load_allowlist(path: Path) -> list[dict[str, str]]:
    """Entries of {"allow": [...]}: rule and package required, file, version and
    ecosystem optional, and a reason always. Coverage gaps cannot be allowed."""
    return _load_allowlist_file(path)[0]


def _load_allowlist_file(path: Path) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """Load {"allow": [...], "acknowledge_unverified": [...]}.

    Coverage gaps cannot go in "allow". A coverage gap may be acknowledged in
    "acknowledge_unverified" only when pinned to rule, package, version, and
    exact 64-hex sha256.
    """
    try:
        data = json.loads(lock.read_lockfile_text(path))
        entries = data["allow"]
        acks = data.get("acknowledge_unverified", [])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise InputError(f"allowlist {path}: {exc}") from exc
    if not isinstance(entries, list):
        raise InputError(f"allowlist {path}: 'allow' must be a list")
    if not isinstance(acks, list):
        raise InputError(f"allowlist {path}: 'acknowledge_unverified' must be a list")
    for n, entry in enumerate(entries, 1):
        if not isinstance(entry, dict) or not all(
            isinstance(entry.get(key), str) and entry[key].strip()
            for key in ("rule", "package", "reason")
        ):
            raise InputError(f"allowlist {path}: entry {n} needs a rule, a package and a reason")
        if entry["rule"] in COVERAGE_RULE_IDS:
            raise InputError(f"allowlist {path}: entry {n}: {entry['rule']} cannot be allowed")
        if "ecosystem" in entry and entry["ecosystem"] not in _ECOSYSTEMS:
            raise InputError(
                f"allowlist {path}: entry {n}: unknown ecosystem {entry['ecosystem']!r}"
            )
    for n, entry in enumerate(acks, 1):
        if not isinstance(entry, dict) or not all(
            isinstance(entry.get(key), str) and entry[key].strip()
            for key in ("rule", "package", "version", "sha256", "reason")
        ):
            raise InputError(
                f"allowlist {path}: acknowledge_unverified {n} needs rule, package, "
                "version, sha256 and reason"
            )
        if entry["rule"] not in COVERAGE_RULE_IDS:
            raise InputError(
                f"allowlist {path}: acknowledge_unverified {n}: {entry['rule']} is not a "
                "coverage gap"
            )
        if not _SHA256_HEX.fullmatch(entry["sha256"]):
            raise InputError(
                f"allowlist {path}: acknowledge_unverified {n}: sha256 must be 64 hex chars"
            )
        if "ecosystem" in entry and entry["ecosystem"] not in _ECOSYSTEMS:
            raise InputError(
                f"allowlist {path}: acknowledge_unverified {n}: unknown ecosystem "
                f"{entry['ecosystem']!r}"
            )
    return entries, acks


def _package_of(result: Result) -> tuple[str, str]:
    """Package and version a result is named for, or ("", "").

    Only results named for a package can be allowed: name==version (env, pins)
    or an artifact file. Anything else, like the env's unowned files, never matches.
    """
    if "==" in result.path:
        package, _, release = result.path.partition("==")
    elif result.path.startswith("@") and result.path.endswith(".tgz"):
        package, release = split_artifact_name(result.path)  # @scope/name-1.0.0.tgz from a lock
    elif result.path.lower().endswith(SCAN_SUFFIXES):
        package, release = split_artifact_name(Path(result.path).name)
    elif "@" in result.path:  # a Hub repo at a commit: org/name@sha
        package, _, release = result.path.partition("@")
    else:
        package, release = "", ""
    return package, release


def _allow_file(finding: Finding, release: str) -> str:
    """The finding's file with the version folder taken out, as allowlist globs match.
    "." and ".." are resolved first: pkg/tests/../x.py installs as pkg/x.py."""
    file = posixpath.normpath(finding.file_path)
    first, sep, rest = file.partition("/")
    return first.replace(f"-{release}", "") + sep + rest if release else file


def _baseline(results: list[Result]) -> list[dict[str, str]]:
    """Allowlist entries for every finding left after --allowlist, pinned to its version,
    for --write-allowlist. Coverage gaps and info notes are never written."""
    reason = (
        f"accepted as found by buckthorn {version('buckthorn')} on "
        f"{datetime.now(UTC).date().isoformat()}; review before trusting"
    )
    entries: list[dict[str, str]] = []
    for result in results:
        package, release = _package_of(result)
        if not package:
            continue
        for finding in result.findings:
            if finding.severity == Severity.INFO or finding.rule_id in COVERAGE_RULE_IDS:
                continue
            if finding.rule_id in (osv.RULE, lock.AGE_RULE):
                # Known malware, and a release too new to have been fetched, are never
                # accepted in bulk: write that entry by hand.
                continue
            if "@" in result.path and "@" in finding.file_path:
                continue  # code fetched from another repo's main branch is never allowed
            entry = {"rule": finding.rule_id, "package": package}
            if release:
                entry["version"] = release
            # The file is matched as a glob: a name from the package must match only itself.
            entry |= {"file": glob.escape(_allow_file(finding, release)), "reason": reason}
            if entry not in entries:
                entries.append(entry)
    return entries


def _apply_allowlist(
    results: list[Result],
    entries: list[dict[str, str]],
    acks: list[dict[str, str]] | None = None,
) -> None:
    ack_entries = acks or []
    for result in results:
        package, release = _package_of(result)
        ecosystem = result.ecosystem or _ecosystem_of(result.path)
        sha = result.sha256.lower()
        kept = []
        for finding in result.findings:
            if finding.rule_id in (osv.RULE, lock.AGE_RULE):  # on the hit itself, not this result
                reason = next((e["reason"] for e in entries if _osv_allows(finding, e)), None)
                if reason is None:
                    kept.append(finding)
                else:
                    result.allowed.append((finding, reason))
                continue
            file = _allow_file(finding, release)
            if finding.rule_id in COVERAGE_RULE_IDS:
                reason = next(
                    (
                        e["reason"]
                        for e in ack_entries
                        if e["rule"] == finding.rule_id
                        and package
                        and release
                        and sha
                        and e["sha256"].lower() == sha
                        and _same_package(e["package"], package, result.path)
                        and e["version"] == release
                        and ("ecosystem" not in e or e["ecosystem"] == ecosystem)
                        and fnmatch.fnmatchcase(file, e.get("file", "*"))
                        and not ("@" in result.path and "@" in finding.file_path)
                    ),
                    None,
                )
            else:
                reason = next(
                    (
                        e["reason"]
                        for e in entries
                        if e["rule"] == finding.rule_id
                        and package
                        and _same_package(e["package"], package, result.path)
                        and e.get("version", release) == release
                        and ("ecosystem" not in e or e["ecosystem"] == ecosystem)
                        and fnmatch.fnmatchcase(file, e.get("file", "*"))
                        # code fetched from another repo's main branch is never allowed
                        and not ("@" in result.path and "@" in finding.file_path)
                    ),
                    None,
                )
            if reason is None:
                kept.append(finding)
            else:
                result.allowed.append((finding, reason))
        result.findings = kept


def _same_package(entry: str, package: str, path: str) -> bool:
    """PyPI folds -_. and case together; npm names are taken as written; NuGet
    ids fold case only."""
    if path.lower().endswith(".tgz"):
        return entry == package
    if path.lower().endswith(".nupkg"):
        return entry.lower() == package.lower()
    return re.sub(r"[-_.]+", "-", entry).lower() == re.sub(r"[-_.]+", "-", package).lower()


def _env(path: Path) -> list[Result]:
    try:
        return scan_env(path)
    except (ValueError, OSError) as exc:  # not an environment, or a folder we cannot list
        raise InputError(str(exc)) from exc


def _hf(spec: str) -> Result:
    try:
        return hf.scan_repo(spec)
    except ValueError as exc:  # a malformed repo id
        raise InputError(f"{spec}: {exc}") from exc


def _diff(old_arg: str, new_arg: str, cache_dir: Path | None) -> Result:
    """The new version's findings that the old version does not have."""
    old, old_version = _resolve(old_arg, cache_dir)
    new, new_version = _resolve(new_arg, cache_dir)
    findings = new_findings(old.findings, new.findings, old_version, new_version)
    if old.path.endswith(".whl") and not new.path.endswith(".whl"):
        message = (
            f"{old.path} installed as a wheel; {new.path} is an sdist, "
            "so installing it now builds from source and runs install-time code"
        )
        findings.append(Finding("BKT-DIFF-001", message, Severity.MEDIUM, new.path))
    return Result(new.path, new.sha256, findings)


def _resolve(arg: str, cache_dir: Path | None) -> tuple[Result, str]:
    """Scan a local artifact, or fetch from PyPI, npm or NuGet. Also returns the version."""
    path = Path(arg)
    if path.is_file():
        return scan_file(path), split_artifact_name(path.name)[1]
    lower = arg.lower()
    try:
        if lower.startswith("npm:"):
            name, version = lock.split_npm_spec(arg[4:])
            if not version:
                raise InputError(f"{arg}: expected npm:name@version")
            resolved_ver, result = lock.scan_npm_release(name, version, cache_dir=cache_dir)
            return result, resolved_ver
        if lower.startswith("nuget:"):
            spec = arg[6:].strip()
            sep = "==" if "==" in spec else "@" if "@" in spec else ""
            if not sep:
                raise InputError(f"{arg}: expected nuget:Id==version or nuget:Id@version")
            name, _, version = spec.partition(sep)
            version = version.strip()
            return lock.scan_nuget_release(name.strip(), version, cache_dir=cache_dir), version
        if lower.startswith("pypi:"):
            arg = arg[5:].strip()
        if "==" in arg:
            name, _, version = arg.partition("==")
            version = version.strip()
            return lock.scan_release(name.strip(), version, cache_dir=cache_dir), version
        name, version = lock.split_npm_spec(arg)
        if version:
            resolved_ver, result = lock.scan_npm_release(name, version, cache_dir=cache_dir)
            return result, resolved_ver
    except lock.FetchError as exc:
        raise InputError(f"{arg}: {exc}") from exc
    raise InputError(
        f"{arg}: no such file, and not name==version, npm:name@version or nuget:Id==version"
    )


def _offline_fetch(url: str, max_bytes: int) -> bytes:
    """Fail immediately without opening any socket when --offline is set."""
    raise lock.FetchError("skipped offline (--offline)")


def _check_lockfile(
    path: Path,
    cache_dir: Path | None,
    all_files: bool,
    show_progress: bool = True,
    known_malware: lock.KnownMalware | None = None,
    held: bool = False,
    offline: bool = False,
) -> list[Result]:
    """show_progress=False keeps each download's name off stderr (guard is quiet on allow).
    known_malware is asked about each lockfile pin before it is fetched (not MCP configs).
    held: a release-age hold is on, which an MCP config does not get: say so.
    offline: never contact registries; report uncached checks as not_verified."""
    if not path.is_file():
        raise InputError(f"{path}: no such file")

    def progress(name: str) -> None:
        if show_progress:
            print(_printable(name), file=sys.stderr)  # MCP config keys are not checked names

    fetch = _offline_fetch if offline else None
    try:
        # A lockfile by name is never read as an MCP config: an "mcpServers" key
        # added to one must not turn it into an empty config that passes.
        is_lock = path.name in lock.NPM_LOCKFILES + lock.NUGET_LOCKFILES
        servers = None if is_lock else mcp_config.servers(lock.read_lockfile_text(path))
        if servers is not None:
            if held:
                note = "the release-age hold is not applied to MCP configs"
                print(_printable(f"buckthorn: {path}: {note}"), file=sys.stderr)
            results = mcp_config.check(
                servers, fetch=fetch, cache_dir=cache_dir, progress=progress
            )
        else:
            results = lock.check(
                path,
                fetch=fetch,
                cache_dir=cache_dir,
                all_files=all_files,
                progress=progress,
                known_malware=known_malware,
            )
    except (ValueError, OSError) as exc:  # unknown name, TOML that will not parse, unreadable
        raise InputError(f"{path}: {exc}") from exc
    for result in results:
        result.source = str(path)
    return results


def _add_min_age_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--min-age",
        metavar="AGE",
        help=f"hold back a PyPI or npm release younger than AGE (90m, 48h, 7d): it is "
        f"flagged and not fetched (default: ${lock.MIN_AGE_ENV}, else no hold; 0 for none)",
    )


def _min_age(given: str | None) -> tuple[float, str]:
    """The release-age hold from --min-age, else BUCKTHORN_MIN_AGE: (seconds, as
    given). (0.0, "") for none."""
    source = "--min-age" if given is not None else lock.MIN_AGE_ENV
    text = (given if given is not None else os.environ.get(lock.MIN_AGE_ENV, "")).strip()
    if not text:
        return 0.0, ""
    try:
        return lock.parse_min_age(text), text
    except ValueError as exc:
        raise InputError(f"{source}: {exc}") from exc


def _hold(given: str | None) -> lock.KnownMalware | None:
    seconds, shown = _min_age(given)
    return lock.release_age_hold(seconds, shown) if seconds else None


def _add_osv_arguments(parser: argparse.ArgumentParser) -> None:
    """--osv / --no-osv; neither leaves it to BUCKTHORN_OSV, else to whether a snapshot exists."""
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--osv",
        dest="osv",
        action="store_const",
        const=True,
        help=f"look each package up in the OSV known-malware snapshot (default: ${osv.ENABLE_ENV}, "
        "else on when `buckthorn osv refresh` has made one). Never reaches the network",
    )
    group.add_argument(
        "--no-osv",
        dest="osv",
        action="store_const",
        const=False,
        help="do not look packages up in the OSV snapshot",
    )


def _add_report_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-f", "--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument(
        "-o", "--output", type=Path, metavar="FILE", help="write the report here, not to stdout"
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        metavar="FILE",
        help="JSON file of findings you have reviewed and accept, each with a reason",
    )
    parser.add_argument(
        "--write-allowlist",
        type=Path,
        metavar="FILE",
        help="accept every finding of this run: write it to FILE (with any --allowlist "
        "entries), pinned to its version. Review the file before you commit it",
    )
    parser.add_argument(
        "--receipt",
        type=Path,
        metavar="FILE",
        help="also write an unsigned in-toto scan receipt: each artifact's hash and what "
        "was found, before --allowlist",
    )
    parser.add_argument(
        "--allow-not-verified",
        action="store_true",
        help="exit 0 when something could not be fully read (default: treat it as flagged)",
    )
    parser.add_argument(
        "--call-time",
        action="store_true",
        help="also check payload-shaped combinations in code that runs only when called",
    )


def artifacts(targets: list[Path]) -> list[Path]:
    paths: list[Path] = []
    for target in targets:
        if target.is_dir():
            found = sorted(
                p
                for p in target.iterdir()
                if p.is_file() and p.name.lower().endswith(SCAN_SUFFIXES)
            )
            if not found and hf.is_model_folder(target):
                paths.append(target)  # a model repo: its remote code is read
                continue
            if not found:
                raise InputError(f"{target}: no wheels or sdists in this folder")
            paths.extend(found)
        elif target.is_file():
            paths.append(target)
        else:
            raise InputError(f"{target}: no such file or folder")
    return paths


def scan_file(path: Path) -> Result:
    if path.is_dir():
        return hf.scan_folder(path)
    # Read once, capped: the bytes hashed are the bytes scanned.
    try:
        data = lock._read_capped(path, lock.MAX_DOWNLOAD_BYTES)
    except (OSError, ValueError) as exc:
        gap = Finding("BKT-SKIP-001", f"could not read: {exc}", Severity.INFO, str(path))
        return Result(str(path), "", [gap])
    return Result(str(path), hashlib.sha256(data).hexdigest(), scan_artifact(path, data))


def _overall(results: list[Result]) -> str:
    verdicts = {r.verdict for r in results}
    for name in ("flagged", "not_verified"):
        if name in verdicts:
            return name
    return "clean"


def _report(results: list[Result], args: argparse.Namespace, to_file: bool = False) -> int:
    overall = _overall(results)
    if args.output and not to_file:
        report = io.StringIO()
        with contextlib.redirect_stdout(report):
            code = _report(results, args, to_file=True)
        try:
            _write(args.output, report.getvalue())
        except OSError as exc:
            print(f"buckthorn: could not write {args.output}: {exc}", file=sys.stderr)
            return 2
        print(f"{overall}: report written to {args.output}")
        return code
    osv_state = getattr(args, "osv_state", None)  # check only
    notice = osv_state.message if osv_state else None
    if args.format == "sarif":
        print(json.dumps(_sarif(results, args), indent=2))
        if notice:
            print(_printable(f"buckthorn: {notice}"), file=sys.stderr)
    elif args.format == "json":
        print(json.dumps(json_report(results, osv_state), indent=2))
    else:
        hidden = 0
        for r in results:
            print(f"{_printable(r.path)}: {r.verdict}")
            for f in _ordered(r.findings):
                # Info notes are context, not verdicts; JSON keeps them. Coverage gaps always show.
                if f.severity == Severity.INFO and f.rule_id not in COVERAGE_RULE_IDS:
                    hidden += 1
                    continue
                where, message = _printable(_where(f)), _printable(f.message)
                print(f"  {f.severity.value:<8} {f.rule_id:<16} {where}  {message}")
        counts = {
            v: sum(r.verdict == v for r in results) for v in ("clean", "flagged", "not_verified")
        }
        summary = ", ".join(f"{n} {v}" for v, n in counts.items() if n)
        print(f"\n{len(results)} scanned: {summary}")
        if (
            counts["clean"]
            and args.command in ("scan", "check", "env")
            and not (CALL_TIME or args.call_time)
        ):
            print(
                "clean: nothing flagged in what runs at install, at start-up or at import. "
                "Code that only runs when you call it is not read."
            )
        if hidden:
            print(
                f"{hidden} info note{'s' if hidden > 1 else ''} hidden (--format json shows them)"
            )
        # Unpinned servers and dependencies are info (most configs have them), so count
        # them where they show. A normal tree would otherwise hide behind "info notes".
        unpinned = sum(f.rule_id == "BKT-MCP-002" for r in results for f in r.findings)
        if unpinned:
            s = "s" if unpinned > 1 else ""
            print(f"{unpinned} server{s} not pinned to a version (BKT-MCP-002)")
        floating = sum(f.rule_id == "BKT-MCP-007" for r in results for f in r.findings)
        if floating:
            word = "dependency" if floating == 1 else "dependencies"
            print(f"{floating} {word} not pinned to a version (BKT-MCP-007)")
        allowed = sum(len(r.allowed) for r in results)
        if allowed:
            print(f"{allowed} finding{'s' if allowed > 1 else ''} allowed by the allowlist")
        if notice:
            print(_printable(notice))
    allow_not_verified = args.allow_not_verified or getattr(args, "offline", False)
    if overall == "flagged" or (overall == "not_verified" and not allow_not_verified):
        return 1
    return 0


_SARIF_LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


_RULES_URL = "https://github.com/hedgerow-dev/buckthorn/blob/main/docs/rules.md"


def _where(f: Finding) -> str:
    line = f.metadata.get("line") or (f.metadata.get("lines") or [None])[0]
    return f"{f.file_path}:{line}" if line else f.file_path


def _sarif(results: list[Result], args: argparse.Namespace) -> dict:
    """SARIF 2.1.0 for code scanning. Info notes are left out; coverage gaps stay in.

    Findings sit inside archives, so each points at the artifact, or for `check`
    at its lockfile (the file in the repository), with the inner path in the message.
    """
    rules: set[str] = set()
    sarif_results = []
    for r in results:
        uri = r.source or r.path
        for f in _ordered(r.findings):
            gap = f.rule_id in COVERAGE_RULE_IDS
            if f.severity == Severity.INFO and not gap:
                continue
            rules.add(f.rule_id)
            # Every finding in an artifact shares its location, so code scanning
            # tells them apart by this, not by line.
            key = "\0".join((f.rule_id, r.path, f.file_path, f.message))
            sarif_results.append(
                {
                    "ruleId": f.rule_id,
                    "level": "warning" if gap else _SARIF_LEVELS[f.severity],
                    "message": {"text": f"{r.path}: {_where(f)}: {f.message}"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                    "partialFingerprints": {
                        "buckthorn/v1": hashlib.sha256(key.encode()).hexdigest()
                    },
                }
            )
    driver = {
        "name": "buckthorn",
        "version": version("buckthorn"),
        "rules": [
            {"id": i, "shortDescription": {"text": i}, "helpUri": _RULES_URL} for i in sorted(rules)
        ],
    }
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": driver}, "results": sarif_results}],
    }


def _printable(text: str) -> str:
    """Control characters escaped: names come from the packages being checked, and a
    carriage return or terminal escape in one could make a flagged line read clean, and a
    direction mark (U+202E) can make one name read as another. A leading "::" is escaped
    too: GitHub Actions reads such a line as a workflow command."""
    controls = r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]"
    text = re.sub(controls, lambda m: repr(m.group())[1:-1], text)
    return re.sub(r"^(\s*):", r"\1\\x3a", text) if text.lstrip().startswith("::") else text


def _write(path: Path, text: str) -> None:
    """Never through a symlink: the Action's default report path is in the checkout it checks."""
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if not nofollow and os.path.islink(path):  # Windows has no O_NOFOLLOW: check first
        raise OSError(f"{path} is a symlink")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | nofollow
    with open(os.open(path, flags, 0o666), "w", encoding="utf-8") as fh:
        fh.write(text)


def _ordered(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (_SEVERITY_ORDER.index(f.severity), f.file_path))
