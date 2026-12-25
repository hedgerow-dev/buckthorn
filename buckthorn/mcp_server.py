"""A stdio MCP server so a coding agent can check a package before installing it.

    buckthorn mcp

Five tools for Python, npm, NuGet and Hugging Face: `scan_path` for local
artifacts or model folders, `check_release` for PyPI, npm or NuGet releases,
`check_mcp_config` for the servers an MCP config launches, `diff_releases` for
comparing two releases, and `check_hf_repo` for Hugging Face remote code.
The logic is plain functions, which need nothing beyond the core package; only
`serve()` imports the MCP SDK (the optional `buckthorn[mcp]` extra). Nothing
read is installed, imported or run. Network tools follow the same rules as
`buckthorn check` and `buckthorn hf`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from buckthorn import hf, lock, mcp_config
from buckthorn.cli import InputError, _diff, artifacts, json_report, scan_file


def scan_path(path: str) -> dict[str, Any]:
    """Scan a wheel, an sdist, or a folder of them. Same JSON as `--format json`.

    Raises ValueError for a missing path, a FIFO or device (a read would block
    the server), or a folder with no wheels or sdists in it.
    """
    target = Path(path)
    if not target.exists():
        raise ValueError(f"no such file or folder: {path}")
    if not (target.is_file() or target.is_dir()):
        raise ValueError(f"not a regular file or folder: {path}")
    try:
        return json_report([scan_file(p) for p in artifacts([target])])
    except InputError as exc:
        raise ValueError(str(exc)) from exc


def check_release(name: str, version: str, ecosystem: str = "pypi") -> dict[str, Any]:
    """Fetch a release from PyPI, npm or NuGet, check its hash where available,
    and scan it. Raises ValueError for an unknown ecosystem or fetch error."""
    eco = ecosystem.strip().lower()
    try:
        if eco == "pypi":
            result = lock.scan_release(name, version)
        elif eco == "npm":
            _, result = lock.scan_npm_release(name, version)
        elif eco == "nuget":
            result = lock.scan_nuget_release(name, version)
        else:
            raise ValueError(f"unsupported ecosystem {ecosystem!r}; expected pypi, npm or nuget")
        return json_report([result])
    except lock.FetchError as exc:
        raise ValueError(str(exc)) from exc


def diff_releases(old: str, new: str) -> dict[str, Any]:
    """Report only what an upgrade adds between two local artifacts or package
    specs (name==version, npm:name@version, nuget:Id==version)."""
    try:
        return json_report([_diff(old, new, cache_dir=None)])
    except InputError as exc:
        raise ValueError(str(exc)) from exc


def check_hf_repo(repo: str) -> dict[str, Any]:
    """Fetch and scan the remote code a Hugging Face model repo runs at load
    with trust_remote_code=True (org/name or org/name@commit)."""
    try:
        return json_report([hf.scan_repo(repo)])
    except ValueError as exc:
        raise ValueError(str(exc)) from exc


def check_mcp_config(contents: str) -> dict[str, Any]:
    """Check every PyPI package an MCP config (its file contents) would install:
    each server, and the dependencies uvx or pipx would install with it.
    Raises ValueError for text that is not an MCP config."""
    try:
        servers = mcp_config.servers(contents)
    except ValueError as exc:
        raise ValueError(f"not an MCP config: {exc}") from exc
    if servers is None:
        raise ValueError("not an MCP config: no mcpServers or servers table")
    return json_report(mcp_config.check(servers))


def serve() -> None:
    """Run the MCP server on stdin/stdout until the client disconnects."""
    from importlib.metadata import version as package_version

    from mcp.server.mcpserver import MCPServer
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp.types import ToolAnnotations

    server = MCPServer("buckthorn", version=package_version("buckthorn"))

    @server.tool(
        name="scan_path",
        annotations=ToolAnnotations(read_only_hint=True, open_world_hint=False),
    )
    def scan_path_tool(path: str) -> str:
        """Check a package file (.whl, .tar.gz, .tgz, .nupkg, .vsix), folder of
        them, or a Hugging Face model folder without installing or running it.

        Returns JSON with a verdict (clean, flagged or not_verified) and the
        findings. Call this before installing or loading a local artifact.
        """
        try:
            return json.dumps(scan_path(path))
        except (OSError, ValueError) as exc:
            raise ToolError(str(exc)) from exc

    @server.tool(
        name="check_release",
        annotations=ToolAnnotations(read_only_hint=True, open_world_hint=True),
    )
    def check_release_tool(name: str, version: str, ecosystem: str = "pypi") -> str:
        """Check a PyPI, npm or NuGet release before installing it.

        Fetches from the official registry, checks its hash where available
        (including npm manifest confusion), and scans it without installing it.
        ecosystem is "pypi" (default), "npm", or "nuget".
        """
        try:
            return json.dumps(check_release(name, version, ecosystem=ecosystem))
        except (OSError, ValueError) as exc:
            raise ToolError(str(exc)) from exc

    @server.tool(
        name="diff_releases",
        annotations=ToolAnnotations(read_only_hint=True, open_world_hint=True),
    )
    def diff_releases_tool(old: str, new: str) -> str:
        """Report only new findings added between two artifacts or package specs
        (name==version, npm:name@version, nuget:Id==version).
        """
        try:
            return json.dumps(diff_releases(old, new))
        except (OSError, ValueError) as exc:
            raise ToolError(str(exc)) from exc

    @server.tool(
        name="check_hf_repo",
        annotations=ToolAnnotations(read_only_hint=True, open_world_hint=True),
    )
    def check_hf_repo_tool(repo: str) -> str:
        """Read the remote Python code a Hugging Face model repo runs at load
        with trust_remote_code=True (org/name or org/name@commit).
        """
        try:
            return json.dumps(check_hf_repo(repo))
        except (OSError, ValueError) as exc:
            raise ToolError(str(exc)) from exc

    @server.tool(
        name="check_mcp_config",
        annotations=ToolAnnotations(read_only_hint=True, open_world_hint=True),
    )
    def check_mcp_config_tool(contents: str) -> str:
        """Check an MCP config (the text of .mcp.json, mcp.json or
        claude_desktop_config.json) before an agent loads it.

        For each server it launches with uvx, uv or pipx, fetches the PyPI package
        that would run and the dependencies that launcher would install with it,
        checks their hashes and scans them without installing or building anything.
        npm, container and local servers are reported as not checked. Returns JSON
        with a verdict (clean, flagged or not_verified) and the findings. Values
        from the config (env, arguments, URLs) are never echoed back.
        """
        try:
            return json.dumps(check_mcp_config(contents))
        except (OSError, ValueError) as exc:
            raise ToolError(str(exc)) from exc

    server.run("stdio")
