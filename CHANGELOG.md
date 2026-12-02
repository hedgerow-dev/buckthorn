# Changelog

## Unreleased

- New `guard` command: allow, warn or block, from what `scan` and `check`
  find. It reads a wheel, sdist, lockfile or `name==version` from PyPI.
  Block mode is the default. `not_verified` is never allowed. Exit codes:
  0 allow, 1 block, 2 input error, 3 warn. `--json` for scripts. A bare
  name is always a package spec, never a file of that name; pass folders as
  `./dir`.
- New `buckthorn hook install`: a best-effort Claude Code PreToolUse hook
  on Bash. It reads plain `pip install`, `python -m pip install`,
  `uv pip install`, `uv add` and `uv tool install` of PyPI specs, runs
  `guard` before the command runs, and denies on block. Anything else that
  looks like an install is "not checked" and asked about. It fails closed:
  a crash, a timeout or bad input denies, and the entry sets
  `"onFailure": "block"`. Not a sandbox; the CI lockfile check is still the
  real one. `buckthorn hook uninstall` removes it. Also not checked: extras,
  a package named twice, another Python named in the command, any `PIP_*` or
  `UV_*` variable off a short safe-list, a project `pip.conf` or `uv.toml`,
  `[tool.uv]` index or source settings, and a local path named like the
  spec. Read-only commands, `uv sync` and a plain `uv run` pass silently.
- `guard` skips a release file whose `requires_python` excludes the running
  Python, as pip does. `guard --resolve-unpinned` also skips yanked files.
  Other commands pick files as before.
- `guard` reads `name===version` as a pin.
- `guard --resolve-unpinned` checks an unpinned spec at the newest release
  on PyPI it allows, and says which (`resolved_from` in the JSON).
  `guard --write-allowlist` accepts findings as `scan` and `check` do.
- `check --help` now names `package-lock.json` and `npm-shrinkwrap.json`.
- `buckthorn init` sets up the existing checks for a repo: it writes a
  workflow that runs the v0.3.0 Action on each lockfile it reads (on pull
  requests, pushes to the default branch, and weekly, every action pinned to
  a commit SHA), and adds the pre-commit hook to an existing
  `.pre-commit-config.yaml`. It never replaces a hand-edited workflow without
  `--force`; `--dry-run` writes nothing.
- The Action takes `cache: "true"` to keep downloads between runs. Cached
  files are still hash-checked and scanned on every run.
- `scan` reads VS Code extensions (`.vsix`, from the Marketplace or Open VSX,
  preview): the code that runs when the extension activates (`main`,
  `browser`, `activate`, `deactivate`, bundled or not), the `vscode:uninstall`
  script, invisible characters in code that runs (as GlassWorm used),
  obfuscator output anywhere in the extension, and a shipped shell script
  its code names. New rules: `BKT-VSX-*`.
- `check` reads NuGet's `packages.lock.json` and `packages.config` (preview).
  Each package is fetched from nuget.org. A `packages.lock.json` entry is
  checked against its `contentHash` before it is read, computed as NuGet
  does for a signed package. `packages.config` pins no hash, so what
  nuget.org serves is scanned, with a note (`BKT-LOCK-004`). The Action and
  the pre-commit hook take both.
- A link in an MSBuild `Error`, `Warning` or `Message` no longer makes a
  command built from properties count as fetching (`BKT-NUGET-BUILD-002`).
  Native AOT's `Microsoft.DotNet.ILCompiler` and `Sentry` drop from high to
  medium: they still run commands at build.

## 0.3.0

- `scan` reads NuGet packages (`.nupkg`, preview): the `.nuspec`, the
  PowerShell scripts Visual Studio runs from `tools/`, and the MSBuild files
  NuGet imports into every build (`Exec`, `DownloadFile`, inline task code,
  and the package files they import), and MSBuild SDK packages
  (`Sdk/Sdk.props`). Analyzers, task assemblies and swapped build tools are
  compiled code that runs at build and is not read, so a package that ships
  them is `not_verified`. New rules: `BKT-NUGET-*`.
- A run on the top 1,000 NuGet packages is in `eval/nuget-noise/NOTE.md`.

## 0.2.0

- `check` reads `package-lock.json` and `npm-shrinkwrap.json` (preview). Each
  tarball is fetched from registry.npmjs.org and checked against its sha512
  integrity before it is read. The Action and the pre-commit hook take them.
- npm: the commands a `.gyp` or `.gypi` file runs (`<!(cmd)`) are read as
  install commands. One that runs a file of the package is flagged, and that
  file is read as install code. A real takeover hid its payload this way.
- npm: a `binding.gyp` in another folder that an install script builds
  (`node-gyp rebuild -C sub`), or named in another case (`Binding.gyp`), is
  no longer missed. Both scanned clean before.
- A run on 1,477 real hijacked releases (Shai-Hulud and others) is in
  `eval/real-attacks/RESULTS.md`.

## 0.1.1

- A shorter Action description, so the Action can be listed on the GitHub
  Marketplace. No change to what Buckthorn checks.

## 0.1.0

The first release.

- `scan` reads wheels, sdists and npm tarballs (preview), or folders of them,
  without installing, importing or running anything.
- `check` reads `requirements.txt` with hashes, `uv.lock`, `poetry.lock` and
  agent MCP configs. It fetches each pinned file from PyPI and checks its
  sha256 before reading it.
- `diff` shows only what an upgrade adds. `env` checks an installed
  environment. `hf` reads a Hugging Face repo's remote code (preview).
- Output as text, JSON or SARIF, with optional in-toto scan receipts.
- `--write-allowlist` accepts what a first run finds, so CI starts green.
- A GitHub Action, a pre-commit hook and an MCP server (`buckthorn[mcp]`).
- `BUCKTHORN_CALL_TIME=1` turns on five rules for code that only runs when
  called. Off by default.

How well it works, and where it falls short, is in the README.
