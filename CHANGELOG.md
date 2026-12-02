# Changelog

## Unreleased

- Optional known-malware snapshot. `buckthorn osv refresh` downloads OSV's
  PyPI and npm `all.zip`, keeps only the malicious-package advisories
  (`MAL-*`), and builds an offline SQLite snapshot in the user cache folder
  (`--from-file` for air-gapped machines). Nothing about you or your project
  is sent, and `guard` and `check` never reach OSV. With a snapshot, a
  `name==version` given to `guard` and each lockfile pin `check` reads are
  looked up first: a hit is `BKT-OSV-001` (critical), is not downloaded, and
  blocks in warn mode too. Only an allowlist entry pinned to the version
  overrides it. `--osv`, `--no-osv` and `BUCKTHORN_OSV` turn it on or off.
  `buckthorn osv status` says how old it is. JSON from `guard` and `check`
  gains an `osv` object. Not a vulnerability scanner: CVEs are dropped.
  Once in use, a snapshot that is missing, unreadable, or without an
  ecosystem the run needs stops the run with exit 2 before anything is
  downloaded; `--allow-not-verified` and warn mode do not soften it. Each
  name a pin goes by is looked up, including the one in the file name or
  tarball URL (every valid reading of an sdist name), and a lockfile whose
  file name disagrees with its pin is not downloaded. A bundled npm package
  is looked up by the `package.json` it ships with.
- `check` and `guard`: an sdist whose `PKG-INFO` is not the pin's release,
  and a bundled npm package whose `package.json` is not its lockfile entry,
  are now `not_verified`.
- `check` and `guard`: a `uv.lock` or `poetry.lock` file whose name is not
  the pin's release (another package, or no version) is now `not_verified`
  and not downloaded, with or without the snapshot.
- New `guard` command: allow, warn or block, from what `scan` and `check`
  find. It reads a wheel, sdist, lockfile or `name==version` from PyPI.
  Block mode is the default. `not_verified` is never allowed. Exit codes:
  0 allow, 1 block, 2 input error, 3 warn. `--json` for scripts. A bare
  name is always a package spec, never a file of that name; pass folders as
  `./dir`.
- `check --help` now names `package-lock.json` and `npm-shrinkwrap.json`.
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
