# Changelog

## Unreleased

- `buckthorn proxy` serves pip's PEP 658 metadata requests on rewritten wheel links. pip appends `.metadata` to the full URL, which landed in `?u=` and made the proxy scan the metadata text as a wheel (`BKT-SKIP-001`, HTTP 403). The wheel itself is still scanned when it is fetched.

## 0.6.5 - 2026-12-29

- Hardened Hugging Face remote-code scanning (`buckthorn/hf.py`): added `BKT-HF-011` (import/load-time local file mutation or deletion), `BKT-HF-012` (unconditional exception raised at module import, including class bodies, `try/finally`, and local helpers with no reachable `return`), and `BKT-HF-013` (hardcoded absolute host path I/O at model load).
- Hardened Python AST scanning (`buckthorn/code.py`): added cloud storage SDK clients (`boto3`, Google Cloud Storage, Azure Blob Storage) as network clients, extended credential paths with `/proc/*/environ`, `/etc/shadow`, `/var/run/docker.sock`, and `/var/run/secrets/kubernetes.io`, and detected dynamic f-string and string-concatenation credential paths.
- `buckthorn proxy` returns a plain-text usage hint on `GET /` instead of a 404.
- `buckthorn init` pins the Action and pre-commit hook to v0.6.4.

## 0.6.4 - 2026-12-25

- Added optional `ProxyConfig.auth_nonce` to require and return a matching `X-Hedgerow-Nonce` header (verified with `hmac.compare_digest`, rejecting missing, wrong, duplicate, or non-ASCII headers with HTTP 403) on `/healthz` and `/events`. Registry routes are unchanged, and the default empty nonce preserves standalone behavior.
- `buckthorn init` pins the Action and pre-commit hook to v0.6.3.

## 0.6.3 - 2026-12-25

- Added a bounded 200-event loopback ring buffer on `ProxyState` and `GET /events?since=<seq>` (returning `X-Hedgerow-Proxy: active`) so local tools such as `Hedgerow.app` and `hedgerow run` can inspect clean and blocked events without URL, query-string, or temp-path leaks.
- Hardened the localhost proxy against DNS rebinding, CSRF, active HTML passthrough, and unbounded memory concurrency: validates `Host`, `Origin`, and `Sec-Fetch-Site` (HTTP 403), uses the bound address in `_base_url()`, sends `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none'; sandbox`, serves unscanned `/hf/` passthroughs as `application/octet-stream` with `Content-Disposition: attachment`, caps concurrent scan routes with `BoundedSemaphore(16)` (HTTP 503 on overflow while `/healthz` and `/events` stay responsive), and sets a 15s socket timeout.
- `buckthorn init` pins the Action and pre-commit hook to v0.6.2.

## 0.6.2 - 2026-12-25

- `buckthorn proxy` serves PEP 658 `<wheel>.metadata` requests. `uv` and recent `pip` ask for them before the wheel, and the proxy blocked them as unreadable artifacts, so `hedgerow run -- uv pip install ...` failed against real PyPI. The wheel itself is still scanned when it is fetched.
- The proxy no longer prints a traceback when a client such as npm hangs up mid-response.
- `buckthorn init` pins the Action and pre-commit hook to v0.6.1.

## 0.6.1 - 2026-12-25

- `buckthorn init` pins the Action and pre-commit hook to v0.6.0, includes `yarn.lock` and `pnpm-lock.yaml`, and turns on `min-age: "7d"`.
- Fixed a lock deadlock in `buckthorn proxy` `/healthz` when lazily loading Hayward.
- Renamed proxy response header and error prefix from `X-Hedgerow-Protect` and `Hedgerow Protect` to `X-Hedgerow-Proxy` and `Buckthorn proxy`.

## 0.6.0 - 2026-12-25

**Behaviour changes that can fail an existing CI run:** new Python and npm
rules (`BKT-HIDE-005`, `BKT-NPM-HIDE-003`, `BKT-NPM-HIDE-004`,
`BKT-NPM-META-002`, `BKT-EXFIL-003`, `BKT-EXFIL-004`) can flag packages that
passed before.

- Local zero-telemetry proxy: `buckthorn proxy`, `buckthorn proxy run -- <cmd>`,
  and `buckthorn proxy env` intercept PyPI (HTML and PEP 691 JSON), npm
  packuments and tarballs, and Hugging Face Hub (`HF_ENDPOINT`, with
  `HF_HUB_DISABLE_XET=1`). Blocks flagged, unverified, and OSV `MAL-*`
  artifacts with HTTP 403 before bytes hit disk, validates SafeTensors headers
  for oversized weights via Hayward `scan_bytes()`, and caches only clean
  verdicts in a bounded SHA-256 LRU disk cache.
- Public `buckthorn.hf.scan_code_bytes(name, data)` helper for in-memory
  Hugging Face remote-code scanning (used by both `proxy` and `hayward run`).
- `check` reads `yarn.lock` (v1; Yarn Berry fails closed) and `pnpm-lock.yaml`
  (v6/v9, stdlib parser, off-platform `os`/`cpu` skipped unless `--all-files`).
- `check` fetches lockfile artifacts in parallel (up to 8 workers) over
  thread-local HTTPS keep-alive connections with redirect validation and proxy
  fallback.
- `check` supports npm MCP servers (`npx`, `bunx`, `pnpx`, `npm exec`,
  `pnpm dlx`, `yarn dlx`) in `.mcp.json`, including semver dependency closure
  and manifest confusion detection (`BKT-NPM-META-002`).
- `diff` supports npm (`npm:pkg@ver`, `@scope/pkg@ver`) and NuGet
  (`nuget:Id==ver`) specs, plus lockfile diff mode (`buckthorn diff OLD_LOCK
  NEW_LOCK`) skipping unchanged pins with zero fetches. `action.yml` adds an
  optional `base-lockfile` input.
- `buckthorn mcp` adds `ecosystem` on `check_release`, plus `diff_releases` and
  `check_hf_repo`.
- `env` scans installed VS Code, Cursor and Windsurf extensions folders in
  place (symlinks refused, archive limits enforced).
- Allowlists accept optional `ecosystem` on `allow` entries and a separate
  `acknowledge_unverified` list pinned to `rule`, `package`, `version`, exact
  64-hex `sha256` and `reason`. Receipts still keep raw `coverage_gaps`.
- Added `--call-time` flag (in addition to `BUCKTHORN_CALL_TIME=1`).
- Ported VSIX zero-noise detections to Python and npm: invisible character
  runs (`BKT-HIDE-005`, `BKT-NPM-HIDE-003`), `javascript-obfuscator` output
  (`BKT-NPM-HIDE-004`), raw public IP URLs (`BKT-EXFIL-003`) and drop/paste/tunnel
  hosts (`BKT-EXFIL-004`). Added `line_hashes` to npm findings for `diff`.
- Precision and speed fixes: `socket.getsockname()` is no longer network
  access; credential path deny-list checks in Python and JS arrays/Sets no
  longer false-flag; unescaped webpack `eval('require')` is no longer
  `BKT-NPM-HIDE-001`; `addEventListener` only follows load events; clean npm
  tarballs are no longer decompressed multiple times.
- Release-age hold: `--min-age 7d` on `guard` and `check` (or
  `BUCKTHORN_MIN_AGE`, or the Action's `min-age` input) holds back a PyPI or
  npm release published less than that long ago (`BKT-LOCK-005`, not
  fetched), and `--resolve-unpinned` picks the newest release old enough. Off
  by default; `buckthorn init` writes `min-age: "7d"` once the Action it
  pins takes it (from the pin to 0.6.0). Not applied to npm
  lockfiles or NuGet. In the live watch, OSV
  reported 53 of 118 malicious releases with code within 48 hours and 104
  within 7 days.
- `buckthorn init` pins the Action and the pre-commit hook to v0.5.0.

## 0.5.0 - 2026-12-04

**Behaviour change that can fail an existing CI run:** the new
`BKT-VSX-NET-*` and `BKT-VSX-NAME-*` rules can flag a `.vsix` that passed
before.

- VS Code extensions: a URL at a public IP address or a file-drop, paste or
  tunnel host anywhere in the extension's JavaScript (`BKT-VSX-NET-001`,
  `-002`), and look-alikes of the top 1,000 Marketplace extensions: a popular
  display name from another publisher, a publisher a letter or two off, and
  characters no editor shows in the name (`BKT-VSX-NAME-001` to `-003`).
  On DataDog's 122 malicious extensions, 64 are now flagged (was 50); see
  `eval/vscode-malicious/NOTE.md`.
- The README is a short how-to. The previous, longer text is in
  [docs/guide.md](docs/guide.md).
- `buckthorn init` pins the Action and the pre-commit hook to v0.4.0 and
  turns the download cache on in the workflow it writes.

## 0.4.0 - 2026-12-02

**Behaviour changes that can fail an existing CI run:**

- More cases are now `not_verified`: a requirements line with a `--hash`
  other than sha256 (even next to a sha256); a `uv.lock` or `poetry.lock`
  file whose name disagrees with its pin; an sdist whose `PKG-INFO` is not
  the pin's release; a bundled npm package whose `package.json` is not its
  lockfile entry.
- Cache files are written atomically (temp file, then rename) with
  owner-only permissions (0600). A cached file or hash folder that is a
  symlink or a Windows junction is `not_verified`.
- A lockfile, MCP config or `--allowlist` over 64 MiB, or a FIFO, device
  or folder, is an input error (exit 2).
- With a snapshot in use, an OSV known-malware hit (`BKT-OSV-001`) blocks in
  `guard` warn mode too, unless an allowlist entry names that exact package
  and version.

**All changes:**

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
  `guard` looks up an `npm:` target, and the version `--resolve-unpinned`
  picks, at that version before the tarball is fetched.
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
- The Claude Code hook reads more: `-r` requirements files (hash-pinned
  ones checked as `check` reads them, other lines as specs), extras (with
  the direct dependencies they add), `poetry add`, `pdm add`,
  `pipenv install`, `npm install`/`i`/`add`, `npx`, `pnpm add`/`dlx`,
  `yarn add`/`dlx`, `bun add`, `bunx`, and `claude mcp add` of a server
  launched by uvx, uv, pipx, npx, bunx or pnpm dlx. One call checks at most
  40 packages (`BUCKTHORN_HOOK_MAX_PACKAGES`); more is not checked. npm
  semver ranges, transitive dependencies, user and global config and
  PowerShell are still not checked. `uv sync`, a plain `uv run` and a bare
  `npm install` now pass silently only when the lockfile is not older than
  `pyproject.toml` or `package.json` (or with `--locked`/`--frozen`);
  `npm ci` passes.
- The hook adds a second entry on `Edit|Write|MultiEdit|NotebookEdit` that
  denies edits of `buckthorn-allow.json` and `.claude/settings*.json`
  anywhere, symlinks resolved. `buckthorn hook install` upgrades a
  Bash-only install without `--force`.
- `guard` reads `npm:name@version` (or `@tag`) from registry.npmjs.org, with
  the tarball checked against the registry's integrity before it is read.
  `guard` now checks the direct dependencies that a spec's extras add
  (`required_by` in the JSON); `--max-extra-deps` caps them.
- `buckthorn init --claude-hook` also installs the Claude Code hook. Bad
  input to init (as with a bad `--branch`) writes neither.
- Hook hardening from a security review. Now not checked: `npx -p` running
  any command but the `-p` package's own; `claude mcp` with an option
  before `add`; `claude mcp add -e` with an npm, pnpm, yarn or bun
  variable, `NODE_OPTIONS`, `NODE_PATH`, `HOME` or `XDG_CONFIG_HOME` (names
  in any case); a uvx, uv or pipx server with another `--python`; an option
  whose value starts with `-`; `uv sync`/`uv run` with `--config-file`,
  `-C`, `--env-file` or attached `-c` code; npm `vx`-style versions; a
  local folder named like a spec with extras or a version. Config files are
  read in every folder from the working directory up to the project root
  and in your home folder (`~/.npmrc`, `~/.yarnrc*`, `~/.bunfig.toml`,
  pip's and uv's user config). `.npmrc` and `.yarnrc` pass only with
  settings on a short safe-list, so `tag` and `before` count;
  `bunfig.toml` scopes, `.yarnrc.yml` plugins and scopes, `.pnpmfile.cjs`,
  `.pdm.toml` and `[tool.pdm] resolution` count too. Requirements files:
  options after a spec, a `--hash` other than sha256, `${VAR}`, a comment
  line ending in `\`, a symlinked folder on the way and anything but a
  regular file are not checked. The lockfile-age rule compares every
  `pyproject.toml` or `package.json` below the lockfile (workspace
  members), and `npm ci` and `uv sync --locked` now go through the
  variable and config rules. Any Bash command that names a `.claude`
  folder, or runs inside one, is asked about whatever
  `BUCKTHORN_HOOK_UNCHECKED` says. The edit entry reads `NotebookEdit` by
  `notebook_path` and expands `~`. Messages show a URL only as scheme and
  host.
- Hook hardening from a second security review. Now not checked: a `-r`
  path with `..` in it (a link before the `..` could hide where pip reads);
  `npx -p` when the command is already on `PATH`, is not named exactly like
  a `-p` package, or is given inline code or an installer word; `uv run`
  with `-s`, an unknown uv option, combined code flags (`-Ic`, `-Bc`), an
  installer word inside quotes, commas or brackets, or an interpreter,
  shell or runtime as the program (`uv run python -m pytest` included); a
  `claude mcp add` uvx, uv or pipx launch with `--no-binary`,
  `--python-platform`, `-C`, `--index-strategy` and similar options; a proxy
  or TLS variable (`HTTPS_PROXY`, `SSL_CERT_FILE`,
  `NODE_TLS_REJECT_UNAUTHORIZED` and the like) in `claude mcp add -e` or in
  the hook's own environment; `$VIRTUAL_ENV/pip.conf`, the `pip.conf` of a
  `.venv/bin/pip`, and pip, uv, bun and pnpm config under
  `$XDG_CONFIG_HOME`; more pip.conf and uv.toml keys; a `.yarnrc.yml` line
  off a short safe-list; bunfig `minimumReleaseAge` and `preload`; a
  symlinked or unreadable folder below the lockfile. A `pyproject.toml` or
  `Pipfile` that is a FIFO or nested too deeply is now not checked rather
  than hanging or denying. Glob patterns: `[^x]`, `[[:class:]]`, `{a..c}`
  and names made only of brackets or `?` are asked about, while `.github/*`,
  `.pytest_cache/*` and `jq '.items[0]'` no longer are. The lockfile-age
  rule skips `venv`, `site-packages`, `__pycache__`, `build`, `dist`,
  `target` and `vendor`, and compares times to the nanosecond. A command
  whose working directory is under `.claude` as given (not only with links
  resolved) is asked about. A URL password with an `@` in it no longer
  leaks into a message, and neither does a `-r` value with a credential.
  `claude mcp` detection is now linear in the command's length.
- `guard`: a PyPI package named in more than one way in one call (as a
  spec and through another spec's extras, or through two specs' extras) is
  not_verified: pip joins the constraints.
- `check`: a continued requirements line loses only its one trailing
  backslash, as pip does.
- `check`: a requirements line with a `--hash` other than sha256 (sha384,
  sha512) is now not_verified even when it also has a sha256: pip accepts
  any of them, so checking the sha256 file alone was not enough. A comment
  line ending in `\` no longer hides the next line (pip ends a comment at
  the line's end).
- `guard npm:`: the registry's sha1 `shasum` is used only when there is no
  `integrity` at all; an `integrity` with no usable sha512 is not_verified.
  The package document is fetched in npm's abbreviated form, so packages
  with many versions stay under the size cap. Extras that constrain one
  dependency more than once are not_verified.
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
  `--force`; `--dry-run` writes nothing. In 0.4.0 it still pins the Action
  and the pre-commit hook to the v0.3.0 commit SHA; moving those pins (and
  turning on `cache: "true"`) waits until after the 0.4.0 tag.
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
- `check` hardening:
  - Runs sharing a `--cache-dir` no longer race: each write goes through its
    own temp file, renamed into place.
  - A cache hash folder or file that is a link, or on Windows a junction, is
    not read or written through: the artifact is `not_verified`. The cache
    folder itself may still be a link. On Linux and macOS the hash folder is
    opened once and the file is checked and written through that handle, so
    swapping the folder for a link after the check does not redirect them.
  - The bytes whose hash was checked are the bytes scanned, and the bytes an
    MCP server's dependencies are read from: the cached file is not opened
    again to be scanned, so swapping it after the check changes nothing.
    `scan` on a local file reads it once, and hashes and scans that one
    read; a local file over the download limit is `not_verified`.
  - A cached file over the download limit is fetched again, not read.
  - A cache entry that cannot be written (a folder or file in the way) is
    `not_verified`, not a crash.
  - A lockfile or `--allowlist` over 64 MiB, a FIFO, device or folder, or a
    file that cannot be read, is an input error (exit 2).
  - On Windows, files are read in binary mode, so a Ctrl-Z byte no longer
    ends a lockfile early.
  - A bundled npm package is only taken from its parent's tarball when that
    tarball was hash-checked in this run, still matches, and has at most
    50,000 members.
- The Claude Code hook reads `~` in an edited path as HOME and as
  USERPROFILE too, so a `~/...` link to `.claude/settings.json` is denied
  where the two differ (Git Bash on Windows).
- `init`'s "would write" and "wrote" lines and the hook's "changed after"
  reason print paths with `/` on every OS.
- The test suite passes on Windows.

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
