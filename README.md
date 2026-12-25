<!-- mcp-name: io.github.hedgerow-dev/buckthorn -->

# Buckthorn

**Check a Python, npm or NuGet package for malicious code before you install it.**

Buckthorn is an open-source (MIT) static checker. It reads the wheel, sdist, npm tarball or .nupkg and tells you whether installing it, starting Python, importing it or building with it would run code.
Nothing is installed, imported or run. The Python checks are the measured ones. npm and NuGet checks are in preview.

## Quick start

Needs Python 3.11 or newer. pipx puts the `buckthorn` command on your `PATH`.

```bash
pipx install buckthorn==0.6.0

# Check a package without installing it
buckthorn guard demo-lib==1.0             # PyPI
buckthorn guard npm:demo-lib@1.0.0        # npm is preview

# Check every pin in a lockfile
buckthorn check package-lock.json         # or npm-shrinkwrap.json, uv.lock, poetry.lock
```

`guard` blocks by default. Exit 0 means allow, 1 means block, 2 means an input error.

## Stop a bad npm or pip install

You can run one-off commands without installing, with
`uvx buckthorn@0.6.0 …`.

In a Claude Code project, turn the hook on:

```bash
buckthorn init --claude-hook
```

That installs the hook into `.claude/settings.json`. If the project has a
lockfile, it also writes a GitHub Actions workflow. When Claude Code is
about to run `npm install`, `npx`, `yarn add`, `pnpm add`, `bun add`,
`pip install`, `uv add` and similar, Buckthorn checks the named packages
first. If it finds a problem, the install is blocked and nothing is
installed.

The hook is POSIX/Bash only (no PowerShell). npm support is preview: it
works, and it can still miss things.

If something is blocked, you see a message like this:

```
buckthorn blocked this install. Nothing was installed.
demo-lib 1.0.0:
- BKT-NPM-SCRIPT-001 at package.json: postinstall script runs at install
A person who has reviewed the findings and accepts them can run, outside the agent: buckthorn guard npm:demo-lib@1.0.0 --write-allowlist buckthorn-allow.json. Read that file and keep it in the project root: this hook passes it to guard when it is there.
```

Review the finding yourself. If you accept that exact version, run the
`guard … --write-allowlist` command from the message (add `--allowlist
buckthorn-allow.json` if that file already exists), then commit
`buckthorn-allow.json`.

If you only want the hook, use `buckthorn hook install`. Remove it with
`buckthorn hook uninstall` before you uninstall Buckthorn, or Claude Code
will block every Bash command until you do.

## Everyday commands

```bash
# If you reviewed a finding and accept that exact version
buckthorn guard npm:demo-lib@1.0.0 --write-allowlist buckthorn-allow.json
# If that file already exists, also pass --allowlist buckthorn-allow.json

# Optional: an offline list of known malware (PyPI and npm)
buckthorn osv refresh
buckthorn osv status
```

## In GitHub Actions

To check a lockfile before CI installs anything:

```yaml
- uses: actions/checkout@v4
- uses: hedgerow-dev/buckthorn@v0.6.0
  with:
    lockfile: package-lock.json   # or uv.lock, poetry.lock, npm-shrinkwrap.json
```

`buckthorn init` can write a fuller workflow. How it pins the Action is in
the [guide](https://github.com/hedgerow-dev/buckthorn/blob/main/docs/guide.md#set-it-up-with-buckthorn-init).

## More

The hook is a speed bump for Claude Code, not a sandbox. The lockfile check
in CI is the check of what will actually be installed.

The [guide](https://github.com/hedgerow-dev/buckthorn/blob/main/docs/guide.md)
has the full CLI, what the hook covers and its limits, preview ecosystems
(npm, NuGet, MCP configs, model repos), and the known-malware snapshot.
Every rule is in
[docs/rules.md](https://github.com/hedgerow-dev/buckthorn/blob/main/docs/rules.md).
The design is in
[SPEC.md](https://github.com/hedgerow-dev/buckthorn/blob/main/SPEC.md).

---

Buckthorn is MIT licensed and part of [Hedgerow](https://hedgerow.dev).
