"""VS Code extensions (.vsix, from the Marketplace or Open VSX, which Cursor
and Windsurf use): the JavaScript the editor runs on its own.

VS Code unpacks extension/ and runs no install script. It loads the main
(or, in a browser, the browser) entry when the extension activates and calls
its activate and deactivate exports, and it runs scripts["vscode:uninstall"]
with node when the extension is removed. Those files, and the local files
they load, are read with the npm reader (npm._Package). Read from members
already in memory (see scan.read_archive), never run.
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
from typing import Any

from buckthorn import npm
from buckthorn.findings import Finding, Severity
from buckthorn.vsx_popular import POPULAR

_TOP = "extension"
_MANIFEST = f"{_TOP}/package.json"
_CALLED = ("activate", "deactivate")
_NAMES_ACTIVATE = re.compile(rb"\bactivate\b")
# javascript-obfuscator renames every identifier to _0x and a hex number; no
# minifier does. Ten distinct ones is far past chance.
_OBFUSCATED_NAME = re.compile(rb"\b_0x[0-9a-f]{4,6}\b")
_OBFUSCATED_NAMES = 10
# Scripts a shell runs. An extension that ships one and names it in its code
# is set to run it (as the QuantumCodeLabs themes run scripts/run.bat). In the
# top 100 Open VSX extensions 13 did, all language tools (eval/vscode-malicious):
# medium only for an extension that is otherwise a theme, which needs none.
_SCRIPTS = (".bat", ".cmd", ".ps1", ".vbs", ".sh")
# Where a payload is fetched from or data sent: a URL to a public IP address
# (14 of DataDog's 122 malicious extensions, 1 of the top 100 Open VSX ones,
# Cloudflare's resolver), or to a file-drop, paste or tunnel host (6, and 0).
_IP_URL = re.compile(rb"https?://(\d{1,3}(?:\.\d{1,3}){3})\b")
_RESOLVERS = frozenset({"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"})
_DROP_URL = re.compile(
    rb"(?i)https?://(?:[a-z0-9-]+\.)*("
    rb"catbox\.moe|pastebin\.com|paste\.ee|hastebin\.com|transfer\.sh|0x0\.st|temp\.sh"
    rb"|gofile\.io|file\.io|bashupload\.com|ngrok(?:-free)?\.(?:io|app)|webhook\.site"
    rb"|pipedream\.net|requestbin\.net)(?![a-z0-9.-])"
)
_THEME_PARTS = frozenset(
    {"themes", "iconThemes", "productIconThemes", "grammars", "languages", "snippets"}
)
# Characters no editor draws: variation selectors, tag characters and zero-width
# marks. GlassWorm hid its payload in thousands of them; an emoji or a joined
# emoji sequence uses one or two at a time.
_INVISIBLE_RUN = re.compile(
    "[\ufe00-\ufe0f\U000e0100-\U000e01ef\U000e0000-\U000e007f\u200b-\u200d\u2060-\u2064]{16,}"
)


def scan_vsix(members: list[tuple[str, bytes]], read: list[Finding]) -> list[Finding]:
    """Findings for a .vsix; read holds the coverage findings from reading it."""
    # Paths as unzipped: extension/./a and extension\\a are extension/a.
    files = {}
    for name, data in members:
        top, sep, rest = posixpath.normpath(name.replace("\\", "/")).partition("/")
        if top == _TOP and sep:
            files[rest] = data
    findings = list(read)
    manifest, problem = (
        npm._load(files["package.json"]) if "package.json" in files else (None, "no package.json")
    )
    if manifest is None:
        findings.append(Finding("BKT-SKIP-003", problem, Severity.INFO, _MANIFEST))
        if "package.json" in files or not any(f.rule_id == "BKT-SKIP-002" for f in read):
            message = "extension/package.json is missing or unreadable, so what runs is unknown"
            findings.append(Finding("BKT-VSX-META-001", message, Severity.MEDIUM, _MANIFEST))
        return findings  # else: past the archive limit, a gap and not a fault
    findings += _dependencies(manifest) + _look_alike(manifest)
    package = npm._Package(files, dict.fromkeys(files, _TOP), manifest)
    _uninstall(package, manifest)
    how = "called by VS Code when the extension activates"
    roots: dict[str, tuple[bool, dict[str, str]]] = {}
    for field in ("main", "browser"):
        entry = manifest.get(field)
        if isinstance(entry, str) and entry.strip():
            path = package._file(package._local("", entry))
            if path is None:
                package.note(f"the {field} entry is not in the extension: not read", "package.json")
            elif path.endswith(".node"):
                package.note(f"the {field} entry is a native addon: not read", path)
            elif not path.endswith(".json"):
                roots[path] = (False, dict.fromkeys(_CALLED, how))
    package._read(roots, "ACTIVATE", set(package.read))
    for path in roots:
        _, analysis = package.read.get(path, ("", None))
        # An entry that names activate but gives no function for it the reader
        # can find: what activation runs is not read. One that never names it
        # has none, and VS Code only loads it.
        if analysis and "activate" in analysis.unfound and _NAMES_ACTIVATE.search(files[path]):
            package.note("activate() is not found in the entry, so what it runs is not read", path)
    for path in package.read:
        text = files[path].decode("utf-8", "replace")
        if match := _INVISIBLE_RUN.search(text):
            line = text.count("\n", 0, match.start()) + 1
            message = f"holds {len(match.group(0))} characters in a row no editor shows"
            where = {"lines": [line]}
            findings.append(
                Finding("BKT-VSX-HIDE-001", message, Severity.HIGH, package.at(path), where)
            )
    code = b"\n".join(d for p, d in files.items() if p.endswith(npm._JS_EXTENSIONS))
    parts = manifest.get("contributes")
    theme = isinstance(parts, dict) and bool(parts) and set(parts) <= _THEME_PARTS
    for path in sorted(files):
        name = posixpath.basename(path)
        if path.lower().endswith(_SCRIPTS) and name.encode() in code:
            what = "a theme that ships a script" if theme else "ships a script"
            message = f"{what} its code names, so it can run it ({name[:100]})"
            severity = Severity.MEDIUM if theme else Severity.INFO
            findings.append(Finding("BKT-VSX-RUN-001", message, severity, package.at(path)))
    for path, data in sorted(files.items()):
        if not path.endswith(npm._JS_EXTENSIONS):
            continue
        public = sorted({ip.decode() for ip in _IP_URL.findall(data) if _public(ip.decode())})
        if public:
            message = f"names a URL at a public IP address ({', '.join(public[:3])})"
            findings.append(Finding("BKT-VSX-NET-001", message, Severity.MEDIUM, package.at(path)))
        drops = sorted({host.decode().lower() for host in _DROP_URL.findall(data)})
        if drops:
            message = f"names a file-drop, paste or tunnel host ({', '.join(drops[:3])})"
            findings.append(Finding("BKT-VSX-NET-002", message, Severity.MEDIUM, package.at(path)))
    # Obfuscated code anywhere: a command or a view can run any file.
    for path, data in sorted(files.items()):
        if path.endswith(npm._JS_EXTENSIONS):
            names = set(_OBFUSCATED_NAME.findall(data))
            if len(names) >= _OBFUSCATED_NAMES:
                message = f"is obfuscated: {len(names)} names like {min(names).decode()}"
                findings.append(
                    Finding("BKT-VSX-HIDE-002", message, Severity.MEDIUM, package.at(path))
                )
    return findings + package.findings()


def _key(text: str) -> str:
    """A name as compared: lower case, letters and digits only."""
    return re.sub(r"[^a-z0-9]", "", text.lower())


# The top VS Code Marketplace extensions (vsx_popular.py), by publisher and by
# display name. In DataDog's malicious extensions, 11 of 122 took a popular
# one's display name or a publisher a letter or two from its publisher, and 10
# hid characters in their names; in the top 100 on Open VSX, 1 and 0 did.
_PUBLISHERS = {_key(p): p for p, _, _ in POPULAR}
_DISPLAYS: dict[str, str] = {}
for _publisher, _name, _display in POPULAR:
    _DISPLAYS.setdefault(_key(_display), f"{_publisher}.{_name}")
_HIDDEN = re.compile("[\u00ad\u200b-\u200f\u2060-\u2064\ufeff]")


def _look_alike(manifest: dict[str, Any]) -> list[Finding]:
    """BKT-VSX-NAME-001 to -003: an extension dressed as a popular one."""
    found = []
    publisher, display, name = (
        value if isinstance(value, str) else ""
        for value in (manifest.get(k) for k in ("publisher", "displayName", "name"))
    )
    if _HIDDEN.search(display) or _HIDDEN.search(name):
        message = "its name holds characters no editor shows, as an impostor's does"
        found.append(Finding("BKT-VSX-NAME-003", message, Severity.HIGH, _MANIFEST))
    mine = _key(publisher)
    if not mine or mine in _PUBLISHERS:
        return found
    target = _DISPLAYS.get(_key(display))
    if target and len(_key(display)) >= 4:
        message = (
            f"is named {display[:60]!r} like {target}, a popular extension from another publisher"
        )
        found.append(Finding("BKT-VSX-NAME-001", message, Severity.MEDIUM, _MANIFEST))
    if len(mine) >= 5:
        near = [
            real
            for key, real in _PUBLISHERS.items()
            if len(key) >= 5 and _distance(mine, key) <= (2 if len(key) >= 7 else 1)
        ]
        if near:
            message = (
                f"publisher {publisher[:60]} is a letter or two from {near[0]}, a popular publisher"
            )
            found.append(Finding("BKT-VSX-NAME-002", message, Severity.MEDIUM, _MANIFEST))
    return found


def _distance(a: str, b: str) -> int:
    """Edits from a to b, a swap of two letters counting as one; past 2, 3."""
    if abs(len(a) - len(b)) > 2:
        return 3
    rows = [list(range(len(b) + 1))]
    for i in range(1, len(a) + 1):
        row = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            row[j] = min(rows[-1][j] + 1, row[j - 1] + 1, rows[-1][j - 1] + (a[i - 1] != b[j - 1]))
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                row[j] = min(row[j], rows[-2][j - 2] + 1)
        rows.append(row)
    return min(rows[-1][-1], 3)


def _public(ip: str) -> bool:
    """A routable address, but the public DNS resolvers code names to test a
    connection."""
    try:
        return ipaddress.ip_address(ip).is_global and ip not in _RESOLVERS
    except ValueError:
        return False  # 999.1.1.1


def _dependencies(manifest: dict[str, Any]) -> list[Finding]:
    """BKT-VSX-DEPS-001: the extensions VS Code installs along with this one."""
    names = []
    for field in ("extensionDependencies", "extensionPack"):
        value = manifest.get(field)
        if isinstance(value, list):
            names += [str(n)[:100] for n in value]
    if not names:
        return []
    message = f"installs other extensions too, not read here: {', '.join(names[:20])}"
    return [Finding("BKT-VSX-DEPS-001", message, Severity.INFO, _MANIFEST)]


def _uninstall(package: npm._Package, manifest: dict[str, Any]) -> None:
    """BKT-VSX-SCRIPT-001 for a vscode:uninstall script, and its code read
    whole. No other script runs on a user's machine: vscode:prepublish runs
    when the publisher packs the extension."""
    scripts = manifest.get("scripts")
    command = scripts.get("vscode:uninstall") if isinstance(scripts, dict) else None
    if not isinstance(command, str) or not command.strip():
        return
    message = "vscode:uninstall script runs when the extension is removed"
    package.found.append(Finding("BKT-VSX-SCRIPT-001", message, Severity.MEDIUM, _MANIFEST))
    roots: dict[str, tuple[bool, dict[str, str]]] = {}
    for kind, value, _ in package._runs({}, command, set()):
        if kind == "file":
            roots[value] = (True, {})
        else:  # VS Code forks node on a file; inline code does not run
            package.note(f"vscode:uninstall script runs {value}, which is not read", "package.json")
    package._read(roots, "UNINSTALL", set())
