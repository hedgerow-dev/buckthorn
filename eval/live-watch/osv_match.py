"""Which scanned releases OSV now lists as malicious (MAL-*), and when OSV
published each report. Run after the week, per PROTOCOL.md's "confirmed".

Reads results/*.jsonl and asks OSV's public API (api.osv.dev) about every
release scanned: package name, ecosystem and version, nothing else. A
release scanned twice counts once, by its first result.
Usage: python3 -I osv_match.py RUN > osv.jsonl
"""

import json
import sys
import urllib.request
from pathlib import Path

API = "https://api.osv.dev/v1"
ECOSYSTEM = {"npm": "npm", "pypi": "PyPI"}


def post(path: str, body: dict) -> dict:
    request = urllib.request.Request(
        f"{API}/{path}",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310
        return json.load(response)


def get(path: str) -> dict:
    with urllib.request.urlopen(f"{API}/{path}", timeout=120) as response:  # noqa: S310
        return json.load(response)


seen: dict[tuple[str, str, str], dict] = {}
for path in sorted((Path(sys.argv[1]) / "results").glob("*.jsonl")):
    for line in open(path):
        r = json.loads(line)
        seen.setdefault((r["eco"], r["name"], r["version"]), r)

keys = list(seen)
published: dict[str, str] = {}
for start in range(0, len(keys), 1000):
    chunk = keys[start : start + 1000]
    queries = [
        {"package": {"name": name, "ecosystem": ECOSYSTEM[eco]}, "version": version}
        for eco, name, version in chunk
    ]
    answers = post("querybatch", {"queries": queries})["results"]
    for (eco, name, version), answer in zip(chunk, answers, strict=True):
        ids = sorted(v["id"] for v in answer.get("vulns", []) if v["id"].startswith("MAL-"))
        if not ids:
            continue
        for vuln in ids:
            if vuln not in published:
                published[vuln] = get(f"vulns/{vuln}").get("published", "")
        r = seen[(eco, name, version)]
        row = {
            "eco": eco,
            "name": name,
            "version": version,
            "verdict": r["verdict"],
            "scanned": r["scanned"],
            "rules": sorted({f[0] for f in r["findings"]}),
            "mal": {vuln: published[vuln] for vuln in ids},
        }
        print(json.dumps(row), flush=True)
    print(f"{start + len(chunk)} of {len(keys)} asked", file=sys.stderr, flush=True)
