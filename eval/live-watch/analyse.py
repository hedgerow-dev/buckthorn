"""Count the live watch per PROTOCOL.md: verdicts per ecosystem and day, the
flag rate, lag, skips, and flagged releases later gone from the registry.

Reads the run folder only (results/*.jsonl, skipped.jsonl, removals.jsonl).
A release scanned twice counts once, by its first result. Days are UTC days
of the scan. Usage: python3 -I analyse.py RUN > summary.json
"""

import collections
import datetime
import json
import statistics
import sys
from pathlib import Path

run = Path(sys.argv[1])


def day(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, datetime.UTC).date().isoformat()


def quantile(xs: list[float], q: float) -> float:
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))] if xs else 0.0


seen: dict[tuple[str, str, str], dict] = {}
for path in sorted((run / "results").glob("*.jsonl")):
    for line in open(path):
        r = json.loads(line)
        key = (r["eco"], r["name"], r["version"])
        if key not in seen:
            seen[key] = r

verdicts: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
by_day: dict[tuple[str, str], collections.Counter] = collections.defaultdict(collections.Counter)
lag: dict[str, list[float]] = collections.defaultdict(list)
severity: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
for (eco, _, _), r in seen.items():
    verdicts[eco][r["verdict"]] += 1
    by_day[(eco, day(r["scanned"]))][r["verdict"]] += 1
    published = r.get("published")  # npm: ISO time; PyPI: epoch seconds
    if isinstance(published, str):
        published = datetime.datetime.fromisoformat(published.replace("Z", "+00:00")).timestamp()
    if isinstance(published, (int, float)):
        lag[eco].append(r["scanned"] - published)
    if r["verdict"] == "flagged":
        worst = "high" if any(f[1] in ("high", "critical") for f in r["findings"]) else "medium"
        severity[eco][worst] += 1

skips: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
for line in open(run / "skipped.jsonl"):
    s = json.loads(line)
    why = s["why"]
    kind = why if why in ("too big", "bad hash", "gone") else why.split("(")[0].split(":")[0]
    skips[s["eco"]][kind[:40]] += 1

# A flagged release the hourly re-check found gone, and how long after our flag.
gone: dict[tuple[str, str, str], float] = {}
for line in open(run / "removals.jsonl"):
    r = json.loads(line)
    if r.get("action") == "recheck: gone" and r.get("version"):
        gone.setdefault((r["eco"], r["name"], r["version"]), r["at"])
flag_to_gone = collections.defaultdict(list)
for key, at in gone.items():
    if key in seen and seen[key]["verdict"] == "flagged":
        flag_to_gone[key[0]].append((at - seen[key]["scanned"]) / 3600)

first = min(r["scanned"] for r in seen.values())
last = max(r["scanned"] for r in seen.values())
summary = {
    "first_scan_utc": datetime.datetime.fromtimestamp(first, datetime.UTC).isoformat(),
    "last_scan_utc": datetime.datetime.fromtimestamp(last, datetime.UTC).isoformat(),
    "hours": round((last - first) / 3600, 1),
    "verdicts": {eco: dict(c) for eco, c in verdicts.items()},
    "flag_rate": {
        eco: round(c["flagged"] / (c["clean"] + c["flagged"] + c["not_verified"]), 4)
        for eco, c in verdicts.items()
    },
    "flagged_by_worst": {eco: dict(c) for eco, c in severity.items()},
    "by_day": {f"{eco} {d}": dict(c) for (eco, d), c in sorted(by_day.items())},
    "lag_hours": {
        eco: {
            "median": round(statistics.median(xs) / 3600, 2),
            "p95": round(quantile(xs, 0.95) / 3600, 2),
        }
        for eco, xs in lag.items()
    },
    "skipped": {eco: dict(c.most_common(8)) for eco, c in skips.items()},
    "flagged_then_gone": {
        eco: {
            "count": len(xs),
            "median_hours": round(statistics.median(xs), 1),
            "p95_hours": round(quantile(xs, 0.95), 1),
        }
        for eco, xs in flag_to_gone.items()
    },
}
json.dump(summary, sys.stdout, indent=1)
