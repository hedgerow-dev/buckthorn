# Live watch: results

Buckthorn on new npm and PyPI releases as they were published, run per
`PROTOCOL.md` from 2026-11-23 18:45 UTC. Written 2026-12-04. No package names
here: they stay on the host.

## Short version

- **138 of 168 hours.** The run stopped on 2026-11-29 at 13:02 UTC, when the
  mini's user session was killed (SIGKILL) and the scanner with it. The logs
  checked do not say why.
- **474,808 releases scanned:** 458,941 npm (every new version) and 15,867
  PyPI (1 release in 4).
- **Flag rate: 5.4% npm, 7.0% PyPI.** In the 100 flags triaged (23 and 24
  November), none was an attack: 79 real behaviour, 19 rule bugs, 2 unclear.
- **OSV now lists 418 of the scanned releases as malware.** 300 of them are
  near-empty (under 1 KB: a `package.json` and little else), where nothing
  runs. Of the 118 with code: **50 flagged, 16 not_verified, 52 clean.**
- **Speed:** OSV listed most of them before we scanned them. Where we were
  first, 22 flagged releases were flagged a median 84 hours before OSV.

## What was scanned

| | Clean | Flagged | Not verified | Error |
|---|---|---|---|---|
| npm | 397,388 | 24,859 | 36,665 | 29 |
| PyPI | 14,248 | 1,112 | 507 | 0 |

- **Flagged, by worst finding:** npm 12,453 high and 12,406 medium; PyPI 473
  high and 639 medium.
- **Lag, publish to scan:** npm median 5.4 hours, 95th percentile 24.8. PyPI
  median 0.7 hours, 95th percentile 2.5. The mini did not keep up with npm.
- **Skipped:** npm 8,845 over 50 MB, 1,758 that 404'd after the retries, 327
  other fetch errors and 2 hash mismatches. PyPI 182 gone before the fetch, 114
  over 50 MB.

Per day (UTC day of the scan, a release counted once):

| Day | npm flagged / scanned | PyPI flagged / scanned |
|---|---|---|
| 23 Nov (from 18:45) | 866 / 20,903 | 46 / 682 |
| 24 Nov | 5,576 / 106,278 | 246 / 3,157 |
| 25 Nov | 4,988 / 89,987 | 183 / 2,894 |
| 26 Nov | 4,028 / 76,677 | 215 / 3,243 |
| 27 Nov | 3,267 / 64,539 | 198 / 2,660 |
| 28 Nov | 4,199 / 67,964 | 155 / 2,212 |
| 29 Nov (to 13:02) | 1,935 / 32,593 | 69 / 1,019 |

## Triage

The protocol asked for 50 flags a day. Only 23 and 24 November were triaged
(`triage/<day>/labels.jsonl` on the host).

| | Sampled | Attack | Real behaviour | Rule bug | Unclear |
|---|---|---|---|---|---|
| High, 23 Nov | 30 | 0 | 21 | 7 | 2 |
| Medium, 23 Nov | 20 | 0 | 19 | 1 | 0 |
| High, 24 Nov | 30 | 0 | 20 | 10 | 0 |
| Medium, 24 Nov | 20 | 0 | 19 | 1 | 0 |

So nearly every flag in those two days was noise by the protocol's measure.
The rule bugs repeat: `IMPORT-004` on lists that block credential paths, a
bundler shim read as hidden code (`HIDE-001`), calls inside functions read as
"at load" (`IMPORT-001`), and `META-001` on an npm tarball read as an sdist.

## Confirmed attacks

`osv_match.py` asked OSV, on 2026-12-04, about every release scanned. 684
match an OSV malware report (`MAL-*`).

- **266 are npm's security placeholders** (`0.0.1-security`), which npm puts
  in place of a removed package. They are not the malware, and all were clean.
- **That leaves 418:** 409 npm and 9 PyPI.

| | Flagged | Not verified | Clean |
|---|---|---|---|
| Near-empty (under 1 KB) | 6 | 0 | 294 |
| With code (1 KB or more) | 50 | 16 | 52 |

- **Near-empty:** mostly name squats with version `0.0.0-stage`, 140 of them
  from one family of names. Nothing in them runs at install or load, so
  `clean` is what Buckthorn is built to say. It does not judge a name.
- **With code:** 66 of 118 were not passed as clean. The 52 clean ones cannot
  be read now: the scanner kept only flagged files, and npm has replaced the
  malicious versions.

**Who was first.** Of the 56 flagged, OSV published 34 before our scan (our
lag) and 22 after it: a median of 84 hours after our flag, at most 206. Of
the 16 not_verified, 13 came before OSV, a median of 122 hours earlier.

**Removals.** 96 flagged releases were later gone from the registry (88 npm,
8 PyPI): a median of 26 hours after our flag on npm, 10 on PyPI. The protocol
counts a removal as confirmed, but on its own it is weak: an npm author can
unpublish within 72 hours.

## What this changes

- **The flag rate is too high to act on as it is.** Next: the rule fixes the
  triage found.
- **The 52 clean releases with code are the gap to study.** The next run
  should keep every file, not only flagged ones, until OSV has caught up.
- **The mini cannot keep up with npm** at 3 workers. A second host, or npm
  sampled as PyPI is, would bring the lag down.
- **The run was not watched after day 2.** A daily check that the scanner is
  alive would have caught the stop, and triage stopped after 24 November.

## Files

- `analyse.py`: counts, rates, lag, skips and removals from the run folder.
- `osv_match.py`: the OSV lookup.
- On the host: `livewatch-week/` (results, quarantine, triage) and
  `lw_osv.jsonl`.
