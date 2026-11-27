---
name: leak-scan
description: Find secret patterns and personal information in a repository's reachable git history, index, files and recording metadata. Use before making a repository public or sharing a demo.
---

# Leak scan

```sh
python3 skills/leak-scan/scripts/leak_scan.py . --json
```

The audit looks at reachable commits across refs and HEAD, the index and
working files, including nonignored untracked files. It reports fingerprints
and locations, not matched values. Overlapping detectors on a line are grouped,
with all matched kinds and fingerprints retained; identical findings across
objects and repeated lines show a location count. Treat pattern matches as suspects, not
proof of an active credential. A shallow or unreadable history blocks the gate.

If an actual credential has escaped, **rotate or revoke it first**. After
backup and coordination, review the filter-repo options described in the
report to remove the file or replace the value. This script never rewrites
or deletes history. Check all refs and re-audit after any separately authorized
history rewrite.

For deliberately synthetic matches, add an exact exception to
.launchproof-allowlist.json, containing a JSON array of path, rule, sha256 and
reason objects. Copy the complete fingerprint and its rule reported for the match; review
each exception. Do not allowlist entire directories or old real credentials.

Scan recordings before publishing. The scanner inspects text in tapes,
casts, SVG and HTML, and textual or EXIF metadata in PNG/JPEG. Raster pixels,
arbitrary binary payloads, compressed archives, ignored files and unreachable
objects are not guaranteed covered. Watch the actual demo and inspect visual
assets. Large or unreadable objects are explicit findings.
