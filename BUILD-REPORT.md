# Build report

## Second pass

- Unknown README claims now show a trimmed, redacted quotation and are review items, not blockers. Failed explicit contracts, failed quickstarts and broken local links block proof. Missing execution and clean-snapshot evidence stay unknown.
- Automatic checks compare simple test counts using recognized pytest, unittest, npm, cargo and go test invocations in a fresh clone. Missing tools, failed runs, conflicting commands or ambiguous summaries remain unknown. Simple language versions are compared against literal CI matrices and supported project declarations; this is configuration evidence, not a compatibility run. File counts require an explicit supported counting command inline or immediately following the claim. Automatic mismatches are review items; exact contracts remain the blocking assertion mechanism.
- Leak findings combine all detector kinds and fingerprints at the same file/location and collapse repeated matches across working files and history, retaining location counts and exact allowlist behavior. The readiness report uses the grouped findings for its counts.
- The report opens with a verdict, blocking count and first fix, then severity-grouped findings, details, and plain-text scores and coverage. The README includes the actual fixture verdict and observed wrong claim, anonymized real findings, install and limits.
- The demo tape creates a neutral temporary directory, runs the fixture demo and then launch-check. It requests relative output at docs/demo.gif and approximately eleven seconds of visible hold time; run from the repository root with `vhs docs/demo.tape`.

## Verified

- `./accept.sh` passed: 30 unit tests, all script help checks, fixture audits, publication policy and skill frontmatter checks. Local interpreter: Python 3.9.6.
- Regression tests cover overlap/repeated-location deduplication, per-rule allowlists, quoted/redacted claims, review severity, executed unittest and explicit file counts, representative runner summaries, version declarations/matrices, and report ordering.
- `python3 examples/run_fixture.py` detects the planted credential, synthetic home path, wrong claim, broken quickstart and broken link. The retained-fixture option supports the demo; launch-check reports seven blockers, five should-fix items and two optional items. The README excerpt is checked against actual output in tests.
- `vhs validate docs/demo.tape` exited successfully. No recording was rendered or substituted.
- A local self launch-check on the changed working tree found one blocker (missing demo). Clean-clone verification was necessarily skipped because the candidate is dirty; the existing self reports refer to the earlier committed revision, not this pass.
- Existing standard-library skills, plugin manifests, MIT licence, configured macOS/Linux CI, local renderers and evidence-bound draft-only behavior remain intact.

## Limits and handoff

- Owner to commit the working-tree changes, render and review the GIF, insert the README image, render/review the social card, then rerun self proof and update the self reports against the committed release candidate.
- Unittest was exercised as a real subprocess; the other test-runner summaries were exercised with representative output, not installed dependency suites. Version parsing intentionally supports only literal matrices and simple constraints. Arbitrary prose, performance and runtime compatibility remain manual.
- Earlier render attempts were unable to bind a local loopback port for VHS or complete the headless browser layout. Actual GIF duration, size and readability and preview rendering still need verification on the owner's machine.
- CI matrix, plugin installation, remote settings, social-preview upload, release tag, and current venue rules are not verified here. Shell execution is not isolation, and the scan is not proof of absence of all private data.
- No Git metadata, index or history was written in the project, and no remote queries, push, sign-in, posting or publication were performed. Tests created only disposable local fixture repositories. Neither of the real field-test repositories was accessed.
- The shared checkpoint write was unavailable because approval is disabled; this report preserves the handoff.

## Follow-up after the sandboxed build

- Demo GIF rendered outside the sandbox from docs/demo.tape (1280x560, about 11 seconds, under 100 KB); no personal path visible.
- Social card rendered with the pack's own social-card script (1280x640, about 38 KB). Two fixes found while doing so: a heading line height that overflowed the safe-area check, and Chrome's macOS shutdown watchdog returning a non-zero exit after a complete render (the script now trusts the page verdict and a valid PNG instead).
- Report quotes now withhold any README line touched by a multi-line sensitive match, including whole private-key blocks; covered by a unit test.
- Field test on two real repositories: leak-scan found a cloud API key in an old commit and personal home paths in committed docs.

## Version 0.2.0 — manual claim review hardening

- Manual approval requires a nonblank note or attached observation. Declared dependencies still allow approvals to survive unrelated commits; a dependency-only record is stale.
- The version-one review envelope is retained. New records add context_sha256 (raw heading chain and containing section) and repository_sha256 (local Git common directory identity), both included in record_sha256. Older records missing these bindings go stale; separate repositories cannot reuse approvals.
- Output destinations are checked against the index and current revision, including symlink and hard-link aliases. Reports, evidence, drafts and media must use untracked destinations.
- The readiness headline is Not ready with blockers, No blockers found (N unchecked or review findings) with only review items, and Ready with no findings. Counts are grouped findings; blocker rules and readiness exit status are unchanged.
- Tests first: the new regressions reproduced dependency-only approval, stale context and legacy binding, cross-repository reuse, misleading verdicts and tracked-output overwrites before changes. All eleven regression test methods failed (including parameterized alias cases); the untracked rewrite control passed.
- Final local acceptance passed on Python 3.10.20 and 3.13.13: 94 unit tests and every acceptance gate on each interpreter. The earlier pass on Python 3.9.6 also succeeded. Hosted CI, Linux and release publication remain unverified; this working diff is uncommitted.
