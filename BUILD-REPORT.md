# Build report

## Design review and decisions

- Treat readiness as a gate, not a percentage that can hide blockers. A clean scan is not a guarantee; explicitly report incomplete coverage, shallow history, missing tools and unverified remote state.
- Replace guessed prose-to-test mappings with explicit executable claim contracts plus a review queue for unsupported claims. Execute trusted quickstarts in a fresh local clone, with a stripped environment, bounded time and redacted evidence. A clone is not a security sandbox.
- Catch failures beyond the original checklist: stale evidence, dirty release inputs, missing local link targets and anchors, missing release version, unsafe demo output paths and missing CI evidence.
- Scan reachable history, index and working files; recognize decoded recording text and image metadata. Allowlist exact findings, not whole files; never display matched secrets. Bound large-object reads and mark omissions.
- Do not infer performance, compatibility, social preview upload, CI success or forum compliance from local files. Remote checks must be explicit; unknown stays unknown.
- Prefer reproducible terminal recordings and two local card layouts over many rendering modes. Check actual artifacts; do not substitute mock media if a renderer is unavailable.
- Cut speculative posting-time advice and automatic venue compliance claims. Keep source links and conservative draft shapes; rule dates remain unknown until a person checks them. Draft only from current verified evidence.
- Use a synthetic fixture materialized as a disposable git repository; encode the fake personal path in recording text so the distribution itself contains no literal personal data.

## Built and verified

- Six skill folders, shared standard-library Python scripts, local plugin manifests, copy-folder install, synthetic fixture, MIT licence, contribution guide and CI matrix.
- `./accept.sh` passed in the workspace and in the committed scratch candidate: 23 unit tests; all script help checks; fixture audits; publication policy and frontmatter checks.
- `python3 examples/run_fixture.py` caught the synthetic credential, encoded home path, wrong claim, broken quickstart and broken link.
- Self `readme-proof --run` passed: one explicit executable README claim and one quickstart block verified in a fresh local clone. See examples/self-claims.md. There are no numeric marketing claims.
- Self `leak-scan` passed on the candidate's reachable history and files; the only exceptions are exact synthetic fixture fingerprints.
- `launch-posts` created local, evidence-bound drafts for Show HN, r/Python and X; review remains required for every venue and public link.
- Self `launch-check --run` exited 1: 7 passed, 1 blocker (missing demo), 4 should-fix items. The exact report is examples/self-check.md; it identifies the tested revision.
- The acceptance tests exercise deleted branch history, staged secrets, shallow history, metadata, invalid images, timeouts, dirty/stale proof, missing renderers, copy-folder installation and draft gating.

## Not done or not verified

- VHS tape validation succeeded, but an actual replay panicked in randomPort. A local loopback bind/listen probe returned PermissionError (errno 1); the revised recorder detects that and skips cleanly. No asciinema/agg pair was installed. No demo GIF or fake output was added.
- Chrome's version command succeeded; the actual headless layout process terminated with signal 6 and no output. The card script skipped; no PNG or fabricated preview was added. Full visual review and real renderer success still need verification.
- gh was installed but neither repository had a remote; remote metadata, social-preview upload, release tag and CI run remain unverified. The CI matrix is configured but not executed here; the local interpreter was Python 3.9.6.
- No live venue rules or posting windows were checked; last_checked is null rather than an invented date. Plugin installation was not exercised in a specific coding agent.
- The parser, pattern scan, and file limits are deliberately conservative, not exhaustive semantic verification or raster OCR. Shell proof executes trusted commands, not an isolated sandbox.

## Git handoff

- The workspace rejected creation of the Git index lock (Operation not permitted); its commit count is zero. The files are complete in the working tree.
- A separate local scratch history uses the configured author with no trailers. Git bundle creation and verification succeeded; the local handoff is /private/tmp/launchproof-handoff.bundle.
- Both remote lists were empty. No remote queries, push, sign-in, posting, or publication were performed.
- Shared-memory checkpoint write was rejected because approval is unavailable; this report preserves the handoff locally.
