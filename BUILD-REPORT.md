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
