---
name: launch-check
description: Audit a repository before public release. Use when preparing a launch, evaluating release readiness, or rechecking fixes and proof.
---

# Launch check

Start here. Work on a committed candidate with a clean working tree; run from
the repository root. Keep all sibling skill folders together.

```sh
python3 skills/launch-check/scripts/launch_check.py . --run
```

Use the installed folder's script path when auditing another repository.
The command runs local leak and README audits and writes LAUNCH-REPORT.md.
Use --json for structured findings, --output for a report elsewhere, or
--no-report for an audit without a report file. Exit 1 means a blocker. The report starts with the verdict, blocker count and
first fix, followed by findings grouped by severity. Unknown README claims
and automatic mismatches need review; they do not count as blockers.

Review the README commands first. --run executes them in a fresh local clone,
not a security sandbox. Without it the static checks run but proof is incomplete.

Address blockers in this order: possible credentials (rotate first), accidental
private material, failed README proof, missing release basics. Then record and
review the demo and preview; verify the exact release's CI and repository
settings. Counts are checklist outcomes, not a confidence percentage.

Offline is the default. --remote permits read-only metadata and CI queries
using an already configured gh; it never signs in, creates a remote or
uploads a social preview. Missing access or a local workflow is not green CI.

Never alter a repository's history, push, publish or post for the maker.
