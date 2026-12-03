# Catch launch problems before strangers do.

launchproof checks the repository, README and release material you are about to publish. Run it directly or use the skills with your coding agent.

![launchproof catching a planted credential, a wrong README number and a broken quickstart](docs/demo.gif)

## What it caught in real repositories

- A cloud API key still in an old commit, even after it was removed from the current files.
- Personal home paths inside committed documentation.
- README numbers that had no evidence behind them.

## Try the fixture

The example catches a synthetic credential, a wrong claim and a broken quickstart.
<!-- launchproof: {"claim":"The example catches a synthetic credential, a wrong claim and a broken quickstart.","command":"python3 examples/run_fixture.py","expect":"Caught: synthetic credential\nCaught: synthetic home path\nCaught: wrong claim\nCaught: broken quickstart\nCaught: broken link"} -->

### Quickstart

```sh
python3 examples/run_fixture.py
```

The [fixture](examples/fixture-app/README.md) is deliberately broken. The example creates a disposable repository and runs the actual checks.

### Sample report

Here is an excerpt from its launch report:

```text
**Not ready**
Blocking: 7
First fix: Rotate/revoke the credential first; remove it from current files and all affected history.
...
Line 5: "There are 9 widgets." — Contract failed; observed 2
```

## Quick install

You need Python and git. Download or clone this repository, then choose how to run it:

- **Plugin:** add the downloaded repository as a local marketplace in your coding agent with plugin support and select launchproof. The manifests are included; installation in a specific agent has not been verified.
- **Skills:** copy the entire [skills](skills/) directory into your coding agent's skill search location. Keep the sibling folders together; they share a script library.
- **Command line:** from this repository, run `python3 skills/launch-check/scripts/launch_check.py /path/to/repo --run` against your clean, committed candidate. Omit `--run` to inspect without executing README commands. Read `LAUNCH-REPORT.md` in the target repository for the verdict, findings and fixes.

Each script has `--help` and `--json` options. Optional renderers are not needed for the local audit. Reports, evidence, drafts and generated media refuse tracked destinations, including symlink and hard-link aliases. Choose an untracked path; existing untracked reports may be replaced.

The headline is **Not ready** when blockers exist, **No blockers found (N unchecked or review findings)** when nonblocking findings remain, or **Ready** only when no findings remain. The count is of grouped findings, including skipped execution and unverified claims, not a guarantee of release readiness.

## What each skill catches

| Skill | Why use it |
| --- | --- |
| [launch-check](skills/launch-check/SKILL.md) | Missing release essentials, failed local checks, and a prioritized report |
| [leak-scan](skills/leak-scan/SKILL.md) | Credential patterns in history, private paths and sensitive image metadata |
| [readme-proof](skills/readme-proof/SKILL.md) | Broken quickstarts and links, unsupported claims, and mismatched test or file counts |
| [demo-recording](skills/demo-recording/SKILL.md) | Unsafe demo paths and oversized or unreadable recordings |
| [social-card](skills/social-card/SKILL.md) | Preview text overflow and invalid image dimensions |
| [launch-posts](skills/launch-posts/SKILL.md) | Stale evidence and drafts that still need venue review |

## How it differs

- **Check by running.** Execute the documented quickstart in a fresh clone. Compare explicit claims to actual output; check simple counts and version declarations automatically when evidence is available. Unknown claims go into the review queue, not the blocker count.
- **Look back, not just at HEAD.** Scan reachable history and the index as well as current files. Group overlapping detections rather than repeating the same secret warning.
- **Draft only.** Prepare launch posts from verified executable contracts. Never post, sign in, vote, push, or upload anything. Review and publish yourself.

A person can record a manual claim review with a nonblank note or an attachment; declaring dependencies alone is not an observation. Reviews bind to the claim, the entire README content, the local Git repository, and either the exact revision or declared tracked evidence plus tracked manifests and lockfiles. Dependency-bound reviews can survive unrelated commits, but any README edit or change to bound evidence makes them stale. Older section-bound records and records without context or repository bindings are stale and need fresh review. See [README proof](skills/readme-proof/SKILL.md) for the approval command and record format.

## Limits

Review all commands before using `--run`. A fresh clone and stripped environment are not a security sandbox. The scanner does not inspect raster pixels, arbitrary binaries, archived contents or unreachable objects. A version matrix describes configured coverage, not a successful compatibility test. Review unknown claims, actual media, remote settings and current venue rules manually. Demo and preview generation need optional local tools.

[MIT licence](LICENSE).
