---
name: readme-proof
description: Run README quickstart commands and executable claim contracts in a fresh local clone; flag unsupported claims and broken local links. Use when writing or checking launch documentation.
---

# README proof

First inspect all commands. Only run reviewed projects.

```sh
python3 skills/readme-proof/scripts/readme_proof.py . --run --evidence /tmp/launch-evidence.json
```

This script never trusts a dirty working tree as release evidence. It clones
the checked revision locally, uses a temporary home and bounded execution,
and preserves shell state across quickstart blocks. It does not isolate
filesystem access or prevent arbitrary commands from using the network.

Use fenced sh or bash blocks under Quickstart, Getting started, Install, or
Usage; elsewhere add the launchproof marker after the language to execute a
shell block. Provide real commands rather than copied terminal output.
Link checks are local by default. Explicit --check-web checks web URLs;
network or access failures are reported as unconfirmed, not assumed dead.

For a measurable statement, put an adjacent HTML comment on the next line
with the exact claim text, shell command, and expected stdout:

```markdown
The project has sample data.
<!-- launchproof: {"claim":"The project has sample data.","command":"test -d examples && printf present","expect":"present"} -->
```

A command must actually establish the claim, not merely print its wording.
Do not make speed or compatibility claims based on a single local smoke test.
Simple test counts are checked using recognized pytest, unittest, npm, cargo or
go test commands with --run. Only unambiguous successful summaries are compared.
Simple version claims are compared with literal CI matrices and supported project
version declarations; this is configuration evidence, not a compatibility run.
File counts require an explicit counting command inline or in a directly
following shell block introduced by the claim.
Unrecognized, unexecuted or ambiguous claims are review findings. Automatic
mismatches show the observed value for review; add an exact contract to make
a claim a blocking assertion.
Review ordinary prose and URLs manually; the parser is not a semantic fact checker.

--run returns nonzero for a failed explicit contract, broken local target or
failed quickstart. Missing proof, including a dirty snapshot, needs review. The JSON evidence binds to the README
hash and git revision and records observed numeric scalars without leaking
arbitrary command output. Store it outside the clean working tree and rerun
after changes. --output writes a Markdown claims report.

For unsupported claims, use --reviews FILE with a private JSON file outside
the repository. An agent may prepare evidence, but only a person approves;
an agent never records a review on its own. After checking the claim, the
person runs:

```sh
python3 skills/readme-proof/scripts/readme_proof.py . --run --reviews /tmp/reviews.json --approve LINE --reviewer NAME --note 'What was checked'
```

Replace LINE with the README line number. Supply a note, repeatable --attach
FILE arguments, or both. Attachments must be regular non-symlink files within
the proof size limit; their absolute paths and hashes are stored privately.
The record binds to the raw stripped claim, README name, commit, tree and
attachment hashes. Only an executed clean snapshot can use a record. A valid
record remains unverified when execution is skipped or a clone is unavailable.
A change to the claim, revision, attachment or record makes it stale; duplicate claims
or ambiguous files cannot be approved. Remove obsolete records deliberately.
The record checksum detects edits, not authentication; the reviewer name is
unauthenticated. Keep the file private, backed up and under your control.
Manual verification never overrides automatic failures, broken links or leak
findings. An attempted count check that fails or yields unreadable output
cannot be manually approved. Manually verified claims are excluded from launch drafts.
Reports show automatic proof, manual verification, unverified, stale and
failed states; notes and attachment paths are not shown.
