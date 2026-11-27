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
For unsupported claims, add a meaningful contract or remove the statement.
Review ordinary prose and URLs manually; the parser is not a semantic fact checker.

--run returns nonzero for a wrong claim, broken local target, incomplete
quickstart or missing executable proof. The JSON evidence binds to the README
hash and git revision and records observed numeric scalars without leaking
arbitrary command output. Store it outside the clean working tree and rerun
after changes. --output writes a Markdown claims report.
