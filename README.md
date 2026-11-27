# launchproof

Run checks against a repository before you publish it.

The example catches a synthetic credential, a wrong claim and a broken quickstart.
<!-- launchproof: {"claim":"The example catches a synthetic credential, a wrong claim and a broken quickstart.","command":"python3 examples/run_fixture.py","expect":"Caught: synthetic credential\nCaught: synthetic home path\nCaught: wrong claim\nCaught: broken quickstart\nCaught: broken link"} -->

## Quickstart

From the downloaded repository, run:

```sh
python3 examples/run_fixture.py
```

The example creates a disposable git repository from the intentionally broken [fixture](examples/fixture-app/README.md) and checks that the failures are detected. It does not publish anything.

## Install

- **Plugin:** select this repository folder as a local marketplace in a coding agent with plugin support, then select launchproof. The plugin and marketplace manifests are included; installation in a specific agent has not been verified.
- **Copy folders:** copy the entire [skills](skills/) directory into your coding agent's skill search location, preserving the sibling folders. The launch-check folder supplies the shared script library.
- **Without an agent:** run the Python scripts directly. Each script has help and structured output. See the linked skills for commands and examples.

Use Python and git. Optional renderers and remote metadata checks are not required to run the local audit.

## What each skill catches

| Skill | Why use it |
| --- | --- |
| [launch-check](skills/launch-check/SKILL.md) | Missing release essentials and failed local checks |
| [leak-scan](skills/leak-scan/SKILL.md) | Credential patterns, private paths and sensitive image metadata |
| [readme-proof](skills/readme-proof/SKILL.md) | Commands that fail in a fresh clone, wrong executable claims and broken local links |
| [demo-recording](skills/demo-recording/SKILL.md) | Unverified quickstarts, unsafe demo paths and oversized or unreadable recordings |
| [social-card](skills/social-card/SKILL.md) | Preview text overflow and invalid image dimensions |
| [launch-posts](skills/launch-posts/SKILL.md) | Stale evidence and drafts that still need venue review |

## Why

A quickstart that works only in the maintainer's checkout is not a reproducible quickstart. Removing a credential from the latest commit does not remove it from the repository's reachable history. A successful local image render does not establish that a repository host displays that image. Check the actual candidate rather than treating a checklist as proof.

Review commands before executing them. The fresh clone and stripped environment are not a security sandbox. A clean scan does not establish that a repository contains no private data; raster pixels, arbitrary binaries and unreachable objects require separate review. This pack never posts or uploads an artifact.

## Licence

[MIT](LICENSE).
