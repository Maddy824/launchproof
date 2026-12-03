---
name: social-card
description: Render and validate a local repository preview image from reviewed project text. Use when preparing a custom social link preview for publication.
---

# Social card

Use a short, checked project description instead of invented metrics.

```sh
python3 skills/social-card/scripts/social_card.py . --name Project --pitch "A short reviewed description" --tag developer --style editorial
```

Choose terminal (dark) or editorial (light). The local HTML contains no
external fonts or images. A compatible installed headless browser measures
text within the safe area before rendering. It checks the generated PNG
dimensions and file size; a rendering failure never produces a stand-in.
Output defaults to assets/social-card.png; use --output for another relative PNG.
Tracked destinations and their symlink or hard-link aliases are refused. Render
to an untracked path and review before replacing a tracked card.

Visually review the real card. Upload it by hand in repository Settings >
General > Social preview; this pack does not have an upload operation.
A rendered local file does not establish that the remote preview is set.
