# launch-check

**Status: blocked**

Checked revision: `6bd6843817b066ba52767cc07f56ed0f988cff81`

- **blocking / demo**: No checked local demo image in the first README section — Record the quickstart or add a real screenshot with readable dimensions.
- **should fix / social-card**: No valid local social card at assets/social-card.png — Render a card and review it before manual upload.
- **should fix / social-preview-upload**: Remote social preview is not verified — Inspect repository Settings > General > Social preview after upload.
- **should fix / release-tag**: No version tag at the checked revision — Cut and test a local version tag before release.
- **should fix / remote-metadata**: Remote description, topics and CI result not checked (offline) — After creating a remote, explicitly request a read-only check or verify manually.

## Coverage

"Local checks and optional read-only remote metadata; counts are findings, not a probability of launch success."

## Next Steps

- Rotate or revoke credential findings first.
- Fix blockers, commit the candidate, and rerun in a clean clone.
- Review visual artifacts and remote repository settings; confirm CI and release.
- Verify current venue rules and draft only from the current proof. Publish manually.

## Scores

{"blocking": 1, "nice to have": 0, "pass": 7, "should fix": 4}
