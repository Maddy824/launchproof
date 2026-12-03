---
name: launch-posts
description: Draft venue-specific launch plans using current executable README evidence. Use after the launch audit to plan posts without publishing or signing in.
---

# Launch posts

Run README proof against a committed candidate first, with evidence saved
outside the repository. Verify release availability separately.

```sh
python3 skills/launch-posts/scripts/launch_posts.py . --evidence /tmp/launch-evidence.json --topic developer
```

Or choose --venue repeatedly by id from [venues.json](references/venues.json).
The script rejects stale, failed or incomplete proof and only incorporates
explicitly verified claims and quickstart blocks. It writes launch-plan.md
with conservative draft shapes, source links and a spaced schedule. Use
--output for another untracked path; tracked files and their symlink or
hard-link aliases are refused.

Rule dates are unverified until someone checks the linked current rules.
Confirm the venue's eligibility, flair, posting limits, desired format and
actual URL before publication. There is no verified best posting window.
Complete maker placeholders in your own words; substantiate every added
claim before use. Confirm short-form length after inserting the public URL.

Never post automatically, sign in, vote, solicit votes or cross-post in
violation of a venue's rules. After launch, reply with specific evidence, turn
recurring questions into issues, and keep any contact follow-up private.
