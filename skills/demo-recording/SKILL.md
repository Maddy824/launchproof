---
name: demo-recording
description: Record a checked README quickstart using a local terminal renderer and validate the resulting GIF and tape. Use when adding or updating README media before launch.
---

# Demo recording

After reviewing the quickstart and committing the candidate:

```sh
python3 skills/demo-recording/scripts/demo_recording.py . --run
```

The script reruns proof, then clones into a neutral temporary working directory,
writes and scans a VHS tape, and attempts a real GIF render. An installed
asciinema and agg pair is a fallback. No placeholder replaces a failed render.
By default the relative outputs are assets/demo.gif and assets/demo.tape.
Choose untracked relative paths with --output and --tape. Tracked files
and their symlink or hard-link aliases are refused, including the cast output
when one is generated. Git administrative paths are refused, and generated
artifacts must have distinct destinations. Multiply linked outputs are refused. Review the new recording before replacing tracked media.

Review the resulting clip from beginning to end before adding the README
image: font size, timing, usernames, paths, secret values and output.
The scanner cannot read pixels. Keep the clip under the script's size target
and near its recommended duration. If the renderer is unavailable or blocked,
record the skip and do not add a broken image link.

For web tools, capture real screenshots of a clean local app run in a
headless browser. Use synthetic inputs, inspect the actual pixels, and save a
readable screenshot or short sequence beside the README. Do not simulate an
app's successful output.
