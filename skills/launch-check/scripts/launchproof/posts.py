"""Conservative launch drafts using current local execution evidence."""
import datetime
import json
from pathlib import Path

from .common import digest, dirty, finish, guard_outputs, head, issue, parser, protect_outputs, readme, result
from .leaks import PATTERNS, scan
from .proof import parse

VENUES = Path(__file__).resolve().parents[3] / "launch-posts" / "references" / "venues.json"


def draft(repo, evidence_path, wanted, topics, output):
    repo = repo.resolve()
    findings = []
    try:
        path = readme(repo)
        if path is None:
            raise ValueError
        evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
        revision = head(repo)
        if (not revision or dirty(repo) or evidence.get("tool") != "readme-proof"
                or evidence.get("status") == "blocked" or revision != evidence.get("revision")
                or digest(path.read_bytes()) != evidence.get("readme_sha256")
                or not evidence.get("coverage", {}).get("fresh_local_clone")):
            raise ValueError
        _, blocks, contracts, _ = parse(path.read_text(encoding="utf-8"))
        verified = {row["claim_sha256"] for row in evidence["claims"] if row["status"] == "verified"}
        claims = [c["claim"] for c in contracts if digest(c["claim"].encode()) in verified]
        checked_steps = {r.get("code_sha256") for r in evidence["steps"] if r["status"] == "verified"}
        commands = ["\n".join(b["code"]) for b in blocks if digest("\n".join(b["code"]).encode()) in checked_steps]
        if not claims or not commands:
            raise ValueError
        text = "\n".join(claims + commands)
        if any(p.search(text) for p in PATTERNS.values()):
            raise ValueError
        if scan(repo)["status"] == "blocked":
            raise ValueError
        venues = json.loads(VENUES.read_text(encoding="utf-8"))
    except (ValueError, KeyError, TypeError, OSError):
        return result("launch-posts", [issue("evidence", "blocking", "Current reviewed executable claim and quickstart evidence required", "Run readme-proof --run --evidence outside the clean repo; add claim contracts and fix all blockers.")])
    selected = [v for v in venues if v["id"] in wanted] if wanted else [v for v in venues if set(v["topics"]) & set(topics)][:4]
    if not selected or set(wanted) - {v["id"] for v in venues}:
        return result("launch-posts", [issue("venues", "blocking", "No matching venue selected", "Choose a venue explicitly or supply relevant topics.")])
    # Drafts remain incomplete until the maker verifies the destination URL and current rules.
    lines = ["# Launch plan — drafts only", "", "Evidence revision: `" + revision + "`",
             "", "Do not publish yet. Recheck the linked rules, eligibility, frequency limits, flair, and the final public URL.",
             "No posting time is claimed optimal. Suggested spacing is one venue per day.", ""]
    for index, v in enumerate(selected):
        lines.extend(["## " + v["name"], "", "Suggested date: " + str(datetime.date.today() + datetime.timedelta(days=index)),
                      "Rule source: " + v["source_url"], "Last checked: " + (v["last_checked"] or "not verified"),
                      "Review checklist: " + v["rules_summary"], "Format to confirm: " + v["required_format"],
                      "Self-promotion: " + v["self_promotion_limits"], "Posting window: " + v["best_posting_window"],
                      "", "**Draft**", ""])
        if v["id"] == "x":
            short = next((claim for claim in claims if len(claim) <= 200), None)
            lines.extend([short or "[Maker: add a concise executable claim and verify it]",
                          "[Maker: insert and test the public project URL]", ""])
            continue
        if v["id"] == "hn":
            lines.extend(["Title: Show HN: " + claims[0], ""])
        else:
            lines.extend(["Title: " + claims[0], ""])
        if v["id"] == "reddit-python":
            lines.extend(["### What My Project Does", "", *claims, "", "### Target Audience", "",
                          "[Maker: state the actual audience]", "", "### Comparison", "",
                          "[Maker: compare only against tested alternatives]", ""])
        else:
            if v["id"] == "devto":
                lines.extend(["### What it does", ""])
            lines.extend(claims + [""])
        if v["id"] not in ("linkedin", "producthunt"):
            lines.extend(["Try it:", "", *["```sh\n" + c + "\n```" for c in commands], ""])
        if v["id"] == "devto":
            lines.extend(["### Limitations", "", "[Maker: describe actual limitations and the environment you tested]", ""])
        if v["id"] == "producthunt":
            lines.extend(["Maker comment:", "", "[Maker: explain the problem, who benefits and how to try it]", ""])
        lines.extend(["[Maker: insert and test the public project URL]", "What would make this more useful in your workflow?", ""])
        if v["id"] == "hn":
            lines.extend(["First comment (maker):", "", "[Maker: describe the motivation and actual limitations in your own words]", ""])
    lines.extend(["## After launch", "", "- Reply with concrete, verified answers; acknowledge limits.",
                  "- Turn recurring questions and reproducible bugs into issues.",
                  "- Keep a private follow-up log only with appropriate consent. Never ask for votes.", ""])
    try:
        protect_outputs(repo, (output,))
    except ValueError as exc:
        return result("launch-posts", [issue("output-path", "blocking", str(exc), "Choose an untracked output path.")])
    try:
        output.write_text("\n".join(lines), encoding="utf-8")
    except OSError:
        return result("launch-posts", [issue("draft-write", "blocking", "Could not save draft plan", "Choose a writable output path.")])
    findings.append(issue("venue-review", "should fix", "Drafts saved; venue rules and public destination remain unverified", "Complete maker placeholders, check the current rules, and publish manually."))
    return result("launch-posts", findings, artifacts=[{"drafts": len(selected)}])


def main():
    p = parser("launch-posts", "Write launch draft plans; never sign in, publish or vote.")
    p.add_argument("--evidence", required=True, type=Path)
    p.add_argument("--venue", action="append", default=[], help="venue id (see references/venues.json); repeatable")
    p.add_argument("--topic", action="append", default=[], help="matching venue topic; repeatable")
    p.add_argument("--output", type=Path)
    a = p.parse_args()
    output = a.output or a.repo / "launch-plan.md"
    guard_outputs(p, a.repo, (output,))
    return finish(a, draft(a.repo, a.evidence, a.venue, a.topic, output))
