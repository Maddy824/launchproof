"""Aggregate local readiness findings without concealing unknowns."""
import json
import os
from pathlib import Path
import re

from .common import LIMIT, dedupe_findings, env_for, finding_kinds, finish, git, guard_outputs, head, issue, parser, readme, result, run, safe_path, tool
from .leaks import scan
from .media import CARD_LIMIT, GIF_LIMIT, gif_info, png_info
from .proof import parse, verify
from .reviews import outputs_conflict


def check(repo, execute=False, timeout=45, remote=False, reviews=None):
    repo = repo.resolve()
    findings = []
    checks = {"pass": 0, "blocking": 0, "should fix": 0, "nice to have": 0}

    def add(ok, rule, severity, message, fix):
        if ok:
            checks["pass"] += 1
        else:
            findings.append(issue(rule, severity, message, fix))
            checks[severity] += 1

    path = readme(repo)
    text = path.read_text(encoding="utf-8", errors="replace") if path and path.stat().st_size <= LIMIT else ""
    prose, _, _, _ = parse(text)
    early = [(n, line.strip()) for n, line in prose if n <= 12]
    intro = any(len(line) >= 15 and not line.startswith(("#", "![", "[!", "<", "|", "- ", ">")) for _, line in early)
    add(intro, "one-line-pitch", "blocking", "No clear project description near the beginning of the README", "Add a short factual sentence after the title.")
    images = [m.group(1) for _, line in early for m in re.finditer(r"!\[[^\]]*\]\(([^\s)]+)", line)]
    real_demo = False
    for name in images:
        try:
            candidate = safe_path(repo, name)
            if candidate.is_file() and candidate.suffix.lower() == ".gif" and candidate.stat().st_size <= GIF_LIMIT:
                info = gif_info(candidate.read_bytes())
                real_demo |= info["frames"] > 1 and info["width"] >= 680 and info["height"] >= 300
            elif candidate.is_file() and candidate.suffix.lower() == ".png" and candidate.stat().st_size <= LIMIT:
                # A screenshot can demonstrate a web GUI; visual review remains manual.
                info = png_info(candidate.read_bytes())
                real_demo |= info["width"] >= 680 and info["height"] >= 300
        except (ValueError, OSError, IndexError):
            pass
    add(real_demo, "demo", "blocking", "No checked local demo image in the first README section", "Record the quickstart or add a real screenshot with readable dimensions.")
    add(any((repo / x).is_file() for x in ("LICENSE", "LICENSE.md", "COPYING", "LICENCE")), "licence", "blocking", "Licence file missing", "Choose and include a licence before publishing.")
    add((repo / "CONTRIBUTING.md").is_file(), "contributing", "nice to have", "Contribution guide missing", "Explain how to report and test changes.")
    add((repo / ".github/ISSUE_TEMPLATE").is_dir(), "issue-templates", "nice to have", "Issue templates missing", "Add a focused bug report template if useful.")
    card = repo / "assets/social-card.png"
    card_ok = False
    try:
        if card.is_file() and card.stat().st_size <= CARD_LIMIT:
            info = png_info(card.read_bytes())
            card_ok = (info["width"], info["height"]) == (1280, 640)
    except (ValueError, OSError):
        pass
    add(card_ok, "social-card", "should fix", "No valid local social card at assets/social-card.png", "Render a card and review it before manual upload.")
    add(False, "social-preview-upload", "should fix", "Remote social preview is not verified", "Inspect repository Settings > General > Social preview after upload.")
    workflows = list((repo / ".github/workflows").glob("*.y*ml"))
    add(bool(workflows), "ci-config", "should fix", "No CI workflow found", "Add a workflow that runs the clean-clone quickstart and tests.")
    if (repo / "package.json").is_file():
        add(any((repo / name).is_file() for name in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")),
            "node-lockfile", "should fix", "No package-manager lockfile found", "Commit the lockfile used by CI and test a clean dependency install.")
    revision = head(repo)
    tags = git(repo, "tag", "--points-at", "HEAD")[1].decode().splitlines() if revision else []
    add(any(re.fullmatch(r"v?\d+\.\d+\.\d+(?:[-+].+)?", tag) for tag in tags), "release-tag", "should fix", "No version tag at the checked revision", "Cut and test a local version tag before release.")
    gh = tool("gh")
    if not remote:
        add(False, "remote-metadata", "should fix", "Remote description, topics and CI result not checked (offline)", "After creating a remote, explicitly request a read-only check or verify manually.")
    elif not gh:
        add(False, "remote-metadata", "should fix", "gh unavailable", "Check remote metadata and CI manually.")
    elif not git(repo, "remote")[1].strip():
        add(False, "remote-metadata", "should fix", "No remote configured", "Verify description, topics and CI when the repository exists.")
    else:
        env = env_for()
        env.update(HOME=os.environ.get("HOME", os.devnull), GH_PROMPT_DISABLED="1", GH_NO_UPDATE_NOTIFIER="1")
        code, out, _ = run([gh, "repo", "view", "--json", "description,repositoryTopics"], cwd=repo, env=env, timeout=timeout)
        try:
            data = json.loads(out) if code == 0 else {}
        except ValueError:
            data = {}
        add(bool(data.get("description")), "remote-description", "should fix", "Remote description absent or unavailable", "Set a concise verified description.")
        add(bool(data.get("repositoryTopics")), "remote-topics", "should fix", "Remote topics absent or unavailable", "Set relevant topics.")
        code, out, _ = run([gh, "run", "list", "--commit", revision or "", "--json", "headSha,status,conclusion"], cwd=repo, env=env, timeout=timeout)
        try:
            rows = json.loads(out) if code == 0 else []
        except ValueError:
            rows = []
        green = bool(rows) and all(r.get("headSha") == revision and r.get("status") == "completed" and r.get("conclusion") == "success" for r in rows)
        add(green, "remote-ci", "should fix", "Successful CI at this revision not confirmed", "Inspect required runs for the exact release commit.")
    coverage = {}
    leak, proof = scan(repo), verify(repo, execute, timeout, reviews=reviews)
    for audit in (leak, proof):
        coverage[audit["tool"]] = audit.get("coverage", "Not available")
        if not audit["findings"]:
            checks["pass"] += 1
        for finding in audit["findings"]:
            copied = dict(finding)
            copied["rule"] = audit["tool"] + ":" + copied["rule"]
            copied["kinds"] = [audit["tool"] + ":" + k for k in finding_kinds(finding)]
            findings.append(copied)
    findings = dedupe_findings(findings)
    for severity in ("blocking", "should fix", "nice to have"):
        checks[severity] = sum(f["severity"] == severity for f in findings)
    return result("launch-check", findings, scores=checks, revision=revision,
                  **({"claims": proof["claims"]} if reviews is not None else {}),
                  coverage={**coverage, "remote metadata requested": remote,
                            "scope": "Counts are findings, not a probability of launch success."},
                  next_steps=["Rotate or revoke credential findings first.", "Fix blockers, commit the candidate, and rerun in a clean clone.",
                              "Review visual artifacts and remote repository settings; confirm CI and release.",
                              "Verify current venue rules and draft only from the current proof. Publish manually."])


def main():
    p = parser("launch-check", "Run the local publication readiness gate.")
    p.add_argument("--run", action="store_true", help="execute reviewed, trusted README commands")
    p.add_argument("--timeout", type=int, default=45)
    p.add_argument("--remote", action="store_true", help="explicitly allow read-only gh metadata and CI queries")
    p.add_argument("--output", type=Path, help="Markdown report (default: LAUNCH-REPORT.md in repo)")
    p.add_argument("--no-report", action="store_true", help="do not write a report file")
    p.add_argument("--reviews", type=Path, help="manual review records outside the repository")
    a = p.parse_args()
    if a.timeout < 1:
        p.error("timeout must be positive")
    report = None if a.no_report else a.output or a.repo / "LAUNCH-REPORT.md"
    guard_outputs(p, a.repo, (report,))
    conflict = outputs_conflict(a.repo, a.reviews, (report,))
    if conflict:
        p.error("report path must differ from reviews and attachments")
    if conflict is None:
        report = None
    data = check(a.repo, a.run, a.timeout, a.remote, a.reviews)
    guard_outputs(p, a.repo, (report,))
    conflict = outputs_conflict(a.repo, a.reviews, (report,))
    if conflict:
        p.error("report path must differ from reviews and attachments")
    if conflict is None:
        report = None
    return finish(a, data, report)
