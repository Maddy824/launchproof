"""Offline acceptance gate. Expected fixture failures must be observed."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills/launch-check/scripts"))
sys.path.insert(0, str(ROOT / "examples"))
from launchproof.check import check
from launchproof.common import files, finding_kinds, git, head, run
from run_fixture import materialize


def policy():
    # Split prohibited vocabulary so this policy does not match its own source.
    terms = ["cla" + "ude", "co" + "dex", "anth" + "ropic", "open" + "ai",
             "chat" + "gpt", "ai-" + "generated", "g" + "pt-",
             "co-" + "authored-by"]
    forbidden = re.compile("|".join(re.escape(t) for t in terms), re.I)
    personal = re.compile(r"\x2fUsers\x2f|\x2fhome\x2f|[A-Za-z]:\\+Users\\+", re.I)
    emails = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
    allowed_email = "94164709+Maddy824" + chr(64) + "users.noreply.github.com"
    allowed_folder = "." + "cla" + "ude-plugin"
    violations = []
    names = files(ROOT)
    for name in names:
        path = ROOT / name
        if not path.is_file() or path.is_symlink():
            violations.append("non-regular candidate: " + name)
            continue
        content = path.read_bytes().decode("utf-8", "replace")
        normalized_name = name.replace(allowed_folder + "/", "manifest/")
        if forbidden.search(content) or personal.search(content) or any(e != allowed_email for e in emails.findall(content)) or forbidden.search(normalized_name):
            violations.append("policy match in " + normalized_name)
    code, log, _ = git(ROOT, "log", "--all", "--format=%B")
    if code:
        violations.append("git log could not be read")
    log_text = log.decode("utf-8", "replace")
    if forbidden.search(log_text) or personal.search(log_text) or any(e != allowed_email for e in emails.findall(log_text)):
        violations.append("policy match in git log")
    code, trailers, _ = git(ROOT, "log", "--all", "--format=%(trailers:only)")
    if code or trailers.strip():
        violations.append("git log trailer check failed")
    code, refs, _ = git(ROOT, "for-each-ref", "--format=%(refname)")
    if code or forbidden.search(refs.decode("utf-8", "replace")):
        violations.append("ref name check failed")
    return violations, "tracked and nonignored candidate files" if head(ROOT) else "unborn repository: nonignored candidate files; no committed history"


def frontmatter():
    skills = sorted((ROOT / "skills").glob("*/SKILL.md"))
    failures = []
    if len(skills) != 6:
        failures.append("expected six skills")
    for path in skills:
        text = path.read_text(encoding="utf-8")
        match = re.match(r"\A---\nname: ([a-z0-9-]+)\ndescription: ([^\n]+)\n---\n", text)
        if (not match or match.group(1) != path.parent.name or len(match.group(2)) > 1024
                or len(text.splitlines()) > 250):
            failures.append(path.parent.name)
    return failures


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--json", action="store_true")
    a = p.parse_args()
    checks = []

    def record(label, ok, detail=""):
        checks.append({"check": label, "passed": bool(ok), "detail": detail})

    tests = subprocess.run([sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py", "-v"],
                           cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    summary = re.search(r"Ran (\d+) tests?", tests.stdout)
    record("unit tests", tests.returncode == 0, summary.group(0) if summary else "no test summary")
    if tests.returncode:
        print(tests.stdout, file=sys.stderr)
    scripts = sorted((ROOT / "skills").glob("*/scripts/*.py")) + [
        ROOT / "examples/run_fixture.py", ROOT / "examples/fixture-app/app.py", ROOT / "tests/acceptance.py"]
    for entry in scripts:
        code, _, _ = run([sys.executable, "-B", str(entry), "--help"], cwd=ROOT)
        record(entry.relative_to(ROOT).as_posix() + " --help", code == 0)
    record("accept.sh --help", run([str(ROOT / "accept.sh"), "--help"], cwd=ROOT)[0] == 0)

    with tempfile.TemporaryDirectory(prefix="launchproof-accept-") as tmp:
        fixture = Path(tmp) / "fixture-app"
        materialize(fixture)
        scenarios = [
            ("launch-check", ["--run", "--no-report"], {"demo", "licence", "leak-scan:vcs-token", "readme-proof:quickstart-failed"}),
            ("leak-scan", [], {"vcs-token", "home-path"}),
            ("readme-proof", ["--run"], {"wrong-claim", "quickstart-failed", "broken-link"}),
        ]
        for name, options, expected in scenarios:
            script = ROOT / "skills" / name / "scripts" / (name.replace("-", "_") + ".py")
            code, out, _ = run([sys.executable, "-B", str(script), str(fixture), "--json", *options], cwd=ROOT, timeout=90)
            try:
                data = json.loads(out)
                observed = {kind for f in data["findings"] for kind in finding_kinds(f)}
                ok = code == 1 and data["status"] == "blocked" and expected <= observed
            except (ValueError, KeyError, TypeError):
                ok = False
                observed = set()
            record(name + " fixture", ok, "observed: " + ", ".join(sorted(expected & observed)))
    own = check(ROOT)
    blockers = [f["rule"] for f in own["findings"] if f["severity"] == "blocking"]
    record("repository launch check (offline)", own["status"] != "blocked" and not blockers,
           ", ".join(blockers) if blockers else "no blocking findings")
    violations, coverage = policy()
    record("publication policy", not violations, coverage + ("; " + "; ".join(violations) if violations else ""))
    invalid = frontmatter()
    record("skill frontmatter", not invalid, ", ".join(invalid))
    ok = all(c["passed"] for c in checks)
    if a.json:
        print(json.dumps({"status": "pass" if ok else "fail", "checks": checks}, indent=2))
    else:
        for c in checks:
            print(("PASS" if c["passed"] else "FAIL") + " " + c["check"] + (": " + c["detail"] if c["detail"] else ""))
        print("ACCEPTANCE " + ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
