#!/usr/bin/env python3
"""Run real checks against a disposable, deliberately broken repository."""
import argparse
import json
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills/launch-check/scripts"))
from launchproof.check import check
from launchproof.common import finding_kinds, git


def materialize(target, source=None):
    shutil.copytree(source or ROOT / "examples/fixture-app", target, ignore=shutil.ignore_patterns("__pycache__"))
    for args in (("init", "-q"), ("add", "--", "."),
                 ("-c", "user.name=Synthetic Fixture", "-c", "user.email=fixture" + chr(64) + "example.invalid",
                  "-c", "commit.gpgsign=false", "commit", "-qm", "Fixture")):
        code, _, _ = git(target, *args)
        if code:
            raise RuntimeError("Could not create fixture repository")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--json", action="store_true")
    p.add_argument("--fixture-dir", type=Path, help="create and retain the fixture in a new directory")
    args = p.parse_args()
    try:
        if args.fixture_dir:
            repo = args.fixture_dir.resolve()
            materialize(repo)
            report = check(repo, execute=True)
        else:
            with tempfile.TemporaryDirectory(prefix="launchproof-fixture-") as tmp:
                repo = Path(tmp) / "fixture"
                materialize(repo)
                report = check(repo, execute=True)
    except (OSError, RuntimeError):
        print(json.dumps({"status": "error"}) if args.json else "Fixture setup failed.")
        return 1
    rules = {k for f in report["findings"] for k in finding_kinds(f)}
    expected = {
        "leak-scan:vcs-token": "synthetic credential",
        "leak-scan:home-path": "synthetic home path",
        "readme-proof:wrong-claim": "wrong claim",
        "readme-proof:quickstart-failed": "broken quickstart",
        "readme-proof:broken-link": "broken link",
    }
    ok = set(expected) <= rules and report["status"] == "blocked"
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for rule, label in expected.items():
            print(("Caught: " if rule in rules else "Missed: ") + label)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
