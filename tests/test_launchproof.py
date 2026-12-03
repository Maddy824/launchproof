"""Regression tests with disposable, synthetic repositories and media bytes."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
from threading import Event
import unittest
from unittest.mock import patch
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills/launch-check/scripts"))
sys.path.insert(0, str(ROOT / "examples"))
from launchproof.check import check
from launchproof.automatic import file_command, test_command, test_total
from launchproof.common import digest, finding_kinds, git, head, markdown, protect_outputs, readme, run, safe_path
from launchproof.leaks import scan
from launchproof.media import card_html, demo, gif_info, make_tape, png_info, social
from launchproof.posts import draft
from launchproof.proof import parse, verify
from launchproof.reviews import outputs_conflict
from launchproof import reviews as manual
from launchproof.reviews import checksum, new_record
from run_fixture import materialize


def rules(report):
    return {kind for f in report["findings"] for kind in finding_kinds(f)}


def commit(repo, message="Synthetic change"):
    for args in (("add", "--", "."), ("-c", "user.name=Synthetic Fixture", "-c",
                 "user.email=fixture" + chr(64) + "example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", message)):
        code, _, _ = git(repo, *args)
        if code:
            raise RuntimeError("Synthetic commit failed")


def readme_with(claim="The example returns 2.", expect="2", blocks=None):
    contract = json.dumps({"claim": claim, "command": "printf 2", "expect": expect})
    return ("# Example\n\nA small synthetic application.\n\n" + claim + "\n<!-- launchproof: " +
            contract + " -->\n\n## Quickstart\n\n" + (blocks or "```sh\nprintf ok\n```\n"))


def png_chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def png(width=2, height=2, extra=b""):
    return (b"\x89PNG\r\n\x1a\n" +
            png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) +
            extra + png_chunk(b"IDAT", zlib.compress(b"\0" * ((width * 3 + 1) * height))) +
            png_chunk(b"IEND", b""))


def gif():
    # Minimal synthetic frames for parser tests only.
    header = b"GIF89a" + struct.pack("<HHBBB", 800, 400, 0, 0, 0)
    frame = (b"\x21\xf9\x04\x00" + struct.pack("<H", 600) + b"\0\0" +
             b"\x2c" + struct.pack("<HHHHB", 0, 0, 1, 1, 0) + b"\x02\x02\x44\x01\x00")
    return header + frame + frame + b"\x3b"


class RepoTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="launchproof-test-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        self.assertEqual(git(self.repo, "init", "-q")[0], 0)

    def create(self, text=None):
        (self.repo / "README.md").write_text(text or readme_with(), encoding="utf-8")
        commit(self.repo)

    def token(self, letter="Q"):
        return "ghp_" + letter * 36


class LeakTests(RepoTest):
    def test_history_deleted_on_other_branch_and_index(self):
        self.create()
        old_branch = git(self.repo, "branch", "--show-current")[1].decode().strip()
        self.assertEqual(git(self.repo, "checkout", "-qb", "historical")[0], 0)
        (self.repo / "removed.txt").write_text(self.token(), encoding="utf-8")
        (self.repo / ".env").write_text("SYNTHETIC=1", encoding="utf-8")
        commit(self.repo)
        (self.repo / "removed.txt").unlink()
        (self.repo / ".env").unlink()
        commit(self.repo)
        self.assertEqual(git(self.repo, "checkout", "-q", old_branch)[0], 0)
        (self.repo / "staged.txt").write_text(self.token("R"), encoding="utf-8")
        self.assertEqual(git(self.repo, "add", "staged.txt")[0], 0)
        (self.repo / "staged.txt").write_text("clean", encoding="utf-8")
        report = scan(self.repo)
        self.assertEqual(report["status"], "blocked")
        self.assertIn("env-file", rules(report))
        paths = {f.get("path") for f in report["findings"] if f["rule"] == "vcs-token"}
        self.assertEqual(paths, {"removed.txt", "staged.txt"})
        self.assertNotIn(self.token(), json.dumps(report))
        self.assertNotIn(self.token("R"), json.dumps(report))

    def test_exact_allowlist_does_not_hide_new_values_or_paths(self):
        self.create()
        value = self.token()
        (self.repo / "synthetic.txt").write_text(value, encoding="utf-8")
        (self.repo / ".launchproof-allowlist.json").write_text(json.dumps([{
            "path": "synthetic.txt", "rule": "vcs-token", "sha256": digest(value.encode()), "reason": "fixture"
        }]), encoding="utf-8")
        commit(self.repo)
        self.assertNotIn("vcs-token", rules(scan(self.repo)))
        (self.repo / "other.txt").write_text(value, encoding="utf-8")
        (self.repo / "synthetic.txt").write_text(self.token("R"), encoding="utf-8")
        report = scan(self.repo)
        self.assertEqual({f["path"] for f in report["findings"] if f["rule"] == "vcs-token"},
                         {"synthetic.txt", "other.txt"})

    def test_image_recording_and_private_host(self):
        self.create()
        # IFD0 containing a GPS and camera-owner tag (no personal values).
        tiff = b"II" + struct.pack("<HIH", 42, 8, 2)
        tiff += struct.pack("<HHII", 0x8825, 4, 1, 0) + struct.pack("<HHII", 0xA430, 2, 1, 0) + struct.pack("<I", 0)
        (self.repo / "image.png").write_bytes(png(extra=png_chunk(b"eXIf", tiff)))
        jpeg_payload = b"Exif\0\0" + tiff
        (self.repo / "image.jpg").write_bytes(b"\xff\xd8\xff\xe1" + struct.pack(">H", len(jpeg_payload)+2) + jpeg_payload + b"\xff\xd9")
        home = chr(47) + "Users" + chr(47) + "synthetic"
        cast = json.dumps({"version": 2}) + "\n" + json.dumps([0, "o", home[:6]]) + "\n" + json.dumps([1, "o", home[6:]])
        (self.repo / "demo.cast").write_text(cast, encoding="utf-8")
        (self.repo / "site.svg").write_text("<svg>dev" + ".internal</svg>", encoding="utf-8")
        (self.repo / "notes.txt").write_text("person" + chr(64) + "example.invalid", encoding="utf-8")
        report = scan(self.repo)
        self.assertTrue({"image-metadata", "home-path", "internal-host", "email"} <= rules(report))
        self.assertEqual({f["path"] for f in report["findings"] if f["rule"] == "image-metadata"}, {"image.png", "image.jpg"})
        self.assertNotIn(home, json.dumps(report))

    def test_large_objects_and_shallow_history_are_incomplete(self):
        self.create()
        (self.repo / "big.txt").write_text("a" * 1024, encoding="utf-8")
        commit(self.repo)
        self.assertIn("unscanned-file", rules(scan(self.repo, max_bytes=512)))
        shallow = self.base / "shallow"
        self.assertEqual(git(self.repo, "clone", "-q", "--depth", "1", self.repo.as_uri(), str(shallow))[0], 0)
        self.assertIn("history-incomplete", rules(scan(shallow)))

    def test_symlink_target_is_not_read(self):
        self.create()
        outside = self.base / "outside.txt"
        outside.write_text(self.token(), encoding="utf-8")
        (self.repo / "pointer").symlink_to(outside)
        report = scan(self.repo)
        self.assertNotIn("vcs-token", rules(report))

    def test_overlapping_detectors_and_repeated_locations_are_one_finding(self):
        self.create()
        value = "AI" + "za" + "0123456789abcdefghijklmnopqrstuvwxyz"[:35]
        data = "api_key = " + value + "\napi_key = " + value + "\n"
        (self.repo / "settings.txt").write_text(data, encoding="utf-8")
        commit(self.repo)
        for report, prefix in ((scan(self.repo), ""), (check(self.repo), "leak-scan:")):
            findings = [f for f in report["findings"] if f.get("path") == "settings.txt"]
            self.assertEqual(len(findings), 1, findings)
            row = findings[0]
            self.assertEqual(set(row["kinds"]), {prefix + "cloud-key", prefix + "entropy"})
            self.assertEqual(row["location_count"], 4)  # two lines, working plus committed blob
            self.assertEqual({m["fingerprint"] for m in row["matches"]}, {digest(value.encode())})
            self.assertNotIn(value, json.dumps(report))
        (self.repo / ".launchproof-allowlist.json").write_text(json.dumps([{
            "path": "settings.txt", "rule": "cloud-key", "sha256": digest(value.encode()), "reason": "synthetic"
        }]), encoding="utf-8")
        row = next(f for f in scan(self.repo)["findings"] if f.get("path") == "settings.txt")
        self.assertEqual(row["kinds"], ["entropy"])

    def test_entropy_and_provider_patterns(self):
        self.create()
        (self.repo / "settings.txt").write_text("api_key = " + "A8sK3mP7vQ2wR9zY4hT6nU5dE1bF" + "\n" +
                                               "sk_" + "test_" + "F"*20 + "\n" +
                                               "AK" + "IA" + "A"*16, encoding="utf-8")
        self.assertTrue({"entropy", "payment-key", "cloud-key"} <= rules(scan(self.repo)))


class ProofTests(RepoTest):
    def test_correct_claim_and_stateful_fences(self):
        self.create(readme_with(blocks="```sh\nvalue=ok\nmkdir nested\ncd nested\n```\n\n```sh\ntest \"$value\" = ok && test \"$(basename \"$PWD\")\" = nested\n```\n"))
        data = verify(self.repo, execute=True)
        self.assertEqual(data["status"], "pass", data["findings"])
        self.assertTrue(data["coverage"]["fresh_local_clone"])
        self.assertEqual(data["claims"][0]["observed"], "2")
        self.assertEqual([s["status"] for s in data["steps"]], ["verified", "verified"])

    def test_bad_claim_link_image_and_quickstart(self):
        (self.repo / "corrupt.gif").write_bytes(b"not an image")
        self.create(readme_with(expect="3", blocks="```sh\nfalse\n```\n") +
                    "\n[Broken](missing.md)\n![Bad image](corrupt.gif)\n")
        data = verify(self.repo, execute=True)
        self.assertTrue({"wrong-claim", "broken-link", "quickstart-failed"} <= rules(data))
        self.assertEqual(data["claims"][0]["observed"], "2")
        self.assertEqual(sum(f["rule"] == "broken-link" for f in data["findings"]), 2)

    def test_uncontracted_number_and_unsupported_block(self):
        self.create("# Example\n\nThere are 9 widgets.\n\n## Quickstart\n```python\nprint(1)\n```\n")
        report = verify(self.repo)
        self.assertTrue({"unverified-claim", "unsupported-quickstart", "execution-required"} <= rules(report))
        self.assertEqual(report["status"], "review")
        unknown = next(f for f in report["findings"] if f["rule"] == "unverified-claim")
        self.assertIn('"There are 9 widgets."', unknown["message"])
        self.assertEqual(unknown["severity"], "should fix")

    def test_test_counts_and_explicit_file_command(self):
        (self.repo / "tests").mkdir()
        (self.repo / "tests/test_app.py").write_text(
            "import unittest\nclass App(unittest.TestCase):\n"
            "    def test_one(self): self.assertTrue(True)\n"
            "    def test_two(self): self.assertTrue(True)\n", encoding="utf-8")
        self.create("# Example\n\nThere are 2 tests.\nThere are 3 tests.\n"
                    "There are 2 files (`git ls-files | wc -l`).\nThere are 9 files.\n"
                    "\n## Quickstart\n```sh\nprintf ok\n```\n\n## Tests\n"
                    "Run `python3 -m unittest discover -s tests`.\n")
        without_run = verify(self.repo)
        self.assertTrue(all(r["status"] == "cannot check automatically" for r in without_run["claims"]))
        report = verify(self.repo, execute=True)
        rows = {r["line"]: r for r in report["claims"]}
        self.assertEqual(rows[3]["status"], "verified")
        self.assertEqual(rows[4]["status"], "wrong")
        self.assertEqual(rows[4]["observed"], "2")
        self.assertEqual(rows[5]["status"], "verified")
        self.assertEqual(rows[6]["status"], "cannot check automatically")
        self.assertEqual(report["status"], "review")
        self.assertTrue(all(f["severity"] == "should fix" for f in report["findings"]))

    def test_ambiguous_count_not_promoted(self):
        self.create("# Example\n\nAt least 2 tests.\n2 tests and 3 files.\n"
                    "\n## Quickstart\n```sh\nprintf ok\n```\n")
        report = verify(self.repo, execute=True)
        self.assertTrue(all(r["status"] == "cannot check automatically" for r in report["claims"]))

    def test_test_runner_recognition_and_summaries(self):
        examples = [
            ("pytest -q", "pytest", b"=== 5 passed in 0.11s ===", 5),
            ("python3 -m unittest discover", "unittest", b"Ran 4 tests in 0.01s\n\nOK\n", 4),
            ("npm test", "npm", b"Tests: 3 passed, 3 total\n", 3),
            ("npm run test", "npm", b"Tests  2 passed (2)\n", 2),
            ("cargo test", "cargo", b"test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n", 2),
            ("go test ./...", "go", b'{"Action":"pass","Package":"demo","Test":"TestOne"}\n', 1),
        ]
        for command, kind, output, count in examples:
            with self.subTest(command=command):
                self.assertEqual(test_command(command)[0], kind)
                self.assertEqual(test_total(kind, output), count)
        self.assertIn("-json", test_command("go test ./...")[1])
        self.assertIsNone(test_command("pytest | tee results"))
        self.assertIsNone(test_total("pytest", b"2 passed, 1 skipped in 0.1s"))
        self.assertIsNone(test_total("npm", b"Test Suites: 2 passed, 2 total"))
        self.assertEqual(file_command("There are 4 files:", ["find src -type f | wc -l"]), "find src -type f | wc -l")
        self.assertIsNone(file_command("There are 4 files.", ["find ../src -type f | wc -l"]))

    def test_version_claims_against_configured_support(self):
        workflows = self.repo / ".github/workflows"
        workflows.mkdir(parents=True)
        (workflows / "ci.yml").write_text("jobs:\n  test:\n    strategy:\n      matrix:\n        python-version: ['3.9', '3.12']\n", encoding="utf-8")
        (self.repo / "pyproject.toml").write_text('[project]\nrequires-python = ">=3.9"\n', encoding="utf-8")
        (self.repo / "package.json").write_text(json.dumps({"engines": {"node": ">=18 <23"}}), encoding="utf-8")
        self.create("# Example\n\nSupports Python 3.9 and 3.12.\nSupports Python 3.9+.\n"
                    "Supports Node.js 20.\nSupports Node.js 16.\nSupports Rust 1.82.\n"
                    "\n## Quickstart\n```sh\nprintf ok\n```\n")
        report = verify(self.repo, execute=True)
        self.assertEqual([r["status"] for r in report["claims"]],
                         ["verified", "verified", "verified", "wrong", "cannot check automatically"])
        self.assertEqual(report["status"], "review")
        self.assertEqual(report["claims"][0]["method"], "configuration consistency only")
        (self.repo / "pyproject.toml").unlink()
        commit(self.repo)
        self.assertEqual(verify(self.repo)["claims"][0]["status"], "verified")
        self.assertEqual(verify(self.repo)["claims"][1]["status"], "cannot check automatically")

    def test_proof_quotes_are_trimmed_and_redacted_and_locations_deduped(self):
        value = self.token()
        self.create("# Example\n\nThere are 9 widgets. " + value + " " + "a" * 200 + "\n"
                    "There are 8 widgets. [Broken](missing.md) [Also broken](other.md)\n"
                    "There are 7 widgets. " + "b" * 200 + "\n"
                    "\n## Quickstart\n```sh\nprintf ok\n```\n")
        report = verify(self.repo, execute=True)
        self.assertNotIn(value, json.dumps(report))
        self.assertIn("withheld", report["claims"][0]["claim"])
        self.assertTrue(any(c["claim"].endswith('..."') for c in report["claims"]))
        row = next(f for f in report["findings"] if f.get("line") == 4)
        self.assertEqual(set(finding_kinds(row)), {"broken-link", "unverified-claim"})
        self.assertEqual(row["severity"], "blocking")


    def test_dirty_tree_and_stale_evidence(self):
        self.create()
        baseline = verify(self.repo, execute=True)
        evidence = self.base / "evidence.json"
        evidence.write_text(json.dumps(baseline), encoding="utf-8")
        (self.repo / "untracked").write_text("change", encoding="utf-8")
        self.assertIn("snapshot", rules(verify(self.repo, execute=True)))
        self.assertEqual(draft(self.repo, evidence, ["hn"], [], self.base / "plan.md")["status"], "blocked")
        commit(self.repo)
        self.assertEqual(draft(self.repo, evidence, ["hn"], [], self.base / "plan.md")["status"], "blocked")

    def test_timeout_and_redacted_command_output(self):
        sentinel = "SYNTHETIC_OUTPUT_SHOULD_NOT_APPEAR"
        self.create(readme_with(blocks="```sh\nprintf " + sentinel + "\nsleep 5\n```\n"))
        report = verify(self.repo, execute=True, timeout=1)
        self.assertIn("quickstart-failed", rules(report))
        self.assertNotIn(sentinel, json.dumps(report))

    def test_anchor_and_contract_validation(self):
        self.create(readme_with() + "\n[OK](#quickstart)\n[Missing](#does-not-exist)\n<!-- launchproof: invalid -->\n")
        report = verify(self.repo, execute=True)
        self.assertTrue({"broken-link", "claim-contract"} <= rules(report))
        self.assertEqual(sum(f["rule"] == "broken-link" for f in report["findings"]), 1)

    def test_external_links_are_unknown_offline(self):
        self.create(readme_with() + "\n[External](https://example.invalid/guide)\n")
        self.assertIn("external-links", rules(verify(self.repo, execute=True)))


class ReviewTests(RepoTest):
    claim = "Works in 9 environments."

    def setUp(self):
        super().setUp()
        self.reviews = self.base / "reviews.json"
        self.attachment = self.base / "observation.txt"
        self.attachment.write_text("Synthetic observation", encoding="utf-8")

    def prepare(self, claim=None, **kwargs):
        self.create(readme_with(**kwargs) + "\n" + (claim or self.claim) + "\n")

    def line(self, claim=None):
        return (self.repo / "README.md").read_text(encoding="utf-8").splitlines().index(claim or self.claim) + 1

    def audit(self, execute=True, **kwargs):
        return verify(self.repo, execute=execute, reviews=self.reviews, **kwargs)

    def approve(self, claim=None, **kwargs):
        return self.audit(approve=self.line(claim), reviewer="Fixture reviewer", **kwargs)

    def record(self):
        return json.loads(self.reviews.read_text(encoding="utf-8"))["reviews"][0]

    def state(self, report, claim=None):
        return next(r["state"] for r in report["claims"] if r.get("line") == self.line(claim))

    def test_approve_cli_and_current_record(self):
        self.prepare()
        self.assertEqual(self.audit(), verify(self.repo, execute=True))
        self.assertEqual(self.state(self.audit()), "unverified")
        self.assertIn("unverified-claim", rules(self.audit()))
        entry = ROOT / "skills/readme-proof/scripts/readme_proof.py"
        code, stdout, _ = run([sys.executable, "-B", str(entry), str(self.repo), "--run", "--json",
                               "--reviews", str(self.reviews), "--approve", str(self.line()),
                               "--reviewer", "Fixture reviewer", "--note", "Private observation",
                               "--attach", str(self.attachment)])
        self.assertEqual(code, 0)
        self.assertEqual(self.state(json.loads(stdout)), "manually verified")
        row = self.record()
        self.assertEqual(row["claim_sha256"], digest(self.claim.encode()))
        self.assertEqual(row["record_sha256"], checksum(row))
        self.assertEqual(row["context_sha256"], digest((self.repo / "README.md").read_bytes()))
        self.assertEqual(row["repository_sha256"], manual.repository_identity(self.repo))
        self.assertEqual(row["tree"], git(self.repo, "rev-parse", "HEAD^{tree}")[1].decode().strip())
        self.assertEqual(row["commit"], git(self.repo, "rev-parse", "HEAD")[1].decode().strip())
        self.assertEqual(row["readme"], "README.md")
        self.assertTrue(row["reviewed_at"].endswith("+00:00"))
        self.assertIsNotNone(datetime.fromisoformat(row["reviewed_at"]).utcoffset())
        self.assertEqual(row["evidence"][0]["sha256"], digest(self.attachment.read_bytes()))
        report = self.audit()
        self.assertEqual(self.state(report), "manually verified")
        self.assertEqual(report["claims"][0]["state"], "automatically proven")
        self.assertEqual(report["claims"][1]["status"], "cannot check automatically")
        self.assertNotIn("unverified-claim", rules(report))
        for output in (markdown(report), json.dumps(report)):
            self.assertIn("manually verified", output)
            self.assertIn("Fixture reviewer", output)
            self.assertIn(row["reviewed_at"], output)
            for private in (self.token(), "Private observation", str(self.attachment)):
                self.assertNotIn(private, output)
        self.assertEqual(scan(self.repo)["status"], "pass")
        cli = ROOT / "skills/launch-check/scripts/launch_check.py"
        code, stdout, _ = run([sys.executable, "-B", str(cli), str(self.repo), "--run", "--json",
                               "--no-report", "--reviews", str(self.reviews)])
        self.assertEqual(code, 1)  # Synthetic repo lacks release basics.
        self.assertEqual(self.state(json.loads(stdout)), "manually verified")
        self.assertFalse(any(k.startswith("leak-scan:") for k in rules(json.loads(stdout))))

    def test_revision_only_stale_and_replacement(self):
        self.prepare()
        self.assertEqual(self.state(self.approve(note="Checked")), "manually verified")
        original = self.record()
        self.assertEqual(git(self.repo, "-c", "user.name=Fixture", "-c", "user.email=fixture" + chr(64) + "example.invalid",
                             "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "Revision only")[0], 0)
        report = self.audit()
        self.assertEqual(self.state(report), "stale")
        self.assertEqual(self.state(self.audit(execute=False)), "stale")
        self.assertIn("unverified-claim", rules(report))
        self.assertEqual(self.state(self.approve(note="Rechecked")), "manually verified")
        self.assertEqual(self.record()["tree"], original["tree"])
        self.assertNotEqual(self.record()["commit"], original["commit"])
        self.assertEqual(len(json.loads(self.reviews.read_text())["reviews"]), 1)
        before = self.reviews.read_bytes()
        self.assertIn("review-refused", rules(self.approve(note="Already checked")))
        self.assertEqual(self.reviews.read_bytes(), before)

    def test_changed_or_removed_claim_is_reported_stale(self):
        self.prepare()
        self.approve(note="Checked")
        changed = "Works in 8 environments."
        self.create(readme_with() + "\n" + changed + "\n")
        report = self.audit()
        self.assertEqual(self.state(report, changed), "unverified")
        self.assertEqual(report["claims"][-1]["state"], "stale")
        self.assertEqual(report["claims"][-1]["claim_sha256"], digest(self.claim.encode()))
        self.assertIn("stale-review", rules(report))
        self.create()
        self.assertEqual(self.audit()["claims"][-1]["state"], "stale")
        (self.repo / "README.md").unlink()
        commit(self.repo)
        self.assertEqual(self.audit()["claims"][0]["state"], "stale")

    def test_unreadable_readme_reports_all_records_stale(self):
        other = "Works in 8 environments."
        self.prepare(self.claim + "\n" + other)
        for claim in (self.claim, other):
            self.assertEqual(self.state(self.approve(claim, note="Checked"), claim), "manually verified")
        before = self.reviews.read_bytes()
        hashes = {digest(claim.encode()) for claim in (self.claim, other)}
        path = self.repo / "README.md"
        for content in (None, b"x" * (8 * 1024 * 1024 + 1), b"\xff"):
            with self.subTest(size=None if content is None else len(content)):
                if content is None:
                    path.unlink()
                else:
                    path.write_bytes(content)
                report = self.audit(execute=False)
                self.assertEqual({row["claim_sha256"] for row in report["claims"] if row["state"] == "stale"}, hashes)
                stale = [f for f in report["findings"] if f["rule"] == "stale-review"]
                self.assertEqual(len(stale), 2)
                self.assertEqual({f["claim_sha256"] for f in stale}, hashes)
                self.assertEqual(self.reviews.read_bytes(), before)

    def test_review_becomes_contract(self):
        self.prepare()
        self.assertEqual(self.state(self.approve(note="Checked")), "manually verified")
        before = self.reviews.read_bytes()
        for expect in ("2", "3"):
            self.create(readme_with(claim=self.claim, expect=expect))
            for execute in (False, True):
                with self.subTest(expect=expect, execute=execute):
                    report = self.audit(execute=execute)
                    expected = ("automatically proven" if expect == "2" else "failed") if execute else "unverified"
                    self.assertEqual(self.state(report), expected)
                    self.assertEqual(len(report["claims"]), 1)
                    stale = [f for f in report["findings"] if f["rule"] == "stale-review"]
                    self.assertEqual(len(stale), 1)
                    self.assertIn("no longer used", stale[0]["message"])
                    self.assertEqual(stale[0]["claim_sha256"], digest(self.claim.encode()))
                    self.assertEqual(self.reviews.read_bytes(), before)

    def test_only_attachment_changes(self):
        self.prepare()
        self.assertEqual(self.state(self.approve(attachments=[self.attachment])), "manually verified")
        self.attachment.write_text("Changed observation", encoding="utf-8")
        report = self.audit()
        self.assertEqual(self.state(report), "stale")
        self.assertEqual(report["claims"][1]["review_reason"], "evidence changed")
        self.assertEqual(self.state(self.audit(execute=False)), "stale")
        self.attachment.unlink()
        self.assertEqual(self.state(self.audit()), "stale")

    def test_record_edits_and_corrupt_file_refused(self):
        self.prepare()
        self.approve(note="Checked")
        original = self.record()
        for field, value in (("note", "Edited"), ("reviewer", "Edited"), ("note", ""), ("reviewer", "")):
            with self.subTest(field=field, value=value):
                row = dict(original, **{field: value})
                self.reviews.write_text(json.dumps({"version": 1, "reviews": [row]}))
                self.assertEqual(self.state(self.audit()), "stale")
                self.assertEqual(self.state(self.audit(execute=False)), "stale")
                before = self.reviews.read_bytes()
                self.assertIn("review-refused", rules(self.approve(note="Rechecked")))
                self.assertEqual(before, self.reviews.read_bytes())
        for raw in (b"{", b'{"version":1,"version":1,"reviews":[]}',
                    json.dumps({"version": 1, "reviews": [original, original]}).encode()):
            self.reviews.write_bytes(raw)
            report = self.approve(note="Checked")
            self.assertTrue({"reviews-file", "review-refused"} <= rules(report))
            self.assertNotEqual(self.state(report), "manually verified")
            self.assertEqual(self.reviews.read_bytes(), raw)

    def test_failed_and_proven_rows_cannot_be_approved_or_overridden(self):
        wrong = "There are 9 files (`git ls-files | wc -l`)."
        proven = "There are 1 files (`git ls-files | wc -l`)."
        self.prepare(wrong + "\n" + proven, expect="3")
        names = ("The example returns 2.", wrong, proven)
        for claim in names:
            self.assertIn("review-refused", rules(self.approve(claim, note="Checked")))
            self.assertFalse(self.reviews.exists())
        revision = git(self.repo, "rev-parse", "HEAD")[1].decode().strip()
        tree = git(self.repo, "rev-parse", "HEAD^{tree}")[1].decode().strip()
        rows = [new_record("README.md", digest(c.encode()), revision, tree, "Fixture", "Checked", [],
                           context_hash=digest(b"fixture"), repository=manual.repository_identity(self.repo)) for c in names]
        self.reviews.write_text(json.dumps({"version": 1, "reviews": rows}))
        report = self.audit()
        self.assertEqual([self.state(report, c) for c in names], ["failed", "failed", "automatically proven"])
        self.assertTrue({"wrong-claim", "automatic-claim-mismatch"} <= rules(report))
        self.assertEqual(len(report["claims"]), 3)
        stale = [f for f in report["findings"] if f["rule"] == "stale-review"]
        self.assertEqual(len(stale), 3)
        self.assertEqual({f["claim_sha256"] for f in stale}, {digest(c.encode()) for c in names})
        self.assertTrue(all("no longer used" in f["message"] for f in stale))

    def assert_count_review_refused(self, claims, state, reason):
        def assert_rows(report):
            for claim in claims:
                row = next(r for r in report["claims"] if r.get("line") == self.line(claim))
                self.assertEqual(row["status"], "cannot check automatically")
                self.assertEqual(row["state"], state)
                self.assertIn(reason, row["review_reason"])
                self.assertNotIn("reviewer", row)
                self.assertTrue(any(f.get("line") == row["line"] and f["severity"] == "should fix"
                                    and "unverified-claim" in finding_kinds(f) for f in report["findings"]))

        for claim in claims:
            report = self.approve(claim, note="Checked")
            self.assertIn("review-refused", rules(report))
            assert_rows(report)
            self.assertFalse(self.reviews.exists())
        revision = git(self.repo, "rev-parse", "HEAD")[1].decode().strip()
        tree = git(self.repo, "rev-parse", "HEAD^{tree}")[1].decode().strip()
        records = [new_record("README.md", digest(c.encode()), revision, tree, "Fixture", "Checked", [],
                           context_hash=digest(b"fixture"), repository=manual.repository_identity(self.repo))
                   for c in claims]
        self.reviews.write_text(json.dumps({"version": 1, "reviews": records}))
        before = self.reviews.read_bytes()
        report = self.audit()
        assert_rows(report)
        stale = [f for f in report["findings"] if f["rule"] == "stale-review"]
        self.assertEqual(len(stale), len(claims) if state == "failed" else 0)
        self.assertEqual(self.reviews.read_bytes(), before)

    def test_failed_count_commands_and_cached_claims_cannot_be_reviewed(self):
        (self.repo / "tests").mkdir()
        (self.repo / "tests/test_app.py").write_text(
            "import unittest\nclass App(unittest.TestCase):\n"
            "    def test_one(self): self.fail()\n", encoding="utf-8")
        claims = ["The suite has 2 tests.", "There are 3 tests.",
                  "There are 2 files (`find missing -type f | wc -l`).",
                  "There are 3 files (`find missing -type f | wc -l`)."]
        self.prepare("\n".join(claims))
        self.assert_count_review_refused(claims, "failed", "automatic check failed")

    def test_unavailable_or_unreadable_counts_cannot_be_reviewed(self):
        claims = ["The suite has 2 tests.", "There are 3 tests.",
                  "There are 2 files (`find missing -type f | wc -l`).",
                  "There are 3 files (`find missing -type f | wc -l`)."]
        self.prepare("\n".join(claims) + "\nRun `python3 -m unittest discover`.")
        for code, output, reason in ((127, b"", "unavailable"), (124, b"", "timed out"),
                                     (125, b"", "too large"), (0, b"unknown", "unreadable")):
            with self.subTest(code=code):
                calls = []

                def check_command(argv, **kwargs):
                    if argv[-1] in ("discover", "find missing -type f | wc -l"):
                        calls.append(argv[-1])
                        return code, output, b""
                    return run(argv, **kwargs)

                with patch("launchproof.proof.run", side_effect=check_command):
                    self.assert_count_review_refused(claims, "unverified", reason)
                self.assertEqual(calls, ["discover", "find missing -type f | wc -l"] * 5)
                self.reviews.unlink()

    def test_dirty_no_run_clone_failure_and_changed_source(self):
        self.prepare()
        self.approve(note="Checked")
        before = self.reviews.read_bytes()
        report = self.audit(execute=False, approve=self.line(), reviewer="Fixture", note="Checked")
        self.assertEqual(self.state(report), "unverified")
        self.assertEqual(report["claims"][1]["review_reason"], "record not applied: executed clean snapshot required")
        self.assertIn("review-refused", rules(report))
        untracked = self.repo / "dirty"
        untracked.touch()
        self.assertIn("review-refused", rules(self.approve(note="Checked")))
        self.assertEqual(self.state(self.audit()), "stale")
        self.assertEqual(self.state(self.audit(execute=False)), "stale")
        untracked.unlink()
        with patch("launchproof.proof.clone", return_value=False):
            report = self.audit()
            self.assertEqual(self.state(report), "unverified")
            self.assertEqual(report["claims"][1]["review_reason"], "record not applied: executed clean snapshot required")
            self.assertIn("review-refused", rules(self.approve(note="Checked")))
        self.assertEqual(self.state(self.audit()), "manually verified")

        def change_source(*args, **kwargs):
            untracked.touch()
            return run(*args, **kwargs)

        with patch("launchproof.proof.run", side_effect=change_source):
            report = self.audit(approve=self.line(), reviewer="Fixture", note="Checked")
        self.assertTrue({"review-refused", "stale-snapshot", "unverified-claim"} <= rules(report))
        self.assertEqual(self.state(report), "stale")
        self.assertEqual(self.reviews.read_bytes(), before)

    def test_readme_bytes_must_match_head(self):
        self.prepare()
        self.assertEqual(git(self.repo, "update-index", "--assume-unchanged", "README.md")[0], 0)
        path = self.repo / "README.md"
        path.write_text(path.read_text() + "\nUntracked prose.\n")
        self.assertIn("review-refused", rules(self.approve(note="Checked")))
        self.assertFalse(self.reviews.exists())

    def test_concurrent_saves_cannot_lose_records(self):
        self.prepare()
        replacing, release, reread = Event(), Event(), Event()

        def replace(source, target):
            if not replacing.is_set():
                replacing.set()
                if not release.wait(10):
                    raise RuntimeError("Timed out waiting for concurrent writer")
            return os_replace(source, target)

        def read(path):
            try:
                return regular_bytes(path)
            finally:
                if replacing.is_set():
                    reread.set()

        os_replace, regular_bytes = os.replace, manual.regular_bytes
        revision = git(self.repo, "rev-parse", "HEAD")[1].decode().strip()
        tree = git(self.repo, "rev-parse", "HEAD^{tree}")[1].decode().strip()

        def save(claim):
            row = new_record("README.md", digest(claim.encode()), revision, tree, "Fixture", "Checked", [],
                           context_hash=digest(b"fixture"), repository=manual.repository_identity(self.repo))
            try:
                manual.save(self.repo.resolve(), self.reviews.resolve(), None, {(row["readme"], row["claim_sha256"]): row})
                return True
            except ValueError:
                return False

        with patch.object(manual.os, "replace", side_effect=replace), patch.object(manual, "regular_bytes", side_effect=read):
            with ThreadPoolExecutor(2) as pool:
                first = pool.submit(save, self.claim)
                try:
                    self.assertTrue(replacing.wait(10))
                    second = pool.submit(save, "Works in 8 environments.")
                    reread.wait(1)
                finally:
                    release.set()
                self.assertTrue(first.result(timeout=10))
                self.assertFalse(second.result(timeout=10))
        self.assertEqual(self.record()["claim_sha256"], digest(self.claim.encode()))

    def test_outputs_cannot_overwrite_attached_or_recorded_evidence(self):
        self.prepare()
        proof = ROOT / "skills/readme-proof/scripts/readme_proof.py"
        gate = ROOT / "skills/launch-check/scripts/launch_check.py"
        base = [str(self.repo), "--run", "--json", "--reviews", str(self.reviews)]
        approve = ["--approve", str(self.line()), "--reviewer", "Fixture", "--attach", str(self.attachment)]
        alias = self.base / "alias.txt"
        os.link(self.attachment, alias)
        original = self.attachment.read_bytes()
        for option in ("--output", "--evidence"):
            for output in (self.attachment, alias):
                with self.subTest(option=option, output=output.name):
                    code, _, _ = run([sys.executable, "-B", str(proof), *base, *approve, option, str(output)])
                    self.assertEqual(code, 2)
                    self.assertFalse(self.reviews.exists())
                    self.assertEqual(self.attachment.read_bytes(), original)
        self.assertEqual(self.state(self.approve(attachments=[self.attachment])), "manually verified")
        for script, option in ((proof, "--output"), (proof, "--evidence"), (gate, "--output")):
            code, _, _ = run([sys.executable, "-B", str(script), *base, option, str(alias)])
            self.assertEqual(code, 2)
            self.assertEqual(self.attachment.read_bytes(), original)
        self.assertEqual(self.state(self.audit()), "manually verified")

    def test_hidden_changes_to_other_tracked_files_refused(self):
        config = self.repo / "settings.txt"
        config.write_text("original")
        self.prepare()
        for flag in ("assume-unchanged", "skip-worktree"):
            with self.subTest(flag=flag):
                self.assertEqual(git(self.repo, "update-index", "--" + flag, config.name)[0], 0)
                config.write_text("modified")
                self.assertIn("review-refused", rules(self.approve(note="Checked")))
                self.assertFalse(self.reviews.exists())
                config.write_text("original")
                self.assertEqual(git(self.repo, "update-index", "--no-" + flag, config.name)[0], 0)

    def test_removed_or_changed_review_during_execution_is_not_applied(self):
        self.prepare()
        self.approve(note="Checked")
        original = self.reviews.read_bytes()
        row = dict(self.record(), note="New observation")
        row["record_sha256"] = checksum(row)
        for replacement in ([], [row]):
            with self.subTest(replacement=bool(replacement)):
                self.reviews.write_bytes(original)

                def revoke(*args, **kwargs):
                    self.reviews.write_text(json.dumps({"version": 1, "reviews": replacement}))
                    return run(*args, **kwargs)

                with patch("launchproof.proof.run", side_effect=revoke):
                    report = self.audit()
                self.assertEqual(self.state(report), "stale")
                self.assertIn("unverified-claim", rules(report))

    def test_invalid_reviewer_names_refused_even_in_existing_records(self):
        self.prepare()
        self.approve(note="Checked")
        original = self.record()
        self.reviews.unlink()
        invalid = ("Fixture\nreviewer", "Fixture\x00", "x" * 81, self.token(),
                   "-----BEGIN " + "PRIVATE KEY-----\nSynthetic body\n-----END " + "PRIVATE KEY-----")
        for name in invalid:
            with self.subTest(name_length=len(name)):
                report = self.audit(approve=self.line(), reviewer=name, note="Checked")
                self.assertIn("review-refused", rules(report))
                self.assertFalse(self.reviews.exists())
                row = dict(original, reviewer=name)
                row["record_sha256"] = checksum(row)
                self.reviews.write_text(json.dumps({"version": 1, "reviews": [row]}))
                report = self.audit()
                self.assertEqual(self.state(report), "stale")
                self.assertNotIn("reviewer", report["claims"][1])
                self.reviews.unlink()

    def test_malformed_contract_with_optional_whitespace_refuses_review(self):
        contract = json.dumps({"claim": "Different claim", "command": "printf 2", "expect": "2"})
        for space in ("", " ", "\t"):
            with self.subTest(space=space):
                self.prepare(self.claim + "\n<!--" + space + "launchproof: " + contract + " -->")
                report = self.approve(note="Checked")
                self.assertTrue({"claim-contract", "review-refused"} <= rules(report))
                self.assertFalse(self.reviews.exists())

    def test_reviewed_claim_moved_into_fence_is_obsolete(self):
        self.prepare()
        self.approve(note="Checked")
        self.prepare("```text\n" + self.claim + "\n```")
        report = self.audit()
        self.assertEqual(report["claims"][-1]["state"], "stale")
        self.assertIn("stale-review", rules(report))

    def test_unsafe_paths_and_ineligible_claims(self):
        self.prepare()
        inside = self.repo / "reviews.json"
        alias = self.base / "alias.json"
        alias.symlink_to(inside)
        for path in (inside, alias):
            report = verify(self.repo, execute=True, reviews=path, approve=self.line(), reviewer="Fixture", note="Checked")
            self.assertTrue({"reviews-file", "review-refused"} <= rules(report))
            self.assertFalse(inside.exists())
        attachment_alias = self.base / "alias.txt"
        attachment_alias.symlink_to(self.attachment)
        for attachment in (attachment_alias, self.base):
            self.assertIn("review-refused", rules(self.approve(attachments=[attachment])))
        self.assertIn("review-refused", rules(self.approve(note="  ")))
        large = self.base / "large.bin"
        with large.open("wb") as stream:
            stream.truncate(8 * 1024 * 1024 + 1)
        self.assertIn("review-refused", rules(self.approve(attachments=[large])))
        self.prepare(self.claim + "\n" + self.claim)
        self.assertIn("review-refused", rules(self.approve(note="Checked")))
        sensitive = self.claim + " " + self.token()
        self.prepare(sensitive)
        self.assertIn("review-refused", rules(self.approve(sensitive, note="Checked")))
        self.assertFalse(self.reviews.exists())

    def test_raw_line_hash_and_duplicate_record_application(self):
        claim = self.claim + " " + "x" * 180
        self.prepare("  " + claim + "  ")
        report = self.approve("  " + claim + "  ", note="Checked")
        self.assertEqual(self.state(report, "  " + claim + "  "), "manually verified")
        self.assertEqual(self.record()["claim_sha256"], digest(claim.encode()))
        self.assertTrue(report["claims"][1]["claim"].endswith('..."'))
        self.prepare(claim + "\n  " + claim + "  ")
        row = new_record("README.md", digest(claim.encode()), git(self.repo, "rev-parse", "HEAD")[1].decode().strip(),
                         git(self.repo, "rev-parse", "HEAD^{tree}")[1].decode().strip(), "Fixture", "Checked", [],
                           context_hash=digest(b"fixture"), repository=manual.repository_identity(self.repo))
        self.reviews.write_text(json.dumps({"version": 1, "reviews": [row]}))
        report = self.audit()
        self.assertEqual([r["state"] for r in report["claims"][1:]], ["stale", "stale"])
        self.assertEqual(sum("unverified-claim" in finding_kinds(f) for f in report["findings"]), 2)

    def test_manual_review_does_not_clear_blockers_or_enter_drafts(self):
        self.prepare()
        report = self.approve(note="Checked")
        evidence, output = self.base / "proof.json", self.base / "draft.md"
        evidence.write_text(json.dumps(report))
        self.assertEqual(draft(self.repo, evidence, ["hn"], [], output)["status"], "review")
        self.assertNotIn(self.claim, output.read_text())
        self.assertIn("The example returns 2.", output.read_text())
        claim = self.claim + " [Guide](missing.md)"
        (self.repo / "token.txt").write_text(self.token(), encoding="utf-8")
        self.prepare(claim, blocks="```sh\nfalse\n```\n")
        report = self.approve(claim, note="Checked")
        self.assertEqual(self.state(report, claim), "manually verified")
        self.assertTrue({"broken-link", "quickstart-failed"} <= rules(report))
        self.assertNotIn("unverified-claim", rules(report))
        report = check(self.repo, execute=True, reviews=self.reviews)
        self.assertEqual(self.state(report, claim), "manually verified")
        self.assertEqual(report["status"], "blocked")
        self.assertTrue({"leak-scan:vcs-token", "readme-proof:broken-link", "readme-proof:quickstart-failed"} <= rules(report))


    def bound(self, *paths, claim=None, **kwargs):
        if not kwargs.get("attachments"):
            kwargs.setdefault("note", "Observed")
        report = self.approve(claim, dependencies=paths, **kwargs)
        self.assertEqual(self.state(report, claim), "manually verified")
        return report

    def prepare_dependency(self, name="benchmark.txt", claim=None):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("original")
        self.prepare(claim)
        return path

    def assert_dependency_stale(self, path):
        report = self.audit()
        self.assertEqual(self.state(report), "stale")
        row = report["claims"][1]
        self.assertIn(path, row["review_reason"])
        self.assertIn(path, markdown(report))
        self.assertIn("tracked items", row["binding"])
        self.assertIn("unverified-claim", rules(report))

    def test_dependency_requires_observation_cli(self):
        path = self.prepare_dependency()
        entry = ROOT / "skills/readme-proof/scripts/readme_proof.py"
        code, _, err = run([sys.executable, "-B", str(entry), str(self.repo), "--run",
                            "--reviews", str(self.reviews), "--approve", str(self.line()),
                            "--reviewer", "Fixture", "--depends", path.name])
        self.assertEqual(code, 2)
        self.assertIn(b"note or attachment", err)
        self.assertFalse(self.reviews.exists())

    def test_dependency_requires_observation_api(self):
        path = self.prepare_dependency()
        report = self.approve(dependencies=[path.name])
        self.assertIn("review-refused", rules(report))
        self.assertEqual(self.state(report), "unverified")
        self.assertFalse(self.reviews.exists())

    def test_dependency_record_without_observation_is_stale(self):
        path = self.prepare_dependency()
        self.approve(dependencies=[path.name], note="Observed")
        row = self.record()
        row["note"] = " "
        row["record_sha256"] = checksum(row)
        self.reviews.write_text(json.dumps({"version": 1, "reviews": [row]}))
        report = self.audit()
        self.assertEqual(self.state(report), "stale")
        self.assertIn("note or attachment", report["claims"][1]["review_reason"])

    def test_dependency_heading_chain_change_is_stale(self):
        path = self.prepare_dependency(claim="## Experimental features\n### Support\n" + self.claim)
        self.approve(dependencies=[path.name], note="Observed")
        readme = self.repo / "README.md"
        readme.write_text(readme.read_text().replace("Experimental features", "Production ready features"))
        commit(self.repo)
        report = self.audit()
        self.assertEqual(self.state(report), "stale")
        self.assertIn("context", report["claims"][1]["review_reason"])

    def test_dependency_section_text_change_is_stale(self):
        path = self.prepare_dependency(claim="## Support\nExperimental only.\n" + self.claim)
        self.approve(dependencies=[path.name], note="Observed")
        readme = self.repo / "README.md"
        readme.write_text(readme.read_text().replace("Experimental only.", "Production ready."))
        commit(self.repo)
        self.assertEqual(self.state(self.audit()), "stale")
        self.prepare("Support\n-------\n" + self.claim + "\nExperimental only.")
        self.bound(path.name)
        readme.write_text(readme.read_text().replace("Experimental only.", "Production ready."))
        commit(self.repo)
        self.assertEqual(self.state(self.audit()), "stale")

    def test_dependency_legacy_record_without_context_is_stale(self):
        path = self.prepare_dependency()
        self.approve(dependencies=[path.name], note="Observed")
        row = self.record()
        row.pop("context_sha256", None)
        row["record_sha256"] = checksum(row)
        self.reviews.write_text(json.dumps({"version": 1, "reviews": [row]}))
        report = self.audit()
        self.assertEqual(self.state(report), "stale")
        self.assertIn("context", report["claims"][1]["review_reason"])
        self.assertEqual(self.state(self.approve(dependencies=[path.name], note="Rechecked")), "manually verified")
        row = self.record()
        row.pop("repository_sha256")
        row["record_sha256"] = checksum(row)
        self.reviews.write_text(json.dumps({"version": 1, "reviews": [row]}))
        report = self.audit()
        self.assertEqual(self.state(report), "stale")
        self.assertIn("repository", report["claims"][1]["review_reason"])

    def test_dependency_approval_cannot_cross_repositories(self):
        path = self.prepare_dependency()
        self.approve(dependencies=[path.name], note="Observed")
        other = self.base / "other"
        other.mkdir()
        self.assertEqual(git(other, "init", "-q")[0], 0)
        (other / "README.md").write_bytes((self.repo / "README.md").read_bytes())
        (other / path.name).write_bytes(path.read_bytes())
        commit(other, "Independent project")
        report = verify(other, execute=True, reviews=self.reviews)
        self.assertEqual(self.state(report), "stale")
        self.assertIn("repository", report["claims"][1]["review_reason"])
        self.assertEqual(self.state(self.audit()), "manually verified")

    def test_dependency_unrelated_commit_stays_valid(self):
        path = self.prepare_dependency("bench mark.txt")
        second = self.repo / "input.txt"
        second.write_text("input")
        commit(self.repo)
        entry = ROOT / "skills/readme-proof/scripts/readme_proof.py"
        code, out, _ = run([sys.executable, "-B", str(entry), str(self.repo), "--run", "--json",
                            "--reviews", str(self.reviews), "--approve", str(self.line()),
                            "--reviewer", "Fixture", "--note", "Observed", "--depends", path.name, "--depends", second.name])
        self.assertEqual(code, 0)
        self.assertEqual(self.state(json.loads(out)), "manually verified")
        row = self.record()
        for item, name in zip(row["dependencies"], (path.name, second.name)):
            mode, _, oid = git(self.repo, "ls-tree", "HEAD", "--", name)[1].decode().split("\t")[0].split()
            self.assertEqual(item, dict(path=name, mode=mode, oid=oid))
        (self.repo / "unrelated.txt").write_text("unrelated")
        commit(self.repo)
        report = self.audit()
        self.assertEqual(self.state(report), "manually verified")
        self.assertEqual(report["claims"][1]["binding"], "2 tracked items")
        self.assertIn("2 tracked items", markdown(report))
        self.assertEqual(self.record(), row)
        self.assertEqual(self.state(self.audit(execute=False)), "unverified")
        code, _, _ = run([sys.executable, "-B", str(entry), str(self.repo), "--depends", path.name])
        self.assertEqual(code, 2)

    def test_dependency_changed_is_stale(self):
        path = self.prepare_dependency()
        self.bound(path.name)
        path.write_text("changed")
        commit(self.repo)
        self.assert_dependency_stale(path.name)

    def test_dependency_deleted_is_stale(self):
        path = self.prepare_dependency()
        self.bound(path.name)
        path.unlink()
        commit(self.repo)
        self.assert_dependency_stale(path.name)

    def test_dependency_renamed_is_stale(self):
        path = self.prepare_dependency()
        self.bound(path.name)
        path.rename(self.repo / "renamed.txt")
        commit(self.repo)
        self.assert_dependency_stale(path.name)

    def test_folder_dependency_gains_file_is_stale(self):
        self.prepare_dependency("bench/data.txt")
        self.bound("bench")
        self.assertEqual(self.record()["dependencies"][0]["mode"], "040000")
        (self.repo / "bench/new.txt").touch()
        commit(self.repo)
        self.assert_dependency_stale("bench")

    def test_dependency_mode_change_is_stale(self):
        path = self.prepare_dependency()
        self.bound(path.name)
        old_oid = self.record()["dependencies"][0]["oid"]
        path.chmod(0o755)
        commit(self.repo)
        self.assertEqual(git(self.repo, "rev-parse", "HEAD:" + path.name)[1].decode().strip(), old_oid)
        self.assert_dependency_stale(path.name)

    def test_lockfile_changed_is_stale(self):
        path = self.prepare_dependency("nested/uv.lock")
        evidence = self.repo / "data.txt"
        evidence.touch()
        commit(self.repo)
        report = self.bound(evidence.name)
        self.assertEqual(report["claims"][1]["binding"], "2 tracked items")
        self.assertEqual(self.record()["manifests"][0]["path"], "nested/uv.lock")
        path.write_text("changed")
        commit(self.repo)
        self.assert_dependency_stale("nested/uv.lock")

    def test_lockfile_added_is_stale(self):
        path = self.prepare_dependency()
        self.bound(path.name)
        (self.repo / "uv.lock").touch()
        commit(self.repo)
        self.assert_dependency_stale("uv.lock")

    def test_manifest_removed_is_stale(self):
        path = self.prepare_dependency("package.json")
        evidence = self.repo / "data.txt"
        evidence.touch()
        commit(self.repo)
        self.bound(evidence.name)
        path.unlink()
        commit(self.repo)
        self.assert_dependency_stale(path.name)

    def test_no_dependencies_with_attachment_new_commit_is_stale(self):
        self.prepare()
        self.assertEqual(self.state(self.approve(attachments=[self.attachment])), "manually verified")
        (self.repo / "unrelated.txt").touch()
        commit(self.repo)
        report = self.audit()
        self.assertEqual(self.state(report), "stale")
        self.assertEqual(report["claims"][1]["binding"], "revision")

    def test_dependency_readme_edited_elsewhere_is_stale(self):
        path = self.prepare_dependency()
        self.bound(path.name)
        readme = self.repo / "README.md"
        readme.write_text(readme.read_text() + "## Other information\nUnrelated prose.\n")
        commit(self.repo)
        report = self.audit()
        self.assertEqual(self.state(report), "stale")
        self.assertIn("context", report["claims"][1]["review_reason"])

    def test_dependency_claim_edited_is_stale(self):
        path = self.prepare_dependency()
        self.bound(path.name)
        self.prepare("Works in 8 environments.")
        report = self.audit()
        self.assertEqual(report["claims"][-1]["state"], "stale")
        self.assertEqual(report["claims"][-1]["binding"], "1 tracked items")
        self.assertIn("README.md", report["claims"][-1]["review_reason"])

    def test_dependency_check_now_fails(self):
        claim = "The suite has 2 tests."
        path = self.prepare_dependency(claim=claim)
        self.bound(path.name, claim=claim)
        (self.repo / "tests").mkdir()
        (self.repo / "tests/test_app.py").write_text(
            "import unittest\nclass App(unittest.TestCase):\n    def test_one(self): self.fail()\n")
        commit(self.repo)
        report = self.audit()
        self.assertEqual(self.state(report, claim), "failed")
        self.assertIn("automatic check failed", report["claims"][1]["review_reason"])

    def test_dependency_planted_token_still_blocks(self):
        path = self.prepare_dependency()
        self.bound(path.name)
        (self.repo / "token.txt").write_text(self.token())
        commit(self.repo)
        report = check(self.repo, execute=True, reviews=self.reviews)
        self.assertEqual(self.state(report), "manually verified")
        self.assertEqual(report["status"], "blocked")
        self.assertIn("leak-scan:vcs-token", rules(report))
        self.assertNotIn(self.token(), json.dumps(report))

    def test_dependency_external_attachment_changes(self):
        path = self.prepare_dependency()
        self.bound(path.name, attachments=[self.attachment], note="Private note")
        self.attachment.write_text("changed")
        report = self.audit()
        self.assertEqual(self.state(report), "stale")
        self.assertIn("evidence changed", report["claims"][1]["review_reason"])
        for output in (markdown(report), json.dumps(report)):
            self.assertNotIn(str(self.attachment), output)
            self.assertNotIn("Private note", output)

    def refused_dependency(self, path, **kwargs):
        report = self.approve(dependencies=[path], note="Checked", **kwargs)
        self.assertIn("review-refused", rules(report))
        self.assertFalse(self.reviews.exists())

    def test_dependency_refuses_untracked(self):
        self.prepare()
        (self.repo / "untracked.txt").touch()
        self.refused_dependency("untracked.txt")

    def test_dependency_refuses_ignored(self):
        (self.repo / ".gitignore").write_text("ignored.txt\n")
        self.prepare()
        (self.repo / "ignored.txt").touch()
        self.refused_dependency("ignored.txt")

    def test_dependency_refuses_missing(self):
        self.prepare()
        self.refused_dependency("missing.txt")

    def test_dependency_refuses_root(self):
        self.prepare()
        self.refused_dependency(".")

    def test_dependency_refuses_outside(self):
        self.prepare()
        self.refused_dependency(self.attachment.resolve())

    def test_dependency_refuses_symlink(self):
        (self.repo / "alias").symlink_to("README.md")
        self.prepare()
        self.refused_dependency("alias")

    def test_dependency_refuses_folder_with_symlink(self):
        (self.repo / "bench").mkdir()
        (self.repo / "bench/alias").symlink_to("../README.md")
        self.prepare()
        self.refused_dependency("bench")

    def create_gitlink(self, name):
        child = self.repo / name
        child.mkdir(parents=True)
        self.assertEqual(git(child, "init", "-q")[0], 0)
        (child / "data.txt").touch()
        commit(child)
        self.prepare()
        self.assertTrue(git(self.repo, "ls-tree", "HEAD", "--", name)[1].startswith(b"160000 "))

    def test_dependency_refuses_submodule(self):
        self.create_gitlink("sub")
        self.refused_dependency("sub")

    def test_dependency_refuses_folder_with_submodule(self):
        self.create_gitlink("bench/sub")
        self.refused_dependency("bench")

    def test_dependency_refuses_attachment_overlap(self):
        path = self.prepare_dependency("bench/data.txt")
        self.refused_dependency("bench", attachments=[path])
        self.refused_dependency("bench/data.txt", attachments=[path])
        alias = self.base / "hardlink.txt"
        os.link(path, alias)
        self.refused_dependency("bench/data.txt", attachments=[alias])

    def test_dependency_invalid_record_is_stale(self):
        path = self.prepare_dependency()
        self.bound(path.name)
        original = self.record()
        for replacement in (
                dict(original, unknown="field"),
                dict(original, dependencies=[dict(original["dependencies"][0], mode="120000")]),
                dict(original, dependencies=original["dependencies"] * 2),
                dict(original, dependencies=[dict(original["dependencies"][0], path="../outside")]),
                dict(original, dependencies=[dict(original["dependencies"][0], oid="invalid")]),
                dict(original, manifests=[dict(original["dependencies"][0])])):
            with self.subTest(record=replacement):
                replacement["record_sha256"] = checksum(replacement)
                self.reviews.write_text(json.dumps({"version": 1, "reviews": [replacement]}))
                self.assertEqual(self.state(self.audit()), "stale")

    def test_dependency_changed_path_redacted(self):
        path = self.prepare_dependency(self.token() + ".txt")
        self.bound(path.name)
        path.write_text("changed")
        commit(self.repo)
        self.assert_dependency_stale("[redacted].txt")
        self.assertNotIn(self.token(), json.dumps(self.audit()))


    def test_pre_release_parent_qualification(self):
        path = self.prepare_dependency(claim="# Features\n\nExperimental only.\n\n## Linux\n" + self.claim)
        self.bound(path.name)
        readme_path = self.repo / "README.md"
        readme_path.write_text(readme_path.read_text().replace("Experimental only.", "Production ready."))
        commit(self.repo)
        self.assertEqual(self.state(self.audit()), "stale")

    def test_pre_release_case_alias_review_boundary(self):
        alias = self.repo.with_name(self.repo.name.upper())
        if not alias.exists():
            alias.mkdir()
            self.assertFalse(os.path.samefile(alias, self.repo))
            self.assertEqual(manual.outside(self.repo.resolve(), alias / "reviews.json"),
                             (alias / "reviews.json").resolve())
            return
        self.assertTrue(os.path.samefile(alias, self.repo))
        for target in (alias / "reviews.json", alias / "new" / "reviews.json"):
            with self.subTest(target=target.name), self.assertRaises(ValueError):
                manual.outside(self.repo.resolve(), target)

    def test_pre_release_case_alias_repository(self):
        path = self.prepare_dependency()
        self.bound(path.name)
        alias = self.repo.with_name(self.repo.name.upper())
        if not alias.exists():
            self.skipTest("Case-sensitive filesystem")
        self.assertEqual(head(alias), head(self.repo))
        self.assertEqual(manual.repository_identity(alias), manual.repository_identity(self.repo))
        self.assertEqual(self.state(verify(alias, execute=True, reviews=self.reviews)), "manually verified")

    def test_pre_release_linked_worktree_repository_identity(self):
        path = self.prepare_dependency()
        self.bound(path.name)
        worktree = self.base / "worktree"
        self.assertEqual(git(self.repo, "worktree", "add", "--detach", str(worktree))[0], 0)
        self.assertEqual(manual.repository_identity(worktree), manual.repository_identity(self.repo))
        self.assertEqual(self.state(verify(worktree, execute=True, reviews=self.reviews)), "manually verified")

    def test_pre_release_lowercase_readme(self):
        (self.repo / "readme.md").write_text(readme_with() + "\n" + self.claim + "\n")
        commit(self.repo)
        self.assertEqual(readme(self.repo).name, "readme.md")
        line = (self.repo / "readme.md").read_text().splitlines().index(self.claim) + 1
        report = self.audit(approve=line, reviewer="Fixture", note="Observed")
        self.assertEqual(report["claims"][-1]["state"], "manually verified")
        self.assertEqual(self.record()["readme"], "readme.md")

    def test_pre_release_malformed_contract_whitespace(self):
        for whitespace in ("  ", "\t", ""):
            with self.subTest(whitespace=whitespace):
                self.prepare(self.claim + "\n<!--" + whitespace + "launchproof: malformed -->")
                report = self.approve(note="Observed")
                self.assertIn("claim-contract", rules(report))
                self.assertIn("review-refused", rules(report))
                self.assertFalse(self.reviews.exists())

    def test_multiline_contract_prefix_refuses_review(self):
        for whitespace in ("\n", " \n\t", "\n\n  "):
            with self.subTest(whitespace=whitespace):
                self.prepare(self.claim + "\n<!--" + whitespace + "launchproof: malformed -->")
                report = self.approve(note="Observed")
                self.assertTrue({"claim-contract", "review-refused"} <= rules(report))
                self.assertEqual(self.state(report), "unverified")
                self.assertFalse(self.reviews.exists())

    def test_pre_release_reviews_refuse_git_admin_destination(self):
        self.prepare()
        other = self.base / "other"
        other.mkdir()
        self.assertEqual(git(other, "init", "-q")[0], 0)
        self.reviews = other / ".git/reviews.json"
        self.assertIn("review-refused", rules(self.approve(note="Observed")))
        self.assertFalse(self.reviews.exists())
        self.assertFalse(manual.lock_path(self.reviews).exists())

    def test_pre_release_evidence_report_overlap(self):
        self.prepare()
        output = self.base / "report"
        alias = self.base / "alias"
        output.write_text("Original")
        os.link(output, alias)
        script = ROOT / "skills/readme-proof/scripts/readme_proof.py"
        for other in (output, alias, self.base / "." / output.name):
            with self.subTest(other=other):
                code, _, _ = run([sys.executable, "-B", str(script), str(self.repo),
                                  "--output", str(output), "--evidence", str(other),
                                  "--reviews", str(self.reviews), "--run",
                                  "--approve", str(self.line()), "--reviewer", "Fixture",
                                  "--note", "Observed"])
                self.assertEqual(code, 2)
                self.assertEqual(output.read_text(), "Original")
                self.assertFalse(self.reviews.exists())


class PreReleaseTests(RepoTest):
    def test_pre_release_git_administrative_paths(self):
        self.create()
        worktree = self.base / "worktree"
        self.assertEqual(git(self.repo, "worktree", "add", "--detach", str(worktree))[0], 0)
        for dest in (self.repo / ".git/config", self.repo / ".git/new/report",
                     worktree / ".git", self.repo / ".git/worktrees" / worktree.name / "HEAD"):
            with self.subTest(dest=dest), self.assertRaises(ValueError):
                protect_outputs(self.repo, (dest,))

    def test_pre_release_other_checkout_and_nested_gitlink(self):
        self.create()
        for other in (self.base / "other", self.repo / "nested"):
            other.mkdir()
            self.assertEqual(git(other, "init", "-q")[0], 0)
            dest = other / "tracked.txt"
            dest.write_text("Original")
            commit(other)
            for output in (dest, other / ".git/config"):
                with self.subTest(output=output), self.assertRaises(ValueError):
                    protect_outputs(self.repo, (output,))
            self.assertEqual(dest.read_text(), "Original")
            protect_outputs(self.repo, (other / "untracked.txt",))

    def test_pre_release_external_hardlink_to_other_checkout(self):
        self.create()
        other = self.base / "other"
        other.mkdir()
        self.assertEqual(git(other, "init", "-q")[0], 0)
        target = other / "tracked"
        target.write_text("Original")
        commit(other)
        for source in (target, other / ".git/config"):
            alias = self.base / "alias"
            os.link(source, alias)
            try:
                with self.assertRaises(ValueError):
                    protect_outputs(self.repo, (alias,))
            finally:
                alias.unlink()

    def test_pre_release_separate_git_directory(self):
        self.create()
        other, metadata = self.base / "other", self.base / "metadata"
        other.mkdir()
        self.assertEqual(git(other, "init", "-q", "--separate-git-dir", str(metadata))[0], 0)
        for output in (other / ".git", metadata / "config", metadata / "objects/new/report"):
            with self.subTest(output=output), self.assertRaises(ValueError):
                protect_outputs(self.repo, (output,))

    def test_pre_release_missing_output_aliases(self):
        self.create()
        parent = self.base / "reports"
        parent.mkdir()
        alias = self.base / "alias"
        alias.symlink_to(parent, target_is_directory=True)
        with self.assertRaises(ValueError):
            protect_outputs(self.repo, (parent / "new", alias / "new"))
        case_alias = parent.with_name(parent.name.upper())
        if case_alias.exists():
            with self.assertRaises(ValueError):
                protect_outputs(self.repo, (parent / "new", case_alias / "NEW"))
        self.assertFalse((parent / "new").exists())

    def test_pre_release_media_output_aliases(self):
        self.create()
        target, alias = self.repo / "demo.gif", self.repo / "demo.tape"
        target.write_text("Original")
        os.link(target, alias)
        report = demo(self.repo, target.name, alias.name, False, 10)
        self.assertIn("output-path", rules(report))
        self.assertEqual(target.read_text(), "Original")

    def test_unrelated_tracked_symlinks_do_not_block_outputs(self):
        cycle, broken, target = (self.repo / name for name in ("cycle", "broken", "missing"))
        cycle.symlink_to(cycle.name)
        broken.symlink_to(target.name)
        self.create()
        output = self.repo / "report.md"
        script = ROOT / "skills/readme-proof/scripts/readme_proof.py"
        code, _, err = run([sys.executable, "-B", str(script), str(self.repo), "--output", str(output)])
        self.assertEqual(code, 0, err.decode())
        self.assertIn("# readme-proof", output.read_text())
        for dest in (cycle, broken, target, self.repo / "README.md"):
            with self.subTest(dest=dest), self.assertRaises(ValueError):
                protect_outputs(self.repo, (dest,))
        alias = self.base / "alias"
        alias.symlink_to(self.repo / "README.md")
        with self.assertRaises(ValueError):
            protect_outputs(self.repo, (alias,))
        self.assertTrue(cycle.is_symlink())
        self.assertTrue(broken.is_symlink())
        self.assertFalse(target.exists())

    def test_quickstart_uses_only_atx_headings(self):
        for title, underline in (("Quickstart", "=========="), ("Quickstart", "----------"),
                                 ("  Quickstart", "  ----------")):
            with self.subTest(title=title, underline=underline):
                text = title + "\n" + underline + "\n\n```sh\nfalse\n```\n\n## Quickstart\n\n"
                for paragraph in ("Other", "- Install dependencies.\n  Then continue.",
                                  "1. Install dependencies.\n   Then continue.",
                                  "- Install dependencies.\nThen continue.",
                                  "- Install dependencies.\n\n  Then continue."):
                    text += paragraph + "\n------\n\n```sh\ntrue\n```\n\n"
                text += "## Other\n\n```sh\nfalse\n```\n"
                self.create(text)
                blocks = parse(text)[1]
                self.assertEqual([b["quickstart"] for b in blocks], [False] + [True] * 5 + [False])
                report = verify(self.repo, execute=True)
                self.assertEqual([(row["line"], row["status"]) for row in report["steps"]],
                                 [(b["line"], "verified") for b in blocks[1:-1]])


class CorruptReviewsTests(RepoTest):
    def test_cyclic_review_and_argument_paths_are_safe(self):
        self.create()
        proof = ROOT / "skills/readme-proof/scripts/readme_proof.py"
        gate = ROOT / "skills/launch-check/scripts/launch_check.py"
        cycle = self.base / "cycle"
        alias = self.base / "alias"
        cycle.symlink_to(alias.name)
        alias.symlink_to(cycle.name)
        report = self.base / "report.md"
        evidence = self.base / "evidence.json"
        for path in (report, evidence):
            path.write_text("Unchanged")
        for reviews in (cycle, cycle / "reviews.json"):
            for script, options in ((proof, ["--output", str(report), "--evidence", str(evidence)]),
                                    (gate, ["--output", str(report)]),
                                    (gate, [])):
                with self.subTest(reviews=reviews.name, script=script.name, options=options):
                    code, out, err = run([sys.executable, "-B", str(script), str(self.repo), "--json",
                                          "--reviews", str(reviews), *options])
                    self.assertEqual(code, 1)
                    self.assertNotIn(b"Traceback", err)
                    data = json.loads(out)
                    rule = "reviews-file" if script == proof else "readme-proof:reviews-file"
                    self.assertEqual(data["status"], "blocked")
                    self.assertIn(rule, rules(data))
                    self.assertEqual(report.read_text(), "Unchanged")
                    self.assertEqual(evidence.read_text(), "Unchanged")
                    self.assertFalse((self.repo / "LAUNCH-REPORT.md").exists())
        self.assertEqual(os.readlink(cycle), alias.name)
        self.assertEqual(os.readlink(alias), cycle.name)

        valid = self.base / "reviews.json"
        for script, option in ((proof, "--output"),
                               (proof, "--evidence"),
                               (gate, "--output")):
            with self.subTest(option=option):
                code, out, err = run([sys.executable, "-B", str(script), str(self.repo), "--json",
                                      "--reviews", str(valid), option, str(cycle)])
                # Unsafe output paths are rejected before execution or writes.
                self.assertEqual(code, 2)
                self.assertNotIn(b"Traceback", err)
                self.assertIn(b"path could not be resolved", err)
                self.assertFalse(out)
        self.assertFalse(valid.exists())

        claim = "Works in 9 environments."
        self.create(readme_with() + "\n" + claim + "\n")
        (self.repo / "cycle").symlink_to("cycle")
        commit(self.repo)
        self.assertIn("output-path", rules(demo(self.repo, "cycle/demo.gif", "demo.tape", True, 10)))
        self.assertIn("card-input", rules(social(self.repo, "cycle/card.png", "Name", "Pitch", [], "editorial", 10)))
        line = (self.repo / "README.md").read_text().splitlines().index(claim) + 1
        for option, value in (("--attach", cycle), ("--depends", Path("cycle"))):
            with self.subTest(option=option):
                code, out, err = run([sys.executable, "-B", str(proof), str(self.repo), "--json", "--run",
                                      "--reviews", str(valid), "--approve", str(line), "--reviewer", "Fixture",
                                      option, str(value), "--note", "Observed"])
                self.assertEqual(code, 1)
                self.assertNotIn(b"Traceback", err)
                self.assertIn("review-refused", rules(json.loads(out)))
                self.assertFalse(valid.exists())

    def test_corrupt_reviews_file_is_reported_not_overwritten(self):
        self.create()
        bad = self.base / "reviews.json"
        bad.write_text("not json", encoding="utf-8")
        self.assertFalse(outputs_conflict(self.repo, bad, (self.base / "claims.md",)))
        self.assertTrue(outputs_conflict(self.repo, bad, (bad,)))
        self.assertIn("reviews-file", rules(verify(self.repo, reviews=bad)))
        self.assertEqual(bad.read_text(encoding="utf-8"), "not json")


class MediaTests(RepoTest):
    def test_image_validation(self):
        self.assertEqual(gif_info(gif())["seconds"], 12)
        self.assertEqual(gif_info(gif())["frames"], 2)
        self.assertEqual(png_info(png())["height"], 2)
        with self.assertRaises(ValueError):
            gif_info(gif()[:-1])
        with self.assertRaises(ValueError):
            png_info(png()[:-2])
        corrupt = bytearray(png())
        corrupt[20] ^= 1
        with self.assertRaises(ValueError):
            png_info(bytes(corrupt))

    def test_tape_escapes_commands_and_neutral_output(self):
        _, blocks, _, _ = parse(readme_with(blocks="```sh\nprintf \"ok\"\n```\n"))
        tape = make_tape(blocks)
        self.assertIn("Output demo.gif", tape)
        self.assertIn("Type 'printf \"ok\"'", tape)
        self.assertIn("Hide", tape)

    def test_missing_renderers_are_honest(self):
        self.create()
        with patch("launchproof.media.tool", return_value=None):
            report = demo(self.repo, "assets/demo.gif", "assets/demo.tape", True, 10)
        self.assertTrue(report["skipped"])
        self.assertFalse((self.repo / "assets/demo.gif").exists())
        with patch("launchproof.media.browser", return_value=None):
            report = social(self.repo, "assets/social-card.png", "Name", "Pitch", [], "editorial", 10)
        self.assertTrue(report["skipped"])
        self.assertFalse((self.repo / "assets/social-card.png").exists())

    def test_unsafe_path_and_overlong_card(self):
        self.create()
        self.assertEqual(demo(self.repo, "../outside.gif", "demo.tape", True, 10)["status"], "blocked")
        self.assertEqual(social(self.repo, "card.png", "N"*100, "Pitch", [], "terminal", 10)["status"], "blocked")
        (self.repo / "link").symlink_to(self.base)
        with self.assertRaises(ValueError):
            safe_path(self.repo, "link/file")

    def test_card_text_is_escaped(self):
        source = card_html("<demo>", "A & B", ["<tag>"], "editorial")
        self.assertIn("&lt;demo&gt;", source)
        self.assertIn("A &amp; B", source)
        self.assertNotIn("<demo>", source)
        self.assertIn("data", source)

    def test_failed_browser_never_writes(self):
        self.create()
        with patch("launchproof.media.browser", return_value="/missing-browser"):
            report = social(self.repo, "card.png", "Name", "Pitch", [], "terminal", 10)
        self.assertTrue(report["skipped"])
        self.assertFalse((self.repo / "card.png").exists())

    def test_denied_loopback_skips_vhs_without_rendering(self):
        self.create()
        installed = {"vhs": "/local/vhs", "ttyd": "/local/ttyd", "ffmpeg": "/local/ffmpeg"}
        with patch("launchproof.media.tool", side_effect=installed.get), patch("launchproof.media.browser", return_value="/local/chrome"), patch("launchproof.media.loopback_available", return_value=False):
            report = demo(self.repo, "demo.gif", "demo.tape", True, 10)
        self.assertTrue(report["skipped"])
        self.assertIn("loopback-unavailable", rules(report))
        self.assertFalse((self.repo / "demo.gif").exists())


class LaunchTests(RepoTest):
    def test_verdict_counts_review_findings(self):
        (self.repo / "demo.gif").write_bytes(gif())
        (self.repo / "LICENSE").write_text("Synthetic licence")
        self.create(readme_with().replace("A small synthetic application.", "A small synthetic application.\n![Demo](demo.gif)") + "\nWorks in 8 environments.\n")
        report = check(self.repo)
        self.assertEqual(report["status"], "review")
        self.assertIn("readme-proof:execution-required", rules(report))
        self.assertIn("readme-proof:unverified-claim", rules(report))
        count = len(report["findings"])
        self.assertEqual(markdown(report).splitlines()[0].strip(),
                         f"**No blockers found ({count} unchecked or review findings)**")

    def test_verdict_ready_only_when_no_findings(self):
        report = {"tool": "launch-check", "findings": []}
        self.assertEqual(markdown(report).splitlines()[0].strip(), "**Ready**")

    def test_report_output_protects_tracked_paths_and_aliases(self):
        self.create()
        original = self.repo / "README.md"
        before = original.read_bytes()
        evidence = self.base / "proof.json"
        evidence.write_text(json.dumps(verify(self.repo, execute=True)))
        for name, extra in (("readme-proof", []), ("launch-check", []),
                            ("launch-posts", ["--evidence", str(evidence), "--venue", "hn"])):
            script = ROOT / "skills" / name / "scripts" / (name.replace("-", "_") + ".py")
            for kind in ("tracked", "symlink", "hardlink"):
                with self.subTest(command=name, alias=kind):
                    alias = self.base / "alias"
                    if kind == "symlink":
                        alias.symlink_to(original)
                    elif kind == "hardlink":
                        os.link(original, alias)
                    output = original if kind == "tracked" else alias
                    try:
                        code, _, err = run([sys.executable, "-B", str(script), str(self.repo),
                                            "--output", str(output), *extra])
                        self.assertEqual(code, 2)
                        self.assertIn(b"tracked file", err)
                        self.assertEqual(original.read_bytes(), before)
                    finally:
                        original.write_bytes(before)
                        alias.unlink(missing_ok=True)

    def test_untracked_report_can_be_rewritten(self):
        self.create()
        script = ROOT / "skills/readme-proof/scripts/readme_proof.py"
        output = self.repo / "report.md"
        for _ in range(2):
            code, _, _ = run([sys.executable, "-B", str(script), str(self.repo),
                              "--output", str(output)])
            self.assertEqual(code, 0)
            self.assertIn("# readme-proof", output.read_text())

    def test_media_output_rejects_tracked_files(self):
        for name in ("demo.gif", "card.png"):
            (self.repo / name).write_bytes(b"Tracked")
        self.create()
        for name, options in (("demo-recording", ["--output", "demo.gif"]),
                              ("social-card", ["--output", "card.png", "--pitch", "Synthetic"])):
            with self.subTest(command=name):
                script = ROOT / "skills" / name / "scripts" / (name.replace("-", "_") + ".py")
                code, _, err = run([sys.executable, "-B", str(script), str(self.repo), *options])
                self.assertEqual(code, 2)
                self.assertIn(b"tracked file", err)

    def test_fixture_aggregates_failures(self):
        fixture = self.base / "fixture"
        materialize(fixture)
        report = check(fixture, execute=True)
        self.assertEqual(report["status"], "blocked")
        self.assertTrue({"licence", "demo", "leak-scan:vcs-token", "leak-scan:home-path",
                         "readme-proof:wrong-claim", "readme-proof:quickstart-failed"} <= rules(report))
        self.assertGreater(report["scores"]["blocking"], 0)
        self.assertIn("remote-metadata", rules(report))
        output = markdown(report)
        lines = output.splitlines()
        self.assertEqual(lines[0].strip(), "**Not ready**")
        self.assertEqual(lines[1].strip(), "Blocking: " + str(report["scores"]["blocking"]))
        self.assertIn("Rotate/revoke", lines[2])
        self.assertLess(output.index("| blocking |"), output.index("| should fix |"))
        self.assertLess(output.index("| should fix |"), output.index("| nice to have |"))
        self.assertIn("## Details", output)
        self.assertIn("Scores: pass:", output)
        self.assertIn("Coverage: leak-scan:", output)
        self.assertNotIn('{"blocking"', output)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(lines[1].strip(), readme)
        self.assertIn(lines[2], readme)
        self.assertIn('Line 5: "There are 9 widgets." — Contract failed; observed 2', output)
        self.assertIn('Line 5: "There are 9 widgets." — Contract failed; observed 2', readme)

    def test_demo_tape_is_relative_and_fixture_is_runnable(self):
        tape = (ROOT / "docs/demo.tape").read_text(encoding="utf-8")
        self.assertIn("Output docs/demo.gif", tape)
        self.assertIn("mktemp -d /tmp/launchproof-demo.", tape)
        self.assertIn("examples/run_fixture.py --fixture-dir fixture", tape)
        self.assertIn("launch_check.py fixture --run --no-report", tape)
        path = self.base / "retained-fixture"
        code, stdout, _ = run([sys.executable, "-B", str(ROOT / "examples/run_fixture.py"), "--fixture-dir", str(path)])
        self.assertEqual(code, 0)
        self.assertIn(b"Caught: wrong claim", stdout)
        self.assertTrue((path / ".git").is_dir())


    def test_drafts_use_only_current_claims(self):
        self.create()
        evidence, output = self.base / "evidence.json", self.base / "plan.md"
        evidence.write_text(json.dumps(verify(self.repo, execute=True)), encoding="utf-8")
        report = draft(self.repo, evidence, ["hn", "reddit-python"], [], output)
        self.assertEqual(report["status"], "review", report)
        plan = output.read_text(encoding="utf-8")
        self.assertIn("The example returns 2.", plan)
        self.assertIn("What My Project Does", plan)
        self.assertIn("not verified", plan)
        self.assertIn("drafts only", plan)
        self.assertIn("Maker:", plan)

    def test_copy_all_skills_as_install(self):
        destination = self.base / "skills"
        shutil.copytree(ROOT / "skills", destination, ignore=shutil.ignore_patterns("__pycache__"))
        for entry in destination.glob("*/scripts/*.py"):
            self.assertEqual(run([sys.executable, "-B", str(entry), "--help"], cwd=self.base)[0], 0, entry.name)



class WithheldQuoteTest(unittest.TestCase):
    def test_private_key_body_is_never_quoted(self):
        from launchproof import proof
        text = "Has 3 parts.\n-----BEGIN RSA " + "PRIVATE KEY-----\nabcDEF123ghiJKL456\nline 9 of key\n-----END RSA " + "PRIVATE KEY-----\nAfter 2.\n"
        proof._WITHHELD.clear()
        proof._WITHHELD.update(proof.withheld_lines(text))
        self.assertIn("withheld", proof.claim_quote("line 9 of key"))
        self.assertIn("withheld", proof.claim_quote("abcDEF123ghiJKL456"))
        self.assertEqual(proof.claim_quote("After 2."), '"After 2."')

if __name__ == "__main__":
    unittest.main()
