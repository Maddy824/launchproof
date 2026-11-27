"""Regression tests with disposable, synthetic repositories and media bytes."""
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills/launch-check/scripts"))
sys.path.insert(0, str(ROOT / "examples"))
from launchproof.check import check
from launchproof.automatic import file_command, test_command, test_total
from launchproof.common import digest, finding_kinds, git, markdown, run, safe_path
from launchproof.leaks import scan
from launchproof.media import card_html, demo, gif_info, make_tape, png_info, social
from launchproof.posts import draft
from launchproof.proof import parse, verify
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
