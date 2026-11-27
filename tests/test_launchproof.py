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
from launchproof.common import digest, git, run, safe_path
from launchproof.leaks import scan
from launchproof.media import card_html, demo, gif_info, make_tape, png_info, social
from launchproof.posts import draft
from launchproof.proof import parse, verify
from run_fixture import materialize


def rules(report):
    return {f["rule"] for f in report["findings"]}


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


if __name__ == "__main__":
    unittest.main()
