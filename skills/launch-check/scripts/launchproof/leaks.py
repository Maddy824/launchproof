"""Read-only, redacted publication audit."""
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import struct
import zlib

from .common import LIMIT, digest, files, finish, git, git_root, head, issue, parser, result, safe_path

PATTERNS = {
    "cloud-key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bAIza[\w-]{35}\b"),
    "payment-key": re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    "chat-token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "vcs-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36})\b"),
    "private-key": re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    "home-path": re.compile(r"(?:\x2fUsers\x2f|\x2fhome\x2f)[\w.-]+|[A-Za-z]:\\+Users\\+[\w.-]+"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "internal-host": re.compile(r"\b(?:[A-Za-z0-9-]+\.)+(?:internal|local|lan|corp)\b", re.I),
}
SECRET_RULES = {"cloud-key", "payment-key", "chat-token", "vcs-token", "private-key", "jwt", "entropy"}
ASSIGNED = re.compile(r"(?i)\b(?:[\w-]*(?:secret|token|password|api[_-]?key))\s*[:=]\s*['\"]?([A-Za-z0-9_+/=-]{24,})")
URL = re.compile(r"https?://(\[[0-9a-fA-F:]+\]|[\w.-]+)", re.I)
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*?(?:\x07|\x1b\\)")
ALLOW_NAME = ".launchproof-allowlist.json"


def entropy(value):
    return -sum((value.count(c) / len(value)) * math.log2(value.count(c) / len(value)) for c in set(value))


def decoded_text(data, name):
    text = data.decode("utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8", errors="replace")
    yield text
    # Recordings can escape paths or split terminal output across events.
    if name.endswith(".cast"):
        streams = {}
        for line in text.splitlines():
            try:
                event = json.loads(line)
                if isinstance(event, list) and len(event) >= 3 and isinstance(event[2], str):
                    streams.setdefault(str(event[1]), []).append(event[2])
            except ValueError:
                continue
        for stream in streams.values():
            yield ANSI.sub("", "".join(stream))
    if name.endswith((".tape", ".cast", ".json", ".html", ".svg")):
        def replace(match):
            return chr(int(match.group(1), 16))
        yield re.sub(r"\\u([0-9a-fA-F]{4})", replace, text)
    if name.endswith((".html", ".svg")):
        from html import unescape
        from html.parser import HTMLParser
        yield unescape(text)
        class TextParser(HTMLParser):
            def __init__(self):
                super().__init__()
                self.parts = []

            def handle_data(self, value):
                self.parts.append(value)
        parser = TextParser()
        try:
            parser.feed(text)
            yield "".join(parser.parts)
        except (ValueError, AssertionError):
            pass


def tiff_tags(data):
    """Read IFD0 and Exif sub-IFD tag IDs; never expose tag contents."""
    if len(data) < 8 or data[:2] not in (b"II", b"MM"):
        raise ValueError("bad TIFF header")
    order = "<" if data[:2] == b"II" else ">"
    u16 = lambda offset: struct.unpack_from(order + "H", data, offset)[0]
    u32 = lambda offset: struct.unpack_from(order + "I", data, offset)[0]
    if u16(2) != 42:
        raise ValueError("bad TIFF magic")
    queue, seen, tags = [u32(4)], set(), set()
    while queue:
        offset = queue.pop()
        if not offset or offset in seen:
            continue
        if len(seen) >= 16:
            raise ValueError("too many IFDs")
        seen.add(offset)
        count = u16(offset)
        if count > 4096 or offset + 2 + count * 12 + 4 > len(data):
            raise ValueError("invalid IFD")
        for i in range(count):
            pos = offset + 2 + i * 12
            tag = u16(pos)
            tags.add(tag)
            if tag == 0x8769:
                queue.append(u32(pos + 8))
        queue.append(u32(offset + 2 + count * 12))
    return tags


def metadata(data):
    """Yield image text and sensitive metadata markers from bounded buffers."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        pos = 8
        while pos + 12 <= len(data):
            n = struct.unpack_from(">I", data, pos)[0]
            kind = data[pos + 4:pos + 8]
            end = pos + 12 + n
            if end > len(data):
                raise ValueError("truncated PNG metadata")
            value = data[pos + 8:pos + 8 + n]
            if kind == b"eXIf":
                yield "exif", value
            elif kind == b"tEXt":
                yield "text", value
            elif kind == b"zTXt":
                key, rest = value.split(b"\0", 1)
                yield "text", key + b" " + inflate(rest[1:])
            elif kind == b"iTXt":
                key, rest = value.split(b"\0", 1)
                compressed = rest[0]
                _, _, body = rest[2:].split(b"\0", 2)
                yield "text", key + b" " + (inflate(body) if compressed else body)
            if kind == b"IEND":
                return
            pos = end
        raise ValueError("missing PNG end")
    elif data.startswith(b"\xff\xd8"):
        pos = 2
        while pos < len(data):
            if data[pos] != 255:
                raise ValueError("bad JPEG segment")
            while pos < len(data) and data[pos] == 255:
                pos += 1
            if pos >= len(data):
                raise ValueError("truncated JPEG marker")
            kind = data[pos]
            pos += 1
            if kind in (0xDA, 0xD9):
                return
            if kind == 0x01 or 0xD0 <= kind <= 0xD7:
                continue
            n = struct.unpack_from(">H", data, pos)[0]
            if n < 2 or pos + n > len(data):
                raise ValueError("invalid JPEG segment")
            value = data[pos + 2:pos + n]
            if kind == 0xE1 and value.startswith(b"Exif\0\0"):
                yield "exif", value[6:]
            elif kind in (0xE1, 0xED, 0xFE):
                yield "text", value
            pos += n


def inflate(data):
    dec = zlib.decompressobj()
    out = dec.decompress(data, LIMIT + 1)
    if len(out) > LIMIT or not dec.eof:
        raise ValueError("compressed metadata exceeds limit or is truncated")
    return out


def scan(repo, max_bytes=LIMIT):
    repo = repo.resolve()
    findings, seen, scanned = [], {}, set()
    allow = set()
    try:
        allow_path = repo / ALLOW_NAME
        if allow_path.exists():
            if allow_path.is_symlink() or allow_path.stat().st_size > LIMIT:
                raise ValueError("unsafe allowlist")
            rows = json.loads(allow_path.read_text(encoding="utf-8"))
            for row in rows:
                if not row.get("reason") or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"]):
                    raise ValueError("invalid allowlist")
                allow.add((row["path"], row["rule"], row["sha256"]))
    except (ValueError, KeyError, TypeError, OSError):
        findings.append(issue("allowlist", "blocking", "Invalid allowlist", "Use exact path, rule, sha256 and reason entries."))

    def record(name, rule, match, origin, severity="blocking"):
        fingerprint = digest(match.encode("utf-8", errors="replace"))
        key = (name, rule, fingerprint)
        if key in allow:
            return
        if key in seen:
            prior = seen[key]
            if origin not in prior["origins"]:
                prior["origins"].append(origin)
                prior["message"] = prior["path"] + " (" + prior["origins"][0] + "; " + str(len(prior["origins"]) - 1) + " more locations)"
            return
        shown = name if not any(p.search(name) for p in PATTERNS.values()) else "[redacted path]"
        shown = "".join(c if c.isprintable() else "?" for c in shown)
        fix = ("Rotate/revoke the credential first; remove it from current files and all affected history."
               if rule in SECRET_RULES else "Remove personal data or document an exact reviewed exception.")
        if rule == "unscanned-file":
            fix = "Audit the actual bytes separately, including submodules; do not publish with incomplete coverage."
        elif rule == "lfs-pointer":
            fix = "Audit the actual large-file object and verify that a fresh release checkout can obtain it."
        elif rule == "env-file":
            fix = "Review values, rotate any exposed credentials, and use a sanitized example instead."
        elif rule == "metadata-unreadable":
            fix = "Inspect metadata with a trusted image tool or regenerate the image safely."
        finding = issue(rule, severity, shown + " (" + origin + ")", fix,
                        path=shown, fingerprint=fingerprint, origins=[origin])
        seen[key] = finding
        findings.append(finding)

    def text_scan(name, text, origin):
        for rule, pattern in PATTERNS.items():
            for m in pattern.finditer(text):
                value = m.group()
                if rule == "email" and value.lower().endswith("@users.noreply.github.com"):
                    continue
                record(name, rule, value, origin)
        for m in ASSIGNED.finditer(text):
            value = m.group(1)
            if entropy(value) >= 3.6 and not re.fullmatch(r"[a-fA-F0-9]{40,64}", value):
                record(name, "entropy", value, origin)
        for m in URL.finditer(text):
            try:
                addr = ipaddress.ip_address(m.group(1).strip("[]"))
                if addr.is_private and not addr.is_loopback:
                    record(name, "private-url", m.group(), origin)
            except ValueError:
                pass

    def inspect(name, data, origin):
        scanned.add((name, digest(data)))
        text_scan(name, name, origin)
        if data.startswith(b"version https://git-lfs.github.com/spec/v1\n"):
            record(name, "lfs-pointer", name, origin)
        base = Path(name).name
        if base == ".env" or (base.startswith(".env.") and base not in
                              (".env.example", ".env.sample", ".env.template")):
            record(name, "env-file", base, origin)
        if data.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8")):
            try:
                for kind, value in metadata(data):
                    if kind == "exif":
                        tags = tiff_tags(value)
                        for tag, label in ((0x8825, "gps"), (0xA430, "owner"), (0x013B, "artist")):
                            if tag in tags:
                                record(name, "image-metadata", label, origin)
                    else:
                        text_scan(name, value.decode("utf-8", "replace"), origin)
            except (ValueError, IndexError, struct.error, zlib.error):
                record(name, "metadata-unreadable", name, origin)
        elif b"\0" not in data[:4096] or data.startswith((b"\xff\xfe", b"\xfe\xff")):
            for text in decoded_text(data, name):
                text_scan(name, text, origin)
        # Binary payloads, raster pixels and archives are outside text scanning.

    def skipped(name, origin):
        record(name, "unscanned-file", name, origin)

    try:
        for name in files(repo):
            path = repo / name
            if path.is_symlink():
                inspect(name, os.fsencode(os.readlink(path)), "working")
                continue
            if not path.exists():
                continue  # deleted working files remain in index/history
            try:
                safe_path(repo, name)
                if not path.is_file() or path.stat().st_size > max_bytes:
                    skipped(name, "working")
                else:
                    inspect(name, path.read_bytes(), "working")
            except (OSError, ValueError):
                skipped(name, "working")
    except ValueError:
        findings.append(issue("coverage", "blocking", "Working files could not be listed", "Check repository access."))

    objects = set()
    if git_root(repo):
        shallow_code, shallow, _ = git(repo, "rev-parse", "--is-shallow-repository")
        if shallow_code or shallow.strip() == b"true":
            findings.append(issue("history-incomplete", "blocking", "Full history unavailable", "Audit a complete local clone."))
        code, index, _ = git(repo, "ls-files", "--stage", "-z")
        if code:
            findings.append(issue("index-incomplete", "blocking", "Index unavailable", "Check git access."))
        else:
            for row in index.split(b"\0"):
                if row:
                    meta, name = row.split(b"\t", 1)
                    mode, oid, _ = meta.split()
                    if mode == b"160000":
                        skipped(os.fsdecode(name), "submodule")
                    else:
                        objects.add((os.fsdecode(name), oid.decode()))
        args = ["rev-list", "--all"] + (["HEAD"] if head(repo) else [])
        code, commits, _ = git(repo, *args, timeout=60)
        if code:
            findings.append(issue("history-incomplete", "blocking", "History could not be enumerated", "Check local git access."))
        for commit in commits.decode().splitlines():
            code, tree, _ = git(repo, "ls-tree", "-r", "-z", commit)
            msg_code, message, _ = git(repo, "show", "-s", "--format=%B", commit)
            if msg_code == 0:
                text_scan("[commit message]", message.decode("utf-8", "replace"), commit[:12])
            if code or msg_code:
                findings.append(issue("history-incomplete", "blocking", "Commit could not be read: " + commit[:12], "Check git object integrity."))
                continue
            for row in tree.split(b"\0"):
                if row:
                    meta, name = row.split(b"\t", 1)
                    _, kind, oid = meta.split()
                    if kind == b"blob":
                        objects.add((os.fsdecode(name), oid.decode()))
                    else:
                        skipped(os.fsdecode(name), "submodule")
        for name, oid in sorted(objects):
            code, size, _ = git(repo, "cat-file", "-s", oid)
            if code or not size.strip().isdigit() or int(size) > max_bytes:
                skipped(name, "object " + oid[:12])
                continue
            code, blob, _ = git(repo, "cat-file", "blob", oid)
            if code:
                skipped(name, "object " + oid[:12])
            else:
                inspect(name, blob, "object " + oid[:12])
    else:
        findings.append(issue("history-incomplete", "blocking", "Not a git root", "Initialize or use the complete repository root before publishing."))
    return result("leak-scan", findings, coverage={"unique_path_contents": len(scanned),
                  "history_path_objects": len(objects), "allowlist_entries": len(allow),
                  "limits": "Reachable refs, HEAD, index and working files; no deleted/unreachable objects, archive contents, raster OCR or arbitrary binaries."},
                  next_steps=["If a credential was exposed, rotate or revoke it before editing history.",
                              "Review git filter-repo documentation; in a backed-up copy use --invert-paths --path for an affected file, or --replace-text for a reviewed replacement list. Re-audit all refs and coordinate rewritten history. No rewrite is performed."])


def main():
    p = parser("leak-scan", "Scan local git history and publication files without printing detected values.")
    p.add_argument("--max-bytes", type=int, default=LIMIT, metavar="BYTES")
    a = p.parse_args()
    if not 1 <= a.max_bytes <= LIMIT:
        p.error("max-bytes must be positive and no greater than the built-in read limit")
    return finish(a, scan(a.repo, a.max_bytes))
