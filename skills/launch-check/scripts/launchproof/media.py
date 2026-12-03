"""Local demo and card rendering, with artifact checks."""
import html
from pathlib import Path
import shlex
import socket
import struct
import tempfile

from .common import clone, env_for, finish, guard_outputs, head, issue, parser, protect_outputs, result, run, safe_path, tool
from .leaks import PATTERNS, scan
from .proof import parse, verify
from .common import readme

GIF_LIMIT = 2 * 1024 * 1024
CARD_LIMIT = 1024 * 1024


def gif_info(data):
    if len(data) < 14 or data[:6] not in (b"GIF87a", b"GIF89a"):
        raise ValueError("not a GIF")
    width, height, flags = struct.unpack_from("<HHB", data, 6)
    pos = 13 + (3 * (2 ** ((flags & 7) + 1)) if flags & 128 else 0)
    frames, duration, delay = 0, 0, 0

    def subblocks(start):
        while start < len(data):
            size = data[start]
            start += 1
            if not size:
                return start
            start += size
        raise ValueError("truncated GIF")

    while pos < len(data):
        kind = data[pos]
        pos += 1
        if kind == 0x3B:
            if not frames:
                raise ValueError("no GIF frames")
            return {"width": width, "height": height, "frames": frames, "seconds": duration / 100, "bytes": len(data)}
        if kind == 0x21:
            if pos >= len(data):
                raise ValueError("truncated GIF extension")
            label = data[pos]
            pos += 1
            if label == 0xF9:
                if pos + 6 > len(data) or data[pos] != 4 or data[pos + 5] != 0:
                    raise ValueError("bad GIF control block")
                delay = struct.unpack_from("<H", data, pos + 2)[0]
            pos = subblocks(pos)
        elif kind == 0x2C:
            if pos + 9 > len(data):
                raise ValueError("truncated GIF frame")
            flags = data[pos + 8]
            pos += 9 + (3 * (2 ** ((flags & 7) + 1)) if flags & 128 else 0)
            pos = subblocks(pos + 1)
            frames += 1
            duration += delay
            delay = 0
        else:
            raise ValueError("unknown GIF block")
    raise ValueError("missing GIF trailer")


def png_info(data):
    if len(data) < 33 or data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        raise ValueError("not a PNG")
    # Confirm the image contains complete, checksummed chunks and compressed pixel data.
    import zlib
    pos, end, pixels = 8, False, []
    while pos + 12 <= len(data):
        n = struct.unpack_from(">I", data, pos)[0]
        chunk_end = pos + 12 + n
        if chunk_end > len(data):
            raise ValueError("truncated PNG")
        kind = data[pos + 4:pos + 8]
        payload = data[pos + 8:pos + 8 + n]
        if zlib.crc32(kind + payload) != struct.unpack_from(">I", data, pos + 8 + n)[0]:
            raise ValueError("bad PNG checksum")
        if kind == b"IDAT":
            pixels.append(payload)
        if kind == b"IEND":
            end = True
            break
        pos = chunk_end
    if not end or not pixels or struct.unpack_from(">I", data, 8)[0] != 13:
        raise ValueError("incomplete PNG")
    width, height, depth, color, compression, filtering, interlace = struct.unpack_from(">IIBBBBB", data, 16)
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color)
    if not channels or not width or not height or compression or filtering or interlace not in (0, 1):
        raise ValueError("invalid PNG header")
    if depth not in (1, 2, 4, 8, 16) or (color in (2, 4, 6) and depth not in (8, 16)):
        raise ValueError("invalid PNG depth")
    if color == 3 and depth == 16:
        raise ValueError("invalid palette depth")
    expected = height * (1 + (width * channels * depth + 7) // 8)
    if expected > 32 * 1024 * 1024:
        raise ValueError("PNG decoded size exceeds check budget")
    try:
        decoder = zlib.decompressobj()
        raw = decoder.decompress(b"".join(pixels), 32 * 1024 * 1024 + 1)
        if not decoder.eof or decoder.unused_data or len(raw) > 32 * 1024 * 1024 or (not interlace and len(raw) != expected):
            raise ValueError("PNG pixel data invalid")
    except zlib.error as exc:
        raise ValueError("PNG pixel data invalid") from exc
    return {"width": width, "height": height, "bytes": len(data)}


def selected_blocks(repo):
    _, blocks, _, _ = parse(readme(repo).read_text(encoding="utf-8"))
    return [b for b in blocks if b["language"] in ("sh", "bash", "shell") and (b["quickstart"] or b["explicit"])]


def type_lines(command):
    """VHS strings use quote delimiters, not JSON backslash escaping."""
    for delimiter in ('"', "'", chr(96)):
        if delimiter not in command:
            return ["Type " + delimiter + command + delimiter] if command else []
    # Preserve literal delimiters by emitting consecutive input fragments.
    parts = command.split(chr(96))
    lines = []
    for index, part in enumerate(parts):
        if index:
            lines.append('Type "' + chr(96) + '"')
        if part:
            lines.append("Type " + chr(96) + part + chr(96))
    return lines


def make_tape(blocks):
    lines = ['Output demo.gif', 'Set Shell "bash"', 'Set FontSize 22',
             'Set Width 1000', 'Set Height 620', 'Set Framerate 15',
             'Set TypingSpeed 0ms', 'Hide', 'Type "export PS1=\'$ \'; set -e; set -o pipefail"', 'Enter',
             'Sleep 300ms', 'Show']
    for block in blocks:
        for command in block["code"]:
            lines.extend([*type_lines(command), "Enter", "Sleep 400ms"])
    lines.extend(["Sleep 10s", "Hide", *type_lines('printf done > "$LAUNCHPROOF_DEMO_STATUS"'),
                  "Enter", "Sleep 500ms"])
    return "\n".join(lines) + "\n"


def skip(tool_name, rule, text, fix):
    return result(tool_name, [issue(rule, "should fix", text, fix)], artifacts=[], skipped=True)


def failure_hint(code, output):
    lower = output.lower()
    if code == 124:
        return "timed out"
    if code < 0:
        return "terminated by signal " + str(-code)
    if any(marker in lower for marker in (b"operation not permitted", b"permission denied", b"sandbox", b"access denied")):
        return "local permission or sandbox restriction"
    if code == 127 or b"not found" in lower:
        return "missing executable or dependency"
    return "exit " + str(code)


def loopback_available():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
        return True
    except OSError:
        return False


def audit_artifact(directory):
    audit = scan(directory)
    return [x for x in audit["findings"] if x["rule"] != "history-incomplete"]


def demo(repo, output, tape, execute, timeout):
    repo = repo.resolve()
    try:
        dest, tape_dest = safe_path(repo, output), safe_path(repo, tape)
        if dest.suffix != ".gif" or tape_dest.suffix != ".tape" or dest == tape_dest:
            raise ValueError
    except ValueError:
        return result("demo-recording", [issue("output-path", "blocking", "Unsafe output path or incorrect extension", "Choose relative .gif and .tape paths within the repository.")])
    try:
        protect_outputs(repo, (repo / output, repo / tape))
    except ValueError as exc:
        return result("demo-recording", [issue("output-path", "blocking", str(exc), "Choose untracked output paths.")])
    if not execute:
        return result("demo-recording", [issue("execution-required", "blocking", "Trusted quickstart not authorized", "Review commands and rerun with --run.")])
    privacy = scan(repo)
    if privacy["status"] == "blocked":
        return result("demo-recording", [issue("unverified-privacy", "blocking", "Repository privacy audit has blockers", "Resolve leak-scan findings before recording.")])
    proof = verify(repo, True, timeout)
    if proof["status"] == "blocked":
        return result("demo-recording", [issue("unverified-quickstart", "blocking", "README proof failed", "Fix README proof before recording.")], coverage={"proof_findings": len(proof["findings"])})
    vhs, asciinema, agg = tool("vhs"), tool("asciinema"), tool("agg")
    local_vhs = vhs and tool("ttyd") and tool("ffmpeg") and browser()
    if local_vhs and not loopback_available():
        local_vhs = None
        if not (asciinema and agg):
            return skip("demo-recording", "loopback-unavailable", "Local loopback listener is denied; VHS cannot start its terminal server", "Use an available local renderer or an environment that permits loopback.")
    if not local_vhs and not (asciinema and agg):
        return skip("demo-recording", "renderer-unavailable", "Local VHS dependencies or an asciinema/agg pair are unavailable", "Install a local recorder and all dependencies; no downloads are attempted by this script.")
    blocks = selected_blocks(repo)
    with tempfile.TemporaryDirectory(prefix="launchproof-demo-") as tmp:
        root = Path(tmp)
        home, clone_dir, audit_dir = root / "home", root / "demo", root / "audit"
        home.mkdir()
        audit_dir.mkdir()
        if not clone(repo, clone_dir, timeout) or head(clone_dir) != proof.get("revision"):
            return skip("demo-recording", "clone-failed", "Fresh local clone failed", "Check local git permissions.")
        tape_file = audit_dir / "demo.tape"
        tape_file.write_text(make_tape(blocks), encoding="utf-8")
        findings = audit_artifact(audit_dir)
        if findings:
            return result("demo-recording", findings, artifacts=[])
        env = env_for(home)
        status_file = root / "recording-status"
        env.update(PS1="$ ", PROMPT_COMMAND="", TERM="xterm-256color", SHELL="/bin/bash",
                   LAUNCHPROOF_DEMO_STATUS=str(status_file))
        # Capture in a neutral directory with no inherited user-specific shell settings.
        if local_vhs:
            # Expose the detected browser through a neutral executable name so
            # the renderer need not find or download a browser distribution.
            bin_dir = root / "bin"
            bin_dir.mkdir()
            (bin_dir / "chrome").symlink_to(local_vhs)
            env["PATH"] = str(bin_dir) + ":" + env["PATH"]
            validated, out, err = run([vhs, "validate", str(tape_file)], cwd=clone_dir, env=env, timeout=timeout)
            code, out, err = run([vhs, str(tape_file)], cwd=clone_dir, env=env, timeout=timeout) if not validated else (validated, out, err)
        else:
            code, out, err = 127, b"", b""
        cast = clone_dir / "demo.cast"
        if (code or not status_file.is_file()) and asciinema and agg:
            if status_file.exists():
                status_file.unlink()
            prior = clone_dir / "demo.gif"
            if prior.is_file():
                prior.unlink()
            commands = "\n".join(line for b in blocks for line in b["code"])
            # Capture real command output and commands using shell tracing; no fake terminal frames.
            script = 'set -ex; set -o pipefail; ' + commands + '\nprintf done > "$LAUNCHPROOF_DEMO_STATUS"\nsleep 10'
            code, out, err = run([asciinema, "rec", "--overwrite", "-c",
                              "bash --noprofile --norc -c " + shlex.quote(script), str(cast)],
                             cwd=clone_dir, env=env, timeout=timeout)
            if code == 0 and cast.is_file():
                (audit_dir / "demo.cast").write_bytes(cast.read_bytes())
                findings = audit_artifact(audit_dir)
                if findings:
                    return result("demo-recording", findings, artifacts=[])
                code, out, err = run([agg, "--font-size", "22", str(cast), "demo.gif"],
                                 cwd=clone_dir, env=env, timeout=timeout)
        rendered = clone_dir / "demo.gif"
        if code or not rendered.is_file() or not status_file.is_file() or status_file.read_text() != "done":
            reason = failure_hint(code, out + err) if code else "recording or command-completion marker missing"
            return skip("demo-recording", "renderer-failed", "Local recorder did not produce a verified GIF (" + reason + ")", "Check renderer dependencies and local sandbox access.")
        try:
            if rendered.stat().st_size > GIF_LIMIT:
                raise ValueError("GIF exceeds size target")
            data = rendered.read_bytes()
            info = gif_info(data)
            decoder = tool("ffmpeg")
            if decoder and run([decoder, "-v", "error", "-xerror", "-i", str(rendered), "-f", "null", "-"], cwd=clone_dir, env=env, timeout=timeout)[0]:
                raise ValueError("GIF decoding failed")
            if info["frames"] < 2 or info["width"] < 680 or info["height"] < 300:
                raise ValueError("unreadable or static GIF")
        except (ValueError, IndexError, struct.error, OSError):
            return result("demo-recording", [issue("invalid-gif", "blocking", "GIF failed size, animation or dimensions checks", "Shorten recording and increase readable text size.")], artifacts=[])
        findings = []
        if not 10 <= info["seconds"] <= 15:
            findings.append(issue("duration", "should fix", "GIF duration is outside the target interval", "Adjust sleep and pacing, then rerecord."))
        if not tool("ffmpeg"):
            findings.append(issue("decoder-unavailable", "should fix", "Optional full GIF decoder unavailable", "Open the actual GIF in a viewer."))
        findings.append(issue("visual-review", "should fix", "GIF pixels were not inspected for private text or readability", "Watch the entire actual recording before publishing."))
        cast_dest = tape_dest.with_suffix(".cast")
        try:
            protect_outputs(repo, (repo / output, repo / tape))
            if cast.is_file():
                safe_path(repo, cast_dest.relative_to(repo))
            protect_outputs(repo, (dest, tape_dest, cast_dest if cast.is_file() else None))
        except ValueError as exc:
            return result("demo-recording", [issue("output-path", "blocking", str(exc), "Choose untracked output paths.")])
        dest.parent.mkdir(parents=True, exist_ok=True)
        tape_dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        tape_dest.write_bytes(tape_file.read_bytes())
        artifacts = [{"path": str(dest.relative_to(repo)), **info}, {"path": str(tape_dest.relative_to(repo))}]
        if cast.is_file():
            cast_dest.write_bytes(cast.read_bytes())
            artifacts.append({"path": str(cast_dest.relative_to(repo))})
        return result("demo-recording", findings, artifacts=artifacts, skipped=False)


def demo_main():
    p = parser("demo-recording", "Record a verified quickstart with a local terminal renderer.")
    p.add_argument("--output", default="assets/demo.gif")
    p.add_argument("--tape", default="assets/demo.tape")
    p.add_argument("--run", action="store_true", help="execute trusted README commands")
    p.add_argument("--timeout", type=int, default=90)
    a = p.parse_args()
    if a.timeout < 1:
        p.error("timeout must be positive")
    guard_outputs(p, a.repo, (a.repo / a.output, a.repo / a.tape))
    return finish(a, demo(a.repo, a.output, a.tape, a.run, a.timeout))


def browser():
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "microsoft-edge"):
        found = tool(name)
        if found:
            return found
    for name in ("Google Chrome", "Chromium", "Microsoft Edge"):
        path = Path("/Applications") / (name + ".app") / "Contents/MacOS" / name
        if path.is_file():
            return str(path)
    return None


def card_html(name, pitch, tags, style):
    colors = ("#101923", "#f2f5f7", "#77d7a8", "#233643") if style == "terminal" else ("#f7f3e9", "#17282b", "#14785b", "#e3e6d9")
    bg, fg, accent, panel = colors
    safe_tags = "".join("<span>" + html.escape(tag) + "</span>" for tag in tags)
    design = (
        "main {border:1px solid #3d5362;border-radius:12px;padding:36px;} "
        ".eyebrow{border-bottom:1px solid #3d5362;padding-bottom:20px} "
        "h1{font-family:ui-monospace,monospace;font-size:66px}"
        if style == "terminal" else
        "main {border-left:8px solid #14785b;padding-left:38px;gap:36px} "
        "h1{font-family:Georgia,serif;font-weight:normal;letter-spacing:-2px} "
        ".eyebrow{letter-spacing:5px}"
    )
    return """<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"><title>Repository preview</title>
<style>
* {box-sizing:border-box} html,body {margin:0;width:1280px;height:640px}
body {background:%s;color:%s;font:24px system-ui,sans-serif}
main {position:absolute;inset:56px 72px;display:flex;flex-direction:column;justify-content:center;gap:32px}
.eyebrow {color:%s;font:700 22px monospace;letter-spacing:3px}
h1 {font-size:76px;line-height:1.18;letter-spacing:-3px;margin:0;overflow-wrap:anywhere}
p {font-size:38px;line-height:1.25;max-width:1080px;margin:0;overflow-wrap:anywhere}
.tags {display:flex;gap:12px;flex-wrap:wrap}
span {background:%s;padding:12px 18px;font:22px monospace;border-radius:6px;overflow-wrap:anywhere}
%s
</style><main><div class="eyebrow">PROJECT / RELEASE</div><h1>%s</h1><p>%s</p><div class="tags">%s</div></main>
<script>
let ok = [...document.querySelectorAll('main, main *')].every(e => {
 let r=e.getBoundingClientRect(); return r.left>=71 && r.right<=1209 && r.top>=55 && r.bottom<=585 &&
 e.scrollWidth<=e.clientWidth+2 && e.scrollHeight<=e.clientHeight+4;
});
document.body.dataset.safe = ok ? "yes" : "no";
</script></html>""" % (bg, fg, accent, panel, design, html.escape(name), html.escape(pitch), safe_tags)


def social(repo, output, name, pitch, tags, style, timeout):
    repo = repo.resolve()
    try:
        if not repo.is_dir():
            raise ValueError
        dest = safe_path(repo, output)
        if dest.suffix != ".png" or not name.strip() or not pitch.strip() or len(name) > 45 or len(pitch) > 125 or len(tags) > 4 or any(len(t) > 22 for t in tags):
            raise ValueError
    except ValueError:
        return result("social-card", [issue("card-input", "blocking", "Invalid output path or text exceeds layout budget", "Use a relative PNG path, concise name and pitch, and short tags.")])
    try:
        protect_outputs(repo, (repo / output,))
    except ValueError as exc:
        return result("social-card", [issue("output-path", "blocking", str(exc), "Choose an untracked output path.")])
    for pattern in PATTERNS.values():
        if any(pattern.search(t) for t in [name, pitch, *tags]):
            return result("social-card", [issue("card-privacy", "blocking", "Card text contains a possible sensitive value", "Remove or review the text before rendering.")])
    chrome = browser()
    if not chrome:
        return skip("social-card", "browser-unavailable", "No local Chromium-compatible browser found", "Install one locally and rerun.")
    with tempfile.TemporaryDirectory(prefix="launchproof-card-") as tmp:
        root = Path(tmp)
        home = root / "home"
        home.mkdir()
        source = root / "card.html"
        source.write_text(card_html(name, pitch, tags, style), encoding="utf-8")
        target = root / "card.png"
        args = [chrome, "--headless", "--disable-gpu", "--disable-background-networking",
                "--disable-component-update", "--no-first-run", "--no-default-browser-check",
                "--disable-sync", "--disable-extensions", "--metrics-recording-only",
                "--disable-client-side-phishing-detection", "--no-pings",
                "--hide-scrollbars", "--force-device-scale-factor=1", "--window-size=1280,640",
                "--user-data-dir=" + str(root / "profile")]
        env = env_for(home)
        code, out, err = run([*args, "--dump-dom", source.as_uri()], cwd=root, env=env, timeout=timeout)
        # Chrome on macOS can exit non-zero from its shutdown watchdog after a complete render;
        # trust the page's own layout verdict when it is present.
        if code and b'data-safe="' not in out:
            return skip("social-card", "browser-failed", "Headless layout check failed (" + failure_hint(code, out + err) + ")", "Check local browser and sandbox access.")
        if b'data-safe="yes"' not in out:
            return result("social-card", [issue("card-overflow", "blocking", "Browser layout exceeds the safe area", "Shorten name, pitch or tags.")])
        code, out, err = run([*args, "--screenshot=" + str(target), source.as_uri()], cwd=root, env=env, timeout=timeout)
        if not target.is_file() or target.read_bytes()[:8] != b"\x89PNG\r\n\x1a\n":
            return skip("social-card", "browser-failed", "Headless screenshot failed (" + failure_hint(code, out + err) + ")", "Check local browser and sandbox access.")
        try:
            if target.stat().st_size > CARD_LIMIT:
                raise ValueError
            data = target.read_bytes()
            info = png_info(data)
            if (info["width"], info["height"]) != (1280, 640):
                raise ValueError
        except (ValueError, OSError, struct.error):
            return result("social-card", [issue("card-artifact", "blocking", "PNG dimensions or size did not pass", "Correct rendering settings and rerun.")])
        try:
            protect_outputs(repo, (repo / output,))
            protect_outputs(repo, (dest,))
        except ValueError as exc:
            return result("social-card", [issue("output-path", "blocking", str(exc), "Choose an untracked output path.")])
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        return result("social-card", [issue("manual-upload", "should fix", "Card rendered; upload not verified", "Review the card visually and upload it manually in Settings > General > Social preview.")],
                      artifacts=[{"path": str(dest.relative_to(repo)), **info}], skipped=False)


def social_main():
    p = parser("social-card", "Render a local repository preview PNG; never upload it.")
    p.add_argument("--output", default="assets/social-card.png")
    p.add_argument("--name", help="repository label; defaults to folder name")
    p.add_argument("--pitch", required=True, help="reviewed one-line project description")
    p.add_argument("--tag", action="append", default=[])
    p.add_argument("--style", choices=("terminal", "editorial"), default="terminal")
    p.add_argument("--timeout", type=int, default=30)
    a = p.parse_args()
    if a.timeout < 1:
        p.error("timeout must be positive")
    guard_outputs(p, a.repo, (a.repo / a.output,))
    return finish(a, social(a.repo, a.output, a.name or a.repo.resolve().name, a.pitch, a.tag, a.style, a.timeout))
