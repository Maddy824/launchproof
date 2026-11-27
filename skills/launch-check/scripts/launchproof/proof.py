"""Fresh-clone quickstart and claim verification."""
import json
from pathlib import Path
import re
import shlex
import tempfile
from urllib.parse import unquote, urlsplit
from urllib.request import Request, urlopen

from .common import LIMIT, clone, digest, dirty, env_for, finish, head, issue, parser, readme, result, run, safe_path

FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")
HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$")
CONTRACT = re.compile(r"^\s*<!--\s*launchproof:\s*(\{.*\})\s*-->\s*$")
SHELL = {"sh", "bash", "shell"}
NUMBER = re.compile(r"(?<![\w./#])(?:\d+(?:\.\d+)*\s*(?:%|ms|seconds?|minutes?|tests?|files?|MB|KB|GB|x\b)|\d+(?:\.\d+)+|\d+)(?!\w)", re.I)
MEASURE = re.compile(r"\b(?:sub-second|(?:under|less than) (?:a|one) second|(?:runs|works) on (?:Linux|macOS|Windows)|supports? (?:Linux|macOS|Windows)|compatible with)\b", re.I)
LINK = re.compile(r"!?\[[^\]\n]*\]\(\s*(<[^>]+>|[^\s)]+)(?:\s+[^)]*)?\)|(?:src|href)=[\"']([^\"']+)[\"']", re.I)


def parse(text):
    """Recognize fenced blocks, Quickstart/Install/Usage sections and explicit claims."""
    prose, blocks, contracts, problems = [], [], [], []
    section = []
    fence, current, previous = None, None, None
    for n, line in enumerate(text.splitlines(), 1):
        m = FENCE.match(line)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and not m.group(2).strip():
                blocks.append(current)
                fence, current = None, None
            else:
                current["code"].append(line)
            continue
        if m:
            fence = m.group(1)
            lang = m.group(2).strip().split()
            current = {"line": n, "language": lang[0].lower() if lang else "",
                       "quickstart": any(x[1] for x in section), "explicit": "launchproof" in lang[1:], "code": []}
            previous = None
            continue
        m = CONTRACT.match(line)
        if m:
            try:
                item = json.loads(m.group(1))
                if set(item) != {"claim", "command", "expect"} or not all(isinstance(v, str) and v for v in item.values()):
                    raise ValueError
                if previous is None or previous[0] != n - 1 or item["claim"] != previous[1].strip():
                    raise ValueError
                item["line"] = previous[0]
                contracts.append(item)
            except (ValueError, TypeError, AttributeError):
                problems.append(n)
            continue
        if line.lstrip().startswith("<!--"):
            if line.lstrip().startswith("<!-- launchproof:"):
                problems.append(n)
            continue
        h = HEADING.match(line)
        if h:
            depth = len(h.group(1))
            section = [x for x in section if x[0] < depth]
            section.append((depth, bool(re.search(r"\b(?:quick\s*start|getting started|installation|install|usage)\b", h.group(2), re.I))))
        if line.strip():
            prose.append((n, line))
            previous = (n, line)
    if fence:
        problems.append(current["line"])
    return prose, blocks, contracts, problems


def anchor_names(text):
    used, names = {}, set()
    for _, line in parse(text)[0]:
        h = HEADING.match(line)
        if h:
            base = re.sub(r"[^\w\- ]", "", h.group(2).lower()).replace(" ", "-")
            count = used.get(base, 0)
            used[base] = count + 1
            names.add(base + ("-" + str(count) if count else ""))
    names.update(re.findall(r'\bid=["\']([^"\']+)["\']', text))
    return names


def link_checks(repo, path, prose, check_web):
    findings, seen, external = [], set(), 0
    for n, line in prose:
        # Reference definitions are checked too.
        links = [a or b for a, b in LINK.findall(line)]
        ref = re.match(r"^\s*\[[^\]]+\]:\s*(\S+)", line)
        if ref:
            links.append(ref.group(1))
        for raw in links:
            raw = raw.strip("<>")
            if raw in seen:
                continue
            seen.add(raw)
            try:
                parts = urlsplit(raw)
                if parts.scheme in ("http", "https") or parts.netloc:
                    external += 1
                    if check_web:
                        # Only explicitly requested public link checks; never send auth.
                        if parts.username or parts.password or parts.scheme not in ("http", "https"):
                            raise ValueError
                        try:
                            with urlopen(Request(raw, headers={"User-Agent": "launchproof-link-check"}), timeout=5) as response:
                                if response.status >= 400:
                                    raise ValueError
                        except (OSError, ValueError):
                            findings.append(issue("external-link-unverified", "should fix", "External link at line " + str(n) + " could not be confirmed", "Check it manually; rate limits and access restrictions are not proof of a dead link."))
                    continue
                if parts.scheme:
                    findings.append(issue("link-scheme", "should fix", "Non-web link at line " + str(n), "Review the target."))
                    continue
                relative = unquote(parts.path)
                target = safe_path(repo, str((path.parent / relative).relative_to(repo))) if relative else path
                if not target.exists():
                    raise ValueError
                if target.is_file() and target.suffix.lower() in (".gif", ".png", ".svg", ".jpeg", ".jpg"):
                    if not 0 < target.stat().st_size <= LIMIT:
                        raise ValueError
                    if target.suffix.lower() in (".gif", ".png"):
                        from .media import gif_info, png_info
                        (gif_info if target.suffix.lower() == ".gif" else png_info)(target.read_bytes())
                    elif target.suffix.lower() == ".svg":
                        import xml.etree.ElementTree as ET
                        try:
                            if not ET.parse(target).getroot().tag.endswith("svg"):
                                raise ValueError
                        except ET.ParseError as exc:
                            raise ValueError from exc
                    else:
                        with target.open("rb") as image:
                            if image.read(2) != b"\xff\xd8":
                                raise ValueError
                            image.seek(-2, 2)
                            if image.read() != b"\xff\xd9":
                                raise ValueError
                if parts.fragment and target.suffix.lower() in (".md", ".markdown"):
                    if unquote(parts.fragment) not in anchor_names(target.read_text(encoding="utf-8")):
                        raise ValueError
            except (ValueError, OSError, UnicodeError, IndexError):
                findings.append(issue("broken-link", "blocking", "Local link or anchor at line " + str(n) + " does not resolve", "Correct the link in the README and rerun."))
    if external and not check_web:
        findings.append(issue("external-links", "should fix", str(external) + " external links not fetched", "Verify links explicitly before launch."))
    return findings


def evidence_value(out):
    # Never display arbitrary command output; only safe scalar numeric values.
    val = out.decode("utf-8", "replace").strip()
    return val if re.fullmatch(r"-?\d+(?:\.\d+)?(?:\s?(?:ms|s|MB|KB|GB|%))?", val) else None


def verify(repo, execute=False, timeout=45, check_web=False):
    repo = repo.resolve()
    path = readme(repo)
    if not path:
        return result("readme-proof", [issue("readme", "blocking", "README missing", "Write a README with a runnable Quickstart.")], claims=[], steps=[])
    if path.stat().st_size > LIMIT:
        return result("readme-proof", [issue("readme", "blocking", "README exceeds the proof read limit", "Shorten the README.")], claims=[], steps=[])
    content = path.read_bytes()
    try:
        text = content.decode("utf-8")
    except UnicodeError:
        return result("readme-proof", [issue("readme", "blocking", "README is not UTF-8", "Save a UTF-8 README.")], claims=[], steps=[])
    prose, blocks, contracts, problems = parse(text)
    findings = link_checks(repo, path, prose, check_web)
    claims, steps = [], []
    for n in problems:
        findings.append(issue("claim-contract", "blocking", "Malformed claim contract or fence at line " + str(n), "Use an exact adjacent claim contract with claim, command and expect strings; close all fences."))
    covered = {c["line"] for c in contracts}
    for n, line in prose:
        # Numeric prose and explicit inline commands are candidates, not inferred facts.
        cleaned = re.sub(r"!?\[[^\]]*\]\([^)]*\)", "", line)
        cleaned = re.sub(r"^\s*\d+\.\s+", "", cleaned)
        if n not in covered and (NUMBER.search(cleaned) or MEASURE.search(cleaned) or re.search(r"`(?:pip |npm |pnpm |uv |python[3]? |git |cargo |go |make |docker |curl |wget |bash |sh |\./)", cleaned)):
            claims.append({"line": n, "status": "cannot check automatically", "reason": "missing executable contract"})
            findings.append(issue("unverified-claim", "blocking", "Checkable statement at line " + str(n) + " has no contract", "Add an executable claim contract or remove the claim."))
    shell_blocks = [b for b in blocks if b["language"] in SHELL and (b["quickstart"] or b["explicit"])]
    for b in blocks:
        if b["quickstart"] and b["language"] not in SHELL:
            findings.append(issue("unsupported-quickstart", "blocking", "Quickstart block at line " + str(b["line"]) + " cannot run automatically", "Provide runnable shell commands or move illustrative output outside Quickstart."))
        elif b["language"] in SHELL and b not in shell_blocks:
            findings.append(issue("unchecked-command", "blocking", "Shell block at line " + str(b["line"]) + " is not selected for proof", "Mark its fence with launchproof or move it into Quickstart."))
    if not shell_blocks:
        findings.append(issue("quickstart", "blocking", "No runnable quickstart found", "Add a Quickstart section with fenced sh or bash commands."))
    revision = head(repo)
    clean = revision is not None and not dirty(repo)
    if not clean:
        findings.append(issue("snapshot", "blocking", "No clean committed snapshot", "Commit launch inputs, then run proof against that revision."))
    with tempfile.TemporaryDirectory(prefix="launchproof-") as tmp:
        home, target = Path(tmp) / "home", Path(tmp) / "repo"
        home.mkdir()
        ready = execute and clean and clone(repo, target, timeout) and head(target) == revision
        if not execute:
            findings.append(issue("execution-required", "blocking", "Commands were not executed", "Review the trusted repository and rerun with --run."))
        elif clean and not ready:
            findings.append(issue("clone-failed", "blocking", "Local fresh clone failed", "Check local git and repository permissions."))
        if ready:
            env = env_for(home)
            # Preserve cwd and shell variables across quickstart fences. Mark each completed
            # block in a separate file, not in stdout (which can contain private data).
            marker = home / "steps"
            script = ["set -e", "set -o pipefail"]
            for b in shell_blocks:
                script.extend(b["code"])
                script.append("printf '%s\\n' " + str(b["line"]) + " >> " + shlex.quote(str(marker)))
            code, out, _ = run(["bash", "-c", "\n".join(script)], cwd=target, env=env, timeout=timeout) if shell_blocks else (1, b"", b"")
            done = marker.read_text().splitlines() if marker.exists() else []
            for b in shell_blocks:
                status = "verified" if str(b["line"]) in done and code == 0 else "wrong" if str(b["line"]) not in done else "incomplete"
                steps.append({"line": b["line"], "status": status, "code_sha256": digest("\n".join(b["code"]).encode())})
            if code or len(done) != len(shell_blocks):
                findings.append(issue("quickstart-failed", "blocking", "Quickstart did not complete (exit " + str(code) + ")", "Reproduce the commands in a clean clone; fix the first incomplete block and rerun."))
            for contract in contracts:
                c, stdout, _ = run(["bash", "-e", "-o", "pipefail", "-c", contract["command"]], cwd=target, env=env, timeout=timeout)
                verified = c == 0 and stdout.decode("utf-8", "replace").strip() == contract["expect"]
                row = {"line": contract["line"], "status": "verified" if verified else "wrong",
                       "claim_sha256": digest(contract["claim"].encode()), "output_sha256": digest(stdout), "exit": c}
                observed = evidence_value(stdout)
                if observed is not None:
                    row["observed"] = observed
                claims.append(row)
                if not verified:
                    findings.append(issue("wrong-claim", "blocking", "Claim at line " + str(contract["line"]) + " did not match its contract", "Correct the claim or implementation using the observed evidence."))
            if head(repo) != revision or dirty(repo):
                findings.append(issue("stale-snapshot", "blocking", "Source changed during verification", "Rerun proof against a stable committed candidate."))
        else:
            for b in shell_blocks:
                steps.append({"line": b["line"], "status": "cannot check automatically"})
            for c in contracts:
                claims.append({"line": c["line"], "status": "cannot check automatically"})
    return result("readme-proof", findings, claims=claims, steps=steps, revision=revision,
                  readme_sha256=digest(content), coverage={"fresh_local_clone": bool(ready),
                  "limits": "Shell execution is not isolation. Arbitrary prose, runtime environments, remote content and rhetorical assertions need human review."})


def main():
    p = parser("readme-proof", "Verify README claims and quickstart in a fresh local clone.")
    p.add_argument("--run", action="store_true", help="execute reviewed, trusted commands from the README")
    p.add_argument("--timeout", type=int, default=45, help="seconds for clone, quickstart and each claim")
    p.add_argument("--check-web", action="store_true", help="explicitly allow HTTP link requests")
    p.add_argument("--evidence", type=Path, help="write structured evidence (prefer a path outside the repo)")
    p.add_argument("--output", type=Path, help="write Markdown claims report")
    a = p.parse_args()
    if a.timeout < 1:
        p.error("timeout must be positive")
    data = verify(a.repo, a.run, a.timeout, a.check_web)
    if a.evidence:
        try:
            a.evidence.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        except OSError:
            data["status"] = "blocked"
            data["findings"].append(issue("evidence-write", "blocking", "Evidence could not be saved", "Choose a writable evidence path."))
    return finish(a, data, a.output)
