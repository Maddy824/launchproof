"""Fresh-clone quickstart and claim verification."""
import json
from pathlib import Path
import re
import shlex
import tempfile
from urllib.parse import unquote, urlsplit
from urllib.request import Request, urlopen

from .automatic import FILE_COUNT, LANGUAGE, TEST_COUNT, commands, file_command, test_total, version_check
from .leaks import redact_text
from .common import LIMIT, clone, dedupe_findings, digest, dirty, env_for, finish, head, issue, parser, readme, result, run, safe_path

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
                            findings.append(issue("external-link-unverified", "should fix", "Line " + str(n) + ": " + claim_quote(line) + " — external link could not be confirmed", "Check it manually; rate limits and access restrictions are not proof of a dead link.", path=path.name, line=n))
                    continue
                if parts.scheme:
                    findings.append(issue("link-scheme", "should fix", "Line " + str(n) + ": " + claim_quote(line) + " — non-web link", "Review the target.", path=path.name, line=n))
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
                findings.append(issue("broken-link", "blocking", "Line " + str(n) + ": " + claim_quote(line) + " — local link or anchor does not resolve", "Correct the link in the README and rerun.", path=path.name, line=n))
    if external and not check_web:
        findings.append(issue("external-links", "should fix", str(external) + " external links not fetched", "Verify links explicitly before launch."))
    return findings


def evidence_value(out):
    # Never display arbitrary command output; only safe scalar numeric values.
    val = out.decode("utf-8", "replace").strip()
    return val if re.fullmatch(r"-?\d+(?:\.\d+)?(?:\s?(?:ms|s|MB|KB|GB|%))?", val) else None


_WITHHELD = set()


def withheld_lines(text):
    """Lines touched by any sensitive match in the whole text, including matches that span lines."""
    from .leaks import ASSIGNED, PATTERNS
    starts, pos = [], 0
    for line in text.splitlines(True):
        starts.append(pos)
        pos += len(line)
    lines = text.splitlines()
    hit = set()
    block = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)")
    for pattern in [ASSIGNED, block, *PATTERNS.values()]:
        for m in pattern.finditer(text):
            first = sum(1 for s in starts if s <= m.start())
            last = sum(1 for s in starts if s <= max(m.end() - 1, m.start()))
            hit.update(lines[i - 1].strip() for i in range(first, last + 1) if 0 < i <= len(lines))
    return {h for h in hit if h}


def claim_quote(line):
    if line.strip() in _WITHHELD:
        return '"[line withheld: possible sensitive value]"'
    clean = " ".join(redact_text(line).split())
    clean = "".join(c if c.isprintable() else "?" for c in clean)
    return '"' + (clean[:157] + "..." if len(clean) > 160 else clean) + '"'


def verify(repo, execute=False, timeout=45, check_web=False):
    repo = repo.resolve()
    path = readme(repo)
    if not path:
        return result("readme-proof", [issue("readme", "should fix", "README missing", "Write a README with a runnable Quickstart.")], claims=[], steps=[])
    if path.stat().st_size > LIMIT:
        return result("readme-proof", [issue("readme", "should fix", "README exceeds the proof read limit", "Shorten the README.")], claims=[], steps=[])
    content = path.read_bytes()
    try:
        text = content.decode("utf-8")
    except UnicodeError:
        return result("readme-proof", [issue("readme", "should fix", "README is not UTF-8", "Save a UTF-8 README.")], claims=[], steps=[])
    _WITHHELD.clear()
    _WITHHELD.update(withheld_lines(text))
    prose, blocks, contracts, problems = parse(text)
    findings = link_checks(repo, path, prose, check_web)
    claims, steps, pending = [], [], []
    def claim_finding(rule, severity, n, line, message, fix):
        findings.append(issue(rule, severity, "Line " + str(n) + ": " + claim_quote(line) + " — " + message,
                              fix, path=path.name, line=n))

    for n in problems:
        # Do not echo malformed contract commands or expected secret values.
        previous = next((line for number, line in prose if number == n - 1), "Malformed fence or contract")
        claim_finding("claim-contract", "should fix", n, previous, "Malformed claim contract or fence",
                      "Use an exact adjacent claim contract with claim, command and expect strings; close all fences.")
    covered = {c["line"] for c in contracts}
    for n, line in prose:
        cleaned = re.sub(r"!?\[[^\]]*\]\([^)]*\)", "", line)
        cleaned = re.sub(r"^\s*\d+\.\s+", "", cleaned)
        if n not in covered and (NUMBER.search(cleaned) or MEASURE.search(cleaned) or LANGUAGE.search(cleaned) or re.search(r"`(?:pip |npm |pnpm |uv |python[3]? |git |cargo |go |make |docker |curl |wget |bash |sh |\./)", cleaned)):
            pending.append((n, line, cleaned))

    def auto_row(n, line, status, method, observed=None):
        row = {"line": n, "claim": claim_quote(line), "status": status, "method": method}
        if observed is not None:
            row["observed"] = str(observed)
        claims.append(row)
        if status == "wrong":
            claim_finding("automatic-claim-mismatch", "should fix", n, line, method + ": " + str(observed),
                          "Review the observed evidence and correct the statement or add an exact contract.")
        elif status != "verified":
            claim_finding("unverified-claim", "should fix", n, line, method,
                          "Review manually or add an executable claim contract.")
    shell_blocks = [b for b in blocks if b["language"] in SHELL and (b["quickstart"] or b["explicit"])]
    for b in blocks:
        if b["quickstart"] and b["language"] not in SHELL:
            findings.append(issue("unsupported-quickstart", "should fix", "Quickstart block at line " + str(b["line"]) + " cannot run automatically", "Provide runnable shell commands or move illustrative output outside Quickstart."))
        elif b["language"] in SHELL and b not in shell_blocks:
            findings.append(issue("unchecked-command", "should fix", "Shell block at line " + str(b["line"]) + " is not selected for proof", "Mark its fence with launchproof or move it into Quickstart."))
    if not shell_blocks:
        findings.append(issue("quickstart", "should fix", "No runnable quickstart found", "Add a Quickstart section with fenced sh or bash commands."))
    revision = head(repo)
    clean = revision is not None and not dirty(repo)
    if not clean:
        findings.append(issue("snapshot", "should fix", "No clean committed snapshot", "Commit launch inputs, then run proof against that revision."))
    with tempfile.TemporaryDirectory(prefix="launchproof-") as tmp:
        home, target = Path(tmp) / "home", Path(tmp) / "repo"
        home.mkdir()
        ready = execute and clean and clone(repo, target, timeout) and head(target) == revision
        if not execute:
            findings.append(issue("execution-required", "should fix", "Commands were not executed", "Review the trusted repository and rerun with --run."))
        elif clean and not ready:
            findings.append(issue("clone-failed", "should fix", "Local fresh clone failed", "Check local git and repository permissions."))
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
            if shell_blocks and (code or len(done) != len(shell_blocks)):
                findings.append(issue("quickstart-failed", "blocking", "Quickstart did not complete (exit " + str(code) + ")", "Reproduce the commands in a clean clone; fix the first incomplete block and rerun."))
            for contract in contracts:
                c, stdout, _ = run(["bash", "-e", "-o", "pipefail", "-c", contract["command"]], cwd=target, env=env, timeout=timeout)
                verified = c == 0 and stdout.decode("utf-8", "replace").strip() == contract["expect"]
                row = {"line": contract["line"], "status": "verified" if verified else "wrong",
                       "claim": claim_quote(contract["claim"]), "method": "explicit contract", "claim_sha256": digest(contract["claim"].encode()), "output_sha256": digest(stdout), "exit": c}
                observed = evidence_value(stdout)
                if observed is not None:
                    row["observed"] = observed
                claims.append(row)
                if not verified:
                    claim_finding("wrong-claim", "blocking", contract["line"], contract["claim"],
                                  "Contract failed" + ("; observed " + observed if observed is not None else " (exit " + str(c) + ")"),
                                  "Correct the claim or implementation using the observed evidence.")
        else:
            for b in shell_blocks:
                steps.append({"line": b["line"], "status": "cannot check automatically"})
            for c in contracts:
                claims.append({"line": c["line"], "claim": claim_quote(c["claim"]), "status": "cannot check automatically"})
                claim_finding("unverified-claim", "should fix", c["line"], c["claim"], "Contract not executed", "Run proof on a clean trusted candidate.")
        # Use the fresh clone for execution and static configuration when available.
        evidence_root = target if ready else repo
        suite = None
        test_count = None
        tested = False
        counted = {}
        for n, line, cleaned in pending:
            test = TEST_COUNT.search(cleaned)
            file = FILE_COUNT.search(cleaned)
            # Verify only the measured part of a simple statement, not extra
            # assertions that happen to share a line with a numeric count.
            count_text = re.sub(r"`[^`]*`", "", cleaned)
            single_number = len(re.findall(r"\b\d+(?:,\d{3})*(?:\.\d+)?\b", count_text)) == 1
            simple_count = single_number and not re.search(r"\b(?:at least|at most|more than|less than|over|under|about|approximately|or|and|per|not|no|fail|failed|skipped)\b|[<>~%]", count_text, re.I)
            if test and not file and simple_count and len(TEST_COUNT.findall(cleaned)) == 1:
                if ready and not tested:
                    tested = True
                    suite = commands(target, prose, blocks)
                    if suite:
                        code, stdout, stderr = run(suite[1], cwd=target, env=env, timeout=timeout)
                        if code == 0:
                            test_count = test_total(suite[0], stdout + b"\n" + stderr)
                if test_count is not None:
                    expected = int(test.group(1).replace(",", ""))
                    auto_row(n, line, "verified" if expected == test_count else "wrong", "executed " + suite[0] + " test count", test_count)
                    continue
            elif file and not test and simple_count and len(FILE_COUNT.findall(cleaned)) == 1:
                adjacent = []
                if line.rstrip().endswith(":"):
                    for block in blocks:
                        if n < block["line"] <= n + 2 and block["language"] in SHELL and len(block["code"]) == 1:
                            adjacent.extend(block["code"])
                command = file_command(line, adjacent)
                if ready and command:
                    if command not in counted:
                        code, stdout, _ = run(["bash", "-e", "-o", "pipefail", "-c", command], cwd=target, env=env, timeout=timeout)
                        observed = stdout.strip()
                        counted[command] = int(observed) if code == 0 and observed.isdigit() else None
                    if counted[command] is not None:
                        expected = int(file.group(1).replace(",", ""))
                        auto_row(n, line, "verified" if counted[command] == expected else "wrong", "README file-count command", counted[command])
                        continue
            else:
                version = version_check(evidence_root, cleaned)
                if version:
                    auto_row(n, line, version[0], "configuration consistency only", version[1])
                    continue
            auto_row(n, line, "cannot check automatically", "No conclusive automatic evidence" + (" (run with --run for execution)" if not execute else ""))
        if ready and (head(repo) != revision or dirty(repo)):
            findings.append(issue("stale-snapshot", "should fix", "Source changed during verification", "Rerun proof against a stable committed candidate."))
            ready = False
            for row in claims + steps:
                if row["status"] == "verified":
                    row["status"] = "cannot check automatically"
    claims.sort(key=lambda row: row["line"])
    return result("readme-proof", dedupe_findings(findings), claims=claims, steps=steps, revision=revision,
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
