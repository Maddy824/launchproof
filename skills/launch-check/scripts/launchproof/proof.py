"""Fresh-clone quickstart and claim verification."""
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import re
import shlex
import tempfile
from urllib.parse import unquote, urlsplit
from urllib.request import Request, urlopen

from .automatic import FILE_COUNT, LANGUAGE, TEST_COUNT, commands, file_command, test_total, version_check
from .leaks import redact_text
from .common import LIMIT, clone, dedupe_findings, digest, dirty, env_for, finish, guard_outputs, head, issue, parser, readme, result, run, safe_path
from . import reviews as manual

FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")
HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$")
CONTRACT = re.compile(r"^\s*<!--\s*launchproof:\s*(\{.*\})\s*-->\s*$")
SHELL = {"sh", "bash", "shell"}
NUMBER = re.compile(r"(?<![\w./#])(?:\d+(?:\.\d+)*\s*(?:%|ms|seconds?|minutes?|tests?|files?|MB|KB|GB|x\b)|\d+(?:\.\d+)+|\d+)(?!\w)", re.I)
MEASURE = re.compile(r"\b(?:sub-second|(?:under|less than) (?:a|one) second|(?:runs|works) on (?:Linux|macOS|Windows)|supports? (?:Linux|macOS|Windows)|compatible with)\b", re.I)
LINK = re.compile(r"!?\[[^\]\n]*\]\(\s*(<[^>]+>|[^\s)]+)(?:\s+[^)]*)?\)|(?:src|href)=[\"']([^\"']+)[\"']", re.I)


def contract_comment(line):
    return CONTRACT.match(line) or line.lstrip().startswith("<!-- launchproof:")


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
            if contract_comment(line):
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


def claim_contexts(text, prose, numbers):
    """Hash the raw heading chain and containing section, including its subsections."""
    lines = text.splitlines(keepends=True)
    prose_lines = dict(prose)
    headings = []
    for n, line in prose:
        heading = HEADING.match(line)
        if heading:
            headings.append((n, len(heading.group(1)), lines[n - 1]))
        elif (n > 1 and re.fullmatch(r" {0,3}(?:=+|-+)\s*", line)
              and n - 1 in prose_lines and not HEADING.match(prose_lines[n - 1])
              and (not headings or headings[-1][0] < n - 1)):
            headings.append((n - 1, 1 if line.lstrip().startswith("=") else 2,
                             "".join(lines[n - 2:n])))
    starts = [n for n, _, _ in headings]
    chains, ends, stack = [], [len(lines)] * len(headings), []
    for i, (n, depth, heading) in enumerate(headings):
        while stack and headings[stack[-1]][1] >= depth:
            ends[stack.pop()] = n - 1
        stack.append(i)
        chains.append([headings[j][2] for j in stack])
    cached = {}
    contexts = {}
    for n in numbers:
        i = bisect_right(starts, n) - 1
        if i not in cached:
            chain = chains[i] if i >= 0 else []
            start = starts[i] - 1 if i >= 0 else 0
            end = ends[i] if i >= 0 else starts[0] - 1 if starts else len(lines)
            cached[i] = digest(json.dumps([chain, "".join(lines[start:end])],
                                          ensure_ascii=True, separators=(",", ":")).encode())
        contexts[n] = cached[i]
    return contexts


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


def command_problem(code):
    reason = {0: "automatic check output unreadable", 124: "automatic check timed out",
              125: "automatic check output too large", 127: "automatic check command unavailable"}.get(code)
    return {"state": "unverified" if reason else "failed",
            "review_reason": reason or "automatic check failed (exit " + str(code) + ")"}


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


def obsolete_reviews(records, name, hashes, unused=()):
    claims, findings = [], []
    for (readme_name, claim_hash), record in records.items():
        if readme_name != name or claim_hash not in hashes:
            claims.append({"claim": "[previous claim changed or removed: " + claim_hash[:12] + "]",
                           "claim_sha256": claim_hash, "status": "cannot check automatically",
                           "state": "stale", "binding": manual.binding(record),
                           "review_reason": "claim or README changed: " + readme_name})
            findings.append(issue("stale-review", "should fix", "A formerly reviewed claim changed or was removed (" + claim_hash[:12] + ")",
                                  "Review the current README and retire obsolete records.", claim_sha256=claim_hash))
        elif claim_hash in unused:
            findings.append(issue("stale-review", "should fix", "Manual review is no longer used for a claim with automatic evidence or a contract (" + claim_hash[:12] + ")",
                                  "Retire the obsolete review record.", claim_sha256=claim_hash))
    return claims, findings


def verify(repo, execute=False, timeout=45, check_web=False, reviews=None,
           approve=None, reviewer=None, note=None, attachments=(), dependencies=()):
    repo = repo.resolve()
    review_path, raw, records = None, None, {}
    review_findings = []
    if reviews is not None:
        try:
            review_path, raw, records = manual.load(repo, reviews)
        except (OSError, ValueError, RuntimeError):
            review_findings.append(issue("reviews-file", "blocking", "Reviews file is unsafe, corrupt or ambiguous",
                                         "Use an unambiguous reviews file outside the repository."))

    def refused():
        review_findings.append(issue("review-refused", "blocking", "Manual approval refused",
                                     "Use an executed clean snapshot, an eligible claim and valid review evidence."))

    path = readme(repo)
    if not path:
        if approve is not None:
            refused()
        obsolete, stale = obsolete_reviews(records, None, ())
        return result("readme-proof", review_findings + stale + [issue("readme", "should fix", "README missing", "Write a README with a runnable Quickstart.")], claims=obsolete, steps=[])
    if path.stat().st_size > LIMIT:
        if approve is not None:
            refused()
        obsolete, stale = obsolete_reviews(records, None, ())
        return result("readme-proof", review_findings + stale + [issue("readme", "should fix", "README exceeds the proof read limit", "Shorten the README.")], claims=obsolete, steps=[])
    content = path.read_bytes()
    try:
        text = content.decode("utf-8")
    except UnicodeError:
        if approve is not None:
            refused()
        obsolete, stale = obsolete_reviews(records, None, ())
        return result("readme-proof", review_findings + stale + [issue("readme", "should fix", "README is not UTF-8", "Save a UTF-8 README.")], claims=obsolete, steps=[])
    _WITHHELD.clear()
    _WITHHELD.update(withheld_lines(text))
    prose, blocks, contracts, problems = parse(text)
    findings = link_checks(repo, path, prose, check_web)
    claims, steps, pending, automatic = [], [], [], []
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

    def auto_row(n, line, status, method, observed=None, problem=None):
        row = {"line": n, "claim": claim_quote(line), "status": status, "method": method}
        if observed is not None:
            row["observed"] = str(observed)
        if problem is not None:
            row.update(problem)
        claims.append(row)
        automatic.append((row, n, line))

    def auto_finding(row, n, line):
        status, method = row["status"], row["method"]
        if status == "wrong":
            claim_finding("automatic-claim-mismatch", "should fix", n, line, method + ": " + row["observed"],
                          "Review the observed evidence and correct the statement or add an exact contract.")
        elif status != "verified" and row.get("state") != "manually verified":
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
    tree = manual.snapshot_tree(repo, revision, path, content) if reviews is not None and clean else None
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
                if c:
                    row.update(command_problem(c))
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
        suite_problem = None
        tested = False
        counted = {}
        for n, line, cleaned in pending:
            problem = None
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
                            try:
                                test_count = test_total(suite[0], stdout + b"\n" + stderr)
                            except (ValueError, TypeError):
                                pass
                        if test_count is None:
                            suite_problem = command_problem(code)
                if test_count is not None:
                    expected = int(test.group(1).replace(",", ""))
                    auto_row(n, line, "verified" if expected == test_count else "wrong", "executed " + suite[0] + " test count", test_count)
                    continue
                problem = suite_problem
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
                        try:
                            count = int(observed) if code == 0 and observed.isdigit() else None
                        except ValueError:
                            count = None
                        counted[command] = (count, command_problem(code) if count is None else None)
                    count, problem = counted[command]
                    if count is not None:
                        expected = int(file.group(1).replace(",", ""))
                        auto_row(n, line, "verified" if count == expected else "wrong", "README file-count command", count)
                        continue
            else:
                version = version_check(evidence_root, cleaned)
                if version:
                    auto_row(n, line, version[0], "configuration consistency only", version[1])
                    continue
            auto_row(n, line, "cannot check automatically", "No conclusive automatic evidence" + (" (run with --run for execution)" if not execute else ""), problem=problem)
        # Manual decisions are made before findings are merged, and only after
        # executing the automatic checks. No record can override those checks.
        lines = text.splitlines()
        hashes = [digest(line.strip().encode()) for line in lines]
        counts = Counter(hashes)
        unused = {hashes[c["line"] - 1] for c in contracts}
        unused.update(hashes[n - 1] for row, n, _ in automatic
                      if row["status"] in ("verified", "wrong") or row.get("state") == "failed")
        eligible = {n: (row, line) for row, n, line in automatic
                    if row["status"] == "cannot check automatically" and "review_reason" not in row}
        contexts = claim_contexts(text, prose, eligible) if reviews is not None else {}
        repository = manual.repository_identity(repo) if reviews is not None else None
        review_tree = tree if tree and manual.snapshot_tree(repo, revision, path, content) == tree else None

        def ineligible(line, n):
            return (line.strip() in _WITHHELD or counts[hashes[n - 1]] != 1
                    or (n < len(lines) and contract_comment(lines[n])))

        updated = None
        if approve is not None:
            try:
                if (review_path is None or not ready or not review_tree or not reviewer or approve not in eligible
                        or any(not manual.valid_record(r) or manual.checksum(r) != r["record_sha256"] for r in records.values())):
                    raise ValueError
                row, line = eligible[approve]
                if ineligible(line, approve):
                    raise ValueError
                prior = records.get((path.name, hashes[approve - 1]))
                if prior is not None and not manual.stale_reason(prior, revision, review_tree, repo, contexts[approve], repository):
                    raise ValueError
                record = manual.new_record(path.name, hashes[approve - 1], revision, review_tree, reviewer, note, attachments, dependencies, repo,
                                           context_hash=contexts[approve], repository=repository)
                if any(manual.same_file(e["path"], p) for e in record["evidence"]
                       for p in (review_path, manual.lock_path(review_path))):
                    raise ValueError
                updated = dict(records)
                updated[path.name, record["claim_sha256"]] = record
            except (OSError, ValueError, RuntimeError):
                refused()

        changed = ready and (head(repo) != revision or dirty(repo)
                             or (tree and manual.snapshot_tree(repo, revision, path, content) != tree))
        if updated is not None:
            try:
                if changed or manual.stale_reason(record, revision, review_tree, repo, contexts[approve], repository):
                    raise ValueError
                manual.save(repo, review_path, raw, updated)
                records = updated
            except (OSError, ValueError, RuntimeError):
                refused()

        current = {}
        if review_path is not None:
            try:
                _, _, current = manual.load(repo, reviews)
            except (OSError, ValueError, RuntimeError):
                review_findings.append(issue("reviews-file", "blocking", "Reviews file changed or became unsafe",
                                             "Rerun with a stable, valid reviews file."))
        for n, (row, line) in eligible.items():
            key = path.name, hashes[n - 1]
            record = records.get(key)
            if record is None:
                continue
            reason = ("record changed or removed during verification" if current.get(key) != record else
                      "ambiguous or ineligible claim" if ineligible(line, n) else manual.stale_reason(record, revision, review_tree, repo, contexts[n], repository))
            row["binding"] = manual.binding(record)
            if changed or reason:
                row.update(state="stale", review_reason="source changed during verification" if changed else reason)
            elif not ready:
                row.update(state="unverified", review_reason="record not applied: executed clean snapshot required")
            else:
                name = " ".join(redact_text(record["reviewer"]).split())
                row.update(state="manually verified", reviewer="".join(c if c.isprintable() else "?" for c in name),
                           reviewed_at=record["reviewed_at"])
        for row, n, line in automatic:
            auto_finding(row, n, line)
        if changed:
            findings.append(issue("stale-snapshot", "should fix", "Source changed during verification", "Rerun proof against a stable committed candidate."))
            ready = False
            for row in claims + steps:
                if row["status"] == "verified":
                    row["status"] = "cannot check automatically"
    claims.sort(key=lambda row: row["line"])
    for row in claims:
        row.setdefault("state", {"verified": "automatically proven", "wrong": "failed"}.get(row["status"], "unverified"))
    obsolete, stale = obsolete_reviews(records, path.name, {hashes[row["line"] - 1] for row in claims}, unused)
    claims.extend(obsolete)
    findings.extend(review_findings + stale)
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
    p.add_argument("--reviews", type=Path, help="manual review records outside the repository")
    p.add_argument("--approve", type=int, metavar="LINE", help="record a person's review of an unsupported claim")
    p.add_argument("--reviewer", help="reviewer name (unauthenticated)")
    p.add_argument("--note", help="manual review note")
    p.add_argument("--attach", type=Path, action="append", default=[], help="attach an evidence file; repeatable")
    p.add_argument("--depends", type=Path, action="append", default=[], metavar="REPO_PATH",
                   help="declare a tracked file or folder dependency; repeatable, requires --approve")
    a = p.parse_args()
    if a.timeout < 1:
        p.error("timeout must be positive")
    if a.approve is not None and (not a.run or a.reviews is None or not a.reviewer or not ((a.note or "").strip() or a.attach)):
        p.error("approval requires --run, --reviews, --reviewer and a note or attachment")
    if a.approve is None and (a.reviewer is not None or a.note is not None or a.attach or a.depends):
        p.error("reviewer, note, attachments and dependencies require --approve")
    guard_outputs(p, a.repo, (a.evidence, a.output))
    conflict = manual.outputs_conflict(a.repo, a.reviews, (a.evidence, a.output), a.attach)
    if conflict:
        p.error("report and evidence paths must differ from reviews and attachments")
    if conflict is None:
        a.evidence = a.output = None
    data = verify(a.repo, a.run, a.timeout, a.check_web, a.reviews, a.approve, a.reviewer, a.note, a.attach, a.depends)
    guard_outputs(p, a.repo, (a.evidence, a.output))
    conflict = manual.outputs_conflict(a.repo, a.reviews, (a.evidence, a.output), a.attach)
    if conflict:
        p.error("report and evidence paths must differ from reviews and attachments")
    if conflict is None:
        a.evidence = a.output = None
    if a.evidence:
        try:
            a.evidence.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        except OSError:
            data["status"] = "blocked"
            data["findings"].append(issue("evidence-write", "blocking", "Evidence could not be saved", "Choose a writable evidence path."))
    return finish(a, data, a.output)
