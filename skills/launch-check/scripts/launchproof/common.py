"""Shared, local-first command and report primitives."""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile

LIMIT = 8 * 1024 * 1024


def digest(data):
    return hashlib.sha256(data).hexdigest()


def env_for(home=None):
    env = {"PATH": os.environ.get("PATH", os.defpath), "LANG": "C.UTF-8",
           "LC_ALL": "C.UTF-8", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0",
           "GIT_ALLOW_PROTOCOL": "file", "GIT_NO_REPLACE_OBJECTS": "1",
           "PYTHONDONTWRITEBYTECODE": "1"}
    if home is not None:
        env.update(HOME=str(home), XDG_CONFIG_HOME=str(home), TMPDIR=str(home))
    else:
        env["HOME"] = os.devnull
    return env


def run(argv, cwd=None, timeout=30, env=None, input_data=None):
    """Bound output on disk; kill the process group on timeout."""
    with tempfile.TemporaryFile() as out:
        with tempfile.TemporaryFile() as err:
            try:
                proc = subprocess.Popen(argv, cwd=cwd, env=env or env_for(),
                                        stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
                                        stdout=out, stderr=err, start_new_session=True)
            except OSError:
                return 127, b"", b""
            try:
                proc.communicate(input_data, timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.communicate()
                return 124, b"", b""
            if out.tell() > LIMIT or err.tell() > LIMIT:
                return 125, b"", b""
            out.seek(0)
            err.seek(0)
            return proc.returncode, out.read(), err.read()


def git(repo, *args, timeout=30):
    return run(["git", "-C", str(repo), "-c", "core.hooksPath=" + os.devnull,
                *args], timeout=timeout)


def git_root(repo):
    code, out, _ = git(repo, "rev-parse", "--show-toplevel")
    return code == 0 and same_file(Path(os.fsdecode(out.rstrip(b"\n"))), repo)


def head(repo):
    code, out, _ = git(repo, "rev-parse", "--verify", "HEAD")
    return out.decode().strip() if code == 0 and git_root(repo) else None


def dirty(repo):
    code, out, _ = git(repo, "status", "--porcelain=v1", "-z", "--untracked-files=all")
    return code != 0 or bool(out)


def issue(rule, severity, message, fix, **extra):
    return dict(rule=rule, severity=severity, message=message, fix=fix, **extra)


def result(tool, findings, **extra):
    return dict(tool=tool, status="blocked" if any(x["severity"] == "blocking" for x in findings)
                else "review" if findings else "pass", findings=findings, **extra)


SEVERITIES = ("blocking", "should fix", "nice to have")


def finding_kinds(item):
    return item.get("kinds", [item["rule"]])


def dedupe_findings(findings):
    """Merge same source locations; preserve every rule, message and fix."""
    groups = {}
    for item in findings:
        # Leak findings already carry their grouped object/line locations.
        key = ((item["path"], item["line"]) if "path" in item and "line" in item
               else (item["rule"], item["message"], tuple(item.get("locations", ()))))
        if key not in groups:
            groups[key] = dict(item)
            continue
        prior = groups[key]
        prior["kinds"] = list(dict.fromkeys(finding_kinds(prior) + finding_kinds(item)))
        if SEVERITIES.index(item["severity"]) < SEVERITIES.index(prior["severity"]):
            prior["severity"] = item["severity"]
            prior["rule"] = item["rule"]
        for field in ("message", "fix"):
            if item[field] not in prior[field]:
                prior[field] += "; " + item[field]
        prior["match_count"] = prior.get("match_count", 1) + 1
    return list(groups.values())


def ordered_findings(findings):
    def priority(item):
        kinds = finding_kinds(item)
        credential = any(k.split(":")[-1] in {"cloud-key", "payment-key", "chat-token", "vcs-token", "private-key", "jwt", "entropy", "env-file"} for k in kinds)
        privacy = any(k.startswith("leak-scan:") for k in kinds)
        return SEVERITIES.index(item["severity"]), not credential, not privacy
    return sorted(findings, key=priority)


def cell(value):
    return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|").replace("\n", " ")


def plain(value):
    if isinstance(value, dict):
        return "; ".join(str(k).replace("_", " ") + ": " + plain(v) for k, v in value.items())
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value)


def markdown(data):
    findings = ordered_findings(data["findings"])
    if data["tool"] == "launch-check":
        blockers = sum(f["severity"] == "blocking" for f in findings)
        first = findings[0]["fix"] if findings else "No fixes needed within the checks performed."
        remaining = len(findings) - blockers
        verdict = ("Not ready" if blockers else
                   f"No blockers found ({remaining} unchecked or review finding{'s' if remaining != 1 else ''})"
                   if remaining else "Ready")
        lines = ["**" + verdict + "**  ",
                 "Blocking: " + str(blockers) + "  ", "First fix: " + first, "",
                 "| Severity | Count | Finding | Kinds |", "| --- | ---: | --- | --- |"]
        for severity in SEVERITIES:
            rows = [f for f in findings if f["severity"] == severity]
            if rows:
                for i, item in enumerate(rows):
                    lines.append("| " + severity + " | " + (str(len(rows)) if i == 0 else "") + " | " + cell(item["message"]) + " | " + cell(", ".join(finding_kinds(item))) + " |")
            else:
                lines.append("| " + severity + " | 0 | — | — |")
        lines.extend(["", "## Details", ""])
    else:
        lines = ["# " + data["tool"], "", "**Status: " + data["status"] + "**", ""]
    if data.get("revision"):
        lines.extend(["Checked revision: `" + data["revision"] + "`", ""])
    for item in findings:
        lines.append("- **" + item["severity"] + " / " + ", ".join(finding_kinds(item)) + "**: " +
                     cell(item["message"]) + " — " + item["fix"])
        if item.get("matches"):
            for match in item["matches"]:
                lines.append("  - " + match["rule"] + " fingerprint: `" + match["fingerprint"] + "`")
        if item.get("locations"):
            lines.append("  - Locations (" + str(item["location_count"]) + "): " + "; ".join(item["locations"]))
    if not findings:
        lines.append("No findings within the checks performed.")
    for key in ("scores", "coverage", "claims", "steps", "artifacts", "next_steps"):
        if key in data:
            value = data[key]
            if key in {"scores", "coverage"}:
                lines.extend(["", key.title() + ": " + plain(value)])
                continue
            lines.extend(["", "## " + key.replace("_", " ").title(), ""])
            if key == "claims":
                binding = any("binding" in row for row in value)
                lines.extend(["| README line | Claim | Status | Observed | Method | Exit | State | Reviewer | Reviewed at | Review reason |" + (" Binding |" if binding else ""),
                              "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |" + (" --- |" if binding else "")])
                for row in value:
                    lines.append("| " + " | ".join(cell(row.get(k, "—")) for k in ("line", "claim", "status", "observed", "method", "exit", "state", "reviewer", "reviewed_at", "review_reason") + (("binding",) if binding else ())) + " |")
            elif key == "steps":
                lines.extend(["| README line | Status |", "| --- | --- |"])
                lines.extend("| {line} | {status} |".format(**row) for row in value)
            elif isinstance(value, list):
                lines.extend("- " + plain(row) for row in value)
            else:
                lines.append(plain(value))
    return "\n".join(lines) + "\n"


def parser(tool, description):
    p = argparse.ArgumentParser(prog=tool, description=description)
    p.add_argument("repo", nargs="?", default=".", type=Path, help="repository root (default: current directory)")
    p.add_argument("--json", action="store_true", help="emit a structured result instead of text")
    return p


def path_identity(path):
    """Identify existing files and new paths through their nearest existing ancestor."""
    path = resolve_path(path)
    suffix = []
    while True:
        try:
            info = path.stat()
            # Be conservative for missing names, whose case sensitivity is unknown.
            return (info.st_dev, info.st_ino, tuple(reversed(suffix)))
        except (FileNotFoundError, NotADirectoryError):
            suffix.append(path.name.casefold())
            path = path.parent
        except OSError as exc:
            raise ValueError("Cannot verify filesystem identity") from exc


def same_file(first, second):
    return path_identity(first) == path_identity(second)


def within(root, path):
    """Compare actual directory identities, even for not-yet-created destinations."""
    identity = path_identity(root)
    path = resolve_path(path)
    return any(path_identity(parent) == identity for parent in (path, *path.parents))


def output_root(directory):
    code, root, err = git(directory, "rev-parse", "--show-toplevel")
    if not code:
        return Path(os.fsdecode(root.rstrip(b"\n")))
    # Artifact commands also accept ordinary non-Git directories.
    if code == 128 and b"not a git repository" in err and not (directory / ".git").exists():
        return None
    raise ValueError("Cannot verify output paths against tracked files or Git administration")


def protect_outputs(repo, outputs):
    """Reject overlapping outputs, tracked paths and Git administrative paths."""
    outputs = [Path(p) for p in outputs if p is not None]
    if not outputs:
        return
    destinations = [path_identity(path) for path in outputs]
    if len(set(destinations)) != len(destinations):
        raise ValueError("Output destinations must be distinct files")

    # An inode with multiple names may belong to an unrelated checkout or
    # Git administration; we cannot discover every hard-link name.
    for output in outputs:
        try:
            if output.is_file() and output.stat().st_nlink > 1:
                raise ValueError("Refusing to overwrite a multiply linked file; it may alias a tracked file or Git administration")
        except OSError as exc:
            raise ValueError("Cannot verify output file identity") from exc

    roots = {}
    root = output_root(Path(repo))
    if root is not None:
        roots[path_identity(root)] = root
    for output in outputs:
        # Inspect both the requested path and the resolved target of any symlinks.
        for path in (Path(os.path.abspath(output)), resolve_path(output)):
            if any(part.casefold() == ".git" for part in path.parts):
                raise ValueError("Refusing to overwrite Git administrative files")
            directory = path.parent
            while not directory.is_dir():
                directory = directory.parent
            root = output_root(directory)
            if root is not None:
                roots[path_identity(root)] = root

    for root in roots.values():
        for option in ("--absolute-git-dir", "--git-common-dir"):
            code, out, _ = git(root, "rev-parse", option)
            if code:
                raise ValueError("Cannot verify Git administrative paths")
            admin = root / os.fsdecode(out.rstrip(b"\n"))
            if any(within(admin, output) for output in outputs):
                raise ValueError("Refusing to overwrite Git administrative files")
        code, names, _ = git(root, "ls-files", "--cached", "-z")
        if code:
            raise ValueError("Cannot verify output paths against tracked files")
        # A staged deletion must not turn a committed file into a report destination.
        if head(root):
            code, committed, _ = git(root, "ls-tree", "-r", "--name-only", "-z", "HEAD")
            if code:
                raise ValueError("Cannot verify output paths against tracked files")
            names += committed
        for name in set(names.split(b"\0")) - {b""}:
            tracked = root / os.fsdecode(name)
            if any(os.path.abspath(tracked) == os.path.abspath(p) for p in outputs):
                raise ValueError("Refusing to overwrite a tracked file or its alias; choose an untracked output path")
            try:
                identity = path_identity(tracked)
            except ValueError as exc:
                # Destinations already resolved successfully, so a tracked
                # symlink cycle cannot alias one. Other failures stay closed.
                cause = exc.__cause__
                if isinstance(cause, RuntimeError) or (isinstance(cause, OSError) and cause.errno == errno.ELOOP):
                    continue
                raise
            if identity in destinations:
                raise ValueError("Refusing to overwrite a tracked file or its alias; choose an untracked output path")


def guard_outputs(parser, repo, outputs):
    try:
        protect_outputs(repo, outputs)
    except ValueError as exc:
        parser.error(str(exc))


def finish(args, data, report=None):
    if report:
        try:
            Path(report).write_text(markdown(data), encoding="utf-8")
        except OSError:
            data["status"] = "blocked"
            data["findings"].append(issue("report-write", "blocking", "Report could not be written",
                                          "Choose a writable report path."))
    print(json.dumps(data, ensure_ascii=True, indent=2) if args.json else markdown(data), end="\n")
    return 1 if data["status"] == "blocked" else 0


def readme(repo):
    if not repo.is_dir():
        return None
    preferred = ("README.md", "README.markdown", "readme.md")
    # Git object lookups require exact spelling, even on case-insensitive disks.
    code, names, _ = git(repo, "ls-tree", "--name-only", "-z", "HEAD")
    committed = set(os.fsdecode(names).split("\0")) if code == 0 else set()
    actual = {path.name for path in repo.iterdir()}
    for names in (committed, actual):
        for name in preferred:
            path = repo / name
            if name in names and path.is_file() and not path.is_symlink():
                return path
    return None


def resolve_path(path):
    """Resolve new or existing paths, rejecting cycles on all supported versions."""
    path = Path(path)
    try:
        try:
            return path.resolve(strict=True)
        except (FileNotFoundError, NotADirectoryError):
            return path.resolve()
    except (OSError, RuntimeError) as exc:
        raise ValueError("path could not be resolved") from exc


def safe_path(root, value):
    """Resolve a relative path inside root, including symlink checks."""
    path = Path(value)
    if path.is_absolute():
        raise ValueError("absolute path not allowed")
    resolved = resolve_path(root / path)
    if resolved == root or root not in resolved.parents:
        raise ValueError("path must stay inside repository")
    return resolved


def files(repo):
    """Enumerate working-tree and index names without following directory symlinks."""
    if git_root(repo):
        code, out, _ = git(repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
        if code:
            raise ValueError("could not enumerate git files")
        return sorted({os.fsdecode(p) for p in out.split(b"\0") if p})
    found = []
    for root, dirs, names in os.walk(repo, followlinks=False):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".pytest_cache")]
        found.extend(str((Path(root) / name).relative_to(repo)) for name in names if name != ".git")
    return sorted(found)


def clone(repo, target, timeout):
    """Local clone only, independent object store; no submodule fetch."""
    return git(repo, "clone", "--quiet", "--no-local", "--no-recurse-submodules",
               "--", str(repo), str(target), timeout=timeout)[0] == 0


def tool(name):
    return shutil.which(name)
