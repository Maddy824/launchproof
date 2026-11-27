"""Shared, local-first command and report primitives."""
import argparse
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
    return code == 0 and Path(os.fsdecode(out.rstrip(b"\n"))).resolve() == repo.resolve()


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


def markdown(data):
    lines = ["# " + data["tool"], "", "**Status: " + data["status"] + "**", ""]
    if data.get("revision"):
        lines.extend(["Checked revision: `" + data["revision"] + "`", ""])
    for item in data["findings"]:
        lines.append("- **" + item["severity"] + " / " + item["rule"] + "**: " +
                     item["message"] + " — " + item["fix"])
    if not data["findings"]:
        lines.append("No findings within the checks performed.")
    for key in ("coverage", "next_steps", "claims", "steps", "artifacts", "scores"):
        if key in data:
            lines.extend(["", "## " + key.replace("_", " ").title(), ""])
            value = data[key]
            if key == "claims":
                lines.extend(["| README line | Status | Observed | Exit |",
                              "| --- | --- | --- | --- |"])
                lines.extend("| {line} | {status} | {observed} | {exit} |".format(
                    **{"observed": "—", "exit": "—", **row}) for row in value)
            elif key == "steps":
                lines.extend(["| README line | Status |", "| --- | --- |"])
                lines.extend("| {line} | {status} |".format(**row) for row in value)
            elif isinstance(value, list):
                for row in value:
                    lines.append("- " + (row if isinstance(row, str) else json.dumps(row, ensure_ascii=True, sort_keys=True)))
            else:
                lines.append(json.dumps(value, ensure_ascii=True, sort_keys=True))
    return "\n".join(lines) + "\n"


def parser(tool, description):
    p = argparse.ArgumentParser(prog=tool, description=description)
    p.add_argument("repo", nargs="?", default=".", type=Path, help="repository root (default: current directory)")
    p.add_argument("--json", action="store_true", help="emit a structured result instead of text")
    return p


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
    for name in ("README.md", "README.markdown", "readme.md"):
        path = repo / name
        if path.is_file() and not path.is_symlink():
            return path
    return None


def safe_path(root, value):
    """Resolve a relative path inside root, including symlink checks."""
    path = Path(value)
    if path.is_absolute():
        raise ValueError("absolute path not allowed")
    resolved = (root / path).resolve()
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
