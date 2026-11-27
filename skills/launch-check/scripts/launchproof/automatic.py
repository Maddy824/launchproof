"""Conservative automatic README checks; ambiguous evidence stays unknown."""
import json
import re
import shlex

from .common import LIMIT, safe_path

TEST_COUNT = re.compile(r"\b(\d+(?:,\d{3})*)\s+(?:passing\s+)?(?:unit\s+)?tests?\b", re.I)
FILE_COUNT = re.compile(r"\b(\d+(?:,\d{3})*)\s+files?\b", re.I)
LANGUAGE = re.compile(r"\b(Python|Node(?:\.js)?|Rust|Go)\s+(>=\s*)?v?(\d+(?:\.\d+){0,2})(\s*\+|\s*(?:or later|and newer))?", re.I)


def read_text(root, name):
    try:
        path = safe_path(root.resolve(), name)
        if path.is_file() and path.stat().st_size <= LIMIT:
            return path.read_text(encoding="utf-8")
    except (OSError, ValueError):
        pass
    return ""


def test_command(command):
    """Recognize complete, simple invocations, not arbitrary shell fragments."""
    try:
        args = shlex.split(command)
    except ValueError:
        return None
    if not args or any(re.search(r"[;&|<>`$\n]", arg) for arg in args):
        return None
    if args[0] == "pytest" or re.fullmatch(r"python(?:3(?:\.\d+)?)?", args[0]) and args[1:3] == ["-m", "pytest"]:
        return "pytest", args
    if re.fullmatch(r"python(?:3(?:\.\d+)?)?", args[0]) and args[1:3] == ["-m", "unittest"]:
        return "unittest", args
    if args[:2] in (["npm", "test"], ["npm", "t"]) or args[:3] == ["npm", "run", "test"]:
        return "npm", args
    if args[:2] == ["cargo", "test"]:
        return "cargo", args
    if args[:2] == ["go", "test"]:
        return "go", args if "-json" in args else args[:2] + ["-json"] + args[2:]
    return None


def commands(root, prose, blocks):
    candidates = [s for _, line in prose for s in re.findall(r"`([^`]+)`", line)]
    candidates += [line.strip() for b in blocks if b["language"] in {"sh", "bash", "shell"} for line in b["code"]]
    found = [c for s in candidates if (c := test_command(s))]
    if found:
        # Multiple different commands may describe different suites; do not guess.
        return found[0] if all(c == found[0] for c in found) else None
    defaults = []
    pyproject = read_text(root, "pyproject.toml")
    if (root / "pytest.ini").is_file() or "[tool.pytest.ini_options]" in pyproject:
        defaults.append(("pytest", ["python3", "-m", "pytest"]))
    elif (root / "tests").is_dir() and any((root / "tests").glob("test_*.py")):
        # Only infer unittest when the test sources actually import it.
        if any(re.search(r"(?m)^\s*(?:import unittest\b|from unittest\b)", read_text(root, str(p.relative_to(root)))) for p in (root / "tests").glob("test_*.py")):
            defaults.append(("unittest", ["python3", "-m", "unittest", "discover", "-s", "tests"]))
    try:
        if json.loads(read_text(root, "package.json")).get("scripts", {}).get("test"):
            defaults.append(("npm", ["npm", "test"]))
    except (ValueError, AttributeError):
        pass
    if (root / "Cargo.toml").is_file():
        defaults.append(("cargo", ["cargo", "test"]))
    if (root / "go.mod").is_file():
        defaults.append(("go", ["go", "test", "-json", "./..."]))
    return defaults[0] if len(defaults) == 1 else None


def test_total(kind, output):
    text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", output.decode("utf-8", "replace"))
    if kind == "unittest":
        counts = re.findall(r"(?m)^Ran (\d+) tests? in ", text)
        if len(counts) == 1 and re.search(r"(?m)^OK\s*$", text):
            return int(counts[0])
    elif kind == "pytest":
        summaries = [line for line in text.splitlines() if re.fullmatch(r"\s*=*\s*\d+ passed(?:, [\w ]+)* in \d+(?:\.\d+)?s\s*=*\s*", line)]
        if summaries:
            line = summaries[-1]
            if not re.search(r"\b\d+ (?:failed|errors?|skipped|xfailed|xpassed|deselected)\b", line):
                match = re.search(r"\b(\d+) passed\b", line)
                return int(match.group(1))
    elif kind == "cargo":
        rows = re.findall(r"(?m)^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out", text)
        if rows and all(not any(int(n) for n in row[1:]) for row in rows):
            return sum(int(row[0]) for row in rows)
    elif kind == "go":
        passed = set()
        for line in text.splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if not isinstance(row, dict) or not row.get("Test"):
                continue
            if row.get("Action") in {"skip", "fail"}:
                return None
            if row.get("Action") == "pass" and "/" not in row["Test"]:
                passed.add((row.get("Package"), row["Test"]))
        if passed:
            return len(passed)
    elif kind == "npm":
        # Jest, Vitest and the built-in TAP runner; never count suites as tests.
        rows = re.findall(r"(?m)^\s*Tests:\s*(\d+) passed,\s*(\d+) total\s*$", text)
        rows += re.findall(r"(?m)^\s*Tests\s+(\d+) passed\s*\((\d+)\)\s*$", text)
        if len(rows) == 1 and rows[0][0] == rows[0][1]:
            return int(rows[0][0])
        totals = re.findall(r"(?m)^# tests (\d+)\s*$", text)
        passes = re.findall(r"(?m)^# pass (\d+)\s*$", text)
        if len(totals) == len(passes) == 1 and totals == passes:
            return int(totals[0])
    return None


def file_command(line, adjacent=()):
    # Require an explicit same-line command that counts tracked files or
    # regular files. No invented file universe, glob, or arbitrary command.
    for command in re.findall(r"`([^`]+)`", line) + list(adjacent):
        if re.fullmatch(r"git ls-files\s*\|\s*wc -l", command):
            return "git ls-files | wc -l"
        if re.fullmatch(r"find (?:\.|(?:\./)?[\w][\w./-]*) -type f\s*\|\s*wc -l", command) and ".." not in command:
            return command
    return None


def versions(root, language):
    """Read simple literal CI version matrices and project declarations."""
    key = {"python": "python", "node": "node", "node.js": "node", "rust": "rust", "go": "go"}[language.lower()]
    matrix = set()
    for workflow in sorted((root / ".github/workflows").glob("*.y*ml")):
        lines = read_text(root, str(workflow.relative_to(root))).splitlines()
        matrix_indent = None
        for i, line in enumerate(lines):
            clean = line.split("#", 1)[0].rstrip()
            if not clean.strip():
                continue
            indent = len(clean) - len(clean.lstrip())
            if matrix_indent is not None and indent <= matrix_indent:
                matrix_indent = None
            if re.fullmatch(r"\s*matrix:\s*", clean):
                matrix_indent = indent
                continue
            if matrix_indent is None:
                continue
            match = re.fullmatch(r"\s*" + key + r"(?:-version)?:\s*\[([^]]+)\]", clean)
            if match:
                values = match.group(1).split(",")
            elif re.fullmatch(r"\s*" + key + r"(?:-version)?:\s*", clean):
                values = []
                for following in lines[i+1:]:
                    item = re.fullmatch(r"\s*-\s*(.*?)\s*", following.split("#", 1)[0])
                    if not item:
                        break
                    values.append(item.group(1))
            else:
                continue
            matrix.update(v.strip(" \t'\"") for v in values if re.fullmatch(r"\d+(?:\.\d+){0,2}", v.strip(" \t'\"")))
    spec = None
    if key == "python":
        project = re.search(r"(?ms)^\[project\]\s*\n(.*?)(?=^\[|\Z)", read_text(root, "pyproject.toml"))
        match = re.search(r"(?m)^\s*requires-python\s*=\s*['\"]([^'\"]+)['\"]\s*(?:#.*)?$", project.group(1)) if project else None
        spec = match.group(1) if match else None
    elif key == "node":
        try:
            spec = json.loads(read_text(root, "package.json")).get("engines", {}).get("node")
        except (ValueError, AttributeError):
            pass
    return matrix, spec


def constraint(spec, version):
    """Evaluate only simple comma-separated Python or space-separated Node bounds."""
    if not isinstance(spec, str):
        return None
    parts = re.findall(r"(>=|<=|==|>|<|=)?\s*(\d+(?:\.\d+){0,2})(?:\.x)?", spec)
    if not parts or re.sub(r"(?:>=|<=|==|>|<|=)?\s*\d+(?:\.\d+){0,2}(?:\.x)?|[,\s]", "", spec):
        return None
    def numeric(value):
        return tuple(int(n) for n in value.split(".")) + (0,) * (3 - len(value.split(".")))
    v = numeric(version)
    for op, value in parts:
        bound = numeric(value)
        if not {">=": v >= bound, "<=": v <= bound, ">": v > bound, "<": v < bound, "==": v == bound, "=": v == bound, "": v[:len(value.split('.'))] == bound[:len(value.split('.'))]}[op]:
            return False
    return True


def version_check(root, line):
    line = line.replace("**", "").replace("__", "").replace("`", "")
    match = LANGUAGE.search(line)
    if not match or re.search(r"\b(?:not|unsupported|except|never)\b", line, re.I):
        return None
    prefix, suffix = line[:match.start()], line[match.end():]
    if not re.search(r"\b(?:supports?|supported|requires?|compatible|works with)\b", line, re.I) and prefix.strip(" -*#`"):
        return None
    language, lower_bound, version, later = match.groups()
    requested = [version]
    listing = re.match(r"((?:\s*(?:,|and)\s*v?\d+(?:\.\d+){0,2})+)", suffix, re.I)
    if listing:
        requested.extend(re.findall(r"\d+(?:\.\d+){0,2}", listing.group()))
        suffix = suffix[listing.end():]
    # Mixed assertions and ranges are not automatically verified.
    if re.search(r"\d", prefix + suffix) or not re.fullmatch(r"\s*[.`]*\s*", suffix):
        return None
    matrix, spec = versions(root, language)
    if lower_bound or later:
        if len(requested) != 1:
            return None
        # A CI matrix cannot establish support for all future versions.
        if isinstance(spec, str) and re.fullmatch(r">=\s*" + re.escape(version), spec.strip()):
            return "verified", "declared minimum " + version
        if constraint(spec, version) is False:
            return "wrong", "declared version requirement excludes " + version
        return None
    for value in requested:
        if constraint(spec, value) is False:
            return "wrong", "declared version requirement excludes " + value
    if all(constraint(spec, value) is True or value in matrix for value in requested):
        return "verified", "declared or configured CI version " + ", ".join(requested)
    return None
