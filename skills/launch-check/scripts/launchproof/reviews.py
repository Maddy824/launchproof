"""Local manual claim records; checksums detect edits, not authorship."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import stat
import tempfile

from .common import LIMIT, digest, git, head, dirty, readme, resolve_path
from .leaks import ASSIGNED, PATTERNS, SECRET_RULES, redact_text

BINDINGS = {"context_sha256", "repository_sha256"}
FIELDS = {"readme", "claim_sha256", "commit", "tree", "reviewer", "reviewed_at", "note", "evidence", "record_sha256", "dependencies", "manifests"}


# Exact basenames, at any depth; intentionally not a dependency resolver.
MANIFESTS = frozenset({
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
    "bun.lock", "bun.lockb", "pyproject.toml", "requirements.txt", "setup.py",
    "setup.cfg", "Pipfile", "Pipfile.lock", "poetry.lock", "uv.lock",
    "Cargo.toml", "Cargo.lock", "go.mod", "go.sum", "Gemfile", "Gemfile.lock",
    "composer.json", "composer.lock", "pom.xml", "build.gradle", "build.gradle.kts",
    "gradle.lockfile",
})
MODES = {"100644", "100755", "040000"}


def repo_path(value):
    return (isinstance(value, str) and bool(value) and
            all(part not in ("", ".", "..") for part in value.split("/")) and "\0" not in value)


def tracked_items(items, lengths, manifests=False):
    if not isinstance(items, list):
        return False
    paths = []
    for item in items:
        if (not isinstance(item, dict) or set(item) != {"path", "mode", "oid"}
                or not repo_path(item["path"]) or not isinstance(item["mode"], str)
                or item["mode"] not in MODES or not hex_hash(item["oid"], lengths)):
            return False
        if manifests and (item["mode"] == "040000" or Path(item["path"]).name not in MANIFESTS):
            return False
        paths.append(item["path"])
    return paths == sorted(set(paths))


def tree_items(repo, revision):
    code, output, _ = git(repo, "ls-tree", "-r", "-t", "-z", "--full-tree", revision)
    if code:
        raise ValueError
    items = {}
    for entry in output.split(b"\0"):
        if not entry:
            continue
        meta, path = entry.split(b"\t", 1)
        mode, kind, oid = meta.decode("ascii").split()
        name = os.fsdecode(path)
        if (not repo_path(name) or name in items or not hex_hash(oid, (40, 64))
                or (mode, kind) not in {("100644", "blob"), ("100755", "blob"),
                                         ("040000", "tree"), ("120000", "blob"), ("160000", "commit")}):
            raise ValueError
        items[name] = dict(path=name, mode=mode, oid=oid)
    return items


def manifest_items(items):
    return [items[name] for name in sorted(items)
            if items[name]["mode"] != "040000" and Path(name).name in MANIFESTS]


def safe_dependency(items, name):
    item = items.get(name)
    return (item is not None and item["mode"] in MODES and
            (item["mode"] != "040000" or all(
                child["mode"] in MODES for path, child in items.items() if path.startswith(name + "/"))))


def declared_items(repo, items, paths):
    names = set()
    for path in paths:
        path = Path(path)
        candidate = path if path.is_absolute() else repo / path
        name = candidate.relative_to(repo).as_posix()
        if not repo_path(name) or not safe_dependency(items, name):
            raise ValueError
        # Do not resolve aliases: every component must refer to the listed entry.
        current = repo
        for part in name.split("/"):
            current /= part
            if current.is_symlink():
                raise ValueError
        if not current.exists():
            raise ValueError
        names.add(name)
    return [items[name] for name in sorted(names)]


def overlaps_attachments(repo, items, tracked, evidence):
    paths = {item["path"] for item in tracked}
    folders = [item["path"] + "/" for item in tracked if item["mode"] == "040000"]
    # Include descendants and hard-link aliases, not just exact spelling.
    return any(same_file(repo / name, entry["path"])
               for name in items if name in paths or any(name.startswith(folder) for folder in folders)
               for entry in evidence)


def binding(record):
    if not valid_record(record):
        return "invalid binding"
    if not record["dependencies"]:
        return "revision"
    count = len({item["path"] for item in record["dependencies"] + record["manifests"]})
    return str(count) + " tracked items"


def changed_paths(names):
    return ", ".join("".join(c if c.isprintable() else "?" for c in redact_text(name))
                     for name in sorted(set(names)))


def checksum(record):
    data = {k: v for k, v in record.items() if k != "record_sha256"}
    return digest(json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode())


def unique_object(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError
    return data


def hex_hash(value, lengths=(64,)):
    return isinstance(value, str) and len(value) in lengths and re.fullmatch(r"[0-9a-f]+", value)


def record_shape(row):
    if not isinstance(row, dict) or not FIELDS <= set(row) <= FIELDS | BINDINGS:
        return False
    if not all(isinstance(row[k], str) for k in FIELDS - {"evidence", "dependencies", "manifests"}):
        return False
    evidence = row["evidence"]
    return (row["readme"] in ("README.md", "README.markdown", "readme.md") and hex_hash(row["claim_sha256"])
            and all(hex_hash(row[k]) for k in BINDINGS & row.keys())
            and isinstance(evidence, list) and all(isinstance(e, dict) and set(e) == {"path", "sha256"}
                                                   and all(isinstance(v, str) for v in e.values()) for e in evidence))


def valid_reviewer(name):
    return (bool(name.strip()) and len(name) <= 80 and name.isprintable()
            and not ASSIGNED.search(name)
            and not any(pattern.search(name) for rule, pattern in PATTERNS.items() if rule in SECRET_RULES))


def valid_record(row):
    if (not record_shape(row) or not valid_reviewer(row["reviewer"]) or not hex_hash(row["record_sha256"])
            or not all(hex_hash(row[k], (40, 64)) for k in ("commit", "tree"))):
        return False
    try:
        time = datetime.fromisoformat(row["reviewed_at"])
        if time.utcoffset() != timedelta(0) or not row["reviewed_at"].endswith("+00:00"):
            return False
    except ValueError:
        return False
    evidence = row["evidence"]
    lengths = (len(row["commit"]),)
    deps, manifests = row["dependencies"], row["manifests"]
    if (not hex_hash(row["tree"], lengths) or not tracked_items(deps, lengths)
            or not tracked_items(manifests, lengths, manifests=True) or (manifests and not deps)):
        return False
    declared = {item["path"]: item for item in deps}
    if any(item["path"] in declared and item != declared[item["path"]] for item in manifests):
        return False
    return ((bool(row["note"].strip()) or bool(evidence) or bool(deps))
            and all(Path(e["path"]).is_absolute() and hex_hash(e["sha256"]) for e in evidence))


def regular_bytes(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError
    with path.open("rb") as stream:
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError
    return data


def outside(repo, path):
    path = resolve_path(path)
    if path == repo or repo in path.parents:
        raise ValueError
    return path


def same_file(first, second):
    try:
        return Path(first).resolve() == Path(second).resolve() or os.path.samefile(first, second)
    except (OSError, ValueError, RuntimeError):
        return False


def load(repo, path):
    path = outside(repo, path)
    try:
        raw = regular_bytes(path)
    except FileNotFoundError:
        return path, None, {}
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    if (not isinstance(data, dict) or set(data) != {"version", "reviews"}
            or type(data["version"]) is not int or data["version"] != 1 or not isinstance(data["reviews"], list)):
        raise ValueError
    records = {}
    for row in data["reviews"]:
        if (not isinstance(row, dict) or row.get("readme") not in ("README.md", "README.markdown", "readme.md")
                or not hex_hash(row.get("claim_sha256"))):
            raise ValueError
        key = row["readme"], row["claim_sha256"]
        if key in records:
            raise ValueError
        records[key] = row
    return path, raw, records


def snapshot_tree(repo, revision, path, content):
    if not revision or head(repo) != revision or dirty(repo) or readme(repo) != path:
        return None
    code, flags, _ = git(repo, "ls-files", "-v", "-z")
    if code or any(row[:1].islower() or row.startswith(b"S ") for row in flags.split(b"\0")):
        return None
    code, tree, _ = git(repo, "rev-parse", "--verify", revision + "^{tree}")
    read_code, blob, _ = git(repo, "show", revision + ":" + path.name)
    try:
        if code or read_code or blob != content or path.read_bytes() != content:
            return None
    except OSError:
        return None
    return tree.decode().strip()


def attachment(path):
    path = Path(path)
    value = digest(regular_bytes(path))
    return {"path": str(path.resolve()), "sha256": value}


def repository_identity(repo):
    """Bind to the local Git repository, not merely matching committed files."""
    code, out, _ = git(repo, "rev-parse", "--git-common-dir")
    if code:
        return None
    try:
        path = (repo / os.fsdecode(out.rstrip(b"\n"))).resolve()
        info = path.stat()
        return digest(os.fsencode(str(path)) + b"\0" + str((info.st_dev, info.st_ino)).encode())
    except (OSError, ValueError, RuntimeError):
        return None


def stale_reason(record, revision, tree, repo, context_hash, repository):
    if record_shape(record) and not (record["note"].strip() or record["evidence"]):
        return "manual observation missing: note or attachment required"
    if not valid_record(record):
        return "invalid record fields"
    if checksum(record) != record["record_sha256"]:
        return "record checksum changed"
    if not record.get("context_sha256"):
        return "claim context binding missing"
    if record["context_sha256"] != context_hash:
        return "claim context changed"
    if not record.get("repository_sha256"):
        return "repository binding missing"
    if not repository or record["repository_sha256"] != repository:
        return "repository binding changed"
    if not tree:
        return "executed clean snapshot required"
    if not record["dependencies"]:
        if record["commit"] != revision or record["tree"] != tree:
            return "revision or tree changed"
    else:
        if (record["commit"] == revision and record["tree"] != tree):
            return "invalid record fields"
        try:
            items = tree_items(repo, revision)
            changed = [item["path"] for item in record["dependencies"]
                       if items.get(item["path"]) != item or not safe_dependency(items, item["path"])]
            before = {item["path"]: item for item in record["manifests"]}
            after = {item["path"]: item for item in manifest_items(items)}
            changed.extend(name for name in before.keys() | after.keys() if before.get(name) != after.get(name))
            if changed:
                return "tracked evidence changed: " + changed_paths(changed)
            if overlaps_attachments(repo, items, record["dependencies"] + record["manifests"], record["evidence"]):
                return "attachment overlaps tracked evidence"
        except (OSError, ValueError, RuntimeError):
            return "tracked evidence unavailable or invalid"
    try:
        if any(attachment(e["path"])["sha256"] != e["sha256"] for e in record["evidence"]):
            return "evidence changed"
    except (OSError, ValueError, RuntimeError):
        return "evidence unavailable or invalid"
    return None


def new_record(name, claim_hash, revision, tree, reviewer, note, attachments, dependencies=(), repo=None, *, context_hash, repository):
    if not valid_reviewer(reviewer) or not ((note or "").strip() or attachments) or not hex_hash(context_hash) or not hex_hash(repository):
        raise ValueError
    evidence = [attachment(p) for p in attachments]
    declared, manifests = [], []
    if dependencies:
        items = tree_items(repo, revision)
        declared = declared_items(repo, items, dependencies)
        manifests = manifest_items(items)
        if overlaps_attachments(repo, items, declared + manifests, evidence):
            raise ValueError
    row = dict(readme=name, claim_sha256=claim_hash, commit=revision, tree=tree,
               reviewer=reviewer.strip(), reviewed_at=datetime.now(timezone.utc).isoformat(),
               note=note or "", evidence=evidence, dependencies=declared, manifests=manifests,
               context_sha256=context_hash, repository_sha256=repository)
    row["record_sha256"] = checksum(row)
    if not valid_record(row):
        raise ValueError
    return row


def lock_path(path):
    return path.with_name(path.name + ".lock")


def outputs_conflict(repo, reviews, outputs, attachments=()):
    """Return None when the reviews location cannot be resolved safely."""
    outputs = [p for p in outputs if p is not None]
    if reviews is None or not outputs:
        return False
    try:
        path = resolve_path(reviews)
    except (OSError, ValueError, RuntimeError):
        return None  # Verification reports the unsafe file; suppress output writes.
    protected = [path, lock_path(path), *attachments]
    try:
        _, _, records = load(repo.resolve(), reviews)
        protected.extend(e["path"] for r in records.values() if record_shape(r) for e in r["evidence"])
    except (OSError, ValueError, RuntimeError):
        pass  # verification reports the unsafe or corrupt file; only protect it here
    return any(same_file(output, source) for output in outputs for source in protected)


def save(repo, path, raw, records):
    import fcntl

    data = (json.dumps({"version": 1, "reviews": list(records.values())}, indent=2) + "\n").encode()
    if len(data) > LIMIT:
        raise ValueError
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            temp = Path(stream.name)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        # Keep the sidecar inode stable across replacements and writers.
        fd = os.open(lock_path(path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "rb+") as lock:
            if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode):
                raise ValueError
            fcntl.flock(lock, fcntl.LOCK_EX)
            if outside(repo, path) != path:
                raise ValueError
            try:
                current = regular_bytes(path)
            except FileNotFoundError:
                current = None
            if current != raw:
                raise ValueError
            os.replace(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)
