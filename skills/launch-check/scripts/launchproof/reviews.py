"""Local manual claim records; checksums detect edits, not authorship."""
from datetime import datetime, timedelta, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import tempfile

from .common import LIMIT, digest, git, head, dirty, readme
from .leaks import ASSIGNED, PATTERNS, SECRET_RULES

FIELDS = {"readme", "claim_sha256", "commit", "tree", "reviewer", "reviewed_at", "note", "evidence", "record_sha256"}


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
    if not isinstance(row, dict) or set(row) != FIELDS:
        return False
    if not all(isinstance(row[k], str) for k in FIELDS - {"evidence"}):
        return False
    evidence = row["evidence"]
    return (row["readme"] in ("README.md", "README.markdown", "readme.md") and hex_hash(row["claim_sha256"])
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
    return ((bool(row["note"].strip()) or bool(evidence))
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
    path = Path(path).resolve()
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
        if not record_shape(row):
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


def stale_reason(record, revision, tree):
    if checksum(record) != record["record_sha256"]:
        return "record checksum changed"
    if not valid_record(record):
        return "invalid record fields"
    if not tree:
        return "executed clean snapshot required"
    if record["commit"] != revision or record["tree"] != tree:
        return "revision or tree changed"
    try:
        if any(attachment(e["path"])["sha256"] != e["sha256"] for e in record["evidence"]):
            return "evidence changed"
    except (OSError, ValueError, RuntimeError):
        return "evidence unavailable or invalid"
    return None


def new_record(name, claim_hash, revision, tree, reviewer, note, attachments):
    if not valid_reviewer(reviewer):
        raise ValueError
    row = dict(readme=name, claim_sha256=claim_hash, commit=revision, tree=tree,
               reviewer=reviewer.strip(), reviewed_at=datetime.now(timezone.utc).isoformat(),
               note=note or "", evidence=[attachment(p) for p in attachments])
    row["record_sha256"] = checksum(row)
    if not valid_record(row):
        raise ValueError
    return row


def lock_path(path):
    return path.with_name(path.name + ".lock")


def outputs_conflict(repo, reviews, outputs, attachments=()):
    outputs = [p for p in outputs if p is not None]
    if reviews is None or not outputs:
        return False
    path = Path(reviews).resolve()
    protected = [path, lock_path(path), *attachments]
    try:
        _, _, records = load(repo.resolve(), reviews)
        protected.extend(e["path"] for r in records.values() for e in r["evidence"])
    except (OSError, ValueError, RuntimeError):
        pass  # verification reports the unsafe or corrupt file; only protect it here
    return any(same_file(output, source) for output in outputs for source in protected)


def save(repo, path, raw, records):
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
