"""Immutable repository snapshots and Python indexes, read directly from Git."""

import base64
import hashlib
import json
import os
import stat
import subprocess
from pathlib import Path

from parser import CodeParser, EXCLUDED, SymbolExtractor, assemble_index

INDEX_VERSION = 3
MAX_FILE_BYTES = 1_000_000


class RepositoryError(ValueError):
    pass


class GitRepository:
    def __init__(self, path):
        self.path = Path(path).resolve()
        self.path = Path(self.git("rev-parse", "--show-toplevel").decode().strip())

    def git(self, *args):
        try:
            result = subprocess.run(
                ["git", "-c", "core.quotePath=false", "-C", str(self.path), *args],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RepositoryError(f"Cannot read Git repository: {error}") from None
        if result.returncode:
            raise RepositoryError(result.stderr.decode(errors="replace").strip())
        return result.stdout

    def resolve(self, ref):
        return self.git("rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()

    def merge_base(self, base, head):
        return self.git("merge-base", base, head).decode().strip()

    def snapshot(self, commit):
        commit = self.resolve(commit)
        files, gaps = {}, []
        entries = self.git("ls-tree", "-r", "-l", "-z", commit).split(b"\0")
        for entry in entries:
            if not entry:
                continue
            meta, raw_path = entry.split(b"\t", 1)
            mode, kind, oid, size = meta.split()
            path = raw_path.decode("utf-8", errors="surrogateescape")
            if any(part in EXCLUDED for part in Path(path).parts):
                continue
            if sensitive_path(path):
                gaps.append({"file": path, "reason": "credential-like file excluded"})
                continue
            if kind != b"blob" or mode == b"120000":
                gaps.append({"file": path, "reason": "symlink or submodule is not followed"})
                continue
            if int(size) > MAX_FILE_BYTES:
                gaps.append({"file": path, "reason": "file exceeds 1 MB limit"})
                continue
            files[path] = self.git("cat-file", "blob", oid.decode())
        return Snapshot(str(self.path), commit, files, gaps)


class Snapshot:
    def __init__(self, repository, identifier, blobs, gaps=None, kind="git", exclusions=None):
        self.repository, self.id, self.blobs = repository, identifier, blobs
        self.kind = kind
        self.commit = identifier if kind == "git" else None
        self.gaps = list(gaps or [])
        self.exclusions = list(exclusions or [])

    def text(self, path):
        data = self.blobs.get(path)
        if data is None or b"\0" in data:
            return None
        if path.endswith(".py"):
            from parser import decode_python
            try:
                return decode_python(data)
            except (UnicodeError, SyntaxError, LookupError):
                return None
        try:
            return data.decode("utf-8")
        except UnicodeError:
            return None


def index_snapshot(snapshot, cache_dir=None, previous_index=None):
    cache = None
    if cache_dir:
        digest = hashlib.sha256(f"{INDEX_VERSION}:{snapshot.repository}:{snapshot.id}".encode()).hexdigest()
        cache = Path(cache_dir) / f"{digest}.json"
        if cache.is_file():
            try:
                cached = json.loads(cache.read_text(encoding="utf-8"))
                if cached.get("repository") == snapshot.repository and cached.get("snapshot_id") == snapshot.id and cached.get("index_version") == INDEX_VERSION:
                    return cached
            except (ValueError, OSError):
                pass
    parser, files, gaps = CodeParser(), [], list(snapshot.gaps)
    reusable = {}
    if previous_index and previous_index.get("index_version") == INDEX_VERSION and previous_index.get("repository") == snapshot.repository:
        reusable = {f["file"]: f for f in previous_index["files"]}
    parsed_count, reused_count = 0, 0
    root = Path("/snapshot")
    for path, source in sorted(snapshot.blobs.items()):
        if not path.endswith(".py"):
            continue
        digest = hashlib.sha256(source).hexdigest()
        if path in reusable and reusable[path].get("content_hash") == digest:
            files.append(reusable[path])
            reused_count += 1
            continue
        try:
            tree = parser.parser.parse(source)
            extracted = SymbolExtractor(source, tree, root / path, root).extract_symbols()
            extracted["content_hash"] = digest
            files.append(extracted)
            parsed_count += 1
        except (SyntaxError, UnicodeError, LookupError, ValueError) as error:
            gaps.append({"file": path, "reason": str(error)})
    result = {"index_version": INDEX_VERSION, "repository": snapshot.repository,
              "snapshot_id": snapshot.id, "snapshot_kind": snapshot.kind, "commit": snapshot.commit,
              **assemble_index(files), "gaps": gaps, "indexing": {"parsed_files": parsed_count, "reused_files": reused_count}}
    if cache:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def symbol_table(index):
    return {s["qualified_name"]: s for file in index["files"] for s in file["symbols"]}


def content_id(blobs):
    manifest = [(path, hashlib.sha256(data).hexdigest()) for path, data in sorted(blobs.items())]
    return "sha256:" + hashlib.sha256(json.dumps(manifest, ensure_ascii=True).encode()).hexdigest()


def sensitive_path(path):
    name = Path(path).name.lower()
    return (name == ".env" or (name.startswith(".env.") and not name.endswith((".example", ".sample", ".template")))
            or name.endswith((".pem", ".key", ".p12", ".pfx"))
            or name in {"id_rsa", "id_ed25519", "credentials"})


class FileRepository:
    """Capture directory content without Git, executing code, or following symlinks."""
    def __init__(self, path):
        self.path = Path(path).resolve()
        if not self.path.is_dir():
            raise RepositoryError(f"Repository directory does not exist: {self.path}")

    def snapshot(self, exclusions=None):
        excluded = set(exclusions or [])
        blobs, gaps = {}, []
        for directory, dirs, names in os.walk(self.path, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDED and not (Path(directory) / d).is_symlink()
                             and (Path(directory) / d).relative_to(self.path).as_posix() not in excluded)
            for name in sorted(names):
                file = Path(directory) / name
                path = file.relative_to(self.path).as_posix()
                if path in excluded or any(path.startswith(e.rstrip("/") + "/") for e in excluded):
                    continue
                if file.is_symlink():
                    gaps.append({"file": path, "reason": "symlink is not followed"})
                    continue
                if sensitive_path(path):
                    gaps.append({"file": path, "reason": "credential-like file excluded"})
                    continue
                try:
                    metadata = file.stat()
                    if not stat.S_ISREG(metadata.st_mode):
                        gaps.append({"file": path, "reason": "non-regular file excluded"})
                        continue
                    if metadata.st_size > MAX_FILE_BYTES:
                        gaps.append({"file": path, "reason": "file exceeds 1 MB limit"})
                        continue
                    data = file.read_bytes()
                    if len(data) > MAX_FILE_BYTES:
                        gaps.append({"file": path, "reason": "file exceeds 1 MB limit"})
                        continue
                    if b"\0" in data:
                        gaps.append({"file": path, "reason": "binary file excluded"})
                        continue
                    blobs[path] = data
                except OSError as error:
                    gaps.append({"file": path, "reason": str(error)})
        return Snapshot(str(self.path), content_id(blobs), blobs, gaps, "filesystem", sorted(excluded))


def relative_exclusions(repository, paths):
    result = []
    for path in paths:
        if not path:
            continue
        try:
            relative = Path(path).resolve().relative_to(repository.path).as_posix()
            if relative == ".":
                raise ValueError("An output/cache path cannot be the repository root")
            result.append(relative)
        except ValueError:
            if Path(path).resolve() == repository.path:
                raise
    return result


def saved_baseline(snapshot, index):
    return {**index, "saved_snapshot": {
        "snapshot_id": snapshot.id, "kind": snapshot.kind, "repository": snapshot.repository,
        "exclusions": snapshot.exclusions, "gaps": snapshot.gaps,
        "files": {path: base64.b64encode(data).decode("ascii") for path, data in sorted(snapshot.blobs.items())},
    }}


def load_baseline(path, repository=None):
    try:
        index = json.loads(Path(path).read_text(encoding="utf-8"))
        stored = index["saved_snapshot"]
        if stored["kind"] != "filesystem":
            raise ValueError
        blobs = {}
        for file, encoded in stored["files"].items():
            relative = Path(file)
            if relative.is_absolute() or ".." in relative.parts or relative.as_posix() != file:
                raise ValueError
            data = base64.b64decode(encoded, validate=True)
            if len(data) > MAX_FILE_BYTES:
                raise ValueError
            blobs[file] = data
        identifier = content_id(blobs)
        if identifier != stored["snapshot_id"] or identifier != index["snapshot_id"] or stored["repository"] != index["repository"]:
            raise ValueError
        snapshot = Snapshot(stored["repository"], identifier, blobs, stored.get("gaps", []),
                            "filesystem", stored.get("exclusions", []))
        if repository and str(repository.path) != snapshot.repository:
            raise RepositoryError("Baseline belongs to a different directory; create a baseline for this repository")
        return snapshot, index
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        if isinstance(error, RepositoryError):
            raise
        raise RepositoryError("Invalid or inconsistent baseline file; rebuild it with the index command") from None
