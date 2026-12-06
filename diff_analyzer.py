"""Map Git diff hunks onto symbols in both commit-specific indexes."""

import difflib
import hashlib
import re

HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)


def affected_symbols(index, path, ranges):
    data = next((f for f in index["files"] if f["file"] == path), None)
    if not data:
        return []
    selected = set()
    definitions = [s for s in data["symbols"] if s["type"] != "module"]
    module = next(s for s in data["symbols"] if s["type"] == "module")
    for interval in ranges:
        if interval["count"] == 0:
            continue
        for line in range(interval["start"], interval["start"] + interval["count"]):
            enclosing = [s for s in definitions if s["start_line"] <= line <= s["end_line"]]
            nearest = min(enclosing, key=lambda s: s["end_line"] - s["start_line"]) if enclosing else module
            selected.add(nearest["qualified_name"])
    return sorted(selected)


def analyze_diff(repository, base, head, base_index, head_index):
    parts = repository.git("diff", "--name-status", "-z", "--find-renames", base, head, "--").split(b"\0")
    changes, position = [], 0
    while position < len(parts) and parts[position]:
        status = parts[position].decode()
        position += 1
        first = parts[position].decode("utf-8", errors="surrogateescape")
        position += 1
        old_path = None if status == "A" else first
        new_path = None if status == "D" else first
        if status.startswith(("R", "C")):
            new_path = parts[position].decode("utf-8", errors="surrogateescape")
            position += 1
        paths = list(dict.fromkeys(p for p in (old_path, new_path) if p))
        patch = repository.git("diff", "--no-ext-diff", "--no-textconv", "--no-color",
                               "--unified=0", "--find-renames", base, head, "--", *paths).decode("utf-8", errors="replace")
        old_ranges, new_ranges = [], []
        for match in HUNK.finditer(patch):
            old_ranges.append({"start": int(match[1]), "count": int(match[2]) if match[2] is not None else 1})
            new_ranges.append({"start": int(match[3]), "count": int(match[4]) if match[4] is not None else 1})
        old_symbols = affected_symbols(base_index, old_path, old_ranges)
        new_symbols = affected_symbols(head_index, new_path, new_ranges)
        # A pure rename still changes import contracts, despite having no changed lines.
        if status.startswith("R") and not old_ranges:
            old_symbols = [s["qualified_name"] for f in base_index["files"] if f["file"] == old_path for s in f["symbols"]]
            new_symbols = [s["qualified_name"] for f in head_index["files"] if f["file"] == new_path for s in f["symbols"]]
        changes.append({"status": status, "old_path": old_path, "new_path": new_path,
                        "old_ranges": old_ranges, "new_ranges": new_ranges,
                        "old_symbols": old_symbols, "new_symbols": new_symbols, "patch": patch})
    return {"repository": str(repository.path), "base_snapshot": base, "head_snapshot": head,
            "snapshot_kind": "git", "changes": changes}


def analyze_snapshots(base, head, base_index, head_index):
    """Diff saved and current directory contents; exact unique renames are detected."""
    deleted, added = set(base.blobs) - set(head.blobs), set(head.blobs) - set(base.blobs)
    old_hashes, new_hashes = {}, {}
    for path in sorted(deleted):
        old_hashes.setdefault(hashlib.sha256(base.blobs[path]).hexdigest(), []).append(path)
    for path in sorted(added):
        new_hashes.setdefault(hashlib.sha256(head.blobs[path]).hexdigest(), []).append(path)
    pairs = []
    for digest in sorted(old_hashes.keys() & new_hashes.keys()):
        if len(old_hashes[digest]) == len(new_hashes[digest]) == 1:
            old, new = old_hashes[digest][0], new_hashes[digest][0]
            pairs.append(("R100", old, new))
            deleted.remove(old)
            added.remove(new)
    pairs.extend(("D", path, None) for path in sorted(deleted))
    pairs.extend(("A", None, path) for path in sorted(added))
    pairs.extend(("M", path, path) for path in sorted(base.blobs.keys() & head.blobs.keys()) if base.blobs[path] != head.blobs[path])
    changes = []
    for status, old, new in sorted(pairs, key=lambda pair: pair[2] or pair[1]):
        old_text, new_text = base.text(old) if old else "", head.text(new) if new else ""
        if old_text is None or new_text is None:
            patch = f"Non-text content changed: {old or new}\n"
        else:
            lines = difflib.unified_diff(old_text.splitlines(keepends=True), new_text.splitlines(keepends=True),
                                        fromfile=f"a/{old}" if old else "/dev/null",
                                        tofile=f"b/{new}" if new else "/dev/null", n=0)
            patch = "".join(line if line.endswith("\n") else line + "\n" + chr(92) + " No newline at end of file\n" for line in lines)
        old_ranges, new_ranges = [], []
        for match in HUNK.finditer(patch):
            old_ranges.append({"start": int(match[1]), "count": int(match[2]) if match[2] is not None else 1})
            new_ranges.append({"start": int(match[3]), "count": int(match[4]) if match[4] is not None else 1})
        old_symbols = affected_symbols(base_index, old, old_ranges)
        new_symbols = affected_symbols(head_index, new, new_ranges)
        if status == "R100":
            patch = f"rename from {old}\nrename to {new}\n"
            old_symbols = [s["qualified_name"] for f in base_index["files"] if f["file"] == old for s in f["symbols"]]
            new_symbols = [s["qualified_name"] for f in head_index["files"] if f["file"] == new for s in f["symbols"]]
        changes.append({"status": status, "old_path": old, "new_path": new,
                        "old_ranges": old_ranges, "new_ranges": new_ranges,
                        "old_symbols": old_symbols, "new_symbols": new_symbols, "patch": patch})
    return {"repository": head.repository, "base_snapshot": base.id, "head_snapshot": head.id,
            "snapshot_kind": "filesystem", "changes": changes}
