"""Rank repository evidence and expose bounded, commit-specific retrieval tools."""

import hashlib
import json
import re
from pathlib import PurePosixPath

from indexer import symbol_table


class ContextBudgetError(ValueError):
    pass


def estimated_tokens(value):
    # Deliberately conservative heuristic, not the selected model's tokenizer.
    return (len(json.dumps(value, ensure_ascii=True).encode()) + 2) // 3


def is_test(path):
    name = PurePosixPath(path).name
    return "tests" in PurePosixPath(path).parts or name.startswith("test_") or name.endswith("_test.py")


class ContextBuilder:
    def __init__(self, diff, snapshots, indexes, token_budget=16000, description="", rules=None, mode="full"):
        if mode not in {"diff", "local", "full"}:
            raise ValueError("context mode must be diff, local, or full")
        self.diff, self.snapshots, self.indexes = diff, snapshots, indexes
        self.tables = {version: symbol_table(index) for version, index in indexes.items()}
        self.token_budget, self.mode = token_budget, mode
        self.package = {
            "repository": diff["repository"], "base_snapshot": diff["base_snapshot"],
            "head_snapshot": diff["head_snapshot"], "snapshot_kind": diff["snapshot_kind"], "description": description,
            "review_rules": rules or [], "context_mode": mode, "diff": diff["changes"],
            "snippets": [], "gaps": [],
            "budget": {"limit": token_budget, "estimator": "serialized JSON bytes / 3", "omitted_snippets": 0},
            "indexing": {version: index.get("indexing", {}) for version, index in indexes.items()},
        }
        self._snippets, self._gap_keys = {}, set()
        self._built = False
        for version, index in indexes.items():
            for gap in index["gaps"]:
                self.gap({"version": version, **gap})
            if index["ambiguous_symbols"]:
                self.gap({"version": version, "reason": "duplicate symbol names", "symbols": index["ambiguous_symbols"]})
        self.gap({"reason": "Static call resolution is partial: dynamic dispatch, inheritance, re-exports, and runtime wiring may be unresolved."})
        if estimated_tokens(self.package) > token_budget:
            raise ContextBudgetError("Diff and metadata exceed the context budget; increase --token-budget or review a smaller change.")

    def gap(self, item):
        key = json.dumps(item, sort_keys=True)
        if key not in self._gap_keys:
            self.package["gaps"].append(item)
            self._gap_keys.add(key)

    def _add(self, snippet):
        key = snippet["id"]
        if key in self._snippets:
            existing = self._snippets[key]
            reasons = list(dict.fromkeys(existing["reasons"] + snippet["reasons"]))
            original = existing["reasons"]
            existing["reasons"] = reasons
            if estimated_tokens(self.package) > self.token_budget:
                existing["reasons"] = original
            return existing
        # Leave room for counts and final budget metadata.
        if estimated_tokens({**self.package, "snippets": self.package["snippets"] + [snippet]}) + 64 > self.token_budget:
            self.package["budget"]["omitted_snippets"] += 1
            return None
        self.package["snippets"].append(snippet)
        self._snippets[key] = snippet
        return snippet

    def add_symbol(self, version, name, reason):
        symbol = self.tables[version].get(name)
        if not symbol:
            return None
        snippet = self._make_snippet(version, symbol["file"], symbol["start_line"], symbol["end_line"],
                                     symbol["source"], "symbol", reason, name)
        return self._add(snippet)

    def _make_snippet(self, version, file, start, end, source, kind, reason, symbol=None):
        snapshot = self.snapshots[version]
        identity = f"{snapshot.id}:{version}:{file}:{start}:{end}:{kind}:{symbol or ''}"
        return {"id": hashlib.sha256(identity.encode()).hexdigest()[:16],
                "version": version, "snapshot_id": snapshot.id, "commit": snapshot.commit, "file": file,
                "start_line": start, "end_line": end, "kind": kind,
                "symbol": symbol, "source": source, "reasons": [reason]}

    def add_file(self, version, file, reason, start=1, end=None):
        text = self.snapshots[version].text(file)
        if text is None:
            return None
        lines = text.splitlines()
        end = len(lines) if end is None else min(end, len(lines))
        if start < 1 or end < start:
            return None
        source = "\n".join(lines[start - 1:end])
        return self._add(self._make_snippet(version, file, start, end, source, "file", reason))

    def build(self):
        if self._built:
            return self.package
        self._built = True
        candidates = {}

        def queue(priority, version, name, reason):
            key = (version, name)
            old = candidates.get(key)
            if old is None or priority < old[0]:
                candidates[key] = (priority, reason)

        changed_names = set()
        for change in self.diff["changes"]:
            for version, field in (("base", "old_symbols"), ("head", "new_symbols")):
                for name in change[field]:
                    symbol = self.tables[version].get(name)
                    if not symbol:
                        continue
                    changed_names.add(symbol["name"])
                    if symbol["type"] == "module":
                        changed_names.update(symbol["defined_names"])
                    queue(0, version, name, "changed symbol")
                    if self.mode == "full":
                        if symbol["parent"]:
                            queue(30, version, symbol["parent"], f"enclosing scope of {name}")
                        index = self.indexes[version]
                        for caller in index["reverse_call_graph"].get(name, []):
                            queue(10, version, caller, f"caller of {name}")
                            other = "head" if version == "base" else "base"
                            queue(11, other, caller, f"other version of caller of {name}")
                            for test_caller in index["reverse_call_graph"].get(caller, []):
                                test_symbol = self.tables[version].get(test_caller)
                                if test_symbol and is_test(test_symbol["file"]):
                                    queue(25, version, test_caller, f"test of affected caller {caller}")
                        for target in index["call_graph"].get(name, []):
                            queue(20, version, target, f"dependency of {name}")
                        # Signatures, annotations, and non-call references also carry contracts.
                        tokens = set(re.findall(r"\b[A-Za-z_]\w*\b", symbol["source"]))
                        for alias, target in symbol["imports"].items():
                            if alias in tokens:
                                queue(35, version, target, f"imported contract referenced by {name}")
                        for target, definition in self.tables[version].items():
                            if definition["type"] == "class" and definition["name"] in tokens:
                                queue(45, version, target, f"type or schema mentioned by {name}")
                if self.mode == "full":
                    for call in self.indexes[version]["unresolved_calls"]:
                        if call["caller"] in change[field]:
                            self.gap({"version": version, "file": call["file"], "line": call["line"],
                                      "call": call["name"], "reason": "call target unresolved"})
        if self.mode == "full":
            for version, index in self.indexes.items():
                for file in index["files"]:
                    for reference in file["references"]:
                        if reference["name"] in changed_names:
                            queue(25 if is_test(file["file"]) else 40, version, reference["symbol"],
                                  f"{'test' if is_test(file['file']) else 'reference'} mentioning {reference['name']}")
        if estimated_tokens(self.package) + 64 > self.token_budget:
            raise ContextBudgetError("Diff and indexing gaps exceed the context budget; increase --token-budget.")
        if self.mode == "diff":
            # Diff-only evaluation still needs citable source, without enclosing functions.
            for change in self.diff["changes"]:
                for version, path_key, ranges_key in (("base", "old_path", "old_ranges"), ("head", "new_path", "new_ranges")):
                    path = change[path_key]
                    if path:
                        for interval in change[ranges_key]:
                            if interval["count"]:
                                self.add_file(version, path, "changed lines only", interval["start"], interval["start"] + interval["count"] - 1)
        else:
            for (version, name), (_, reason) in sorted(candidates.items(), key=lambda pair: (pair[1][0], pair[0][1], pair[0][0])):
                self.add_symbol(version, name, reason)
            # Include changed non-Python files and Python parse failures as inspectable evidence.
            for change in self.diff["changes"]:
                for version, field in (("base", "old_path"), ("head", "new_path")):
                    path = change[field]
                    if path and not any(f["file"] == path for f in self.indexes[version]["files"]):
                        self.add_file(version, path, "changed file without indexed symbols")
            if self.mode == "full" and self.diff["changes"]:
                for version in ("head", "base"):
                    for path in sorted(self.snapshots[version].blobs):
                        lower = path.lower()
                        if lower in {"readme.md", "review_rules.md", ".reviewer/rules.md"}:
                            self.add_file(version, path, "repository documentation or review rules")
                        elif lower.endswith((".md", ".json", ".yaml", ".yml", ".toml", ".sql")):
                            text = self.snapshots[version].text(path) or ""
                            if any(re.search(r"\b" + re.escape(name) + r"\b", text) for name in changed_names):
                                self.add_file(version, path, "contract or documentation mentioning a changed symbol")
        self.package["budget"]["estimated_tokens"] = estimated_tokens(self.package) + 16
        return self.package

    def _version(self, arguments):
        version = arguments.get("version", "head")
        if not isinstance(version, str) or version not in self.snapshots:
            raise ValueError("version must be base or head")
        return version

    def tool(self, name, arguments):
        if not isinstance(arguments, dict):
            raise ValueError("tool arguments must be an object")
        version = self._version(arguments)
        if name == "read_file":
            file = arguments.get("file")
            if not isinstance(file, str) or file not in self.snapshots[version].blobs:
                raise ValueError("file must be an exact path in this commit")
            start, end = arguments.get("start_line", 1), arguments.get("end_line", 100)
            if type(start) is not int or type(end) is not int or start < 1 or end < start or end - start >= 200:
                raise ValueError("request between 1 and 200 lines")
            snippet = self.add_file(version, file, "reviewer requested file", start, end)
            return {"snippet": snippet, "error": None if snippet else "Unavailable text or context budget exhausted"}
        if name in {"find_symbol", "find_callers"}:
            query = arguments.get("symbol")
            if not isinstance(query, str) or not query:
                raise ValueError("symbol must be a nonempty name")
            matches = [n for n, s in self.tables[version].items() if n == query or s["name"] == query][:10]
            if name == "find_callers":
                matches = sorted({caller for match in matches for caller in self.indexes[version]["reverse_call_graph"].get(match, [])})[:10]
            snippets = [self.add_symbol(version, match, f"reviewer requested {name}") for match in matches]
            return {"snippets": [s for s in snippets if s], "matches": matches}
        if name == "search_code":
            query = arguments.get("query")
            if not isinstance(query, str) or not query or len(query) > 200:
                raise ValueError("query must be a literal string of 1 to 200 characters")
            results = []
            for path in sorted(self.snapshots[version].blobs):
                text = self.snapshots[version].text(path)
                if text is None:
                    continue
                for line, content in enumerate(text.splitlines(), 1):
                    if query in content:
                        snippet = self.add_file(version, path, f"literal search: {query}", max(1, line - 3), line + 3)
                        if snippet:
                            results.append({"line": line, "snippet": snippet})
                        if not snippet:
                            return {"results": results, "error": "Context budget exhausted"}
                        if len(results) >= 8:
                            return {"results": results, "limit": 8}
            return {"results": results, "limit": 8}
        raise ValueError(f"Unknown retrieval tool: {name}")
