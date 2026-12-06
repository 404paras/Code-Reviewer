import contextlib
import copy
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cli import main
from context_builder import ContextBudgetError, ContextBuilder, estimated_tokens
from diff_analyzer import analyze_diff, analyze_snapshots
from evaluate import DEFAULT_CASES, evaluate, fixture_context, write_version
from finding_validator import validate_findings
from indexer import FileRepository, GitRepository, index_snapshot, load_baseline, saved_baseline, symbol_table
from reviewer import HTTPProvider, ProviderError, Reviewer

CASES = json.loads(DEFAULT_CASES.read_text(encoding="utf-8"))


def builder_for(context, mode="full", budget=16000):
    diff, snapshots, indexes = context
    return ContextBuilder(diff, snapshots, indexes, token_budget=budget, mode=mode)


def candidate(package):
    snippet = next(s for s in package["snippets"] if s["symbol"] == "users.get_user" and s["version"] == "head")
    return {"file": "users.py", "version": "head", "line": 2, "severity": "high",
            "title": "Missing users now break invoice creation",
            "explanation": "create_invoice dereferences the returned None.", "trigger": "A missing user ID is passed to create_invoice",
            "evidence": [{"snippet_id": snippet["id"], "quote": "return None"}]}


class ScriptedProvider:
    model = "scripted-test-provider"

    def __init__(self, responses):
        self.responses = list(responses)
        self.messages = []

    def complete(self, messages, tools=None):
        self.messages.append(copy.deepcopy(messages))
        response = self.responses.pop(0)
        return (response(messages) if callable(response) else response), {"prompt_tokens": 10, "completion_tokens": 5}


class SnapshotTests(unittest.TestCase):
    def test_saved_baseline_preserves_old_source_and_hashes_detect_same_size_edits(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            file = root / "sample.py"
            file.write_text("def f():\n    return 1\n")
            repo = FileRepository(root)
            base = repo.snapshot()
            state = root / ".reviewer-state/baseline.json"
            state.parent.mkdir()
            state.write_text(json.dumps(saved_baseline(base, index_snapshot(base))))
            timestamp = file.stat().st_mtime_ns
            file.write_text("def f():\n    return 2\n")
            os.utime(file, ns=(timestamp, timestamp))
            loaded, old_index = load_baseline(state, repo)
            head = repo.snapshot()
            self.assertNotEqual(loaded.id, head.id)
            self.assertIn("return 1", loaded.text("sample.py"))
            current = index_snapshot(head, previous_index=old_index)
            diff = analyze_snapshots(loaded, head, old_index, current)
            self.assertEqual(diff["changes"][0]["new_symbols"], ["sample.f"])
            self.assertEqual(set(head.blobs), {"sample.py"})

    def test_incremental_index_reuses_unchanged_files_but_rebuilds_edges(self):
        with fixture_context(CASES[0]) as (_, _, indexes):
            self.assertEqual(indexes["head"]["indexing"], {"parsed_files": 1, "reused_files": 2})
            self.assertEqual(indexes["head"]["reverse_call_graph"]["users.get_user"], ["billing.create_invoice"])

    def test_snapshot_identity_ignores_modification_times(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "a.py"
            file.write_text("x = 1\n")
            repo = FileRepository(directory)
            first = repo.snapshot().id
            os.utime(file, (1, 1))
            self.assertEqual(first, repo.snapshot().id)

    def test_skips_credentials_binary_virtualenv_and_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_version(root, {}, {"app.py": "x=1\n", ".env": "SECRET=value", ".venv/a.py": "x=2"})
            (root / "binary.dat").write_bytes(b"a\0b")
            (root / "link.py").symlink_to(root / "app.py")
            snapshot = FileRepository(root).snapshot()
            self.assertEqual(set(snapshot.blobs), {"app.py"})
            self.assertEqual({g["file"] for g in snapshot.gaps}, {".env", "binary.dat", "link.py"})

    def test_detects_add_delete_and_exact_rename(self):
        case = {"base": {"old.py": "def f():\n    return 1\n", "gone.py": "x=0\n"},
                "head": {"renamed.py": "def f():\n    return 1\n", "added.py": "x=2\n"}}
        with fixture_context(case) as (diff, _, _):
            statuses = {c["new_path"] or c["old_path"]: c["status"] for c in diff["changes"]}
            self.assertEqual(statuses, {"renamed.py": "R100", "gone.py": "D", "added.py": "A"})
            renamed = next(c for c in diff["changes"] if c["status"] == "R100")
            self.assertIn("old.f", renamed["old_symbols"])

    def test_corrupt_baseline_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = FileRepository(directory)
            snapshot = repo.snapshot()
            baseline = saved_baseline(snapshot, index_snapshot(snapshot))
            baseline["saved_snapshot"]["files"]["../escape.py"] = "eD0x"
            path = Path(directory) / "state.json"
            path.write_text(json.dumps(baseline))
            with self.assertRaisesRegex(ValueError, "Invalid"):
                load_baseline(path)

    def test_cache_cannot_mix_snapshots(self):
        with tempfile.TemporaryDirectory() as cache, fixture_context(CASES[0]) as (_, snapshots, _):
            base = index_snapshot(snapshots["base"], cache)
            head = index_snapshot(snapshots["head"], cache)
            self.assertNotEqual(base["snapshot_id"], head["snapshot_id"])
            self.assertEqual(index_snapshot(snapshots["base"], cache), base)
            self.assertEqual(len(list(Path(cache).glob("*.json"))), 2)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO unsupported")
    def test_nonregular_files_do_not_block_snapshot_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            os.mkfifo(Path(directory) / "pipe")
            snapshot = FileRepository(directory).snapshot()
            self.assertEqual(snapshot.blobs, {})
            self.assertEqual(snapshot.gaps[0]["reason"], "non-regular file excluded")


class ParserTests(unittest.TestCase):
    def index_sources(self, files):
        with tempfile.TemporaryDirectory() as directory:
            write_version(Path(directory), {}, files)
            return index_snapshot(FileRepository(directory).snapshot())

    def test_relative_alias_package_init_and_self_method(self):
        index = self.index_sources({
            "src/pkg/__init__.py": "from .helpers import target\n\ndef exported():\n    return target()\n",
            "src/pkg/helpers.py": "def target():\n    return 1\n",
            "src/pkg/service.py": "from .helpers import target as lookup\n\nclass Service:\n    def run(self):\n        return self.fetch()\n    def fetch(self):\n        return lookup()\n",
        })
        self.assertEqual(index["call_graph"]["pkg.exported"], ["pkg.helpers.target"])
        self.assertEqual(index["call_graph"]["pkg.service.Service.run"], ["pkg.service.Service.fetch"])
        self.assertEqual(index["call_graph"]["pkg.service.Service.fetch"], ["pkg.helpers.target"])

    def test_dotted_import_is_not_duplicated(self):
        index = self.index_sources({"pkg/helpers.py": "def target():\n    return 1\n",
                                    "app.py": "import pkg.helpers\n\ndef f():\n    return pkg.helpers.target()\n"})
        self.assertEqual(index["call_graph"]["app.f"], ["pkg.helpers.target"])

    def test_shadowed_parameter_and_assignment_do_not_invent_edges(self):
        index = self.index_sources({
            "helper.py": "def target():\n    return 1\n",
            "app.py": "from helper import target\n\ndef f(target):\n    return target()\n\ndef g():\n    target = lambda: 2\n    return target()\n",
        })
        self.assertNotIn("app.f", index["call_graph"])
        self.assertNotIn("app.g", index["call_graph"])
        self.assertEqual(len(index["unresolved_calls"]), 2)

    def test_class_names_are_not_lexical_bindings_for_methods(self):
        index = self.index_sources({"app.py": "class A:\n    def helper(self):\n        return 1\n    def run(self):\n        return helper()\n"})
        self.assertNotIn("app.A.run", index["call_graph"])

    def test_async_signature_and_decorator_range(self):
        index = self.index_sources({"app.py": "@router.get('/users')\nasync def get_users(limit: int = 10) -> list:\n    return []\n"})
        symbol = symbol_table(index)["app.get_users"]
        self.assertEqual(symbol["start_line"], 1)
        self.assertEqual(symbol["returns"], "list")
        self.assertIn("limit: int=10", symbol["signature"])
        self.assertEqual(symbol["route"], {"method": "GET", "path": "/users"})

    def test_syntax_failure_is_a_gap_not_a_crash(self):
        index = self.index_sources({"bad.py": "def broken(:\n", "good.py": "x=1\n"})
        self.assertEqual(len(index["files"]), 1)
        self.assertEqual(index["gaps"][0]["file"], "bad.py")


class ContextTests(unittest.TestCase):
    def test_changed_function_retrieves_caller_in_both_versions(self):
        with fixture_context(CASES[0]) as context:
            package = builder_for(context).build()
            found = {(s["symbol"], s["version"]) for s in package["snippets"]}
            self.assertIn(("billing.create_invoice", "head"), found)
            self.assertIn(("billing.create_invoice", "base"), found)
            self.assertIn(("users.get_user", "head"), found)
            self.assertLessEqual(estimated_tokens(package), 16000)
            self.assertEqual(package["snapshot_kind"], "filesystem")

    def test_deleted_function_retrieves_current_caller_from_old_edges(self):
        with fixture_context(CASES[2]) as context:
            builder = builder_for(context)
            package = builder.build()
            self.assertTrue(any(s["symbol"] == "billing.create_invoice" and s["version"] == "head" for s in package["snippets"]))
            self.assertFalse(any(s["symbol"] == "users.get_user" and s["version"] == "head" for s in package["snippets"]))

    def test_module_constant_changes_have_module_context(self):
        case = {"base": {"config.py": "TIMEOUT = 5\n\ndef f():\n    return TIMEOUT\n"},
                "head": {"config.py": "TIMEOUT = 0\n\ndef f():\n    return TIMEOUT\n"}}
        with fixture_context(case) as context:
            self.assertEqual(context[0]["changes"][0]["new_symbols"], ["config.$module"])
            package = builder_for(context).build()
            self.assertTrue(any("TIMEOUT = 0" in s["source"] for s in package["snippets"]))

    def test_changed_constant_retrieves_consumer(self):
        consumer = "from config import TIMEOUT\n\ndef request():\n    return 1 / TIMEOUT\n"
        case = {"base": {"config.py": "TIMEOUT = 5\n", "client.py": consumer},
                "head": {"config.py": "TIMEOUT = 0\n", "client.py": consumer}}
        with fixture_context(case) as context:
            package = builder_for(context).build()
            self.assertTrue(any(s["symbol"] == "client.request" and s["version"] == "head" for s in package["snippets"]))

    def test_imported_type_alias_retrieves_schema(self):
        schema = "class User:\n    id: int\n"
        case = {"base": {"models.py": schema, "users.py": "from models import User as Result\n\ndef get_user() -> Result:\n    raise LookupError()\n"},
                "head": {"models.py": schema, "users.py": "from models import User as Result\n\ndef get_user() -> Result:\n    return None\n"}}
        with fixture_context(case) as context:
            package = builder_for(context).build()
            self.assertTrue(any(s["symbol"] == "models.User" for s in package["snippets"]))

    def test_related_tests_of_callers_are_retrieved(self):
        with fixture_context(CASES[0]) as context:
            package = builder_for(context).build()
            self.assertTrue(any(s["symbol"] == "tests.test_billing.test_missing_user" and s["version"] == "head" for s in package["snippets"]))

    def test_newline_only_change_is_visible(self):
        case = {"base": {"a.py": "x=1"}, "head": {"a.py": "x=1\n"}}
        with fixture_context(case) as context:
            change = context[0]["changes"][0]
            self.assertEqual(change["new_ranges"], [{"start": 1, "count": 1}])
            self.assertIn("No newline at end of file", change["patch"])

    def test_budget_rejects_oversized_required_diff(self):
        with fixture_context(CASES[0]) as context:
            with self.assertRaises(ContextBudgetError):
                builder_for(context, budget=10)

    def test_retrieval_tools_are_bounded_and_use_snapshot_not_live_files(self):
        with fixture_context(CASES[0]) as context:
            builder = builder_for(context)
            builder.build()
            old = builder.tool("read_file", {"version": "base", "file": "users.py", "start_line": 1, "end_line": 2})
            self.assertIn("raise LookupError", old["snippet"]["source"])
            with self.assertRaises(ValueError):
                builder.tool("read_file", {"file": "../../etc/passwd"})
            with self.assertRaises(ValueError):
                builder.tool("read_file", {"file": "users.py", "end_line": 9999})
            with self.assertRaises(ValueError):
                builder.tool("search_code", {"version": [], "query": "get_user"})
            results = builder.tool("find_callers", {"symbol": "users.get_user"})
            self.assertIn("billing.create_invoice", results["matches"])

    def test_modes_make_context_ablation_possible(self):
        result = evaluate(CASES)
        self.assertIsNone(result["model_metrics"])
        full = [r for r in result["results"] if r["context_mode"] == "full"]
        diff = [r for r in result["results"] if r["context_mode"] == "diff"]
        self.assertTrue(all(r["expected_evidence_found"] == r["expected_evidence_total"] for r in full))
        self.assertTrue(all(r["expected_evidence_found"] == 0 for r in diff))


class FindingTests(unittest.TestCase):
    def test_diff_only_mode_has_citable_changed_source(self):
        with fixture_context(CASES[0]) as context:
            builder = builder_for(context, mode="diff")
            package = builder.build()
            snippet = next(s for s in package["snippets"] if s["version"] == "head")
            self.assertEqual(snippet["source"], "    return None")
            self.assertIsNone(snippet["symbol"])
            finding = {"file": "users.py", "version": "head", "line": 2, "severity": "high",
                       "title": "Changed contract", "explanation": "Contract changed", "trigger": "Missing user",
                       "evidence": [{"snippet_id": snippet["id"], "quote": "return None"}]}
            result = validate_findings({"findings": [finding]}, builder.diff, package, builder.snapshots)
            self.assertEqual(len(result["findings"]), 1)

    def test_base_location_must_be_in_the_specific_deletion_hunk(self):
        from finding_validator import changed_line
        diff = {"changes": [{"old_path": "a.py", "new_path": "a.py", "status": "M",
            "old_ranges": [{"start": 1, "count": 1}, {"start": 10, "count": 1}],
            "new_ranges": [{"start": 0, "count": 0}, {"start": 9, "count": 1}]}]}
        self.assertTrue(changed_line(diff, "a.py", 1, "base"))
        self.assertFalse(changed_line(diff, "a.py", 10, "base"))

    def test_accepts_evidence_and_rejects_invented_quote_location_duplicate(self):
        with fixture_context(CASES[0]) as context:
            builder = builder_for(context)
            package = builder.build()
            good = candidate(package)
            quote = copy.deepcopy(good)
            quote["evidence"][0]["quote"] = "invented source"
            wrong_line = {**good, "line": 1}
            result = validate_findings({"findings": [good, good, quote, wrong_line]}, builder.diff, package, builder.snapshots)
            self.assertEqual(len(result["findings"]), 1)
            self.assertEqual(len(result["rejected_findings"]), 3)
            self.assertEqual(result["findings"][0]["snapshot_id"], context[1]["head"].id)

    def test_malformed_fields_are_rejected_without_crash(self):
        with fixture_context(CASES[0]) as context:
            builder = builder_for(context)
            package = builder.build()
            bad = {**candidate(package), "version": [], "severity": []}
            result = validate_findings({"findings": [bad, None]}, builder.diff, package, builder.snapshots)
            self.assertEqual(len(result["rejected_findings"]), 2)

    def test_base_location_for_file_deletion(self):
        case = {"base": {"users.py": "def get_user():\n    return 1\n"}, "head": {}}
        with fixture_context(case) as context:
            builder = builder_for(context)
            package = builder.build()
            snippet = next(s for s in package["snippets"] if s["symbol"] == "users.get_user")
            finding = {"file": "users.py", "version": "base", "line": 1, "severity": "high",
                       "title": "Deleted API", "explanation": "Consumers lose the API", "trigger": "Importing the removed API",
                       "evidence": [{"snippet_id": snippet["id"], "quote": "def get_user():"}]}
            result = validate_findings({"findings": [finding]}, builder.diff, package, builder.snapshots)
            self.assertEqual(len(result["findings"]), 1)


class ReviewLoopTests(unittest.TestCase):
    def test_tools_are_executed_and_usage_accumulated(self):
        with fixture_context(CASES[0]) as context:
            builder = builder_for(context)
            builder.build()
            provider = ScriptedProvider([
                {"content": None, "tool_calls": [{"id": "call-1", "type": "function", "function": {"name": "search_code", "arguments": json.dumps({"query": "user.id"})}}]},
                {"content": json.dumps({"summary": "One regression", "findings": [candidate(builder.package)]})},
                {"content": json.dumps({"summary": "Confirmed", "findings": [candidate(builder.package)]})},
            ])
            result = Reviewer(provider).review(builder)
            self.assertEqual(result["requests"], 3)
            self.assertEqual(result["usage"]["prompt_tokens"], 30)
            self.assertEqual(len(result["findings"]), 1)
            self.assertTrue(result["verification_pass"])
            self.assertEqual(result["retrieval_trace"][0]["tool"], "search_code")

    def test_verification_can_remove_a_candidate(self):
        with fixture_context(CASES[0]) as context:
            builder = builder_for(context)
            package = builder.build()
            provider = ScriptedProvider([{"content": json.dumps({"findings": [candidate(package)]})},
                                         {"content": json.dumps({"summary": "Unsupported after reassessment", "findings": []})}])
            self.assertEqual(Reviewer(provider).review(builder)["findings"], [])

    def test_retrieval_limit_and_request_budget_are_enforced(self):
        with fixture_context(CASES[0]) as context:
            builder = builder_for(context)
            calls = [{"id": str(i), "function": {"name": "search_code", "arguments": '{"query":"user"}'}} for i in range(2)]
            provider = ScriptedProvider([{"content": None, "tool_calls": calls}])
            with self.assertRaisesRegex(ProviderError, "tool limit"):
                Reviewer(provider, max_tool_calls=1).review(builder)
            with self.assertRaisesRegex(ProviderError, "request-token-budget"):
                Reviewer(ScriptedProvider([]), request_token_budget=1).review(builder)

    def test_provider_request_payload_and_auth_without_network(self):
        provider = HTTPProvider("test-model", "https://example.test/v1", api_key="test-key")
        response = contextlib.nullcontext(io.BytesIO(json.dumps({"choices": [{"message": {"content": '{"findings":[]}'}, "finish_reason": "stop"}]}).encode()))
        with patch.object(provider.opener, "open", return_value=response) as opened:
            message, _ = provider.complete([{"role": "user", "content": "review"}])
        request = opened.call_args.args[0]
        self.assertEqual(request.full_url, "https://example.test/v1/chat/completions")
        self.assertEqual(request.get_header("Authorization"), "Bearer test-key")
        self.assertEqual(json.loads(request.data)["model"], "test-model")
        self.assertEqual(json.loads(message["content"]), {"findings": []})

    def test_provider_rejects_insecure_remote_url_and_non_json(self):
        with self.assertRaises(ValueError):
            HTTPProvider("test", "http://example.test/v1")
        with fixture_context(CASES[0]) as context:
            with self.assertRaisesRegex(ProviderError, "must contain JSON"):
                Reviewer(ScriptedProvider([{"content": "not JSON"}])).review(builder_for(context))


class CLITests(unittest.TestCase):
    def test_no_changes_review_needs_no_provider(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["index", "--repo", directory]), 0)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["review", "--repo", directory]), 0)
            result = json.loads(output.getvalue())
            self.assertEqual(result["requests"], 0)
            self.assertEqual(result["findings"], [])

    def test_review_output_cannot_overwrite_baseline(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["index", "--repo", directory]), 0)
            baseline = Path(directory) / ".reviewer-state/baseline.json"
            before = baseline.read_bytes()
            self.assertEqual(main(["context", "--repo", directory, "--output", str(baseline)]), 2)
            self.assertEqual(before, baseline.read_bytes())

    def test_index_context_and_offline_review_work_without_git(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_version(root, {}, CASES[0]["base"])
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["index", "--repo", directory]), 0)
            baseline_path = root / ".reviewer-state/baseline.json"
            before = baseline_path.read_bytes()
            write_version(root, CASES[0]["base"], CASES[0]["head"])
            output = root / ".reviewer-state/context.json"
            self.assertEqual(main(["context", "--repo", directory, "--output", str(output)]), 0)
            package = json.loads(output.read_text())
            self.assertEqual(package["diff"][0]["new_path"], "users.py")
            response = root / ".reviewer-state/response.json"
            response.write_text(json.dumps({"findings": [candidate(package)]}))
            review_output = root / ".reviewer-state/review.json"
            code = main(["review", "--repo", directory, "--response-file", str(response), "--output", str(review_output), "--fail-on-findings"])
            self.assertEqual(code, 1)
            self.assertEqual(len(json.loads(review_output.read_text())["findings"]), 1)
            self.assertEqual(before, baseline_path.read_bytes())
            self.assertFalse((root / ".git").exists())

    def test_explicit_baseline_update_makes_next_diff_empty(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            file = root / "a.py"
            file.write_text("x=1\n")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["index", "--repo", directory]), 0)
                file.write_text("x=2\n")
                state = root / ".reviewer-state/baseline.json"
                self.assertEqual(main(["index", "--repo", directory, "--previous", str(state)]), 0)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["context", "--repo", directory]), 0)
            self.assertEqual(json.loads(output.getvalue())["diff"], [])

    def test_missing_baseline_has_actionable_error(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(io.StringIO()) as output:
            self.assertEqual(main(["context", "--repo", directory]), 2)
            self.assertIn("First run", output.getvalue())

    @unittest.skipUnless(shutil.which("git"), "Git unavailable")
    def test_optional_git_mode_reads_commits_not_worktree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                return subprocess.check_output(["git", "-C", directory, "-c", "user.name=Reviewer Test",
                    "-c", "user.email=reviewer@example.test", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args], stderr=subprocess.PIPE).decode().strip()
            git("init", "-q")
            (root / "a.py").write_text("def f():\n    return 1\n")
            git("add", "a.py")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            (root / "a.py").write_text("def f():\n    return 2\n")
            git("add", "a.py")
            git("commit", "-qm", "head")
            head = git("rev-parse", "HEAD")
            (root / "a.py").write_text("def f():\n    return 999\n")
            repository = GitRepository(root)
            old, new = repository.snapshot(base), repository.snapshot(head)
            diff = analyze_diff(repository, base, head, index_snapshot(old), index_snapshot(new))
            self.assertIn("+    return 2", diff["changes"][0]["patch"])
            self.assertNotIn("999", new.text("a.py"))


if __name__ == "__main__":
    unittest.main()
