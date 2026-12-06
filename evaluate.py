"""Small labeled benchmark: inspect retrieval offline or compare model review modes."""

import argparse
import json
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from cli import write_json
from context_builder import ContextBuilder
from diff_analyzer import analyze_snapshots
from indexer import FileRepository, index_snapshot
from reviewer import HTTPProvider, Reviewer

DEFAULT_CASES = Path(__file__).parent / "tests/fixtures/cases.json"


def write_version(root, previous, files):
    # Only fixture-owned files in a temporary directory are removed.
    for path in previous.keys() - files.keys():
        if Path(path).is_absolute() or ".." in Path(path).parts:
            raise ValueError("Fixture paths must stay inside the temporary directory")
        (root / path).unlink()
    for path, source in files.items():
        relative = Path(path)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("Fixture paths must be relative and stay inside the temporary directory")
        file = root / relative
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(source, encoding="utf-8")


@contextmanager
def fixture_context(case):
    with tempfile.TemporaryDirectory(prefix="reviewer-fixture-") as directory:
        root = Path(directory)
        write_version(root, {}, case["base"])
        repository = FileRepository(root)
        base = repository.snapshot()
        base_index = index_snapshot(base)
        write_version(root, case["base"], case["head"])
        head = repository.snapshot()
        head_index = index_snapshot(head, previous_index=base_index)
        diff = analyze_snapshots(base, head, base_index, head_index)
        yield diff, {"base": base, "head": head}, {"base": base_index, "head": head_index}


def location(finding):
    return (finding["file"], finding.get("version", "head"), finding["line"])


def evaluate(cases, provider=None, token_budget=16000):
    results = []
    totals = {mode: {"true_positives": 0, "false_positives": 0, "false_negatives": 0} for mode in ("diff", "local", "full")}
    for case in cases:
        with fixture_context(case) as (diff, snapshots, indexes):
            for mode in ("diff", "local", "full"):
                start = time.monotonic()
                builder = ContextBuilder(diff, snapshots, indexes, token_budget, case["description"], mode=mode)
                package = builder.build()
                available = {(s["symbol"], s["version"]) for s in package["snippets"]}
                expected = {(s["symbol"], s["version"]) for s in case["expected_context"]}
                entry = {"case": case["name"], "context_mode": mode, "expected_evidence_found": len(available & expected),
                         "expected_evidence_total": len(expected), "snippets": len(package["snippets"]),
                         "estimated_context_tokens": package["budget"]["estimated_tokens"]}
                if provider:
                    review = Reviewer(provider, request_token_budget=token_budget + 8000).review(builder)
                    expected_findings = {location(f) for f in case["expected_findings"]}
                    actual_findings = {location(f) for f in review["findings"]}
                    counts = {"true_positives": len(actual_findings & expected_findings),
                              "false_positives": len(actual_findings - expected_findings),
                              "false_negatives": len(expected_findings - actual_findings)}
                    for key, count in counts.items():
                        totals[mode][key] += count
                    entry.update({**counts, "review": review})
                entry["elapsed_seconds"] = round(time.monotonic() - start, 4)
                results.append(entry)
    metrics = None
    if provider:
        metrics = {}
        for mode, counts in totals.items():
            tp, fp, fn = counts["true_positives"], counts["false_positives"], counts["false_negatives"]
            metrics[mode] = {**counts, "precision": tp / (tp + fp) if tp + fp else None,
                             "recall": tp / (tp + fn) if tp + fn else None}
    return {"mode": "model evaluation" if provider else "retrieval-only (no model invoked)",
            "cases": len(cases), "results": results, "model_metrics": metrics,
            "limits": "Four synthetic cases; finding scores match exact labeled locations and do not establish production review quality."}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", default=str(DEFAULT_CASES))
    parser.add_argument("--model", help="Invoke a model for all three context modes; omitted means retrieval-only")
    parser.add_argument("--base-url")
    parser.add_argument("--token-budget", type=int, default=16000)
    parser.add_argument("--output")
    args = parser.parse_args(argv)
    cases = json.loads(Path(args.cases).read_text(encoding="utf-8"))
    provider = HTTPProvider(args.model, args.base_url) if args.model else None
    write_json(evaluate(cases, provider, args.token_budget), args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
