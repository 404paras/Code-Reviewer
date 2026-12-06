"""Local context-aware review CLI. Run `python cli.py --help`."""

import argparse
import json
import os
import sys
from pathlib import Path

from context_builder import ContextBuilder
from diff_analyzer import analyze_diff, analyze_snapshots
from finding_validator import validate_findings
from indexer import INDEX_VERSION, FileRepository, GitRepository, index_snapshot, load_baseline, relative_exclusions, saved_baseline
from reviewer import HTTPProvider, ProviderError, Reviewer


def positive(value):
    result = int(value)
    if result < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return result


def write_json(value, output):
    text = json.dumps(value, indent=2, ensure_ascii=True) + "\n"
    if output:
        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def argument_parser():
    parser = argparse.ArgumentParser(description="Review Python changes against a saved directory baseline or Git commits")
    subcommands = parser.add_subparsers(dest="command", required=True)
    index = subcommands.add_parser("index", help="Save a directory baseline and index (Git is optional)")
    index.add_argument("--repo", required=True)
    index.add_argument("--commit", default="HEAD")
    index.add_argument("--git", action="store_true", help="Index a Git commit instead of the current directory")
    index.add_argument("--previous", help="Reuse unchanged Python records from an existing directory baseline")
    index.add_argument("--cache-dir")
    index.add_argument("--output")
    for command, help_text in (("context", "Build context without calling a model"),
                               ("review", "Review using an HTTP provider or validate a saved response")):
        subparser = subcommands.add_parser(command, help=help_text)
        subparser.add_argument("--repo", required=True)
        subparser.add_argument("--baseline", help="Saved index/snapshot; defaults to REPO/.reviewer-state/baseline.json")
        subparser.add_argument("--base", help="Optional Git base commit; switches to Git comparison")
        subparser.add_argument("--head", default="HEAD")
        subparser.add_argument("--merge-base", action="store_true", help="Compare head to its common ancestor with base (PR semantics)")
        subparser.add_argument("--description", default="")
        subparser.add_argument("--description-file")
        subparser.add_argument("--rules-file", action="append", default=[])
        subparser.add_argument("--token-budget", type=positive, default=16000)
        subparser.add_argument("--context-mode", choices=["diff", "local", "full"], default="full")
        subparser.add_argument("--cache-dir")
        subparser.add_argument("--output")
        if command == "review":
            subparser.add_argument("--model", default=os.environ.get("REVIEW_MODEL"))
            subparser.add_argument("--base-url", help="OpenAI-compatible API base URL, e.g. https://host/v1")
            subparser.add_argument("--response-file", help="Validate saved findings offline; does not invoke a model")
            subparser.add_argument("--no-verify", action="store_true", help="Skip model reassessment; citations are always checked")
            subparser.add_argument("--max-tool-rounds", type=positive, default=4)
            subparser.add_argument("--max-tool-calls", type=positive, default=12)
            subparser.add_argument("--request-token-budget", type=positive, default=24000)
            subparser.add_argument("--fail-on-findings", action="store_true", help="Exit 1 when validated findings are returned")
    return parser


def prepare_context(args):
    if args.base:
        if args.baseline:
            raise ValueError("Choose --baseline for directory comparison or --base for Git comparison")
        repository = GitRepository(args.repo)
        base, head = repository.resolve(args.base), repository.resolve(args.head)
        if args.merge_base:
            base = repository.merge_base(base, head)
        snapshots = {"base": repository.snapshot(base), "head": repository.snapshot(head)}
        indexes = {version: index_snapshot(snapshot, args.cache_dir) for version, snapshot in snapshots.items()}
        diff = analyze_diff(repository, base, head, indexes["base"], indexes["head"])
    else:
        if args.merge_base or args.head != "HEAD":
            raise ValueError("--merge-base and --head require --base (Git comparison)")
        repository = FileRepository(args.repo)
        baseline_path = args.baseline or str(repository.path / ".reviewer-state/baseline.json")
        if not Path(baseline_path).is_file():
            raise ValueError("Baseline not found. First run: python cli.py index --repo PATH")
        baseline, previous = load_baseline(baseline_path, repository)
        if args.output and Path(args.output).resolve() == Path(baseline_path).resolve():
            raise ValueError("Review/context output cannot overwrite the baseline; use index to update it explicitly")
        exclusions = set(baseline.exclusions) | set(relative_exclusions(repository, [baseline_path, args.output, args.cache_dir, getattr(args, "response_file", None)]))
        current = repository.snapshot(exclusions)
        snapshots = {"base": baseline, "head": current}
        base_index = previous if previous.get("index_version") == INDEX_VERSION else index_snapshot(baseline)
        indexes = {"base": base_index, "head": index_snapshot(current, args.cache_dir, base_index)}
        diff = analyze_snapshots(baseline, current, indexes["base"], indexes["head"])
    description = Path(args.description_file).read_text(encoding="utf-8") if args.description_file else args.description
    rules = [{"file": path, "source": Path(path).read_text(encoding="utf-8")} for path in args.rules_file]
    return ContextBuilder(diff, snapshots, indexes, args.token_budget, description, rules, args.context_mode)


def main(argv=None):
    parser = argument_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "index":
            if args.git:
                if args.previous:
                    raise ValueError("--previous is supported for directory baselines only")
                repo = GitRepository(args.repo)
                write_json(index_snapshot(repo.snapshot(args.commit), args.cache_dir), args.output)
            else:
                repo = FileRepository(args.repo)
                output = args.output or str(repo.path / ".reviewer-state/baseline.json")
                previous = None
                if args.previous:
                    _, previous = load_baseline(args.previous, repo)
                exclusions = relative_exclusions(repo, [output, args.previous, args.cache_dir])
                snapshot = repo.snapshot(exclusions)
                result = saved_baseline(snapshot, index_snapshot(snapshot, args.cache_dir, previous))
                write_json(result, output)
                print(f"Saved baseline: {output} ({snapshot.id})", file=sys.stderr)
            return 0
        builder = prepare_context(args)
        package = builder.build()
        if args.command == "context":
            write_json(package, args.output)
            return 0
        if args.response_file:
            response = json.loads(Path(args.response_file).read_text(encoding="utf-8"))
            result = validate_findings(response, builder.diff, package, builder.snapshots)
            result.update({"base_snapshot": builder.diff["base_snapshot"], "head_snapshot": builder.diff["head_snapshot"],
                           "mode": "offline validation", "context_gaps": package["gaps"]})
        elif not builder.diff["changes"]:
            result = {"summary": "No file changes compared with the baseline", "findings": [],
                      "rejected_findings": [], "requests": 0, "verification_pass": False,
                      "base_snapshot": builder.diff["base_snapshot"], "head_snapshot": builder.diff["head_snapshot"],
                      "snapshot_kind": builder.diff["snapshot_kind"], "context_gaps": package["gaps"]}
        else:
            if not args.model:
                raise ValueError("Pass --model or set REVIEW_MODEL; use --response-file for offline validation")
            provider = HTTPProvider(args.model, args.base_url)
            reviewer = Reviewer(provider, args.max_tool_rounds, args.max_tool_calls, args.request_token_budget)
            result = reviewer.review(builder, verify=not args.no_verify)
        write_json(result, args.output)
        return 1 if args.fail_on_findings and result["findings"] else 0
    except (ValueError, OSError, ProviderError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
