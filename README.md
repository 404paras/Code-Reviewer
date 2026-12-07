# Context-aware Python code reviewer

Review current files against a saved directory baseline. No Git repository or commit is required. The reviewer retrieves affected functions, callers, dependencies, schemas, tests, and repository rules before asking a model to review a change.

See [APPROACH.md](./APPROACH.md) for the implementation walkthrough and links to the code.
See [GITHUB_APP.md](./GITHUB_APP.md) for the hosted GitHub App (OAuth dashboard + PR webhooks).

## Setup

Python 3.10 or newer is recommended. Python AST parsing supports syntax understood by the interpreter running the reviewer.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

## GitHub App event viewer

The optional Flask app supports GitHub OAuth sign-in, an authorization callback, and a multi-user dashboard for signed `pull_request.opened` webhooks. Users only see events from repositories GitHub confirms they can access. It does not run reviews or post comments.

See [GITHUB_APP.md](./GITHUB_APP.md) for environment variables, local startup, GitHub App settings, and deployment constraints. The directory-review CLI below remains unchanged.

On Vercel, this build intentionally serves a setup page with configuration/URL instructions; authentication and event storage remain disabled until shared storage is added. The full viewer runs on a single-process host with a persistent disk.

## Directory workflow

Capture the initial index and source snapshot:

```sh
.venv/bin/python cli.py index --repo /path/to/project
```

This writes `/path/to/project/.reviewer-state/baseline.json`. It contains the indexed symbols, relationships, content hashes, and original file bytes.

Edit your project, then inspect the retrieved context without invoking a model:

```sh
.venv/bin/python cli.py context --repo /path/to/project \
  --description "Return None when a user does not exist" \
  --output /path/to/project/.reviewer-state/context.json
```

For model review, set `REVIEW_API_KEY` (or `OPENAI_API_KEY`) through your environment or secret manager, and supply your model:

```sh
.venv/bin/python cli.py review --repo /path/to/project \
  --model YOUR_MODEL \
  --output /path/to/project/.reviewer-state/review.json
```

The default API base URL is `https://api.openai.com/v1`. Use `--base-url` or `REVIEW_BASE_URL` for another OpenAI-compatible provider. The adapter requires Chat Completions, JSON object output, function tools for full-context review, and `max_completion_tokens`. Local HTTP endpoints are supported on loopback; remote endpoints use HTTPS. Keys are read from the environment and are not saved in output.

After reviewing and accepting your edits, explicitly replace the baseline:

```sh
.venv/bin/python cli.py index --repo /path/to/project \
  --previous /path/to/project/.reviewer-state/baseline.json
```

`--previous` reuses unchanged Python records. Each later context/review run also reuses unchanged records from its baseline and rebuilds relationships across the current index. Review never advances the baseline. If you keep reviewing against the same baseline, Python files changed since that baseline are reparsed on each run; `--cache-dir` can cache complete snapshot indexes.

Use `index --output custom-baseline.json` and `context/review --baseline custom-baseline.json` for a custom state file. The old `index.json` produced by the original parser lacks a source snapshot and cannot serve as this baseline; capture a new one with the CLI. Prefer keeping generated output inside `.reviewer-state/`.

## Output and controls

Context JSON includes both snapshot IDs, changed files and hunks, affected symbols, evidence snippets with retrieval reasons, known gaps, indexing counts, and an approximate context budget. File content changes are detected by hashes, including same-size edits and preserved timestamps.

Review JSON includes a summary, accepted findings, rejected citations/locations, model usage, retrieval trace, and whether a second model verification pass ran. Each finding includes:

```json
{
  "file": "users.py",
  "version": "head",
  "line": 2,
  "severity": "high",
  "title": "Missing users break invoice creation",
  "explanation": "The caller dereferences the returned None.",
  "trigger": "A missing user ID is passed to create_invoice",
  "evidence": [
    {"snippet_id": "ID_FROM_CONTEXT", "quote": "return None"}
  ]
}
```

Evidence must quote an actual retrieved snippet. Head locations must be changed lines; deleted lines can use the base version. Citation validation does not prove a finding is semantically correct.

Useful options:

- `--description-file`: load change intent from a text file.
- `--rules-file`: include explicit review rules; repeat for multiple files.
- `--context-mode diff|local|full`: changed-line evidence, enclosing changed symbols, or full retrieval. Default: `full`.
- `--token-budget`: approximate context budget, default 16,000. Oversized mandatory diff/metadata causes a clear error; optional snippets may be omitted.
- `--request-token-budget`: approximate conversation budget, default 24,000. Includes retrieval messages and verification.
- `--max-tool-rounds` / `--max-tool-calls`: bound investigation; defaults 4 rounds per phase and 12 total calls.
- `--no-verify`: skip the second model reassessment. Citation checks still run.
- `--response-file`: validate saved model JSON offline; does not generate findings or invoke a model.
- `--fail-on-findings`: exit 1 if validated findings remain. Success is 0; errors are 2.

An unchanged directory returns an empty review without calling a provider.

## Tests and evaluation

```sh
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python evaluate.py --output .reviewer-state/evaluation.json
```

The default benchmark measures retrieval only, with no model requests. To compare model review across all three context modes:

```sh
.venv/bin/python evaluate.py --model YOUR_MODEL \
  --output .reviewer-state/model-evaluation.json
```

The four synthetic cases cover a broken caller, a caller updated safely, a deleted function, and a pre-existing bug. Model evaluation reports exact-location precision/recall, elapsed time, and token usage. Expand the labeled cases with real changes before judging production review quality.

## Optional Git comparison

```sh
.venv/bin/python cli.py index --repo /path/to/project --git --commit HEAD
.venv/bin/python cli.py context --repo /path/to/project \
  --base main --head HEAD --merge-base
```

Git mode reads committed blobs without checking out files. `--merge-base` selects the common ancestor for PR comparisons. Omit it to compare the two specified commits directly.

## Current limits

- Python indexing only; changed text files and matching contracts/documentation can also supply context.
- Call resolution supports common direct imports, aliases, relative imports, lexical functions, and direct `self`/`cls` methods. Dynamic dispatch, inheritance, instance type inference, and re-exports may be unresolved.
- Directory capture reads files once and keeps those bytes for the review. It is not an atomic snapshot of simultaneous edits across files; run it after saving your changes.
- Known dependency/build/cache directories, credential-like files, symlinks, binary files, and files over 1 MB are excluded. Relevant omissions appear as gaps. Custom `.gitignore` patterns are not interpreted.
- Context budgets use serialized JSON bytes divided by three, not a model tokenizer.
- The reviewer does not execute the target repository or run its tests automatically. Verification is a model reassessment plus deterministic citation checks.
- No embeddings, directory watch service, GitHub posting, or production-quality model benchmark is included yet. The optional GitHub event viewer does not trigger model review.
# Code-Reviewer
