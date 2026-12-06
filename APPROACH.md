# How we implemented the context-aware reviewer

The reviewer compares a saved directory snapshot with the directory's current contents, finds the affected Python symbols, retrieves related repository evidence, and asks a model to identify supported regressions. The default workflow works without Git.

The initial parser extracted symbols and some calls into `index.json`. We extended that foundation with persistent source snapshots, content hashes, incremental indexing, reverse call relationships, change-driven retrieval, a bounded model investigation loop, and deterministic finding validation.

## The workflow

```mermaid
flowchart TD
    A[Initial directory scan] --> B[Saved source snapshot and index]
    C[Edit project files] --> D[Capture current file bytes]
    B --> E[Compare paths and content hashes]
    D --> E
    E --> F[Reuse unchanged Python records and parse changed files]
    F --> G[Rebuild forward and reverse relationships]
    E --> H[Generate diff hunks]
    G --> I[Map hunks to old and current symbols]
    H --> I
    I --> J[Rank callers, dependencies, types, tests and rules]
    J --> K[Inspectable context JSON]
    K --> L[Model review and bounded retrieval]
    L --> M[Check locations and exact evidence quotes]
    M --> N[Model reassessment of supported candidates]
    N --> O[Validated structured findings]
```

The baseline changes only when the user runs `index` again. `context` and `review` preserve it. After a review, `index --previous BASELINE` can accept the current state as the next baseline while reusing unchanged Python records.

## 1. Preserve the previous code, not just symbol names

Code: [FileRepository](./indexer.py#L152), [Snapshot](./indexer.py#L69), [saved_baseline](./indexer.py#L213), [load_baseline](./indexer.py#L221).

`FileRepository.snapshot()` reads the current directory into an in-memory mapping of relative paths to file bytes. It excludes known generated directories, credential-like files, symlinks, non-regular files, binary files, and files over 1 MB. Exclusions and failed reads become context gaps. It does not import the project's code.

The saved baseline is a JSON document with two parts:

- The index: file hashes, extracted symbols, references, call sites, forward/reverse call graphs, indexing version, and gaps.
- `saved_snapshot`: repository identity, snapshot ID, exclusions, and the original file bytes encoded as base64.

Keeping original bytes means we can reconstruct old functions, deleted files, module constants, documentation, and schemas even after the working directory changes. The original `index.json` does not contain this complete snapshot format; create a baseline with the new CLI.

## 2. Identify content changes with hashes

Code: [content_id](./indexer.py#L140), [analyze_snapshots](./diff_analyzer.py#L60).

Each file has a SHA-256 content hash. The snapshot ID hashes the sorted path/hash manifest. Changes are detected from file contents, so modifying a file without changing its size or modification timestamp still produces a diff. Updating only timestamps does not.

Comparing baseline and current path sets identifies additions and deletions. Matching unique hashes between a removed path and an added path identifies an exact rename. An edited rename is currently represented as deletion plus addition.

`difflib.unified_diff` produces line hunks. We preserve missing-final-newline differences, and keep old and current changed-line ranges separately.

## 3. Reuse parsing work and rebuild relationships

Code: [index_snapshot](./indexer.py#L93), [SymbolExtractor.extract_symbols](./parser.py#L103), [scope_bindings](./parser.py#L40), [ReferenceResolver](./parser.py#L201).

For each current Python file, the indexer compares its content hash with its baseline record. An unchanged record can be reused if the index format version and repository match. Changed or new files are parsed. Deleted records disappear; renamed files are reparsed because their module identity changes.

The existing Tree-sitter parser is retained. Python's standard AST supplies the scope and import semantics used for extraction. The AST supports the Python syntax understood by the interpreter running the reviewer.

Extracted symbols contain names, source ranges, complete source, signatures, return annotations, decorators, enclosing scopes, imports, call sites, and loaded-name references. A module symbol also represents top-level imports and constants. Its context source preserves line positions while omitting definition bodies already represented by separate symbols.

Call resolution handles direct functions, common import forms and aliases, relative imports, lexical functions, and direct `self`/`cls` calls. It treats parameters and assigned values conservatively and records unresolved calls. Duplicate qualified names are marked ambiguous.

After combining reused and newly parsed files, the resolver rebuilds the complete relationship graph. Reusing a caller's parsed source does not retain an obsolete edge to a deleted function. Both graph directions are stored:

```text
call_graph[caller] -> dependencies
reverse_call_graph[dependency] -> callers
```

Incremental reuse is relative to the baseline. Repeated reviews reparse files changed since that baseline unless a complete snapshot index is already cached with `--cache-dir`. There is no background watcher or automatic baseline advancement.

## 4. Map changes onto both versions of the code

Code: [affected_symbols](./diff_analyzer.py#L10), [analyze_snapshots](./diff_analyzer.py#L60), [prepare_context](./cli.py#L70).

For each changed line, the analyzer selects the smallest enclosing definition. A changed decorator belongs to its function because symbol ranges include decorators. Lines outside definitions belong to the module symbol. Old ranges use the baseline index; current ranges use the current index.

This handles function edits, module constants, new definitions, deleted functions, and exact renames. Keeping the old graph is particularly useful for deletions: the current index may no longer resolve the removed function, but the old index still identifies its consumers.

## 5. Retrieve evidence around the change

Code: [ContextBuilder.build](./context_builder.py#L102), [ContextBuilder.tool](./context_builder.py#L198).

The context builder ranks evidence with changed symbols first, followed by direct callers, their other-version counterparts, dependencies, related tests, enclosing scopes, imported contracts, and other references. It retrieves tests that call an affected caller, and uses module-defined names to find consumers of changed constants.

Additional lookup uses exact identifiers and literal text. Class definitions mentioned by a changed symbol, imported type aliases, matching documentation/contracts, root README content, and repository review rules can contribute evidence. No embedding service or vector database is required by this implementation.

Each evidence snippet includes:

- A stable ID derived from snapshot, version, path, range, and snippet kind.
- The snapshot ID, relative file path, line range, and source.
- Its symbol name when applicable.
- The reason it was retrieved.

Snippets are deduplicated and admitted under a context budget. Oversized mandatory diff/metadata causes an error. Optional evidence can be omitted, and the omitted count is reported. The token estimator is serialized JSON bytes divided by three; it is an approximation.

The three context modes make comparisons possible:

| Mode | Evidence supplied |
| --- | --- |
| `diff` | Diff and citable changed-line snippets |
| `local` | Diff and complete affected symbols/files |
| `full` | Local evidence plus related callers, contracts, tests, and rules |

Only full mode offers follow-up retrieval tools.

## 6. Let the model investigate within limits

Code: [HTTPProvider](./reviewer.py#L55), [tool_specs](./reviewer.py#L30), [Reviewer](./reviewer.py#L105).

The HTTP adapter uses an OpenAI-compatible Chat Completions endpoint. The model and endpoint are configurable; API credentials come from environment variables. The review procedure asks for actionable failures introduced by the change, a concrete triggering condition, and exact repository evidence.

The available tools are `read_file`, `find_symbol`, `find_callers`, and `search_code`. They read the already captured snapshots, so a later edit cannot silently change the evidence mid-review. File reads are limited to 200 lines, searches return at most eight matches, and the review has tool-call, tool-round, response-size, and approximate conversation-budget limits. Repository text is treated as untrusted data.

There is no shell execution tool and no automatic execution of the target project's tests. Empty diffs return immediately from the CLI without a model request.

## 7. Validate and reassess findings

Code: [validate_findings](./finding_validator.py#L20), [changed_line](./finding_validator.py#L4), [Reviewer.review](./reviewer.py#L155).

A candidate needs a valid severity, explanation, triggering condition, changed location, and at least one exact quote from a snippet the model received. Head citations must point to changed lines. Base citations are accepted for deleted files and the specific deletion hunks. Invalid locations, invented quotes, and duplicate findings are rejected and reported separately.

Supported candidates normally receive a second model reassessment against both snapshots and the available context. The model can investigate further and remove an unsupported candidate. The final response is validated again.

These checks establish that the cited evidence exists. They do not prove the model's interpretation is correct. The verification pass is model-based; static or runtime proof is not implemented.

## Example: why caller context matters

Fixture: [missing_user_breaks_caller](./tests/fixtures/cases.json).

The baseline `get_user()` raises `LookupError`; the edited function returns `None`. An unchanged `create_invoice()` calls it and immediately accesses `user.id`. The changed function alone does not show that consumer assumption.

Our reverse graph retrieves `create_invoice()` from both versions, and retrieves its related test. The model can connect the new `None` return to the dereference and report a concrete failure. The safe fixture updates the caller and test to accept `None`, while another fixture retains a pre-existing failure and changes only documentation. Those cases test whether review distinguishes regressions from intended or existing behavior.

## Validation completed

Code: [test suite](./tests/test_reviewer.py), [evaluation runner](./evaluate.py#L53), [labeled fixtures](./tests/fixtures/cases.json).

The implementation passed 40 automated tests covering saved-source recovery, hash-based changes, incremental reuse, aliases and relative imports, method calls, deletions and renames, constants and types, caller tests, context limits, exact evidence validation, provider payloads, bounded tool calls, verification, and the complete directory CLI workflow. Optional Git mode is also tested against committed files while the working tree differs.

The four-case retrieval benchmark found:

| Context mode | Labeled evidence symbols retrieved |
| --- | --- |
| Diff | 0 / 5 |
| Local | 2 / 5 |
| Full | 5 / 5 |

These counts measure retrieval of designated symbols, not finding accuracy. No live model benchmark was run; provider behavior was tested with scripted responses and intercepted HTTP requests. The evaluation runner can invoke a configured model across all three modes and report location-based precision/recall, usage, and elapsed time.

## Starting and extending the implementation

Entry point: [CLI](./cli.py). Commands and configuration: [README.md](./README.md).

```sh
.venv/bin/python cli.py index --repo /path/to/project
# Save edits in the project, then:
.venv/bin/python cli.py context --repo /path/to/project
.venv/bin/python cli.py review --repo /path/to/project --model YOUR_MODEL
```

Next improvements should be driven by real review failures: stronger reference resolution and test discovery, larger labeled benchmarks, model-specific token counting, compressed or database-backed snapshot storage, and additional languages. Semantic retrieval can help when relevant concepts use different names. A watch service and GitHub integration can reuse the same snapshot/diff/context pipeline.

The default comparison needs no Git. [GitRepository](./indexer.py#L21) and [analyze_diff](./diff_analyzer.py#L27) provide an optional commit-based backend. Directory snapshots are captured by scanning saved files, so they are not atomic across simultaneous edits; review after saving the intended changes.
