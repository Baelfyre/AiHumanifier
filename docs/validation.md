# Validation contract

AiHumanifier runs natively under Python 3.12+ on Windows and POSIX without Docker containers, MCP servers, or secondary Codex orchestration. The `validate` command reports test results already executed by a user or host toolchain and never executes commands read from a manifest or repository.

## Native test suite

Run the complete synthetic regression suite natively from the repository root:

```powershell
D:\Dev\AiHumanifier\.venv\Scripts\python.exe -B -m unittest discover -s tests -t . -v
```

Smoke-test the CLI directly:

```powershell
aihumanifier --help
aihumanifier audit --help
aihumanifier analyze --help
aihumanifier critique --help
aihumanifier refine --help
aihumanifier validate --help
aihumanifier compare --help
aihumanifier report --help
aihumanifier recover --help
```

The synthetic offline suite verifies:
- Deterministic committed-blob inventory, literal path inclusion/exclusion, `HEAD` resolution vs full `--commit` pinning, cumulative skipped-blob byte budgeting, secret-indicator redaction, and repository non-mutation.
- `.git` traversal/alternate/reparse-point/junction/symlink blocking, unsafe `.git/config` rejection, bounded child subprocess output/timeout enforcement, stdout-only report emission with fail-closed rejection of legacy `--output`/`--overwrite` flags even under concurrent parent junction-swap conditions (zero report file creation or destination mutation), and non-destructive manual recovery guidance (`recover` / `recover_run_orphans`) that never deletes or enumerates files even under concurrent junction-race attempts.
- Strict JSON decoding (nesting depth, node count, duplicate keys, lone surrogates, finite numbers, integer-digit bounds, circular structures), closed report schemas, forged ASBE capability flag blocking, and Markdown/HTML escaping.
- Optional pinned Tree-sitter JavaScript AST diagnostics (`JS-COMPLEXITY-001`, `JS-REDUNDANCY-001`), explicit `lexical_fallback` / `partial_parse` / `depth_limit`, stdlib `lexical_structural` diagnostics (`JS-NESTING-001`, `JS-FILE-SIZE-001`), ASBE 100% UTF-8 coverage, bounded dependency context, and detector-independent refinement plans.
- Native wheel/sdist packaging and clean installation without MCP dependencies or scripts.

## Note on prior Docker/MCP validation

Previous Linux Docker container confinement instructions (`sha256:56b500...`) and MCP handshake suites have been superseded by native execution in Task 85; historical Docker qualification records remain archived in the external evidence store only and are not required for active development.
