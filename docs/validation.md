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


## P14 Unified Review Suite (`tests/test_p14_*.py`)

In addition to the 79 baseline regression tests, the P14 suite verifies:
- `test_p14_scoring_and_rubric.py`: Exhaustive/disjoint 14-to-8 taxonomy mapping (`A02`), all 11 exact rational numeric vectors `S01` to `S11`, monotonicity without hard saturation, pre-rounding band evaluation, small-file 0.5 KLOC floor, unknown/empty exposure null scores (`A03`), and paired fixed-exposure deltas `P01` and `P02`.
- `test_p14_lfs_and_security.py`: Narrow `lfs.repositoryformatversion = 0` singleton allowlisting, rejection of unsupported/duplicate/filter/hook LFS config, bounded LFS v1 pointer vs malformed pointer vs JS near-match classification (`A10`), and v0.2 exact-rational semantic recomputation rejecting forged totals, `execution_authorized: true`, and secret canaries (`A07`).
- `test_p14_unified_pipeline.py`: Co-located independent defect correlation (`A04`), partial-parse coverage reduction (`A05`), closed v0.2 contextual packet validation and `verified_only` vs `attested_review` trust policies (`A06`), `compare-audit` semantic matching across line shifts/padding and `NONCOMPARABLE`/`unverified` lost-coverage handling (`A08`, `A09`, `P03`), purposeful exception fixtures (`A11`), grouped non-mutating proposals with ASBE bounded dependency impact (`A12`), and CLI end-to-end flows.
- `test_p14_calibration_corpus.py`: Independently labeled positive/negative corpus across active deterministic rules with exact confusion counts, precision, recall, Wilson 95% intervals, zero critical false positives, and repeatability (`A15`).
