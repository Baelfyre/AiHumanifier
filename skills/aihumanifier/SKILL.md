---
name: aihumanifier
description: Native local, read-only JavaScript quality diagnostics, opt-in ASBE semantic block extraction, and human-reviewed refinement proposals at pinned commits.
---

# AiHumanifier local review skill

## Purpose

Use AiHumanifier to collect local, reproducible, read-only evidence about JavaScript (`.js`, `.cjs`, `.mjs`) readability and maintainability. It reads committed Git blobs directly via the local `aihumanifier` CLI without Docker, MCP, secondary Codex sessions, host launchers, hooks, or external governance services. It produces sanitized reports, opt-in ASBE metadata, and human-reviewed refinement proposals. It does not determine authorship, prove who wrote code, or optimize edits against detector scores.

## Installation (one-time)

Install the local package once into your Python 3.12+ environment (and add its `Scripts` / `bin` directory to `PATH` if needed):

- Base CLI (Python standard library only, `lexical_structural` diagnostics): `pip install -e .` (or install from the built wheel)
- With optional pinned Tree-sitter JavaScript AST parser: `pip install -e ".[syntax]"`

## Required boundaries

- **Native read-only Git access**: Inspects committed `.js`, `.cjs`, and `.mjs` blobs at a resolved `HEAD` or explicit full 40-/64-character `--commit` ID (`git ls-tree`, `git cat-file`) with hooks, replace objects, and `core.fsmonitor` disabled. Rejects moving ref names on `--commit`, reparse points/symlinks, redirected `.git` metadata, and dangerous Git config directives. Never checks out, modifies, or executes inspected source.
- **Operator & disclosure scope**: Local OS or IDE access to a directory is not proof of license, ownership, or external disclosure rights. AiHumanifier adds no network upload or external inference service. When invoked inside a model-hosted IDE or CLI, note that the IDE host itself may transmit conversation context according to its own policy.
- **Optional strict allowlist**: Pass `--allowed-root` or set `AIHUMANIFIER_ALLOWED_ROOTS` when restricting target directories to an explicit allowlist.
- **Sanitized stdout-only outputs**: All reporting commands emit bounded, sanitized UTF-8 JSON or Markdown directly to stdout on Windows and POSIX without application report file writes (compatible with read-only IDE sandboxes). Direct report file creation has been removed, and legacy `--output` / `--overwrite` flags fail closed with exit code `2` before any path resolution or filesystem write. Save output explicitly via your own shell redirection or IDE/editor workflow if needed (AiHumanifier does not perform automatic redirection or automatic file cleanup). `aihumanifier recover` is non-destructive and outputs manual cleanup guidance (`MANUAL_CLEANUP_REQUIRED`) without deleting or enumerating files. Distinguish zero application report writes from incidental OS/Python cache files (`__pycache__` unless run with `-B` / `PYTHONDONTWRITEBYTECODE=1`).
- **Resource limits**: Enforces 1 MiB per source file, 20 MiB total source bytes, 4 MiB report limit, 300 s cooperative audit timeout (plus `ITIMER_REAL` on POSIX main thread), bounded Git child subprocess limits, and best-effort 512 MiB in-process RSS budget checks. On Windows, operating-system cgroup v2 hard memory/swap caps and `SIGALRM` preemption do not exist.
- **Detector separation**: Never use detector labels or scores to choose, generate, or rank edits, and do not perform authorship evasion or detector-directed rewrites. Detector predictions remain `unavailable` unless independently qualified.
- **Human review required**: Treat every finding and refinement plan as a proposal for human review. Verify semantics, interfaces, security checks, tests, and attribution/license notices separately before editing code.

## Direct invocation workflow

1. Run `aihumanifier audit --root . --asbe` (or pass `--commit <full-40-or-64-hex-id>`, `--include <prefix>`, `--exclude <prefix>`, `--mode sampled --sample-count <n>`).
2. Use `aihumanifier critique --root .` for sanitized Markdown output or `aihumanifier refine --root .` for a non-mutating refinement plan.
3. Save output only when desired through explicit user-controlled shell redirection or your IDE/editor workflow (AiHumanifier writes sanitized reports to stdout only and rejects legacy `--output` / `--overwrite`).
4. Review parser capability (`tree_sitter_ast` vs `lexical_fallback`), exclusions, denominators, skipped counts, token count kinds (`estimated` vs `exact`), and limitations before interpreting findings.
5. Run `aihumanifier report <saved.json> --format markdown`, `aihumanifier compare <left.json> <right.json>`, `aihumanifier validate <manifest.json>`, or `aihumanifier recover --dir <dir> --run-id <hex>` as needed.

## Interpreting results

- `JS-COMPLEXITY-001` (`ast`): nested conditional expression confirmed by Tree-sitter.
- `JS-REDUNDANCY-001` (`ast`): exact repeated expression statements in one statement block after whitespace normalization.
- `JS-NESTING-001` (`lexical_structural`): brace nesting depth >= 6 outside strings and comments.
- `JS-FILE-SIZE-001` (`lexical_structural`): file exceeds 500 lines.
- `JS-NAMING-001`, `JS-DOCUMENTATION-001`, `JS-IDIOM-001`, `JS-CONVENTION-001` remain deferred.
- `lexical_fallback`, `partial_parse`, `timeout`, `depth_limit`, or `node_limit` means AST findings were not produced for that file.


## P14 Unified Review (`--schema-version 0.2`)

- Use `--schema-version 0.2` on `audit`, `analyze`, `critique`, or `refine` to emit UCQT/UCQI unified reports with root-cause correlation and non-mutating proposals (`execution_authorized: false`).
- Pass optional contextual packets exclusively via stdin with `--contextual-input -` and `--trust-policy verified_only|attested_review` (default `verified_only`). Direct file paths are rejected before any filesystem access.
- Invoking hosts must supply finite UTF-8 JSON (at most 4 MiB), close stdin (EOF), and enforce a caller-level process wall timeout. On Windows, cooperative audit deadlines cannot interrupt a blocked stdin read if the caller leaves stdin open.
- Compare two validated v0.2 reports under fixed paired baseline exposure with `aihumanifier compare-audit <baseline.json> <candidate.json>`.

```python
import subprocess

result = subprocess.run(
    ["aihumanifier", "audit", "--root", "/path/to/repo", "--schema-version", "0.2", "--contextual-input", "-"],
    input=packet_json_text,
    text=True,
    capture_output=True,
    timeout=60,
    check=False,
)
```
