# AiHumanifier

**AiHumanifier** is a native local, read-only tool for reviewing readability, maintainability, and code quality in JavaScript repositories. It does not decide who authored code, and it never optimizes edits against detector scores.

![AiHumanifier icon: a stylized face merging human and robot features, framed by a cool blue to warm coral halo.](assets/brand/aihumanifier-icon.webp)

## What it does

- **Native local execution**: Runs directly with Python 3.12+ and local Git on Windows and POSIX with no Docker, MCP server, secondary Codex session, host launcher, or external governance service.
- **Read-only Git inventory**: Reads committed `.js`, `.cjs`, and `.mjs` blobs at verified `HEAD` or an explicit full commit ID (`--commit`) with hooks, replace objects, and `core.fsmonitor` disabled. Rejects symlinks, Windows reparse points/junctions, redirected `.git` metadata, and unsafe Git config directives. Never checks out, modifies, or executes inspected source.
- **Evidence-backed diagnostics**: Reports file hashes, byte/token counts, exclusions, parser capability, and quality findings (`JS-COMPLEXITY-001`, `JS-REDUNDANCY-001` via optional pinned Tree-sitter AST; `JS-NESTING-001`, `JS-FILE-SIZE-001` via deterministic stdlib `lexical_structural` scanning).
- **Opt-in ASBE segmentation (`--asbe`)**: Partitions valid UTF-8 source with 100% coverage verification, hashed symbols, bounded dependency context (3 hops, 32 nodes, 128 edges, 65,536 bytes), deterministic segmentation (4,096 target tokens), and explicit distinction between `estimated` and `exact` token counts.
- **Human-reviewed refinement & utilities**: `refine` produces non-mutating, detector-independent proposals; `critique` and `report` render sanitized Markdown; `compare` computes raw-label agreement; `validate` summarizes externally collected test manifests; `recover` outputs explicit non-destructive manual cleanup guidance (`MANUAL_CLEANUP_REQUIRED`) without automatically deleting, renaming, or enumerating files.
- **Sanitized stdout-only reports**: Enforces closed schemas, strict UTF-8 JSON validation (depth, node count, duplicate keys, lone surrogates, finite numbers, integer digit bounds), active Markdown/HTML escaping, and secret-indicator blocking. All reporting commands write sanitized UTF-8 JSON or Markdown to stdout only on Windows and POSIX; `write_report_file` and direct report file creation have been removed, and legacy `--output` / `--overwrite` flags fail closed with exit code `2` before any filesystem resolution or mutation. Users who want to save output must explicitly redirect stdout in their own shell or save via their IDE/editor workflow (AiHumanifier never creates report files or manages automatic redirection). Application report writes are none, distinct from incidental OS or Python interpreter cache files (`__pycache__` unless run with `-B` / `PYTHONDONTWRITEBYTECODE=1`).

## Installation and skill setup

Base installation uses only the Python standard library; add `[syntax]` for Tree-sitter JavaScript AST diagnostics:

```bash
pip install .
# Or with pinned Tree-sitter JavaScript AST support:
pip install ".[syntax]"
```

For Codex skill activation, install the package once so `aihumanifier` is on `PATH` and expose `skills/aihumanifier/` through your workspace `.agents/skills/aihumanifier` or user plugin directory, then invoke `$aihumanifier` directly.

## CLI usage

```bash
aihumanifier audit --root /path/to/repo --asbe
aihumanifier analyze --root /path/to/repo --commit 0123456789abcdef0123456789abcdef01234567 --mode sampled --sample-count 50
aihumanifier critique --root /path/to/repo
aihumanifier refine --root /path/to/repo
aihumanifier report analysis.json --format markdown
aihumanifier compare detector-a.json detector-b.json
aihumanifier validate validation-manifest.json --commit 0123456789abcdef0123456789abcdef01234567
aihumanifier recover --dir /path/to/report-dir --run-id 0123456789abcdef
```

All reporting commands emit bounded, sanitized UTF-8 JSON or Markdown to stdout only with zero application report file writes and no automatic orphan/scratch cleanup (`recover` prints manual cleanup guidance only). Passing legacy `--output` or `--overwrite` fails closed with exit code `2` and an explicit stdout-only error.

## Limits & security boundaries

- **Operator responsibility**: OS or IDE access to a local path is not proof of license, ownership, or external disclosure permission.
- **Network & IDE context**: AiHumanifier adds no network upload or external inference service; model-hosted IDE environments may transmit conversation context under their own policies.
- **Resource bounds**: 1 MiB per source file, 20 MiB cumulative source read budget, 4 MiB report limit, bounded Git child subprocess limits, 300 s cooperative audit timeout (`ITIMER_REAL` additionally on POSIX main thread), and best-effort 512 MiB in-process RSS checking (hard OS cgroup memory/swap limits are not enforced on Windows).
- **License & governance**: MIT License ([`LICENSE`](LICENSE)). See [`docs/third-party-notices.md`](docs/third-party-notices.md), [`docs/security-and-privacy.md`](docs/security-and-privacy.md), [`docs/validation.md`](docs/validation.md), and [`docs/governance-review-status.md`](docs/governance-review-status.md).


## P14 Unified Review Engine (`--schema-version 0.2`)

Schema version `0.2` adds the Unified Code Quality Taxonomy (UCQT, 14 families mapped to 8 dimensions), the smooth rational Unified Code Quality Index (`UCQI-1.0-draft`, exact rational arithmetic serialized to 6 decimal places with `ROUND_HALF_EVEN`), root-cause finding correlation, optional stdin-only contextual packet ingestion (`--contextual-input -`, default `--trust-policy verified_only` or optional `attested_review`), grouped non-mutating revision proposals (`execution_authorized: false`), narrow Git LFS compatibility (`lfs.repositoryformatversion = 0` singleton plus bounded v1 pointer detection), and fixed paired-exposure comparison (`compare-audit`).

```bash
aihumanifier audit --root /path/to/repo --schema-version 0.2 --asbe
aihumanifier critique --root /path/to/repo --schema-version 0.2
aihumanifier audit --root /path/to/repo --schema-version 0.2 --contextual-input - --trust-policy verified_only < packet.json
aihumanifier compare-audit baseline-v02.json candidate-v02.json
aihumanifier report unified-v02.json --format markdown
```

### Contextual input host invocation contract

- `--contextual-input` accepts `-` (stdin) only. Direct file paths are rejected before any filesystem access.
- Invoking hosts must supply finite UTF-8 JSON (at most 4 MiB), close stdin (EOF), and enforce a caller-level process wall timeout.
- On Windows, the CLI cooperative deadline checks cannot interrupt a blocked stdin read if the caller leaves stdin open.

Minimal host invocation using standard `subprocess` timeout handling:

```python
import subprocess

result = subprocess.run(
    [
        "aihumanifier",
        "audit",
        "--root",
        "/path/to/repo",
        "--schema-version",
        "0.2",
        "--contextual-input",
        "-",
        "--trust-policy",
        "verified_only",
    ],
    input=packet_json_text,
    text=True,
    capture_output=True,
    timeout=60,
    check=False,
)
```

Legacy schema `0.1` remains the default for backward compatibility.
