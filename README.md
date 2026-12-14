# AiHumanifier

**A Humanifier** is a local, report-only tool for reviewing readability, maintainability, and project-specific code quality in JavaScript repositories. It is a development candidate. It does not decide who authored code.

The project does not optimize edits against detector scores. Detector predictions are experimental research diagnostics only. Current detector adapters report `unavailable` until their checkpoints, licenses, inference behavior, and local runtime are qualified.

![AiHumanifier icon: a stylized face merging human and robot features, framed by a cool blue to warm coral halo.](assets/brand/aihumanifier-icon.webp)

## What it does

- Reads committed `.js`, `.cjs`, and `.mjs` blobs at a full commit ID with hooks and `core.fsmonitor` disabled. It enforces scoped authorization (`--allowed-root` / `AIHUMANIFIER_ALLOWED_ROOTS`), repository ownership, `.git` confinement, and absence of external Git object alternates. It never checks out, modifies, or executes inspected source.
- Reports file hashes, byte and whitespace-token counts, exclusions, skipped counts, parser capability, and evidence-backed findings (`JS-COMPLEXITY-001`, `JS-REDUNDANCY-001` via AST; `JS-NESTING-001`, `JS-FILE-SIZE-001` via deterministic `lexical_structural` scanning).
- Uses an optional pinned Tree-sitter JavaScript parser. Without the extra, parser status is explicit and lexical counts and findings are labeled explicitly.
- Supports opt-in AST-aware semantic block extraction (`--asbe`) with 100% UTF-8 source coverage verification, bounded multi-hop dependency contexts (3 hops, 32 nodes, 128 edges, 65,536 bytes), deterministic segmentation (4,096 target tokens), and explicit distinction between `estimated` and `exact` token counts.
- Produces reviewed refinement suggestions with preservation checks. The `refine` command never changes source files and never consumes detector outputs.
- Provides an optional local stdio MCP adapter with configured allowed roots, output limits, and read-only tools (MCP distribution remains deferred).
- Sanitizes reports (no raw source text or secret indicators) and enforces source, time, memory, and output limits (1 MiB/file, 20 MiB total, 300 s audit timeout, 30 s scratch cleanup timeout, 512 MiB core memory limit, 4 MiB output limit). Analysis commands reject output files inside the analyzed repository or `.git` metadata. Existing report files are never overwritten unless `--overwrite` is passed.

## Installation

The base library and CLI use only the Python standard library. Python 3.12 or newer is required inside the qualified offline Linux Docker runtime (Windows is supported as the host environment only; native Windows audit execution is unsupported and fails closed).

```bash
# Run directly inside the qualified offline Linux container
PYTHONPATH=/candidate/src:/candidate:/opt/aihumanifier-parser python3 -m aihumanifier --help
```

Plugin packaging metadata is provided in [`.codex-plugin/plugin.json`](.codex-plugin/plugin.json) and [`skills/aihumanifier/SKILL.md`](skills/aihumanifier/SKILL.md).

## License

AiHumanifier is licensed under the MIT License ([`LICENSE`](LICENSE)). Third-party dependency notices are recorded in [`docs/third-party-notices.md`](docs/third-party-notices.md). Pending asset-rights and governance reviews (`docs/asset-provenance.md`, `docs/governance-review-status.md`) must be resolved by the owner before public release or redistribution.

## CLI

First identify a full commit ID from the repository. Branch names, tags, and arbitrary Git revision expressions are rejected.

```bash
aihumanifier audit --root /path/to/repo --commit 0123456789abcdef0123456789abcdef01234567 --request /run/request.json --allowed-root /path/to/repo
aihumanifier analyze --root /path/to/repo --commit 0123456789abcdef0123456789abcdef01234567 --request /run/request.json --allowed-root /path/to/repo --mode sampled --sample-count 50
aihumanifier analyze --root /path/to/repo --commit 0123456789abcdef0123456789abcdef01234567 --request /run/request.json --allowed-root /path/to/repo --asbe
aihumanifier critique --root /path/to/repo --commit 0123456789abcdef0123456789abcdef01234567 --request /run/request.json --allowed-root /path/to/repo
aihumanifier refine --root /path/to/repo --commit 0123456789abcdef0123456789abcdef01234567 --request /run/request.json --allowed-root /path/to/repo
aihumanifier report analysis.json --format markdown
aihumanifier compare detector-a.json detector-b.json
aihumanifier validate validation-manifest.json --commit 0123456789abcdef0123456789abcdef01234567
```

`validate` reports evidence already collected by an approved host. It does not execute commands from a manifest or from the inspected repository. `compare` reports matched raw-label agreement only; it has no ground truth and does not calculate accuracy.

Use `--output PATH` to write a report outside the inspected repository. Existing files require the explicit `--overwrite` option.

## Local MCP

The optional stdio server exposes `audit`, `analyze`, `compare`, and `report`. It has no HTTP transport, arbitrary shell tool, network upload, or target-repository write operation. Configure `AIHUMANIFIER_ALLOWED_ROOTS` for the MCP host before launch; an unset or nonmatching allowlist fails closed. The example configuration is in [`examples/mcp-config.json`](examples/mcp-config.json). No host settings are modified by this project.

## Limits

- Syntax parsing and passing tests do not prove semantic equivalence. Refinement plans remain proposals until a human reviews the exact diff and test evidence.
- Active AST rules flag nested conditional expressions (`JS-COMPLEXITY-001`) and exact repeated expression statements (`JS-REDUNDANCY-001`), and active `lexical_structural` rules flag deep brace nesting (`JS-NESTING-001`) and large files (`JS-FILE-SIZE-001`) for review only. Naming, documentation accuracy, idioms, and repository conventions remain deferred until reliable context exists.
- Detector scores are not calibrated authorship probabilities. Label agreement is not accuracy or proof of human authorship.
- Research reports and source excerpts are private and remain outside this repository. Examples and fixtures are synthetic.
- Asset provenance is documented with unresolved input-rights and trademark checks. The original sketch and chat metadata are not included.

See [`SKILL.md`](SKILL.md), [`skills/aihumanifier/SKILL.md`](skills/aihumanifier/SKILL.md), [`docs/architecture.md`](docs/architecture.md), [`docs/security-and-privacy.md`](docs/security-and-privacy.md), [`docs/reference-register.md`](docs/reference-register.md), and [`docs/governance-review-status.md`](docs/governance-review-status.md) for operational boundaries and evidence.



## Qualification boundary (validation-31 remediation)

The current development candidate supports synthetic qualification only in a disposable qualified offline Linux Docker runtime (see [`docs/validation.md`](docs/validation.md) for the canonical confinement flags: `--network none`, `--read-only`, read-only candidate mount, `--user 10001:10001`, `--memory 536870912`, `--memory-swap 536870912`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `--cpus 2`, `--pids-limit 64`, `--tmpfs /tmp:rw,nosuid,nodev,noexec,size=128m`). Windows is the host environment only; native Windows audit execution is unsupported. Real, internal, public and sensitive repository audits are held pending separate scope approval. Every audit/analyze/critique/refine call requires --request with the complete v1.2 request and an exact repository allowlist, three separate affirmative rights declarations, a declared synthetic classification, local-only data handling, a dedicated disjoint run workspace and authorized report path, custodian and finite retention date. See src/aihumanifier/authorization.py and tests/helpers.py for the schema and synthetic fixture example. Do not reuse fixture declarations for real source. Attestations are not proof of ownership. The initial runtime checks a Linux cgroup v2 memory limit no greater than 512 MiB and zero swap; host container flags enforce network, read-only filesystem/mount, capability, privilege, CPU, PID, and tmpfs confinement. Use only the separately qualified offline runtime. Audit output is a local sanitized file, not a full report sent to host stdout. The cumulative source cap charges all attempted blob reads, including excluded content. ASBE segments are metadata only; oversized segments are explicitly degraded and no rendered model-context budget is certified. MCP target audit and native plugin activation remain held pending their own mode-specific qualification.


## Committed-source hardening (synthetic development)

The local CLI now rejects linked, redirected, partial, or unsupported Git metadata and configuration before opening Git objects; the supported synthetic repository configuration is deliberately narrow. Git output and child execution are bounded. The committed-source inventory does not invoke Git status or inspect unstaged files. The legacy working-tree status/fingerprint fields are null because their values are not observed; external synthetic tests verify non-mutation instead. Explicit include prefixes restrict the literal Git tree query. The Linux CLI installs a wall timer and uses a private owner-only workspace and exact empty run-owned scratch path, removed before report publication. Unexpected scratch contents are retained and produce CLEANUP_INCOMPLETE, not recursive deletion. Bounded external orphan recovery (`aihumanifier recover`) removes only verified run-owned `.aihumanifier-<run_id>-*.tmp` regular files and empty run-owned scratch directories. ASBE now uses the same bounded syntax adapter and bounds adjacency enumeration; no rendered model context is authorized. Real-repository use remains unqualified.
