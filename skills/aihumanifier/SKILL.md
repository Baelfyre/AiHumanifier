---
name: aihumanifier
description: Local, read-only JavaScript quality diagnostics, opt-in ASBE semantic block extraction, and human-reviewed refinement proposals at pinned full commit IDs.
---

# AiHumanifier local review skill

## Purpose

Use AiHumanifier to collect local, reproducible, read-only evidence about JavaScript (`.js`, `.cjs`, `.mjs`) readability and maintainability. It reads committed Git blobs at an explicit full commit ID and produces sanitized reports, opt-in ASBE metadata, and human-reviewed refinement proposals. It does not determine authorship, prove who wrote code, or optimize edits against detector scores.

## Required boundaries

- **Full commit IDs only**: Work against a 40- or 64-character commit object ID. Never substitute a branch name, tag, or moving Git revision expression.
- **Read-only Git access**: The analyzer inspects committed blobs (`git ls-tree`, `git cat-file`) with hooks and fsmonitor disabled and never checks out, modifies, or executes inspected source.
- **Scoped authorization and ownership**: Pass `--allowed-root` or set `AIHUMANIFIER_ALLOWED_ROOTS` to restrict inspected repositories. Repository ownership, standard `.git` layout, and absence of external `.git/objects/info/alternates` are enforced fail-closed.
- **Sanitized reports**: Reports omit raw source text by default, block secret indicators and raw-source keys, reject `.git` or symlink output paths, and require `--overwrite` to replace existing external files.
- **Resource limits**: Enforces 1 MiB per source file, 20 MiB total source bytes, 300 s audit timeout, 30 s bounded scratch cleanup, 512 MiB core RSS memory limit, and 4 MiB output report limit.
- **Detector separation**: Never use detector labels or scores to choose, generate, or rank edits. Detector predictions are separate experimental evidence and remain `unavailable` unless independently qualified.
- **Human review required**: Treat every finding and refinement plan as a proposal for human review. Verify semantics, public interfaces, security checks, tests, and attribution/license notices before applying any change separately.
- **Deferred distribution**: Public release and MCP distribution remain deferred; the optional local stdio MCP adapter (`aihumanifier-mcp`) is local-only and requires `AIHUMANIFIER_ALLOWED_ROOTS`.

## Typical workflow

1. Identify a full commit ID and verify the target repository is within an authorized root.
2. Run `aihumanifier audit --root <repository> --commit <full-commit-id> --request <authorization-json> --allowed-root <exact-repository-root>` (or `--mode sampled --sample-count <n>`).
3. Add `--asbe` when opt-in AST-aware semantic block extraction is needed (distinguishes `estimated` vs `exact` token counts, verifies 100% UTF-8 coverage, and bounds dependency contexts to 3 hops, 32 nodes, 128 edges, 65,536 bytes, and 4,096 target tokens).
4. Review parser capability, exclusions, file hashes, denominators, skipped counts, and limitations before interpreting findings.
5. Use `aihumanifier critique` for Markdown review or `aihumanifier refine` for a non-mutating refinement plan.
6. Validate any separately implemented change using the target project's own test suite and summarize already-executed evidence with `aihumanifier validate`.

## Interpreting results

- `JS-COMPLEXITY-001` (AST): nested conditional expression confirmed by Tree-sitter.
- `JS-REDUNDANCY-001` (AST): exact repeated expression statements in one statement block after whitespace normalization.
- `JS-NESTING-001` (`lexical_structural`): brace nesting depth >= 6 outside strings and comments.
- `JS-FILE-SIZE-001` (`lexical_structural`): file exceeds 500 lines.
- `JS-NAMING-001`, `JS-DOCUMENTATION-001`, `JS-IDIOM-001`, `JS-CONVENTION-001` remain `deferred`.
- A `lexical_fallback`, `partial_parse`, `timeout`, `depth_limit`, or `node_limit` status means AST-based findings were not produced for that file.
- Estimated token counts (`count_kind: "estimated"`) are deterministic lexical estimates and are explicitly distinguished from `exact` token counts.

## Available commands

Run `aihumanifier --help` and `aihumanifier <command> --help` for the installed CLI interface. Optional dependencies are pinned in `pyproject.toml` and `uv.lock`.


## Qualification boundary (validation-31 remediation)

The current development candidate supports synthetic qualification only in a disposable qualified offline Linux Docker runtime (see [`docs/validation.md`](../../docs/validation.md) for the canonical confinement flags: `--network none`, `--read-only`, read-only candidate mount, `--user 10001:10001`, `--memory 536870912`, `--memory-swap 536870912`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `--cpus 2`, `--pids-limit 64`, `--tmpfs /tmp:rw,nosuid,nodev,noexec,size=128m`). Windows is the host environment only; native Windows audit execution is unsupported. Real, internal, public and sensitive repository audits are held pending separate scope approval. Every audit/analyze/critique/refine call requires --request with the complete v1.2 request and an exact repository allowlist, three separate affirmative rights declarations, a declared synthetic classification, local-only data handling, a dedicated disjoint run workspace and authorized report path, custodian and finite retention date. See src/aihumanifier/authorization.py and tests/helpers.py for the schema and synthetic fixture example. Do not reuse fixture declarations for real source. Attestations are not proof of ownership. The initial runtime checks a Linux cgroup v2 memory limit no greater than 512 MiB and zero swap; host container flags enforce network, read-only filesystem/mount, capability, privilege, CPU, PID, and tmpfs confinement. Use only the separately qualified offline runtime. Audit output is a local sanitized file, not a full report sent to host stdout. The cumulative source cap charges all attempted blob reads, including excluded content. ASBE segments are metadata only; oversized segments are explicitly degraded and no rendered model-context budget is certified. MCP target audit and native plugin activation remain held pending their own mode-specific qualification.


## Committed-source hardening (synthetic development)

The local CLI now rejects linked, redirected, partial, or unsupported Git metadata and configuration before opening Git objects; the supported synthetic repository configuration is deliberately narrow. Git output and child execution are bounded. The committed-source inventory does not invoke Git status or inspect unstaged files. The legacy working-tree status/fingerprint fields are null because their values are not observed; external synthetic tests verify non-mutation instead. Explicit include prefixes restrict the literal Git tree query. The Linux CLI installs a wall timer and uses a private owner-only workspace and exact empty run-owned scratch path, removed before report publication. Unexpected scratch contents are retained and produce CLEANUP_INCOMPLETE, not recursive deletion. Bounded external orphan recovery (`aihumanifier recover`) removes only verified run-owned `.aihumanifier-<run_id>-*.tmp` regular files and empty run-owned scratch directories. ASBE now uses the same bounded syntax adapter and bounds adjacency enumeration; no rendered model context is authorized. Real-repository use remains unqualified.
