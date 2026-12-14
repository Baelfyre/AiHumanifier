# AiHumanifier local review skill

> Canonical plugin skill definition: [`skills/aihumanifier/SKILL.md`](skills/aihumanifier/SKILL.md).

## Purpose

Use AiHumanifier to collect local, reproducible evidence about JavaScript readability and maintainability. It analyzes committed `.js`, `.cjs`, and `.mjs` blobs at a full commit ID and produces sanitized reports, opt-in ASBE segmentation (`--asbe`), and human-reviewed refinement proposals. It does not determine authorship, prove that code was written by a person or model, or make detector scores lower.

## Required boundaries

- Work against a full commit ID (40 or 64 hex characters). Do not substitute a branch name, tag, or moving reference.
- The analyzer reads Git objects with hooks and fsmonitor disabled and enforces repository ownership, `.git` confinement, and absence of external Git object alternates. It does not check out, execute, or write to the inspected repository.
- Use `--allowed-root` or `AIHUMANIFIER_ALLOWED_ROOTS` to scope authorized repository roots.
- Enforce bounded resource budgets: 1 MiB per file, 20 MiB total source bytes, 300 s audit timeout, 30 s scratch cleanup timeout, 512 MiB core memory limit, and 4 MiB report output limit.
- Reports omit source text by default and block secret indicators. Keep private source, research reports, detector artifacts, credentials, and personal data out of prompts, examples, logs, and committed reports.
- Never use detector labels or scores to choose, generate, or rank edits. Detector predictions are separate experimental evidence and are not authorship probabilities.
- Treat every finding and refinement proposal as a prompt for human review. Do not apply a proposed change automatically. Check behavior, interfaces, side effects, security checks, tests, attribution notices, and local project conventions before editing.
- The optional MCP server is local stdio only and requires `AIHUMANIFIER_ALLOWED_ROOTS`; MCP distribution and public release remain deferred.
- Do not copy private research material or unqualified third-party code, rules, prompts, datasets, or model checkpoints into the project.
- The software is licensed under the MIT License (`LICENSE`); keep third-party notices (`docs/third-party-notices.md`) and unresolved asset-rights/governance reviews (`docs/governance-review-status.md`, `docs/asset-provenance.md`) intact before any redistribution.

## Typical workflow

1. Record the candidate commit ID and confirm the target worktree is in the state intended for review.
2. Run `aihumanifier audit --root <repository> --commit <full-commit-id> --request <authorization-json> --allowed-root <exact-repository-root>` for a complete inventory, or use `--mode sampled --sample-count <n>` when sampling is appropriate. Add `--asbe` for opt-in AST-aware semantic block extraction.
3. Review parser capability, exclusions, file hashes, denominators, skipped counts, token count kinds (`estimated` vs `exact`), and limitations before interpreting findings.
4. Use `aihumanifier critique` for a human-readable review or `aihumanifier refine` for a review-only proposal. Neither command writes target source.
5. Validate any separately implemented change with the target project’s own tests and review the exact diff. AiHumanifier does not execute validation commands from a manifest.
6. Preserve the report, command, tool version, candidate commit, and review disposition only where the repository owner’s privacy and retention rules permit.

## Interpreting results

- `JS-COMPLEXITY-001` identifies a nested conditional expression confirmed by the JavaScript syntax tree. It does not mean the code is wrong.
- `JS-REDUNDANCY-001` identifies repeated expression statements in one statement block after whitespace normalization. Repetition may be intentional or safety-critical.
- `JS-NESTING-001` identifies brace nesting depth >= 6 via deterministic `lexical_structural` scanning.
- `JS-FILE-SIZE-001` identifies files exceeding 500 lines via deterministic `lexical_structural` counting.
- A lexical fallback, partial parse, timeout, or resource limit means AST-based findings were not produced for that file. Do not present those files as fully analyzed.
- Whitespace-token counts and ASBE `estimated` token counts are not exact language-model tokens (`exact` counts are labeled separately when an exact tokenizer is supplied). Sampled reports describe a selected subset, not the full repository.
- Detector agreement is not accuracy without independently qualified ground truth.

## Available commands

Run `aihumanifier --help` and `aihumanifier <command> --help` for the installed CLI interface. Optional dependencies are pinned in `pyproject.toml` and `uv.lock`; install only the extras needed for the current task.


## Qualification boundary (validation-31 remediation)

The current development candidate supports synthetic qualification only in a disposable qualified offline Linux Docker runtime (see [`docs/validation.md`](docs/validation.md) for the canonical confinement flags: `--network none`, `--read-only`, read-only candidate mount, `--user 10001:10001`, `--memory 536870912`, `--memory-swap 536870912`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `--cpus 2`, `--pids-limit 64`, `--tmpfs /tmp:rw,nosuid,nodev,noexec,size=128m`). Windows is the host environment only; native Windows audit execution is unsupported. Real, internal, public and sensitive repository audits are held pending separate scope approval. Every audit/analyze/critique/refine call requires --request with the complete v1.2 request and an exact repository allowlist, three separate affirmative rights declarations, a declared synthetic classification, local-only data handling, a dedicated disjoint run workspace and authorized report path, custodian and finite retention date. See src/aihumanifier/authorization.py and tests/helpers.py for the schema and synthetic fixture example. Do not reuse fixture declarations for real source. Attestations are not proof of ownership. The initial runtime checks a Linux cgroup v2 memory limit no greater than 512 MiB and zero swap; host container flags enforce network, read-only filesystem/mount, capability, privilege, CPU, PID, and tmpfs confinement. Use only the separately qualified offline runtime. Audit output is a local sanitized file, not a full report sent to host stdout. The cumulative source cap charges all attempted blob reads, including excluded content. ASBE segments are metadata only; oversized segments are explicitly degraded and no rendered model-context budget is certified. MCP target audit and native plugin activation remain held pending their own mode-specific qualification.


## Committed-source hardening (synthetic development)

The local CLI now rejects linked, redirected, partial, or unsupported Git metadata and configuration before opening Git objects; the supported synthetic repository configuration is deliberately narrow. Git output and child execution are bounded. The committed-source inventory does not invoke Git status or inspect unstaged files. The legacy working-tree status/fingerprint fields are null because their values are not observed; external synthetic tests verify non-mutation instead. Explicit include prefixes restrict the literal Git tree query. The Linux CLI installs a wall timer and uses a private owner-only workspace and exact empty run-owned scratch path, removed before report publication. Unexpected scratch contents are retained and produce CLEANUP_INCOMPLETE, not recursive deletion. Bounded external orphan recovery (`aihumanifier recover`) removes only verified run-owned `.aihumanifier-<run_id>-*.tmp` regular files and empty run-owned scratch directories. ASBE now uses the same bounded syntax adapter and bounds adjacency enumeration; no rendered model context is authorized. Real-repository use remains unqualified.
