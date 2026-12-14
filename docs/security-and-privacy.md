# Security and privacy

## Source handling

- Read committed Git blobs at an explicit full commit ID. Do not follow Git symlinks, submodules, external `.git` redirects, or `.git/objects/info/alternates`.
- Validate repository root authorization (`--allowed-root` / `AIHUMANIFIER_ALLOWED_ROOTS`) and repository/Git ownership before reading Git objects.
- Use fixed Git subcommands and argument arrays with a sanitized environment (`GIT_CONFIG_NOSYSTEM=1`, `GIT_TERMINAL_PROMPT=0`, `GIT_ALLOW_PROTOCOL=""`), `core.fsmonitor=false`, and `core.hooksPath` disabled. Never pass a user-supplied command, option, or revision expression through a shell.
- Skip untracked files, excluded directories, `.git` path components, binaries, invalid encodings, oversized files (> 1 MiB), and content matching high-risk secret patterns. A secret indicator is reported only as a count; the matched value is never emitted.
- Enforce bounded budgets: 20 MiB total source bytes, 300 s audit timeout, 30 s bounded scratch cleanup timeout, 512 MiB core memory limit, and 4 MiB output report limit.
- Do not execute inspected source, package scripts, repository configuration, or commands read from manifests.
- Sanitize all JSON and Markdown reports: enforce closed report schemas (`AnalysisReport`, `RefinementPlan`, `ValidationSummary`, `ComparisonReport`), reject unknown/malformed/noncanonical keys, enforce field-level semantic formats and canonical metadata allowlists (rather than relying solely on heuristic pattern matching), reject forged ASBE `renderable`/`rendered_budget_verified`/`model_delivery` capability flags, neutralize active Markdown and HTML syntax in rendered outputs, reject secret indicators, keep report files outside the target repository and `.git` metadata, reject symlink destinations, and require an explicit `--overwrite` flag.

## MCP boundary

The optional MCP adapter uses local stdio only. It requires configured allowed roots, canonicalizes requested paths, verifies commit IDs, accepts no output path or arbitrary command, and bounds inputs and outputs. It exposes audit, analyze, compare, and report functions from the same engine. It has no remote endpoint or upload path.

## Detector boundary

Detector adapters are unavailable until exact artifacts, hashes, licensing, inference semantics, and local execution are qualified. Prediction comparison keeps raw labels and score vectors. Detector data never enters quality finding or refinement-plan functions.

## Remaining risks

The source-size cap and Tree-sitter node/depth/time limits reduce resource exposure but are not a formal operating-system memory sandbox. The secret scanner uses narrow indicators and can miss credentials. Reports still include relative file paths and hashes; treat them as private when the analyzed repository is private.



## Qualification boundary (validation-31 remediation)

The current development candidate supports synthetic qualification only. Real, internal, public and sensitive repository audits are held pending separate scope approval. Windows is the host environment only; a disposable qualified offline Linux Docker container (see [`docs/validation.md`](validation.md) for the canonical flag set: `--network none`, `--read-only`, read-only candidate mount, `--user 10001:10001`, `--memory 536870912`, `--memory-swap 536870912`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `--cpus 2`, `--pids-limit 64`, `--tmpfs /tmp:rw,nosuid,nodev,noexec,size=128m`) is the sole supported audit and synthetic-regression runtime. Every audit/analyze/critique/refine call requires --request with the complete v1.2 request and an exact repository allowlist, three separate affirmative rights declarations, a declared synthetic classification, local-only data handling, a dedicated disjoint run workspace and authorized report path, custodian and finite retention date. See src/aihumanifier/authorization.py and tests/helpers.py for the schema and synthetic fixture example. Do not reuse fixture declarations for real source. Attestations are not proof of ownership. The initial runtime checks a Linux cgroup v2 memory limit no greater than 512 MiB and zero swap; actual container confinement (`--network none`, `--read-only`, read-only candidate mount, `--user 10001:10001`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `--cpus 2`, `--pids-limit 64`, `--tmpfs /tmp:rw,nosuid,nodev,noexec,size=128m`) must be verified by the host runtime. Use only the separately qualified offline runtime. Audit output is a local sanitized file, not a full report sent to host stdout. The cumulative source cap charges all attempted blob reads, including excluded content. ASBE segments are metadata only; oversized segments are explicitly degraded and no rendered model-context budget is certified. MCP target audit and native plugin activation remain held pending their own mode-specific qualification.


## Committed-source hardening (synthetic development)

The local CLI now rejects linked, redirected, partial, or unsupported Git metadata and configuration before opening Git objects; the supported synthetic repository configuration is deliberately narrow. Git output and child execution are bounded. The committed-source inventory does not invoke Git status or inspect unstaged files. The legacy working-tree status/fingerprint fields are null because their values are not observed; external synthetic tests verify non-mutation instead. Explicit include prefixes restrict the literal Git tree query. The Linux CLI installs a wall timer and uses a private owner-only workspace and exact empty run-owned scratch path, removed before report publication. Unexpected scratch contents are retained and produce CLEANUP_INCOMPLETE, not recursive deletion. Bounded external orphan recovery (`aihumanifier recover` / `recover_run_orphans`) removes only run-owned `.aihumanifier-<run_id>-*.tmp` regular files (`st_nlink == 1`, matching UID/device/private mode, opened via `O_DIRECTORY | O_NOFOLLOW` and unlinked via `dir_fd`) and empty run-owned scratch directories; symlinks, hard-linked files, non-empty directories, and unrelated files are preserved and fail closed with `CLEANUP_INCOMPLETE`. ASBE now uses the same bounded syntax adapter and bounds adjacency enumeration; no rendered model context is authorized. Real-repository use remains unqualified.

## Synthetic in-memory qualification (staged)
An explicit synthetic_render_qualification request (mode in_memory_metrics_only, exact path/start_byte, byte_budget up to 65536) with audit/analyze and --asbe permits ephemeral selection only. The report contains metrics, not the selected content. No external model delivery is authorized. Exact model token counts and production semantic completeness remain unqualified.
