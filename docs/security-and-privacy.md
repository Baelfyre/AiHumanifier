# Security and privacy

## Native source handling

- Read committed Git blobs at verified `HEAD` or an explicit full commit ID (`--commit`). Reject branch names, tags, moving ref expressions, Git symlinks, submodules, external `.git` redirects, `.git/objects/info/alternates`, and Windows junctions/reparse points.
- Validate optional `--allowed-root` / `AIHUMANIFIER_ALLOWED_ROOTS`, repository `.git` device/ownership integrity (including POSIX UID ownership checks on POSIX hosts), and local `.git/config` using `git config --no-includes` to reject include directives and command-executing settings (`core.hooksPath`, `core.fsmonitor`, `filter.*`, `alias.*`, etc.).
- Execute local `git` solely with fixed argument arrays, sanitized environment (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL` null, `GIT_TERMINAL_PROMPT=0`, `GIT_ALLOW_PROTOCOL=""`), bounded stdout readers, and forced child termination on overflow or deadline expiration.
- Never check out, modify, or execute inspected source code, package scripts, or test commands read from manifests.
- Skip untracked files, excluded build/vendor directories, `.git` paths, binary files, invalid UTF-8, oversized files (> 1 MiB), and content matching secret patterns (emitting counts only, never matched strings).
- Sanitize all JSON and Markdown outputs (stdout-only contract across Windows and POSIX): enforce strict JSON decoding (duplicate-key rejection, lone Unicode surrogate rejection, finite-number and integer-digit enforcement, 32-level nesting depth cap, 250,000-node cap), closed report schemas (`AnalysisReport`, `RefinementPlan`, `ValidationSummary`, `ComparisonReport`), forged ASBE capability flag rejection (`renderable`, `rendered_budget_verified`, `model_delivery`), Markdown/HTML character escaping, secret-indicator blocking, and bounded UTF-8 stdout emission only. Direct report file writing (`write_report_file`) has been removed to eliminate output destination and parent-junction races (`SEC-90-001` / `REPORT-90-002`), and legacy `--output` / `--overwrite` flags fail closed with exit code `2` before any filesystem resolution or mutation. Users save reports explicitly via shell redirection or IDE/editor workflows (no automatic redirection). Note that zero application report writes is distinct from incidental OS or Python interpreter cache files such as `__pycache__` (suppressed when running with `-B` or `PYTHONDONTWRITEBYTECODE=1`).
- Non-destructive manual cleanup (`recover_run_orphans` / `aihumanifier recover`): performs zero automatic deletion, rename, traversal, or directory enumeration on any platform, returning `MANUAL_CLEANUP_REQUIRED` with instructions for the operator to inspect and manually remove verified `.aihumanifier-<run_id>-*.tmp` residue (rejecting `.git` paths, outside targets, and symlinks/reparse points). Findings `SEC-86-001`, `SEC-88-001`, and `SEC-88-002` were resolved by removing automatic abandoned-file deletion rather than relying on race-prone path or handle cleanup machinery.

## Operator scope & IDE boundary

- **Access vs rights**: Local OS or IDE access to a repository does not establish license, copyright permission, or external disclosure rights.
- **No network or model delivery**: AiHumanifier adds no network transport, telemetry, or external inference service. When executed inside a model-hosted IDE or CLI, the IDE host itself governs conversation context transmission under its own privacy policy.

## Platform resource guarantees and limitations

- File, cumulative read, report size, JSON depth/node, and ASBE graph/token caps are enforced deterministically across both Windows and POSIX.
- Subprocess output and timeout caps enforce hard termination of child `git` processes across both Windows and POSIX.
- In-process wall-clock limits use cooperative monotonic deadline checks on all platforms (`audit_wall_guard` additionally installs `SIGALRM`/`ITIMER_REAL` on POSIX main threads); Python CPU-bound work on Windows is not preempted asynchronously by `SIGALRM`.
- Memory limits (`512 MiB`) use best-effort process working-set (`WorkingSetSize` on Windows, `ru_maxrss` on POSIX) checks at processing checkpoints; native execution relies on ordinary OS/IDE permissions and does not apply Linux cgroup v2 hard memory/swap container caps on Windows.

## Historical note

Earlier development checkpoints (prior to Task 85 native simplification) tested an offline Linux Docker container profile and an optional stdio MCP adapter (`aihumanifier-mcp`) with mandatory `v1.2` JSON attestations. Those Docker, MCP, host-mediation, and multi-attestation dependencies have been removed from the active codebase; archived evidence records remain separate historical artifacts marked superseded for active runtime requirements.
