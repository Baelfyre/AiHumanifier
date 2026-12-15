# Development record

## 0.1.0.dev0 (Native Simplification - Task 85)

- Removed Docker, MCP (`mcp_server.py`, `aihumanifier-mcp`, `mcp` extra, `examples/mcp-config.json`), child Codex mediation, and mandatory `v1.2` JSON attestation ceremony.
- Enabled native Python 3.12+ Windows and POSIX CLI execution (`audit`, `analyze`, `critique`, `refine`, `validate`, `compare`, `report`, `recover`) emitting bounded, sanitized JSON or Markdown to stdout only (no direct report file writes or legacy `--output` / `--overwrite` support).
- Eliminated automatic abandoned-file deletion, complex Windows handle-cleanup machinery (`SEC-86-001`, `SEC-88-001`, `SEC-88-002`), and direct report file writing (`write_report_file`, `--output`, `--overwrite`, closing `SEC-90-001` and `REPORT-90-002`): `aihumanifier recover` / `recover_run_orphans` returns explicit non-destructive manual cleanup guidance (`MANUAL_CLEANUP_REQUIRED`) with zero deletion, rename, traversal, or directory enumeration, while reporting commands write sanitized UTF-8 output to stdout only and reject legacy `--output` / `--overwrite` with exit code `2` before any path resolution.
- Ported security hardening cleanly for Windows and POSIX: reparse-point/junction and symlink rejection, cross-device and redirected `.git` blocking, `git config --no-includes` unsafe directive filtering, bounded Git child subprocess execution, cooperative + POSIX `ITIMER_REAL` wall guards, and best-effort RSS checks.
- Preserved read-only Git object inventory, optional pinned Tree-sitter AST analysis (`[syntax]`), `lexical_structural` scanning, opt-in ASBE (`--asbe`), strict closed-schema JSON/Markdown sanitization, detector separation, and human-reviewed refinement plans.
- Updated `.codex-plugin/plugin.json`, `SKILL.md`, `skills/aihumanifier/SKILL.md`, `uv.lock`, and active docs for direct `$aihumanifier` skill invocation.
