# Development record

## 0.1.0.dev0 (Native Simplification - Task 85)

- Removed Docker, MCP (`mcp_server.py`, `aihumanifier-mcp`, `mcp` extra, `examples/mcp-config.json`), child Codex mediation, and mandatory `v1.2` JSON attestation ceremony.
- Enabled native Python 3.12+ Windows and POSIX CLI execution (`audit`, `analyze`, `critique`, `refine`, `validate`, `compare`, `report`, `recover`) with default sanitized stdout mode or atomic `--output` outside the repository.
- Eliminated automatic abandoned-file deletion and complex Windows handle-cleanup machinery (`SEC-86-001`, `SEC-88-001`, `SEC-88-002`): `aihumanifier recover` / `recover_run_orphans` now returns explicit non-destructive manual cleanup guidance (`MANUAL_CLEANUP_REQUIRED`) with zero deletion, rename, traversal, or directory enumeration, and `write_report_file` uses `O_CREAT | O_EXCL` for new files and `os.replace` for `--overwrite`, retaining failure residue for manual inspection.
- Ported security hardening cleanly for Windows and POSIX: reparse-point/junction and symlink rejection, cross-device and redirected `.git` blocking, `git config --no-includes` unsafe directive filtering, bounded Git child subprocess execution, cooperative + POSIX `ITIMER_REAL` wall guards, and best-effort RSS checks.
- Preserved read-only Git object inventory, optional pinned Tree-sitter AST analysis (`[syntax]`), `lexical_structural` scanning, opt-in ASBE (`--asbe`), strict closed-schema JSON/Markdown sanitization, detector separation, and human-reviewed refinement plans.
- Updated `.codex-plugin/plugin.json`, `SKILL.md`, `skills/aihumanifier/SKILL.md`, `uv.lock`, and active docs for direct `$aihumanifier` skill invocation.
