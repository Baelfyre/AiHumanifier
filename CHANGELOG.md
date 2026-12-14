# Development record

## 0.1.0.dev0

- Local, read-only JavaScript source inventory, report-only quality diagnostics, and human-reviewed refinement plans with preservation checks.
- Scoped authorization (`--allowed-root` / `AIHUMANIFIER_ALLOWED_ROOTS`), repository ownership validation, `.git` traversal and alternates blocking, sanitized reports, bounded scratch cleanup, and explicit resource budgets (1 MiB/file, 20 MiB total, 300 s audit, 30 s cleanup, 512 MiB RSS, 4 MiB report).
- Opt-in AST-aware semantic block extraction (`--asbe`) with complete UTF-8 coverage, bounded dependency context (3 hops, 32 nodes, 128 edges, 65,536 bytes), deterministic segmentation (4,096 target tokens), and explicit estimated vs exact token counts.
- Plugin packaging (`.codex-plugin/plugin.json`, `skills/aihumanifier/SKILL.md`), MIT `LICENSE`, reconciled `SKILL.md` and `.gitignore`, and preserved third-party notices.
- Optional Tree-sitter and local stdio MCP adapters remain separately pinned; detector checkpoints, MCP distribution, and public release remain deferred.


