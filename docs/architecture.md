# Architecture

AiHumanifier runs natively in Python 3.12+ and separates source inventory, quality diagnostics, detector comparison data, and report rendering. Quality rules never receive detector results.

```mermaid
flowchart LR
  Skill[Codex Skill or User] --> CLI[Local CLI]
  CLI --> Gate[Commit, path, config, and budget checks]
  Gate --> Git[Read-only Git object inventory]
  Git --> Core[Typed analysis engine]
  Core --> Parser[Optional Tree-sitter adapter]
  Core --> Lex[Explicit lexical metrics]
  Parser --> Findings[Versioned quality findings]
  Lex --> Findings
  Findings --> Plans[Human-reviewed proposal]
  Findings --> Reports[JSON / Markdown]
  Detector[Optional detector evidence] -. separate input to .-> Compare[Raw-label comparison]
  Compare --> Reports
```

## Source inventory

The CLI operates on a verified local `HEAD` commit ID or an explicit full 40- or 64-character Git commit object ID passed via `--commit`. Moving branch names, tags, and revision expressions passed to `--commit` are rejected. Before opening Git objects, it canonicalizes `--root`, enforces optional `--allowed-root` / `AIHUMANIFIER_ALLOWED_ROOTS` confinement, rejects symlinks and Windows junctions/reparse points, rejects cross-device or redirected `.git` metadata, and inspects `.git/config` using `git config --no-includes` to block include directives and external execution hooks (`core.hooksPath`, `core.fsmonitor`, `filter.*`, etc.). Git commands execute via resolved `git` argument arrays with a sanitized environment (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL` null, `GIT_TERMINAL_PROMPT=0`, `GIT_ALLOW_PROTOCOL=""`), bounded stdout readers, and forced child termination on timeout/overflow. Only committed `.js`, `.cjs`, and `.mjs` blobs are inspected; target code is never checked out, modified, or executed.

Inventory order is path-sorted. Sampled mode ranks eligible paths deterministically by SHA-256 of the commit ID and path, then selects the lowest-ranked entries. Resource caps are 1 MiB per file, 20 MiB cumulative attempted source bytes, 20,000 eligible files, 10,000 sampled files, 300 s audit timeout, 30 s cleanup timeout, best-effort 512 MiB in-process RSS limit, and 4 MiB report limit. All reporting commands emit bounded, sanitized UTF-8 JSON or Markdown to stdout only (no direct report file creation or legacy `--output` / `--overwrite` writes).

## Diagnostics, ASBE, and plans

The optional Tree-sitter JavaScript parser is imported lazily with a 65,536-byte per-file AST cap, 0.5 s callback timeout, 32,000-node limit, and 192-level depth limit. Missing parser, size caps, timeouts, or parse errors fall back explicitly without suppressing `lexical_structural` findings (`JS-NESTING-001`, `JS-FILE-SIZE-001`). Active AST rules are `JS-COMPLEXITY-001` and `JS-REDUNDANCY-001`; remaining catalog categories stay deferred.

Opt-in ASBE (`--asbe`) partitions valid UTF-8 source into contiguous non-overlapping semantic and trivia blocks with 100% byte coverage, hashed symbol identifiers, bounded dependency contexts (3 hops, 32 nodes, 128 edges, 65,536 bytes), deterministic segmentation (4,096 target tokens), and explicit separation of `estimated` vs `exact` token counts.
