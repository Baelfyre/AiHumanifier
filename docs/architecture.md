# Architecture

AiHumanifier separates source inventory, quality diagnostics, detector research data, and report rendering. Quality rules do not receive detector results.

```mermaid
flowchart LR
  CLI[Local CLI] --> Gate[Commit, path, and budget checks]
  MCP[Optional stdio MCP] --> Gate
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

The CLI accepts a full 40- or 64-character Git object ID and verifies that it resolves to the same commit. It validates repository ownership, rejects symlinked or redirected `.git` directories and external `.git/objects/info/alternates`, enforces optional/configured `--allowed-root` / `AIHUMANIFIER_ALLOWED_ROOTS` scopes, and reads `git ls-tree` and `git cat-file` with fixed subcommands, argument arrays, hooks disabled, and `core.fsmonitor=false`. It never checks out, executes, or writes to the inspected repository. Only committed `.js`, `.cjs`, and `.mjs` blobs are considered.

Inventory order is path-sorted. Sampled mode ranks eligible paths by SHA-256 of the full commit ID and path, then selects the lowest-ranked entries. Reports include the eligible and selected denominators, excluded counts, source and tree IDs, file hashes, byte sizes, and whitespace-token counts. Whitespace tokens are not model tokens.

Input and execution limits are 1 MiB per file, 20 MiB total source bytes, 20,000 eligible files, 10,000 sampled files, 300-second audit timeout, 30-second bounded scratch cleanup timeout, 512 MiB core RSS memory limit, and 4 MiB report output limit. Unsafe paths (including `.git` path components and `:` characters), symlinks, submodules, invalid UTF-8, binary files, secret indicators, minified/generated files, and excluded directories receive explicit skip categories. MCP roots are canonicalized and fail closed against `AIHUMANIFIER_ALLOWED_ROOTS`.

## Diagnostics, ASBE, and plans

The optional parser is imported lazily. It has pinned core and grammar versions, a 65,536-byte per-file AST limit, a 0.5-second parse callback budget, a 32,000-node traversal limit, and a 192-level depth limit. A resource limit, missing parser, or parse error is reported explicitly. Stdlib-only `lexical_structural` rules (`JS-NESTING-001` and `JS-FILE-SIZE-001`) and lexical counts never claim AST status.

Active AST rules are `JS-COMPLEXITY-001` (nested conditional expressions) and `JS-REDUNDANCY-001` (exact repeated expression statements in one statement block). Remaining catalog categories (`JS-NAMING-001`, `JS-DOCUMENTATION-001`, `JS-IDIOM-001`, `JS-CONVENTION-001`) stay deferred.

Opt-in ASBE (`--asbe`) partitions valid UTF-8 source into contiguous non-overlapping semantic and trivia blocks with verified 100% byte coverage, hashes symbol identifiers to prevent source leakage, computes bounded multi-hop dependency contexts (3 hops, 32 nodes, 128 edges, 65,536 bytes), performs deterministic segmentation (4,096 target tokens), and explicitly distinguishes `estimated` vs `exact` token counts. When ASBE is disabled, legacy output parity is preserved.

Refinement plans contain only finding evidence, rationale, safety risks, exceptions, preservation checks, a proposal, and required review steps. The API accepts no detector scores and writes no target source.

## Detector comparison

Detector outputs use a separate schema with raw labels, score vectors, statuses, model/checkpoint metadata, and hashed region identifiers. Comparison is limited to matched coverage and raw-label agreement. It does not infer a human/AI label mapping or compute accuracy without independently qualified ground truth.

