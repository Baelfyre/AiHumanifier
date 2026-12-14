# @codebase_provenance_JEO
"""Opt-in AST-aware semantic block extraction (ASBE) with bounded context."""

from __future__ import annotations

import hashlib
import posixpath
import re
from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any

from .contracts import InventoryResult, SourceUnit
from .errors import InputError
from .security import CORE_MEMORY_LIMIT_BYTES, check_deadline, check_memory_budget
from .tree_sitter_adapter import analyze_javascript_ast

ASBE_DEPENDENCY_HOPS = 3
ASBE_DEPENDENCY_NODES_PER_BLOCK = 32
ASBE_DEPENDENCY_EDGES_PER_BLOCK = 128
ASBE_CONTEXT_BYTES_PER_BLOCK = 65_536
ASBE_TARGET_TOKENS = 4_096

_JS_TOKEN_RE = re.compile(
    r"[A-Za-z_$][A-Za-z0-9_$]*|"
    r"0[xXbBoO][0-9A-Fa-f_]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|"
    r"===|!==|>>>=|<<=|>>=|\*\*=?|=>|\?\?|\?\.|\.\.\.|"
    r"[+\-*/%&|^!<>=]=|&&|\|\||\+\+|--|<<|>>|>>>|"
    r"[^\s]"
)
_IDENT_RE = re.compile(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\b")
_DEF_PATTERNS = (
    re.compile(r"\b(?:async\s+)?function\s*\*?\s+([A-Za-z_$][A-Za-z0-9_$]*)"),
    re.compile(r"\bclass\s+([A-Za-z_$][A-Za-z0-9_$]*)"),
    re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)"),
)
_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:[^'"]*\s+from\s+)?|require\s*\(\s*)(['"])(\.[^'"]+)\1"""
)
_JS_KEYWORDS = {
    "async",
    "await",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "debugger",
    "default",
    "delete",
    "do",
    "else",
    "export",
    "extends",
    "false",
    "finally",
    "for",
    "from",
    "function",
    "if",
    "import",
    "in",
    "instanceof",
    "let",
    "new",
    "null",
    "of",
    "return",
    "static",
    "super",
    "switch",
    "this",
    "throw",
    "true",
    "try",
    "typeof",
    "undefined",
    "var",
    "void",
    "while",
    "with",
    "yield",
}


@dataclass(frozen=True, slots=True)
class TokenCount:
    estimated_tokens: int
    exact_tokens: int | None
    active_count: int
    count_kind: str
    tokenizer: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class SemanticBlock:
    block_id: str
    path: str
    kind: str
    start_byte: int
    end_byte: int
    start_line: int
    end_line: int
    byte_count: int
    content_sha256: str
    defined_symbol_hashes: tuple[str, ...]
    referenced_symbol_hashes: tuple[str, ...]
    import_specifiers: tuple[str, ...]
    tokens: TokenCount

    def to_dict(self) -> dict[str, Any]:
        return {
            "block_id": self.block_id,
            "path": self.path,
            "kind": self.kind,
            "start_byte": self.start_byte,
            "end_byte": self.end_byte,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "byte_count": self.byte_count,
            "content_sha256": self.content_sha256,
            "defined_symbol_hashes": list(self.defined_symbol_hashes),
            "referenced_symbol_hashes": list(self.referenced_symbol_hashes),
            "tokens": self.tokens.to_dict(),
        }


def _hash_symbol(name: str) -> str:
    return hashlib.sha256(name.encode("utf-8")).hexdigest()[:16]


def _line_at(source: bytes, offset: int) -> int:
    return source.count(b"\n", 0, offset) + 1


def count_block_tokens(
    content: bytes,
    *,
    exact_tokenizer: Callable[[bytes], int] | None = None,
) -> TokenCount:
    """Count tokens deterministically and distinguish estimated vs exact counts."""
    try:
        text = content.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise InputError("ASBE requires valid UTF-8 source content") from exc
    estimated = len(_JS_TOKEN_RE.findall(text))
    if exact_tokenizer is not None:
        exact = int(exact_tokenizer(content))
        if exact < 0:
            raise InputError("exact_tokenizer returned a negative token count")
        return TokenCount(
            estimated_tokens=estimated,
            exact_tokens=exact,
            active_count=exact,
            count_kind="exact",
            tokenizer="explicit_exact_tokenizer",
        )
    return TokenCount(
        estimated_tokens=estimated,
        exact_tokens=None,
        active_count=estimated,
        count_kind="estimated",
        tokenizer="deterministic_js_lexical_estimator_v1",
    )


def _strip_comments_and_strings(text: str) -> str:
    """Blank comments and string literals while keeping length/identifiers outside intact."""
    out: list[str] = []
    n = len(text)
    i = 0
    state = "code"
    quote = ""
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "line_comment":
            if ch == "\n":
                state = "code"
                out.append("\n")
            else:
                out.append(" ")
            i += 1
            continue
        if state == "block_comment":
            if ch == "*" and nxt == "/":
                out.extend((" ", " "))
                state = "code"
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if state == "string":
            if ch == "\\":
                out.extend((" ", " "))
                i += 2
            elif ch == quote:
                out.append(" ")
                state = "code"
                i += 1
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if ch == "/" and nxt == "/":
            out.extend((" ", " "))
            state = "line_comment"
            i += 2
            continue
        if ch == "/" and nxt == "*":
            out.extend((" ", " "))
            state = "block_comment"
            i += 2
            continue
        if ch in ("'", '"', "`"):
            out.append(" ")
            state = "string"
            quote = ch
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_symbols_and_imports(text: str, kind: str) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    if kind == "trivia_or_gap":
        return (), (), ()
    code_only = _strip_comments_and_strings(text)
    defined_names: set[str] = set()
    for pattern in _DEF_PATTERNS:
        for match in pattern.finditer(code_only):
            name = match.group(1)
            if name not in _JS_KEYWORDS:
                defined_names.add(name)

    referenced_names: set[str] = set()
    for match in _IDENT_RE.finditer(code_only):
        name = match.group(1)
        if name not in _JS_KEYWORDS and name not in defined_names:
            referenced_names.add(name)

    imports = tuple(sorted({match.group(2) for match in _IMPORT_RE.finditer(text)}))
    defined_hashes = tuple(sorted(_hash_symbol(name) for name in defined_names))
    referenced_hashes = tuple(sorted(_hash_symbol(name) for name in referenced_names))
    return defined_hashes, referenced_hashes, imports


def _ast_top_level_spans(unit: SourceUnit) -> tuple[str, list[tuple[int, int, str]]] | None:
    spans: list[tuple[int, int, str]] = []
    summary, _ = analyze_javascript_ast(unit, top_level_spans=spans)
    return ("tree_sitter_ast", spans) if summary.status == "ok" else None


def _lexical_top_level_spans(content: bytes) -> tuple[str, list[tuple[int, int, str]]]:
    spans: list[tuple[int, int, str]] = []
    n = len(content)
    i = 0
    brace_depth = 0
    paren_depth = 0
    bracket_depth = 0
    state = "code"
    quote = 0
    template_depths: list[int] = []
    block_start: int | None = None

    def _skip_ws(pos: int) -> int:
        while pos < n and content[pos] in (9, 10, 11, 12, 13, 32):
            pos += 1
        return pos

    i = _skip_ws(0)
    while i < n:
        if block_start is None and state == "code":
            block_start = i
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else -1

        if state == "line_comment":
            if ch == 10:
                state = "code"
                if brace_depth == 0 and paren_depth == 0 and bracket_depth == 0 and block_start is not None:
                    # Keep standalone comment blocks distinct only if nothing else started on same line.
                    pass
            i += 1
            continue
        if state == "block_comment":
            if ch == 42 and nxt == 47:
                state = "code"
                i += 2
            else:
                i += 1
            continue
        if state == "string":
            if ch == 92:
                i += 2
            elif ch == quote:
                state = "code"
                i += 1
            else:
                i += 1
            continue
        if state == "template":
            if ch == 92:
                i += 2
            elif ch == 96:
                state = "code"
                i += 1
            elif ch == 36 and nxt == 123:
                template_depths.append(brace_depth)
                brace_depth += 1
                state = "code"
                i += 2
            else:
                i += 1
            continue

        if ch == 47 and nxt == 47:
            state = "line_comment"
            i += 2
            continue
        if ch == 47 and nxt == 42:
            state = "block_comment"
            i += 2
            continue
        if ch in (39, 34):
            state = "string"
            quote = ch
            i += 1
            continue
        if ch == 96:
            state = "template"
            i += 1
            continue
        if ch == 123:
            brace_depth += 1
            i += 1
            continue
        if ch == 125:
            brace_depth = max(0, brace_depth - 1)
            if template_depths and brace_depth == template_depths[-1]:
                template_depths.pop()
                state = "template"
                i += 1
                continue
            i += 1
            if brace_depth == 0 and paren_depth == 0 and bracket_depth == 0 and block_start is not None:
                spans.append((block_start, i, "lexical_block"))
                block_start = None
                i = _skip_ws(i)
            continue
        if ch == 40:
            paren_depth += 1
        elif ch == 41:
            paren_depth = max(0, paren_depth - 1)
        elif ch == 91:
            bracket_depth += 1
        elif ch == 93:
            bracket_depth = max(0, bracket_depth - 1)
        elif ch == 59 and brace_depth == 0 and paren_depth == 0 and bracket_depth == 0 and block_start is not None:
            i += 1
            spans.append((block_start, i, "lexical_statement"))
            block_start = None
            i = _skip_ws(i)
            continue
        i += 1

    if block_start is not None and block_start < n:
        spans.append((block_start, n, "lexical_fragment"))
    return "lexical_fallback", spans


def _normalize_complete_spans(content_length: int, raw_spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    if content_length == 0:
        return []
    ordered = sorted(raw_spans, key=lambda item: (item[0], item[1]))
    complete: list[tuple[int, int, str]] = []
    cursor = 0
    for start, end, kind in ordered:
        start = max(cursor, min(start, content_length))
        end = max(start, min(end, content_length))
        if start > cursor:
            complete.append((cursor, start, "trivia_or_gap"))
        if end > start:
            complete.append((start, end, kind))
            cursor = end
    if cursor < content_length:
        complete.append((cursor, content_length, "trivia_or_gap"))
    return complete


def extract_semantic_blocks(
    unit: SourceUnit,
    *,
    exact_tokenizer: Callable[[bytes], int] | None = None,
) -> tuple[str, tuple[SemanticBlock, ...], bool]:
    """Segment a UTF-8 JavaScript source unit into complete, non-overlapping blocks."""
    try:
        unit.content.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise InputError(f"invalid UTF-8 in {unit.path}") from exc

    ast_result = _ast_top_level_spans(unit)
    if ast_result is not None:
        extraction_mode, raw_spans = ast_result
    else:
        extraction_mode, raw_spans = _lexical_top_level_spans(unit.content)

    complete_spans = _normalize_complete_spans(unit.byte_count, raw_spans)
    blocks: list[SemanticBlock] = []
    covered_bytes = 0
    prev_end = 0

    for start, end, kind in complete_spans:
        if start != prev_end or end <= start:
            raise InputError("ASBE span normalization violated contiguous coverage")
        chunk = unit.content[start:end]
        try:
            text = chunk.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise InputError(f"ASBE split produced invalid UTF-8 slice in {unit.path}") from exc
        chunk_sha = hashlib.sha256(chunk).hexdigest()
        block_id = hashlib.sha256(f"{unit.path}\0{start}\0{end}\0{chunk_sha}".encode("utf-8")).hexdigest()[:24]
        defined_hashes, referenced_hashes, imports = _extract_symbols_and_imports(text, kind)
        tokens = count_block_tokens(chunk, exact_tokenizer=exact_tokenizer)
        blocks.append(
            SemanticBlock(
                block_id=block_id,
                path=unit.path,
                kind=kind,
                start_byte=start,
                end_byte=end,
                start_line=_line_at(unit.content, start),
                end_line=_line_at(unit.content, max(start, end - 1)),
                byte_count=len(chunk),
                content_sha256=chunk_sha,
                defined_symbol_hashes=defined_hashes,
                referenced_symbol_hashes=referenced_hashes,
                import_specifiers=imports,
                tokens=tokens,
            )
        )
        covered_bytes += len(chunk)
        prev_end = end

    coverage_verified = covered_bytes == unit.byte_count and prev_end == unit.byte_count
    return extraction_mode, tuple(blocks), coverage_verified


def _resolve_relative_import(from_path: str, specifier: str, known_paths: set[str]) -> str | None:
    base_dir = posixpath.dirname(from_path)
    joined = posixpath.normpath(posixpath.join(base_dir, specifier))
    if joined.startswith("../") or joined == "..":
        return None
    candidates = [joined]
    if not posixpath.splitext(joined)[1]:
        candidates.extend([f"{joined}.js", f"{joined}.mjs", f"{joined}.cjs"])
        candidates.extend([f"{joined}/index.js", f"{joined}/index.mjs", f"{joined}/index.cjs"])
    for candidate in candidates:
        if candidate in known_paths:
            return candidate
    return None


def build_bounded_dependency_contexts(
    blocks: list[SemanticBlock],
    *,
    max_hops: int = ASBE_DEPENDENCY_HOPS,
    max_nodes: int = ASBE_DEPENDENCY_NODES_PER_BLOCK,
    max_edges: int = ASBE_DEPENDENCY_EDGES_PER_BLOCK,
    max_context_bytes: int = ASBE_CONTEXT_BYTES_PER_BLOCK,
    deadline: float | None = None,
) -> dict[str, dict[str, Any]]:
    """Build deterministic, bounded multi-hop dependency contexts per semantic block."""
    if not 0 < max_hops <= ASBE_DEPENDENCY_HOPS or not 0 < max_nodes <= ASBE_DEPENDENCY_NODES_PER_BLOCK or not 0 < max_edges <= ASBE_DEPENDENCY_EDGES_PER_BLOCK or not 0 < max_context_bytes <= ASBE_CONTEXT_BYTES_PER_BLOCK:
        raise InputError("ASBE dependency limits exceed the supported profile")
    by_id = {block.block_id: block for block in blocks}
    by_path: dict[str, list[SemanticBlock]] = {}
    for block in blocks:
        by_path.setdefault(block.path, []).append(block)
    known_paths = set(by_path)

    # Map (path, symbol_hash) -> defining blocks in deterministic order.
    definitions: dict[tuple[str, str], list[SemanticBlock]] = {}
    for block in blocks:
        for sym_hash in block.defined_symbol_hashes:
            definitions.setdefault((block.path, sym_hash), []).append(block)

    adjacency: dict[str, list[tuple[str, str]]] = {block.block_id: [] for block in blocks}
    adjacency_truncated: set[str] = set()
    for block in blocks:
        check_deadline(deadline)
        edge_targets: dict[tuple[str, str], None] = {}
        for sym_hash in block.referenced_symbol_hashes:
            if len(edge_targets) >= max_edges:
                adjacency_truncated.add(block.block_id)
                break
            for target in definitions.get((block.path, sym_hash), ()):
                if len(edge_targets) >= max_edges:
                    adjacency_truncated.add(block.block_id)
                    break
                if target.block_id != block.block_id:
                    edge_targets[(target.block_id, "references_symbol")] = None
        for specifier in block.import_specifiers:
            if len(edge_targets) >= max_edges:
                adjacency_truncated.add(block.block_id)
                break
            resolved_path = _resolve_relative_import(block.path, specifier, known_paths)
            if resolved_path and resolved_path != block.path:
                target_blocks = by_path[resolved_path]
                entry = next((b for b in target_blocks if b.kind != "trivia_or_gap"), target_blocks[0])
                edge_targets[(entry.block_id, "imports_module")] = None
        ordered_targets = sorted(
            edge_targets.keys(),
            key=lambda item: (by_id[item[0]].path, by_id[item[0]].start_byte, item[0], item[1]),
        )
        adjacency[block.block_id] = ordered_targets

    contexts: dict[str, dict[str, Any]] = {}
    for origin in blocks:
        check_deadline(deadline)
        visited: set[str] = {origin.block_id}
        queue: deque[tuple[str, int]] = deque([(origin.block_id, 0)])
        context_nodes: list[dict[str, Any]] = []
        context_edges: list[dict[str, Any]] = []
        context_bytes = 0
        truncated = False

        while queue:
            current_id, hop = queue.popleft()
            check_deadline(deadline)
            if current_id in adjacency_truncated:
                truncated = True
            neighbors = adjacency.get(current_id, [])
            if hop >= max_hops:
                if any(target_id not in visited for target_id, _ in neighbors):
                    truncated = True
                continue
            for target_id, relation in neighbors:
                target = by_id[target_id]
                if len(context_edges) >= max_edges:
                    truncated = True
                    break
                if target_id not in visited:
                    if len(context_nodes) >= max_nodes:
                        truncated = True
                        continue
                    if context_bytes + target.byte_count > max_context_bytes:
                        truncated = True
                        continue
                    visited.add(target_id)
                    context_bytes += target.byte_count
                    context_nodes.append(
                        {
                            "block_id": target.block_id,
                            "path": target.path,
                            "hop": hop + 1,
                            "byte_count": target.byte_count,
                        }
                    )
                    queue.append((target_id, hop + 1))
                if target_id in visited and target_id != origin.block_id:
                    context_edges.append(
                        {
                            "from_block_id": current_id,
                            "to_block_id": target_id,
                            "relation": relation,
                        }
                    )

        contexts[origin.block_id] = {
            "hops_limit": max_hops,
            "nodes_limit": max_nodes,
            "edges_limit": max_edges,
            "context_bytes_limit": max_context_bytes,
            "node_count": len(context_nodes),
            "edge_count": len(context_edges),
            "context_bytes": context_bytes,
            "truncated": truncated,
            "nodes": context_nodes,
            "edges": context_edges,
        }
    return contexts


def segment_blocks(
    blocks: tuple[SemanticBlock, ...] | list[SemanticBlock],
    *,
    target_tokens: int = ASBE_TARGET_TOKENS,
) -> list[dict[str, Any]]:
    """Deterministically pack contiguous blocks into segments bounded by target_tokens."""
    if target_tokens <= 0 or target_tokens > ASBE_TARGET_TOKENS:
        raise InputError("ASBE target must be within the approved token target")
    if not blocks:
        return []
    segments: list[dict[str, Any]] = []
    current: list[SemanticBlock] = []
    current_tokens = 0

    def _flush() -> None:
        if not current:
            return
        est = sum(b.tokens.estimated_tokens for b in current)
        exact_vals = [b.tokens.exact_tokens for b in current]
        exact_total = sum(v for v in exact_vals if v is not None) if all(v is not None for v in exact_vals) else None
        count_kind = "exact" if exact_total is not None else "estimated"
        active_total = exact_total if exact_total is not None else est
        segments.append(
            {
                "segment_id": f"SEG-{len(segments) + 1:04d}",
                "path": current[0].path,
                "start_byte": current[0].start_byte,
                "end_byte": current[-1].end_byte,
                "byte_count": sum(b.byte_count for b in current),
                "block_ids": [b.block_id for b in current],
                "target_tokens": target_tokens,
                "exceeds_target_tokens": active_total > target_tokens,
                "render_status": "degraded_oversize" if active_total > target_tokens or sum(b.byte_count for b in current) > ASBE_CONTEXT_BYTES_PER_BLOCK else "metadata_only",
                "renderable": False,
                "rendered_budget_verified": False,
                "tokens": {
                    "estimated_tokens": est,
                    "exact_tokens": exact_total,
                    "active_count": active_total,
                    "count_kind": count_kind,
                },
            }
        )

    for block in blocks:
        block_tokens = block.tokens.active_count
        if current and (current_tokens + block_tokens > target_tokens or sum(b.byte_count for b in current) + block.byte_count > ASBE_CONTEXT_BYTES_PER_BLOCK):
            _flush()
            current = [block]
            current_tokens = block_tokens
        else:
            current.append(block)
            current_tokens += block_tokens
    _flush()
    return segments


def extract_inventory_asbe(
    inventory: InventoryResult,
    *,
    exact_tokenizer: Callable[[bytes], int] | None = None,
    target_tokens: int = ASBE_TARGET_TOKENS,
    deadline: float | None = None,
    memory_limit_bytes: int | None = CORE_MEMORY_LIMIT_BYTES,
) -> dict[str, Any]:
    """Run opt-in ASBE across an inventory and return sanitized structured metadata."""
    per_file: list[tuple[SourceUnit, str, tuple[SemanticBlock, ...], bool]] = []
    all_blocks: list[SemanticBlock] = []
    for unit in inventory.units:
        check_deadline(deadline)
        check_memory_budget(memory_limit_bytes)
        mode, blocks, coverage_ok = extract_semantic_blocks(unit, exact_tokenizer=exact_tokenizer)
        per_file.append((unit, mode, blocks, coverage_ok))
        if len(all_blocks) + len(blocks) > 20_000:
            raise InputError("ASBE block-count limit exceeded; no partial report published")
        all_blocks.extend(blocks)

    contexts = build_bounded_dependency_contexts(all_blocks, deadline=deadline)

    file_records: list[dict[str, Any]] = []
    total_estimated = 0
    total_exact = 0
    all_exact = bool(all_blocks) and exact_tokenizer is not None
    total_segments = 0
    coverage_verified_all = True

    for unit, mode, blocks, coverage_ok in per_file:
        check_deadline(deadline)
        check_memory_budget(memory_limit_bytes)
        coverage_verified_all = coverage_verified_all and coverage_ok
        segments = segment_blocks(blocks, target_tokens=target_tokens)
        total_segments += len(segments)
        serialized_blocks = []
        for block in blocks:
            total_estimated += block.tokens.estimated_tokens
            if block.tokens.exact_tokens is not None:
                total_exact += block.tokens.exact_tokens
            else:
                all_exact = False
            entry = block.to_dict()
            entry["dependency_context"] = contexts[block.block_id]
            serialized_blocks.append(entry)

        file_records.append(
            {
                "path": unit.path,
                "source_sha256": unit.sha256,
                "extraction_mode": mode,
                "source_bytes": unit.byte_count,
                "covered_bytes": sum(b.byte_count for b in blocks),
                "coverage_verified": coverage_ok,
                "blocks": serialized_blocks,
                "segments": segments,
            }
        )

    return {
        "enabled": True,
        "render_status": "metadata_only; no rendered context is authorized or verified",
        "limits": {
            "dependency_hops": ASBE_DEPENDENCY_HOPS,
            "dependency_nodes_per_block": ASBE_DEPENDENCY_NODES_PER_BLOCK,
            "dependency_edges_per_block": ASBE_DEPENDENCY_EDGES_PER_BLOCK,
            "context_bytes_per_block": ASBE_CONTEXT_BYTES_PER_BLOCK,
            "target_tokens": target_tokens,
        },
        "token_count_summary": {
            "count_kind": "exact" if all_exact else "estimated",
            "estimated_tokens": total_estimated,
            "exact_tokens": total_exact if all_exact else None,
        },
        "total_blocks": len(all_blocks),
        "total_segments": total_segments,
        "coverage_verified_all": coverage_verified_all,
        "files": file_records,
    }
