# @codebase_provenance_JEO
"""Optional, bounded JavaScript syntax analysis using Tree-sitter."""

from __future__ import annotations

import hashlib
import time
from collections import defaultdict

from .contracts import Finding, ParseSummary, SourceUnit

MAX_PARSE_BYTES = 65_536
MAX_PARSE_SECONDS = 0.5
MAX_TREE_NODES = 32_000
MAX_TREE_DEPTH = 192
READ_CHUNK_BYTES = 4_096
_FUNCTION_NODES = {"function_declaration", "function_expression", "arrow_function", "method_definition"}
_DECISION_NODES = {
    "if_statement",
    "switch_statement",
    "for_statement",
    "for_in_statement",
    "while_statement",
    "do_statement",
    "ternary_expression",
    "catch_clause",
}


def _line_at(source: bytes, offset: int) -> int:
    return source.count(b"\n", 0, offset) + 1


def _finding(
    *,
    unit: SourceUnit,
    rule_id: str,
    category: str,
    start: int,
    end: int,
    evidence: str,
    rationale: str,
    applicability: str,
    exceptions: str,
    safety_risks: str,
    remediation: str,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        rule_version="1.0.0",
        category=category,
        severity="info",
        path=unit.path,
        start_byte=start,
        end_byte=end,
        start_line=_line_at(unit.content, start),
        end_line=_line_at(unit.content, max(start, end - 1)),
        evidence=evidence,
        rationale=rationale,
        applicability=applicability,
        exceptions=exceptions,
        safety_risks=safety_risks,
        remediation=remediation,
        evidence_kind="ast",
        confidence_limit="Structural evidence only; it does not establish behavior, quality, or authorship.",
    )


def _load_parser():
    from tree_sitter import Language, Parser
    import tree_sitter_javascript

    return Parser(Language(tree_sitter_javascript.language()))


def analyze_javascript_ast(unit: SourceUnit, *, top_level_spans: list[tuple[int, int, str]] | None = None) -> tuple[ParseSummary, tuple[Finding, ...]]:
    """Parse with strict size/time/tree limits; return explicit fallback states."""
    if unit.byte_count > MAX_PARSE_BYTES:
        return ParseSummary(
            status="lexical_fallback",
            parser="tree-sitter-javascript",
            message=f"source exceeds the {MAX_PARSE_BYTES}-byte AST limit",
        ), ()
    try:
        parser = _load_parser()
    except ImportError:
        return ParseSummary(
            status="lexical_fallback",
            parser="tree-sitter-javascript",
            message="optional parser extra is not installed",
        ), ()
    except (OSError, ValueError) as exc:
        return ParseSummary(
            status="lexical_fallback",
            parser="tree-sitter-javascript",
            message=f"optional parser could not initialize ({type(exc).__name__})",
        ), ()

    deadline = time.monotonic() + MAX_PARSE_SECONDS
    timed_out = False

    def read_at(byte_offset: int, _point: object) -> bytes:
        return unit.content[byte_offset : byte_offset + READ_CHUNK_BYTES]

    def stop_if_over_budget(_byte_offset: int, _has_error: bool) -> bool:
        nonlocal timed_out
        if time.monotonic() >= deadline:
            timed_out = True
            return True
        return False

    try:
        tree = parser.parse(read_at, progress_callback=stop_if_over_budget)
    except (RuntimeError, ValueError) as exc:
        return ParseSummary(
            status="lexical_fallback",
            parser="tree-sitter-javascript",
            message=f"parser rejected the input ({type(exc).__name__})",
        ), ()
    if timed_out or tree is None or time.monotonic() >= deadline:
        parser.reset()
        return ParseSummary(
            status="timeout",
            parser="tree-sitter-javascript",
            message="parse exceeded its time budget; lexical metrics only",
        ), ()

    root = tree.root_node
    stack: list[tuple[object, int, bool, object | None]] = [(root, 0, False, None)]
    nodes: list[tuple[object, int, bool, object | None]] = []
    function_count = 0
    decision_count = 0
    max_depth = 0
    while stack:
        if time.monotonic() >= deadline:
            return ParseSummary(status="timeout", parser="tree-sitter-javascript", message="syntax traversal exceeded its time budget"), ()
        node, depth, has_ternary_ancestor, parent = stack.pop()
        if depth > MAX_TREE_DEPTH:
            return ParseSummary(
                status="depth_limit",
                parser="tree-sitter-javascript",
                node_count=len(nodes),
                max_depth=max_depth,
                message="syntax tree exceeded its depth budget; lexical metrics only",
            ), ()
        if len(nodes) >= MAX_TREE_NODES:
            return ParseSummary(
                status="node_limit",
                parser="tree-sitter-javascript",
                node_count=len(nodes),
                max_depth=max_depth,
                message="syntax tree exceeded its node budget; lexical metrics only",
            ), ()
        max_depth = max(max_depth, depth)
        nodes.append((node, depth, has_ternary_ancestor, parent))
        node_type = node.type
        function_count += node_type in _FUNCTION_NODES
        decision_count += node_type in _DECISION_NODES
        next_ternary = has_ternary_ancestor or node_type == "ternary_expression"
        children = node.children
        if len(nodes) + len(stack) + len(children) > MAX_TREE_NODES:
            return ParseSummary(status="node_limit", parser="tree-sitter-javascript", node_count=len(nodes), message="syntax tree exceeded its node budget"), ()
        for child in reversed(children):
            stack.append((child, depth + 1, next_ternary, node))

    if root.has_error:
        return ParseSummary(
            status="partial_parse",
            parser="tree-sitter-javascript",
            node_count=len(nodes),
            max_depth=max_depth,
            function_count=function_count,
            decision_node_count=decision_count,
            has_parse_errors=True,
            message="parser recovered from malformed or partial JavaScript; AST findings suppressed",
        ), ()

    findings: list[Finding] = []
    for node, _depth, has_ternary_ancestor, _parent in nodes:
        if node.type == "ternary_expression" and has_ternary_ancestor:
            findings.append(
                _finding(
                    unit=unit,
                    rule_id="JS-COMPLEXITY-001",
                    category="unnecessary_complexity",
                    start=node.start_byte,
                    end=node.end_byte,
                    evidence="nested conditional expression confirmed by the JavaScript AST",
                    rationale="Nested choices can be harder to scan, so review whether the surrounding control flow remains clear.",
                    applicability="Applies only to this AST-confirmed nested conditional expression.",
                    exceptions="Compact expressions may match project style or make a simple mapping clearer.",
                    safety_risks="Changing branch order can change evaluation order, side effects, or null handling.",
                    remediation="Review readability and branch evaluation in context; no automatic fix is proposed.",
                )
            )

    statement_kinds = {"expression_statement"}
    for node, _depth, _nested, _parent in nodes:
        if node.type != "statement_block":
            continue
        groups: dict[str, list[object]] = defaultdict(list)
        for child in node.named_children:
            if child.type not in statement_kinds:
                continue
            text = unit.content[child.start_byte : child.end_byte]
            digest = hashlib.sha256(b" ".join(text.split())).hexdigest()
            groups[digest].append(child)
        for group in groups.values():
            if len(group) < 2:
                continue
            first = group[0]
            for repeated in group[1:]:
                findings.append(
                    _finding(
                        unit=unit,
                        rule_id="JS-REDUNDANCY-001",
                        category="redundancy",
                        start=repeated.start_byte,
                        end=repeated.end_byte,
                        evidence=f"identical expression statement also occurs on line {_line_at(unit.content, first.start_byte)}",
                        rationale="Exact repetition in one statement block can be reviewed for accidental duplication.",
                        applicability="Applies to exact expression-statement text after whitespace normalization.",
                        exceptions="Repeated logging, assertions, security checks, cleanup, or deliberately repeated calls may be intentional.",
                        safety_risks="Removing a repeated statement can remove a side effect, audit record, validation, or required ordering.",
                        remediation="Check whether the repeated effects are intentional; no automatic fix is proposed.",
                    )
                )

    if time.monotonic() >= deadline:
        return ParseSummary(status="timeout", parser="tree-sitter-javascript", message="syntax analysis exceeded its time budget"), ()
    if top_level_spans is not None:
        top_level_spans.extend((child.start_byte, child.end_byte, "trivia_or_gap" if child.type == "comment" else child.type) for child in root.children if child.end_byte > child.start_byte)
    return ParseSummary(
        status="ok",
        parser="tree-sitter-javascript",
        node_count=len(nodes),
        max_depth=max_depth,
        function_count=function_count,
        decision_node_count=decision_count,
        has_parse_errors=False,
    ), tuple(findings)



def analyze_javascript_ast_unified(
    unit: SourceUnit,
    *,
    top_level_spans: list[tuple[int, int, str]] | None = None,
    scope_spans: list[tuple[int, int, str]] | None = None,
    static_imports: dict[str, object] | None = None,
) -> tuple[ParseSummary, tuple[Finding, ...], list[dict[str, object]], dict[str, int]]:
    """Single-pass bounded AST parse returning legacy findings plus P14 observations and opportunities."""
    from .js_rules import evaluate_ast_rules, extract_scope_spans, extract_static_imports

    if unit.byte_count > MAX_PARSE_BYTES:
        return ParseSummary(
            status="lexical_fallback",
            parser="tree-sitter-javascript",
            message=f"source exceeds the {MAX_PARSE_BYTES}-byte AST limit",
        ), (), [], {}
    try:
        parser = _load_parser()
    except ImportError:
        return ParseSummary(
            status="lexical_fallback",
            parser="tree-sitter-javascript",
            message="optional parser extra is not installed",
        ), (), [], {}
    except (OSError, ValueError) as exc:
        return ParseSummary(
            status="lexical_fallback",
            parser="tree-sitter-javascript",
            message=f"optional parser could not initialize ({type(exc).__name__})",
        ), (), [], {}

    deadline = time.monotonic() + MAX_PARSE_SECONDS
    timed_out = False

    def read_at(byte_offset: int, _point: object) -> bytes:
        return unit.content[byte_offset : byte_offset + READ_CHUNK_BYTES]

    def stop_if_over_budget(_byte_offset: int, _has_error: bool) -> bool:
        nonlocal timed_out
        if time.monotonic() >= deadline:
            timed_out = True
            return True
        return False

    try:
        tree = parser.parse(read_at, progress_callback=stop_if_over_budget)
    except (RuntimeError, ValueError) as exc:
        return ParseSummary(
            status="lexical_fallback",
            parser="tree-sitter-javascript",
            message=f"parser rejected the input ({type(exc).__name__})",
        ), (), [], {}
    if timed_out or tree is None or time.monotonic() >= deadline:
        parser.reset()
        return ParseSummary(
            status="timeout",
            parser="tree-sitter-javascript",
            message="parse exceeded its time budget; lexical metrics only",
        ), (), [], {}

    root = tree.root_node
    stack: list[tuple[object, int, bool, object | None]] = [(root, 0, False, None)]
    nodes: list[tuple[object, int, bool, object | None]] = []
    function_count = 0
    decision_count = 0
    max_depth = 0
    while stack:
        if time.monotonic() >= deadline:
            return ParseSummary(status="timeout", parser="tree-sitter-javascript", message="syntax traversal exceeded its time budget"), (), [], {}
        node, depth, has_ternary_ancestor, parent = stack.pop()
        if depth > MAX_TREE_DEPTH:
            return ParseSummary(
                status="depth_limit",
                parser="tree-sitter-javascript",
                node_count=len(nodes),
                max_depth=max_depth,
                message="syntax tree exceeded its depth budget; lexical metrics only",
            ), (), [], {}
        if len(nodes) >= MAX_TREE_NODES:
            return ParseSummary(
                status="node_limit",
                parser="tree-sitter-javascript",
                node_count=len(nodes),
                max_depth=max_depth,
                message="syntax tree exceeded its node budget; lexical metrics only",
            ), (), [], {}
        max_depth = max(max_depth, depth)
        nodes.append((node, depth, has_ternary_ancestor, parent))
        node_type = node.type
        function_count += node_type in _FUNCTION_NODES
        decision_count += node_type in _DECISION_NODES
        next_ternary = has_ternary_ancestor or node_type == "ternary_expression"
        children = node.children
        if len(nodes) + len(stack) + len(children) > MAX_TREE_NODES:
            return ParseSummary(status="node_limit", parser="tree-sitter-javascript", node_count=len(nodes), message="syntax tree exceeded its node budget"), (), [], {}
        for child in reversed(children):
            stack.append((child, depth + 1, next_ternary, node))

    if root.has_error:
        return ParseSummary(
            status="partial_parse",
            parser="tree-sitter-javascript",
            node_count=len(nodes),
            max_depth=max_depth,
            function_count=function_count,
            decision_node_count=decision_count,
            has_parse_errors=True,
            message="parser recovered from malformed or partial JavaScript; AST findings suppressed",
        ), (), [], {}

    findings: list[Finding] = []
    for node, _depth, has_ternary_ancestor, _parent in nodes:
        if node.type == "ternary_expression" and has_ternary_ancestor:
            findings.append(
                _finding(
                    unit=unit,
                    rule_id="JS-COMPLEXITY-001",
                    category="unnecessary_complexity",
                    start=node.start_byte,
                    end=node.end_byte,
                    evidence="nested conditional expression confirmed by the JavaScript AST",
                    rationale="Nested choices can be harder to scan, so review whether the surrounding control flow remains clear.",
                    applicability="Applies only to this AST-confirmed nested conditional expression.",
                    exceptions="Compact expressions may match project style or make a simple mapping clearer.",
                    safety_risks="Changing branch order can change evaluation order, side effects, or null handling.",
                    remediation="Review readability and branch evaluation in context; no automatic fix is proposed.",
                )
            )

    statement_kinds = {"expression_statement"}
    for node, _depth, _nested, _parent in nodes:
        if node.type != "statement_block":
            continue
        groups: dict[str, list[object]] = defaultdict(list)
        for child in node.named_children:
            if child.type not in statement_kinds:
                continue
            text = unit.content[child.start_byte : child.end_byte]
            digest = hashlib.sha256(b" ".join(text.split())).hexdigest()
            groups[digest].append(child)
        for group in groups.values():
            if len(group) < 2:
                continue
            first = group[0]
            for repeated in group[1:]:
                findings.append(
                    _finding(
                        unit=unit,
                        rule_id="JS-REDUNDANCY-001",
                        category="redundancy",
                        start=repeated.start_byte,
                        end=repeated.end_byte,
                        evidence=f"identical expression statement also occurs on line {_line_at(unit.content, first.start_byte)}",
                        rationale="Exact repetition in one statement block can be reviewed for accidental duplication.",
                        applicability="Applies to exact expression-statement text after whitespace normalization.",
                        exceptions="Repeated logging, assertions, security checks, cleanup, or deliberately repeated calls may be intentional.",
                        safety_risks="Removing a repeated statement can remove a side effect, audit record, validation, or required ordering.",
                        remediation="Check whether the repeated effects are intentional; no automatic fix is proposed.",
                    )
                )

    p14_obs, p14_opps = evaluate_ast_rules(unit, nodes)

    if time.monotonic() >= deadline:
        return ParseSummary(status="timeout", parser="tree-sitter-javascript", message="syntax analysis exceeded its time budget"), (), [], {}
    if scope_spans is not None:
        scope_spans.extend(extract_scope_spans(unit, nodes))
    if static_imports is not None:
        static_imports.update(extract_static_imports(unit, nodes))
    if top_level_spans is not None:
        top_level_spans.extend((child.start_byte, child.end_byte, "trivia_or_gap" if child.type == "comment" else child.type) for child in root.children if child.end_byte > child.start_byte)
    return ParseSummary(
        status="ok",
        parser="tree-sitter-javascript",
        node_count=len(nodes),
        max_depth=max_depth,
        function_count=function_count,
        decision_node_count=decision_count,
        has_parse_errors=False,
    ), tuple(findings), p14_obs, p14_opps
