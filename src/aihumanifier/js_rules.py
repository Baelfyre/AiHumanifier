# @codebase_provenance_JEO
"""Bounded P0/P1 deterministic JavaScript AST rules and opportunity enumeration."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
from typing import Any

from .contracts import SourceUnit

_RULES_PATH = Path(__file__).with_name("rules.json")

_FUNCTION_TYPES = frozenset({"function_declaration", "function_expression", "arrow_function", "method_definition"})
_CONTROL_NEST_TYPES = frozenset(
    {"if_statement", "switch_statement", "for_statement", "for_in_statement", "while_statement", "do_statement", "try_statement"}
)
_BRANCH_TYPES = frozenset(
    {"if_statement", "switch_case", "for_statement", "for_in_statement", "while_statement", "do_statement", "ternary_expression", "catch_clause"}
)
_LOOP_TYPES = frozenset({"for_statement", "for_in_statement", "while_statement", "do_statement"})
_TERMINATOR_TYPES = frozenset({"return_statement", "throw_statement", "break_statement", "continue_statement"})
_HOISTED_OR_NON_EXEC = frozenset({"function_declaration", "comment", "empty_statement"})
_PURE_LITERAL_TYPES = frozenset({"number", "string", "template_string", "true", "false", "null", "undefined", "regex", "arrow_function", "function_expression"})
_HTML_SINKS = frozenset({"innerHTML", "outerHTML"})
MAX_FUNCTION_BRANCHES = 10
MAX_CONTROL_NESTING = 4
MIN_CLONE_STMTS = 3
MAX_CLONE_CANDIDATES = 500


@lru_cache(maxsize=1)
def load_catalog() -> dict[str, Any]:
    raw = _RULES_PATH.read_bytes()
    data = json.loads(raw.decode("utf-8"))
    data = dict(data)
    data["_sha256"] = hashlib.sha256(raw).hexdigest()
    data["_rules_by_id"] = {r["id"]: r for r in data["rules"]}
    return data


def catalog_sha256() -> str:
    return str(load_catalog()["_sha256"])


def _line_at(source: bytes, offset: int) -> int:
    return source.count(b"\n", 0, offset) + 1


def _node_text(source: bytes, node: object) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")  # type: ignore[attr-defined]


def _build_scope_labels(nodes: list[tuple[object, int, bool, object | None]], parent_map: dict[int, object], source: bytes) -> dict[int, str]:
    """Assign collision-free offset-independent lexical scope labels keyed by AST node id."""
    counts_by_parent: dict[int, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    labels: dict[int, str] = {}
    for node, _depth, _tern, _parent in nodes:
        ntype = node.type  # type: ignore[attr-defined]
        if ntype in _FUNCTION_TYPES or ntype == "class_declaration":
            name_node = node.child_by_field_name("name")  # type: ignore[attr-defined]
            raw_name = _node_text(source, name_node) if name_node is not None else "anon"
            base = f"{ntype}:{raw_name}"
            pid = id(parent_map.get(id(node)))
            ord_idx = counts_by_parent[pid][base]
            counts_by_parent[pid][base] = ord_idx + 1
            labels[id(node)] = f"{base}#{ord_idx}"
    return labels


def _scope_path_for(node: object, parent_map: dict[int, object], scope_labels: dict[int, str]) -> str:
    parts: list[str] = []
    cur: object | None = node
    while cur is not None:
        lbl = scope_labels.get(id(cur))
        if lbl is not None:
            parts.append(lbl)
        cur = parent_map.get(id(cur))
    parts.reverse()
    return "/".join(parts) if parts else "module"


def extract_scope_spans(
    unit: SourceUnit,
    nodes: list[tuple[object, int, bool, object | None]],
) -> list[tuple[int, int, str]]:
    """Return AST lexical scope spans (start_byte, end_byte, scope_identity)."""
    parent_map: dict[int, object] = {}
    for node, _depth, _tern, parent in nodes:
        if parent is not None:
            parent_map[id(node)] = parent
    scope_labels = _build_scope_labels(nodes, parent_map, unit.content)
    spans: list[tuple[int, int, str]] = []
    for node, _depth, _tern, _parent in nodes:
        if id(node) in scope_labels:
            spans.append((node.start_byte, node.end_byte, _scope_path_for(node, parent_map, scope_labels)))  # type: ignore[attr-defined]
    return spans


def _ancestor_kinds(node: object, parent_map: dict[int, object], limit: int = 4) -> tuple[str, ...]:
    kinds: list[str] = []
    cur = parent_map.get(id(node))
    while cur is not None and len(kinds) < limit:
        kinds.append(cur.type)  # type: ignore[attr-defined]
        cur = parent_map.get(id(cur))
    return tuple(kinds)


def _norm_sig(node: object, max_nodes: int = 40) -> str:
    tokens: list[str] = []
    stack = [node]
    while stack and len(tokens) < max_nodes:
        cur = stack.pop()
        tokens.append(cur.type)  # type: ignore[attr-defined]
        for ch in reversed(cur.named_children):  # type: ignore[attr-defined]
            stack.append(ch)
    return hashlib.sha256(" ".join(tokens).encode("ascii")).hexdigest()


def _is_shadowed(name: str, node: object, parent_map: dict[int, object], source: bytes) -> bool:
    cur = parent_map.get(id(node))
    while cur is not None:
        if cur.type in _FUNCTION_TYPES:  # type: ignore[attr-defined]
            params = cur.child_by_field_name("parameters")  # type: ignore[attr-defined]
            if params is not None and name in _node_text(source, params):
                return True
        if cur.type in {"statement_block", "program"}:  # type: ignore[attr-defined]
            for ch in cur.named_children:  # type: ignore[attr-defined]
                if ch.type in {"lexical_declaration", "variable_declaration"}:
                    for decl in ch.named_children:
                        if decl.type == "variable_declarator":
                            nm = decl.child_by_field_name("name")
                            if nm is not None and _node_text(source, nm) == name:
                                return True
                elif ch.type == "function_declaration":
                    nm = ch.child_by_field_name("name")
                    if nm is not None and _node_text(source, nm) == name:
                        return True
        cur = parent_map.get(id(cur))
    return False


def _obs(
    *,
    unit: SourceUnit,
    rule_id: str,
    node: object,
    parent_map: dict[int, object],
    scope_labels: dict[int, str],
    severity: str,
    disposition: str,
    confidence: str,
    reason_code: str,
    facts: list[dict[str, Any]],
    extra_sig: str = "",
) -> dict[str, Any]:
    cat = load_catalog()["_rules_by_id"][rule_id]
    start = node.start_byte  # type: ignore[attr-defined]
    end = node.end_byte  # type: ignore[attr-defined]
    scope_id = _scope_path_for(node, parent_map, scope_labels)
    anc = _ancestor_kinds(node, parent_map)
    sig = _norm_sig(node) if not extra_sig else hashlib.sha256((_norm_sig(node) + ":" + extra_sig).encode("ascii")).hexdigest()
    return {
        "rule_id": rule_id,
        "rule_version": cat["version"],
        "ucqt_family": cat["ucqt_family"],
        "severity": severity,
        "disposition": disposition,
        "confidence": confidence,
        "confirmation_basis": "locally_verified" if disposition == "confirmed" else "deterministic_observation",
        "evidence_kind": "ast",
        "reason_code": reason_code,
        "action_code": cat["action_code"],
        "principles": list(cat.get("principles", [])),
        "path": unit.path,
        "source_sha256": unit.sha256,
        "start_byte": start,
        "end_byte": end,
        "start_line": _line_at(unit.content, start),
        "end_line": _line_at(unit.content, max(start, end - 1)),
        "scope_identity": scope_id,
        "ancestor_kinds": list(anc),
        "normalized_signature": sig,
        "facts": facts,
    }


def evaluate_ast_rules(
    unit: SourceUnit,
    nodes: list[tuple[object, int, bool, object | None]],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Run bounded P0/P1 deterministic AST rules in one pass and return (observations, opportunity_counts)."""
    parent_map: dict[int, object] = {}
    for node, _depth, _tern, parent in nodes:
        if parent is not None:
            parent_map[id(node)] = parent
    scope_labels = _build_scope_labels(nodes, parent_map, unit.content)
    catalog_rules = load_catalog()["_rules_by_id"]

    observations: list[dict[str, Any]] = []
    opps: dict[str, int] = defaultdict(int)
    opps["JS-COMPLEXITY-001"] = 1
    opps["JS-REDUNDANCY-001"] = 1
    opps["JS-RED-002"] = 1

    func_nodes: list[object] = []
    block_clone_buckets: dict[str, list[object]] = defaultdict(list)
    unreachable_spans: list[tuple[int, int]] = []
    has_dynamic_scope = False

    for node, _depth, has_ternary_ancestor, _parent in nodes:
        ntype = node.type  # type: ignore[attr-defined]
        if ntype == "with_statement":
            has_dynamic_scope = True
        if ntype == "call_expression":
            fn = node.child_by_field_name("function")  # type: ignore[attr-defined]
            args_node = node.child_by_field_name("arguments")  # type: ignore[attr-defined]
            if fn is not None and fn.type == "identifier":
                fn_name = _node_text(unit.content, fn)
                if fn_name in {"eval", "Function"}:
                    if fn_name == "eval":
                        has_dynamic_scope = True
                    if not _is_shadowed(fn_name, node, parent_map, unit.content):
                        observations.append(
                            _obs(
                                unit=unit,
                                rule_id="JS-SEC-001",
                                node=node,
                                parent_map=parent_map,
                                scope_labels=scope_labels,
                                severity="informational",
                                disposition="advisory",
                                confidence="high",
                                reason_code="DYNAMIC_CODE_EXECUTION_SINK",
                                facts=[{"fact_code": "AST_NODE_CONFIRMED", "value": True}, {"fact_code": "SHADOWING_ABSENT", "value": True}],
                                extra_sig=fn_name,
                            )
                        )
                elif fn_name in {"setTimeout", "setInterval"} and args_node is not None:
                    arg_children = [a for a in args_node.named_children if a.type != "comment"]
                    if arg_children and arg_children[0].type in {"string", "template_string"}:
                        if not _is_shadowed(fn_name, node, parent_map, unit.content):
                            observations.append(
                                _obs(
                                    unit=unit,
                                    rule_id="JS-SEC-001",
                                    node=node,
                                    parent_map=parent_map,
                                    scope_labels=scope_labels,
                                    severity="informational",
                                    disposition="advisory",
                                    confidence="high",
                                    reason_code="DYNAMIC_CODE_EXECUTION_SINK",
                                    facts=[{"fact_code": "AST_NODE_CONFIRMED", "value": True}, {"fact_code": "SHADOWING_ABSENT", "value": True}],
                                    extra_sig=fn_name,
                                )
                            )
            elif fn is not None and fn.type == "member_expression":
                obj = fn.child_by_field_name("object")
                prop = fn.child_by_field_name("property")
                prop_name = _node_text(unit.content, prop) if prop is not None else ""
                obj_name = _node_text(unit.content, obj) if obj is not None else ""
                if prop_name == "insertAdjacentHTML" or (obj_name == "document" and prop_name in {"write", "writeln"}):
                    observations.append(
                        _obs(
                            unit=unit,
                            rule_id="JS-SEC-002",
                            node=node,
                            parent_map=parent_map,
                            scope_labels=scope_labels,
                            severity="informational",
                            disposition="advisory",
                            confidence="medium",
                            reason_code="HTML_SINK_OBSERVED",
                            facts=[{"fact_code": "AST_NODE_CONFIRMED", "value": True}],
                            extra_sig=prop_name,
                        )
                    )
        if ntype == "new_expression":
            ctor = node.child_by_field_name("constructor")  # type: ignore[attr-defined]
            if ctor is not None and ctor.type == "identifier" and _node_text(unit.content, ctor) == "Function":
                if not _is_shadowed("Function", node, parent_map, unit.content):
                    observations.append(
                        _obs(
                            unit=unit,
                            rule_id="JS-SEC-001",
                            node=node,
                            parent_map=parent_map,
                            scope_labels=scope_labels,
                            severity="informational",
                            disposition="advisory",
                            confidence="high",
                            reason_code="DYNAMIC_CODE_EXECUTION_SINK",
                            facts=[{"fact_code": "AST_NODE_CONFIRMED", "value": True}, {"fact_code": "SHADOWING_ABSENT", "value": True}],
                            extra_sig="Function",
                        )
                    )
        if ntype == "assignment_expression":
            left = node.child_by_field_name("left")  # type: ignore[attr-defined]
            right = node.child_by_field_name("right")  # type: ignore[attr-defined]
            if left is not None and left.type == "member_expression" and right is not None:
                prop = left.child_by_field_name("property")
                if prop is not None and _node_text(unit.content, prop) in _HTML_SINKS and right.type not in {"string", "number"}:
                    observations.append(
                        _obs(
                            unit=unit,
                            rule_id="JS-SEC-002",
                            node=node,
                            parent_map=parent_map,
                            scope_labels=scope_labels,
                            severity="informational",
                            disposition="advisory",
                            confidence="medium",
                            reason_code="HTML_SINK_OBSERVED",
                            facts=[{"fact_code": "AST_NODE_CONFIRMED", "value": True}],
                            extra_sig=_node_text(unit.content, prop),
                        )
                    )
        if ntype == "ternary_expression" and has_ternary_ancestor:
            observations.append(
                _obs(
                    unit=unit,
                    rule_id="JS-COMPLEXITY-001",
                    node=node,
                    parent_map=parent_map,
                    scope_labels=scope_labels,
                    severity="informational",
                    disposition="advisory",
                    confidence="high",
                    reason_code="NESTED_CONDITIONAL_EXPRESSION",
                    facts=[{"fact_code": "AST_NODE_CONFIRMED", "value": True}],
                )
            )
        if ntype == "catch_clause":
            body = node.child_by_field_name("body")  # type: ignore[attr-defined]
            if body is not None:
                has_comment = any(c.type == "comment" for c in body.named_children)
                stmts = [c for c in body.named_children if c.type != "comment"]
                if not stmts and not has_comment:
                    observations.append(
                        _obs(
                            unit=unit,
                            rule_id="JS-ERR-001",
                            node=node,
                            parent_map=parent_map,
                            scope_labels=scope_labels,
                            severity="informational",
                            disposition="advisory",
                            confidence="high",
                            reason_code="EMPTY_CATCH_OBSERVED",
                            facts=[{"fact_code": "EMPTY_CATCH_BLOCK", "value": True}],
                        )
                    )
        if ntype == "statement_block":
            # JS-COR-001: direct unreachable executable statement after unconditional return/throw/break/continue
            terminated = False
            named = [c for c in node.named_children if c.type != "comment"]  # type: ignore[attr-defined]
            cor_disp = str(catalog_rules["JS-COR-001"].get("default_disposition", "advisory"))
            for child in named:
                if terminated:
                    if child.type in _HOISTED_OR_NON_EXEC:
                        continue
                    if child.type == "variable_declaration":
                        declarators = [d for d in child.named_children if d.type == "variable_declarator"]
                        if all(d.child_by_field_name("value") is None for d in declarators):
                            continue  # bare hoisted var binding without initializer
                    unreachable_spans.append((child.start_byte, node.end_byte))
                    observations.append(
                        _obs(
                            unit=unit,
                            rule_id="JS-COR-001",
                            node=child,
                            parent_map=parent_map,
                            scope_labels=scope_labels,
                            severity="minor",
                            disposition=cor_disp,
                            confidence="high",
                            reason_code="UNREACHABLE_STATEMENT_PROVEN",
                            facts=[{"fact_code": "UNREACHABLE_AFTER_TERMINATOR", "value": True}, {"fact_code": "HOISTING_EXCLUDED", "value": True}],
                        )
                    )
                    break
                if child.type in _TERMINATOR_TYPES:
                    terminated = True

            # JS-REDUNDANCY-001: repeated identical expression statements
            expr_groups: dict[str, list[object]] = defaultdict(list)
            for child in named:
                if child.type == "expression_statement":
                    raw_t = unit.content[child.start_byte : child.end_byte]
                    dig = hashlib.sha256(b" ".join(raw_t.split())).hexdigest()
                    expr_groups[dig].append(child)
            for grp in expr_groups.values():
                if len(grp) >= 2:
                    observations.append(
                        _obs(
                            unit=unit,
                            rule_id="JS-REDUNDANCY-001",
                            node=grp[1],
                            parent_map=parent_map,
                            scope_labels=scope_labels,
                            severity="informational",
                            disposition="advisory",
                            confidence="high",
                            reason_code="DUPLICATE_EXPRESSION_STATEMENT",
                            facts=[{"fact_code": "OCCURRENCE_COUNT", "value": len(grp)}],
                        )
                    )

            # JS-RED-002: bounded multi-statement block subtree clones
            if len(named) >= MIN_CLONE_STMTS and len(block_clone_buckets) < MAX_CLONE_CANDIDATES:
                sig = _norm_sig(node, max_nodes=60)
                block_clone_buckets[sig].append(node)

        if ntype in _FUNCTION_TYPES:
            func_nodes.append(node)

    # Emit JS-RED-002 clone groups (once per unique clone cluster)
    for sig, grp in block_clone_buckets.items():
        if len(grp) >= 2:
            observations.append(
                _obs(
                    unit=unit,
                    rule_id="JS-RED-002",
                    node=grp[0],
                    parent_map=parent_map,
                    scope_labels=scope_labels,
                    severity="informational",
                    disposition="advisory",
                    confidence="medium",
                    reason_code="DUPLICATE_SUBTREE_CANDIDATE",
                    facts=[{"fact_code": "OCCURRENCE_COUNT", "value": len(grp)}],
                    extra_sig=sig,
                )
            )

    # Function-level checks: JS-CMP-002, JS-EFF-001, JS-IDI-001, JS-ABS-001
    for fn in func_nodes:
        for rid in ("JS-COR-001", "JS-ERR-001", "JS-SEC-001", "JS-SEC-002", "JS-CMP-002", "JS-EFF-001", "JS-IDI-001"):
            opps[rid] += 1
        opps["JS-ABS-001"] += 1

        body = fn.child_by_field_name("body")  # type: ignore[attr-defined]
        if body is None:
            continue
        is_async = any(ch.type == "async" for ch in fn.children)  # type: ignore[attr-defined]
        branches = 0
        max_ctrl_depth = 0
        has_await = False
        loop_awaits: list[object] = []

        # Walk function body WITHOUT descending into nested functions
        fstack: list[tuple[object, int, bool]] = [(body, 0, False)]
        local_decls: list[tuple[str, object, object]] = []
        ident_uses: dict[str, int] = defaultdict(int)

        while fstack:
            cur, cdepth, in_loop = fstack.pop()
            ctype = cur.type  # type: ignore[attr-defined]
            if cur is not fn and ctype in _FUNCTION_TYPES:
                # Count identifier references inside nested closures conservatively
                cstack = [cur]
                while cstack:
                    sub = cstack.pop()
                    if sub.type == "identifier":
                        ident_uses[_node_text(unit.content, sub)] += 1
                    for sc in sub.named_children:
                        cstack.append(sc)
                continue
            if ctype in _BRANCH_TYPES:
                branches += 1
            next_depth = cdepth + (1 if ctype in _CONTROL_NEST_TYPES else 0)
            if next_depth > max_ctrl_depth:
                max_ctrl_depth = next_depth
            next_loop = in_loop or (ctype in _LOOP_TYPES)
            if ctype == "await_expression":
                has_await = True
                if in_loop:
                    loop_awaits.append(cur)
            if ctype == "lexical_declaration" and not has_dynamic_scope:
                for decl in cur.named_children:
                    if decl.type == "variable_declarator":
                        nm = decl.child_by_field_name("name")
                        val = decl.child_by_field_name("value")
                        if nm is not None and nm.type == "identifier" and val is not None and val.type in _PURE_LITERAL_TYPES:
                            local_decls.append((_node_text(unit.content, nm), nm, decl))
            if ctype == "identifier":
                ident_uses[_node_text(unit.content, cur)] += 1
            for ch in reversed(cur.named_children):
                fstack.append((ch, next_depth, next_loop))

        if branches > MAX_FUNCTION_BRANCHES or max_ctrl_depth >= MAX_CONTROL_NESTING:
            observations.append(
                _obs(
                    unit=unit,
                    rule_id="JS-CMP-002",
                    node=fn,
                    parent_map=parent_map,
                    scope_labels=scope_labels,
                    severity="informational",
                    disposition="advisory",
                    confidence="high",
                    reason_code="HIGH_FUNCTION_COMPLEXITY",
                    facts=[
                        {"fact_code": "BRANCH_COUNT", "value": branches},
                        {"fact_code": "CONTROL_NESTING_DEPTH", "value": max_ctrl_depth},
                    ],
                )
            )
        for aw in loop_awaits:
            observations.append(
                _obs(
                    unit=unit,
                    rule_id="JS-EFF-001",
                    node=aw,
                    parent_map=parent_map,
                    scope_labels=scope_labels,
                    severity="informational",
                    disposition="advisory",
                    confidence="high",
                    reason_code="SEQUENTIAL_AWAIT_IN_LOOP",
                    facts=[{"fact_code": "AST_NODE_CONFIRMED", "value": True}],
                )
            )
        if is_async and not has_await:
            observations.append(
                _obs(
                    unit=unit,
                    rule_id="JS-IDI-001",
                    node=fn,
                    parent_map=parent_map,
                    scope_labels=scope_labels,
                    severity="informational",
                    disposition="advisory",
                    confidence="high",
                    reason_code="ASYNC_WITHOUT_AWAIT",
                    facts=[{"fact_code": "AST_NODE_CONFIRMED", "value": True}],
                )
            )
        abs_disp = str(catalog_rules["JS-ABS-001"].get("default_disposition", "advisory"))
        if not has_dynamic_scope:
            for var_name, _nm_node, decl_node in local_decls:
                if var_name.startswith("_"):
                    continue
                if any(us <= decl_node.start_byte and decl_node.end_byte <= ue for us, ue in unreachable_spans):
                    continue  # Unreachable declaration is already represented by JS-COR-001 (single root cause)
                # Identifier appears once (only at its own declaration)
                if ident_uses.get(var_name, 0) == 1:
                    observations.append(
                        _obs(
                            unit=unit,
                            rule_id="JS-ABS-001",
                            node=decl_node,
                            parent_map=parent_map,
                            scope_labels=scope_labels,
                            severity="minor",
                            disposition=abs_disp,
                            confidence="high",
                            reason_code="UNUSED_LOCAL_BINDING_PROVEN",
                            facts=[
                                {"fact_code": "PURE_INITIALIZER_PROVEN", "value": True},
                                {"fact_code": "EXPORT_OR_DYNAMIC_SCOPE_ABSENT", "value": True},
                            ],
                            extra_sig=var_name,
                        )
                    )

    return observations, dict(opps)
