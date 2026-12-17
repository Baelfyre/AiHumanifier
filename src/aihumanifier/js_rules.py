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



def _call_parts(source: bytes, call: Any) -> tuple[str, str, list[Any]]:
    callee = call.child_by_field_name("function")
    if callee is None:
        return "", "", []
    receiver = ""
    if callee.type == "member_expression":
        obj = callee.child_by_field_name("object")
        prop = callee.child_by_field_name("property")
        receiver = _node_text(source, obj) if obj is not None else ""
        name = _node_text(source, prop) if prop is not None else ""
    elif callee.type == "identifier":
        name = _node_text(source, callee)
    else:
        return "", "", []
    args = call.child_by_field_name("arguments")
    return receiver, name, [a for a in args.named_children if a.type != "comment"] if args else []


def _reference(source: bytes, node: Any) -> str | None:
    if node.type == "identifier":
        return _node_text(source, node)
    if node.type == "member_expression":
        obj = node.child_by_field_name("object")
        prop = node.child_by_field_name("property")
        if obj is not None and prop is not None and obj.type in {"identifier", "this"} and prop.type == "property_identifier":
            return _node_text(source, obj) + "." + _node_text(source, prop)
    return None


def _listener_key(source: bytes, receiver: str, args: list[Any]) -> tuple[str, str, str, bool] | None:
    if len(args) < 2:
        return None
    event = args[0]
    if event.type != "string" and not (
        event.type == "template_string" and not any(ch.type == "template_substitution" for ch in event.named_children)
    ):
        return None
    callback = _reference(source, args[1])
    if callback is None:
        return None
    capture = False
    if len(args) >= 3:
        opt = args[2]
        if opt.type in {"true", "false"}:
            capture = opt.type == "true"
        elif opt.type == "object":
            for item in opt.named_children:
                if item.type == "comment":
                    continue
                if item.type != "pair":
                    return None
                key = item.child_by_field_name("key")
                val = item.child_by_field_name("value")
                if key is None or val is None:
                    return None
                if _node_text(source, key).strip(chr(34) + chr(39)) == "capture":
                    if val.type not in {"true", "false"}:
                        return None
                    capture = val.type == "true"
        else:
            return None
    return receiver, _node_text(source, args[0])[1:-1], callback, capture


def _has_signal_option(source: bytes, args: list[Any]) -> bool:
    if len(args) < 3 or args[2].type != "object":
        return False
    for item in args[2].named_children:
        if item.type == "pair":
            key = item.child_by_field_name("key")
            val = item.child_by_field_name("value")
            if key is not None and val is not None and _node_text(source, key).strip(chr(34) + chr(39)) == "signal":
                if val.type in {"identifier", "member_expression"}:
                    return True
    return False


def _detached_kind(source: bytes, stmt: Any, async_names: set[str]) -> tuple[Any, str] | None:
    children = [ch for ch in stmt.named_children if ch.type != "comment"]
    if len(children) != 1:
        return None
    expr = children[0]
    if expr.type == "new_expression":
        ctor = expr.child_by_field_name("constructor")
        if ctor is not None and ctor.type == "identifier" and _node_text(source, ctor) == "Promise":
            return expr, "new_Promise"
    elif expr.type == "call_expression":
        callee = expr.child_by_field_name("function")
        _, name, args = _call_parts(source, expr)
        if callee is not None and callee.type == "member_expression" and name == "then" and len(args) < 2:
            return expr, "unhandled_then"
        if callee is not None and callee.type == "identifier" and name in async_names:
            return expr, f"async_call:{name}"
    return None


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

    # Function-level checks: JS-CMP-002, JS-EFF-001, JS-IDI-001, JS-ABS-001, JS-LIF-001, JS-COR-002
    async_func_names: set[str] = set()
    for node, _depth, _tern, _parent in nodes:
        ntype = node.type  # type: ignore[attr-defined]
        if ntype == "function_declaration" and any(ch.type == "async" for ch in node.children):  # type: ignore[attr-defined]
            nm = node.child_by_field_name("name")  # type: ignore[attr-defined]
            if nm is not None:
                async_func_names.add(_node_text(unit.content, nm))
        elif ntype == "variable_declarator":
            nm = node.child_by_field_name("name")  # type: ignore[attr-defined]
            val = node.child_by_field_name("value")  # type: ignore[attr-defined]
            if nm is not None and val is not None and val.type in {"arrow_function", "function_expression"}:
                if any(ch.type == "async" for ch in val.children):
                    async_func_names.add(_node_text(unit.content, nm))

    _RESOURCE_ACQUIRE_PROPS = frozenset({"setInterval", "addEventListener", "createReadStream", "createWriteStream", "openSync"})
    # Function-level acquisitions only; one-shot timeouts are excluded.
    cleanup_names = {"clearInterval", "removeEventListener", "close", "closeSync", "destroy", "pipe", "end"}

    # Extend existing promise forms to module scope, without descending into functions.
    module_async_names: set[str] = set()
    for node, _depth, _tern, parent in nodes:
        if parent is None:
            continue
        if node.type == "function_declaration" and parent.type == "program" and any(ch.type == "async" for ch in node.children):
            nm = node.child_by_field_name("name")
            if nm is not None:
                module_async_names.add(_node_text(unit.content, nm))
        elif node.type == "variable_declarator" and parent.type in {"lexical_declaration", "variable_declaration"}:
            outer = parent_map.get(id(parent))
            val = node.child_by_field_name("value")
            nm = node.child_by_field_name("name")
            if outer is not None and outer.type == "program" and nm is not None and val is not None and val.type in {"arrow_function", "function_expression"} and any(ch.type == "async" for ch in val.children):
                module_async_names.add(_node_text(unit.content, nm))
    opps["JS-COR-002"] += 1
    for node, _depth, _tern, _parent in nodes:
        if node.type != "expression_statement":
            continue
        cur = parent_map.get(id(node))
        while cur is not None and cur.type not in _FUNCTION_TYPES and cur.type not in {"program", "class_declaration", "class_expression", "class_static_block", "generator_function", "generator_function_declaration"}:
            cur = parent_map.get(id(cur))
        if cur is None or cur.type != "program":
            continue
        found = _detached_kind(unit.content, node, module_async_names)
        if found is not None:
            dp_node, dp_kind = found
            observations.append(_obs(
                unit=unit, rule_id="JS-COR-002", node=dp_node, parent_map=parent_map,
                scope_labels=scope_labels, severity="informational", disposition="advisory",
                confidence="medium", reason_code="POTENTIAL_DETACHED_PROMISE",
                facts=[{"fact_code": "UNHANDLED_PROMISE_OBSERVED", "value": True}], extra_sig=dp_kind,
            ))

    for fn in func_nodes:
        for rid in (
            "JS-COR-001",
            "JS-COR-002",
            "JS-ERR-001",
            "JS-SEC-001",
            "JS-SEC-002",
            "JS-CMP-002",
            "JS-EFF-001",
            "JS-IDI-001",
            "JS-LIF-001",
        ):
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
        fstack: list[tuple[object, int, bool, object | None]] = [(body, 0, False, fn)]
        local_decls: list[tuple[str, object, object]] = []
        ident_uses: dict[str, int] = defaultdict(int)
        prop_uses: set[str] = set()
        returned_idents: set[str] = set()
        resource_acquisitions: list[tuple[str, object, str | None]] = []
        detached_promises: list[tuple[object, str]] = []
        listener_cleanup: set[tuple[str, str, str, bool]] = set()
        handle_cleanup: set[tuple[str, str, str | None]] = set()
        callback_cleanup: dict[tuple[int, int], tuple[set, set]] = {}
        callback_bindings: dict[str, list[tuple[int, int]]] = defaultdict(list)

        def record_cleanup(call: Any, listeners: set, handles: set) -> None:
            receiver, name, args = _call_parts(unit.content, call)
            if name == "removeEventListener":
                key = _listener_key(unit.content, receiver, args)
                if key is not None:
                    listeners.add(key)
            elif name in cleanup_names:
                handles.add((receiver, name, _reference(unit.content, args[0]) if args else None))
                handles.add((receiver, name, None))  # stream receiver form


        while fstack:
            cur, cdepth, in_loop, cur_parent = fstack.pop()
            ctype = cur.type  # type: ignore[attr-defined]
            if cur is not fn and ctype in _FUNCTION_TYPES:
                # Count references, but match cleanup only inside the directly
                # associated callback or a directly returned cleanup closure.
                key = (cur.start_byte, cur.end_byte)
                nested_listeners: set[tuple[str, str, str, bool]] = set()
                nested_handles: set[tuple[str, str, str | None]] = set()
                callback_cleanup[key] = (nested_listeners, nested_handles)
                name_node = None
                if ctype == "function_declaration" and cur_parent == body:
                    name_node = cur.child_by_field_name("name")
                elif cur_parent is not None and cur_parent.type == "variable_declarator":
                    decl = cur_parent.parent
                    if decl is not None and decl.parent == body:
                        name_node = cur_parent.child_by_field_name("name")
                if name_node is not None and name_node.type == "identifier":
                    callback_bindings[_node_text(unit.content, name_node)].append(key)
                cstack = [cur]
                while cstack:
                    sub = cstack.pop()
                    if sub.type == "identifier":
                        ident_uses[_node_text(unit.content, sub)] += 1
                    elif sub.type == "property_identifier":
                        prop_uses.add(_node_text(unit.content, sub))
                    if sub.type == "call_expression":
                        nested = sub.parent
                        while nested is not None and nested != cur and nested.type not in _FUNCTION_TYPES:
                            nested = nested.parent
                        if nested == cur:
                            record_cleanup(sub, nested_listeners, nested_handles)
                    for sc in sub.named_children:
                        cstack.append(sc)
                if cur_parent is not None and cur_parent.type == "return_statement":
                    listener_cleanup.update(nested_listeners)
                    handle_cleanup.update(nested_handles)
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
            if ctype == "return_statement":
                for rch in cur.named_children:
                    if rch.type == "identifier":
                        returned_idents.add(_node_text(unit.content, rch))
            if ctype == "lexical_declaration" and not has_dynamic_scope:
                for decl in cur.named_children:
                    if decl.type == "variable_declarator":
                        nm = decl.child_by_field_name("name")
                        val = decl.child_by_field_name("value")
                        if nm is not None and nm.type == "identifier" and val is not None and val.type in _PURE_LITERAL_TYPES:
                            local_decls.append((_node_text(unit.content, nm), nm, decl))
            if ctype == "call_expression":
                callee = cur.child_by_field_name("function")
                record_cleanup(cur, listener_cleanup, handle_cleanup)
                acq_name: str | None = None
                if callee is not None and callee.type == "identifier":
                    cname = _node_text(unit.content, callee)
                    if cname in _RESOURCE_ACQUIRE_PROPS:
                        acq_name = cname
                elif callee is not None and callee.type == "member_expression":
                    prop = callee.child_by_field_name("property")
                    if prop is not None:
                        pname = _node_text(unit.content, prop)
                        if pname in _RESOURCE_ACQUIRE_PROPS:
                            acq_name = pname
                if acq_name is not None:
                    pnode = cur_parent
                    if pnode is not None and pnode.type == "return_statement":
                        pass  # Ownership directly transferred via return
                    else:
                        bound_var: str | None = None
                        if pnode is not None and pnode.type == "variable_declarator":
                            bn = pnode.child_by_field_name("name")
                            if bn is not None and bn.type == "identifier":
                                bound_var = _node_text(unit.content, bn)
                        resource_acquisitions.append((acq_name, cur, bound_var))
            if ctype == "expression_statement":
                found = _detached_kind(unit.content, cur, async_func_names)
                if found is not None:
                    detached_promises.append(found)
            if ctype == "identifier":
                ident_uses[_node_text(unit.content, cur)] += 1
            elif ctype == "property_identifier":
                prop_uses.add(_node_text(unit.content, cur))
            for ch in reversed(cur.named_children):
                fstack.append((ch, next_depth, next_loop, cur))

        all_tokens = set(ident_uses) | prop_uses
        for acq_name, acq_node, bound_var in resource_acquisitions:
            if bound_var is not None and bound_var in returned_idents:
                continue  # Ownership transferred to caller
            receiver, _, args = _call_parts(unit.content, acq_node)
            matched = False
            callback = args[1] if acq_name == "addEventListener" and len(args) >= 2 else (
                args[0] if acq_name == "setInterval" and args else None
            )
            own_listeners, own_handles = set(), set()
            if callback is not None:
                cb_key = None
                if callback.type in _FUNCTION_TYPES:
                    cb_key = (callback.start_byte, callback.end_byte)
                elif callback.type == "identifier":
                    keys = callback_bindings.get(_node_text(unit.content, callback), [])
                    if len(keys) == 1:
                        cb_key = keys[0]
                if cb_key is not None:
                    own_listeners, own_handles = callback_cleanup.get(cb_key, (set(), set()))
            if acq_name == "addEventListener":
                key = _listener_key(unit.content, receiver, args)
                matched = (key is not None and (key in listener_cleanup or key in own_listeners)) or _has_signal_option(unit.content, args)
            elif bound_var is not None:
                if acq_name == "setInterval":
                    match = (receiver, "clearInterval", bound_var)
                    matched = match in handle_cleanup or match in own_handles
                elif acq_name == "openSync":
                    matched = any((receiver, name, bound_var) in handle_cleanup for name in ("closeSync", "close"))
                else:
                    methods = ("close", "destroy", "pipe") if acq_name == "createReadStream" else ("close", "destroy", "end")
                    matched = any((bound_var, name, None) in handle_cleanup for name in methods)
            if matched:
                continue
            observations.append(
                _obs(
                    unit=unit,
                    rule_id="JS-LIF-001",
                    node=acq_node,
                    parent_map=parent_map,
                    scope_labels=scope_labels,
                    severity="informational",
                    disposition="advisory",
                    confidence="medium",
                    reason_code="UNMATCHED_RESOURCE_ACQUISITION",
                    facts=[{"fact_code": "RESOURCE_ACQUISITION_OBSERVED", "value": True}],
                    extra_sig=acq_name,
                )
            )
        for dp_node, dp_kind in detached_promises:
            observations.append(
                _obs(
                    unit=unit,
                    rule_id="JS-COR-002",
                    node=dp_node,
                    parent_map=parent_map,
                    scope_labels=scope_labels,
                    severity="informational",
                    disposition="advisory",
                    confidence="medium",
                    reason_code="POTENTIAL_DETACHED_PROMISE",
                    facts=[{"fact_code": "UNHANDLED_PROMISE_OBSERVED", "value": True}],
                    extra_sig=dp_kind,
                )
            )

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


MAX_SCC_NODES = 5000
MAX_SCC_EDGES = 25000


def _unquote_js_string(raw: str) -> str | None:
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {"'", '"'}:
        return raw[1:-1]
    return None


def extract_static_imports(
    unit: SourceUnit,
    nodes: list[tuple[object, int, bool, object | None]],
) -> dict[str, Any]:
    """Extract bounded static local relative import/require specifiers and detect dynamic imports."""
    imports: list[tuple[str, int, int]] = []
    has_dynamic_import = False
    for node, _depth, _tern, _parent in nodes:
        ntype = node.type  # type: ignore[attr-defined]
        if ntype in {"import_statement", "export_statement"}:
            src = node.child_by_field_name("source")  # type: ignore[attr-defined]
            if src is not None and src.type == "string":
                spec = _unquote_js_string(_node_text(unit.content, src))
                if spec is not None and spec.startswith("."):
                    imports.append((spec, node.start_byte, node.end_byte))  # type: ignore[attr-defined]
        elif ntype == "call_expression":
            fn = node.child_by_field_name("function")  # type: ignore[attr-defined]
            args_n = node.child_by_field_name("arguments")  # type: ignore[attr-defined]
            if fn is not None and fn.type == "import":
                has_dynamic_import = True
            elif fn is not None and fn.type == "identifier" and _node_text(unit.content, fn) == "require":
                arg_items = [a for a in (args_n.named_children if args_n is not None else []) if a.type != "comment"]
                if len(arg_items) == 1 and arg_items[0].type == "string":
                    spec = _unquote_js_string(_node_text(unit.content, arg_items[0]))
                    if spec is not None and spec.startswith("."):
                        imports.append((spec, node.start_byte, node.end_byte))  # type: ignore[attr-defined]
                else:
                    has_dynamic_import = True
    return {
        "relative_imports": imports,
        "has_dynamic_import": has_dynamic_import,
    }


def _resolve_local_js_specifier(from_path: str, specifier: str, known_paths: set[str]) -> str | None:
    """Resolve a relative POSIX JS module specifier against audited repository paths."""
    from pathlib import PurePosixPath

    base_parts = list(PurePosixPath(from_path).parent.parts)
    for part in PurePosixPath(specifier).parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not base_parts:
                return None
            base_parts.pop()
        else:
            base_parts.append(part)
    if not base_parts:
        return None
    base = "/".join(base_parts)
    candidates = (
        base,
        f"{base}.js",
        f"{base}.mjs",
        f"{base}.cjs",
        f"{base}/index.js",
        f"{base}/index.mjs",
        f"{base}/index.cjs",
    )
    for cand in candidates:
        if cand in known_paths:
            return cand
    return None


def evaluate_static_import_graph_scc(
    units_by_path: dict[str, SourceUnit],
    imports_by_path: dict[str, dict[str, Any]],
    *,
    scope_incomplete: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run bounded iterative Tarjan SCC over in-scope static local JS imports for JS-ARC-001."""
    paths = sorted(units_by_path.keys())
    known_paths = set(paths)
    if not paths:
        return [], {"status": "not_applicable", "opportunities": 0, "reason": "empty_scope"}

    incomplete_context = bool(scope_incomplete)
    if len(paths) > MAX_SCC_NODES:
        incomplete_context = True
        paths = paths[:MAX_SCC_NODES]
        known_paths = set(paths)

    adj: dict[str, list[str]] = {p: [] for p in paths}
    edge_spans: dict[tuple[str, str], tuple[int, int]] = {}
    edge_count = 0

    for path in paths:
        info = imports_by_path.get(path)
        if info is None:
            incomplete_context = True
            continue
        if info.get("has_dynamic_import"):
            incomplete_context = True
        for spec, sb, eb in info.get("relative_imports", []):
            target = _resolve_local_js_specifier(path, spec, known_paths)
            if target is None:
                incomplete_context = True
                continue
            if edge_count >= MAX_SCC_EDGES:
                incomplete_context = True
                break
            if (path, target) not in edge_spans:
                adj[path].append(target)
                edge_spans[(path, target)] = (sb, eb)
                edge_count += 1

    # Iterative Tarjan SCC algorithm
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: set[str] = set()
    tarjan_stack: list[str] = []
    sccs: list[list[str]] = []

    for start in paths:
        if start in indices:
            continue
        call_stack: list[tuple[str, int]] = [(start, 0)]
        indices[start] = lowlink[start] = index_counter
        index_counter += 1
        tarjan_stack.append(start)
        on_stack.add(start)

        while call_stack:
            v, ni = call_stack[-1]
            neighbors = adj[v]
            if ni < len(neighbors):
                call_stack[-1] = (v, ni + 1)
                w = neighbors[ni]
                if w not in indices:
                    indices[w] = lowlink[w] = index_counter
                    index_counter += 1
                    tarjan_stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, 0))
                elif w in on_stack:
                    if indices[w] < lowlink[v]:
                        lowlink[v] = indices[w]
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlink[v] < lowlink[parent]:
                        lowlink[parent] = lowlink[v]
                if lowlink[v] == indices[v]:
                    comp: list[str] = []
                    while True:
                        w = tarjan_stack.pop()
                        on_stack.remove(w)
                        comp.append(w)
                        if w == v:
                            break
                    comp.sort()
                    if len(comp) >= 2 or (len(comp) == 1 and comp[0] in adj[comp[0]]):
                        sccs.append(comp)

    cat = load_catalog()["_rules_by_id"]["JS-ARC-001"]
    observations: list[dict[str, Any]] = []
    for comp in sorted(sccs, key=lambda c: c[0]):
        primary_path = comp[0]
        unit = units_by_path[primary_path]
        comp_set = set(comp)
        anchor_span: tuple[int, int] | None = None
        for dst in adj[primary_path]:
            if dst in comp_set and (primary_path, dst) in edge_spans:
                anchor_span = edge_spans[(primary_path, dst)]
                break
        sb, eb = anchor_span if anchor_span is not None else (0, max(1, min(unit.byte_count, 1)))
        sig = hashlib.sha256(("cycle:" + ",".join(comp)).encode("utf-8")).hexdigest()
        observations.append(
            {
                "rule_id": "JS-ARC-001",
                "rule_version": cat["version"],
                "ucqt_family": cat["ucqt_family"],
                "severity": "informational",
                "disposition": "advisory",
                "confidence": "high",
                "confirmation_basis": "deterministic_observation",
                "evidence_kind": "ast",
                "reason_code": "STATIC_IMPORT_CYCLE_OBSERVED",
                "action_code": cat["action_code"],
                "principles": list(cat.get("principles", [])),
                "path": primary_path,
                "source_sha256": unit.sha256,
                "start_byte": sb,
                "end_byte": eb,
                "start_line": _line_at(unit.content, sb),
                "end_line": _line_at(unit.content, max(sb, eb - 1)),
                "scope_identity": f"module:{primary_path}",
                "ancestor_kinds": ["program"],
                "normalized_signature": sig,
                "facts": [{"fact_code": "IMPORT_CYCLE_LENGTH", "value": len(comp)}],
            }
        )

    if incomplete_context:
        cov = {
            "status": "not_assessed",
            "opportunities": len(paths),
            "reason": "missing_dependency_context",
        }
    elif edge_count == 0 and len(paths) < 2:
        cov = {
            "status": "not_applicable",
            "opportunities": len(paths),
            "reason": "no_applicable_opportunities",
        }
    else:
        cov = {
            "status": "assessed",
            "opportunities": len(paths),
            "reason": "ast_evaluated",
        }
    return observations, cov
