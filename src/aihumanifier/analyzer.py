# @codebase_provenance_JEO
"""Independent quality diagnostics and reviewable, non-mutating plans."""

from __future__ import annotations

import re
from collections import Counter

from . import __version__
from .contracts import AnalysisReport, FileAnalysis, Finding, InventoryResult, SourceUnit
from .security import CORE_MEMORY_LIMIT_BYTES, check_deadline, check_memory_budget
from .tree_sitter_adapter import analyze_javascript_ast

MAX_BRACE_NESTING_THRESHOLD = 6
MAX_FILE_LINES_THRESHOLD = 500

_CONTROL_WORDS = re.compile(
    rb"\b(?:if|else|switch|case|for|while|do|try|catch|finally|throw|return)\b"
)


def _lexical_metrics(source: bytes) -> dict[str, int]:
    """Return simple lexical counts; these are not AST or behavior claims."""
    text = source.decode("utf-8", errors="replace")
    return {
        "line_count": 0 if not text else text.count("\n") + (not text.endswith("\n")),
        "control_keyword_occurrences": len(_CONTROL_WORDS.findall(source)),
        "whitespace_tokens": len(text.split()),
    }


def _line_at(source: bytes, offset: int) -> int:
    return source.count(b"\n", 0, offset) + 1


def _scan_deep_brace_spans(source: bytes, *, threshold: int = MAX_BRACE_NESTING_THRESHOLD) -> list[tuple[int, int, int]]:
    """Find spans where brace depth reaches at least threshold, ignoring comments/strings."""
    spans: list[tuple[int, int, int]] = []
    n = len(source)
    i = 0
    depth = 0
    active_start: int | None = None
    active_max_depth = 0
    state = "code"
    quote = 0
    # Stack entries: ("template_text", None) or ("template_expr", brace_depth_at_entry)
    template_expr_depths: list[int] = []

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else -1

        if state == "line_comment":
            if ch == 10:  # \n
                state = "code"
            i += 1
            continue

        if state == "block_comment":
            if ch == 42 and nxt == 47:  # */
                state = "code"
                i += 2
            else:
                i += 1
            continue

        if state == "string":
            if ch == 92:  # backslash escape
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
            elif ch == 96:  # `
                state = "code"
                i += 1
            elif ch == 36 and nxt == 123:  # ${
                template_expr_depths.append(depth)
                depth += 1
                if depth >= threshold and active_start is None:
                    active_start = i
                if active_start is not None:
                    active_max_depth = max(active_max_depth, depth)
                state = "code"
                i += 2
            else:
                i += 1
            continue

        # state == "code"
        if ch == 47 and nxt == 47:  # //
            state = "line_comment"
            i += 2
            continue
        if ch == 47 and nxt == 42:  # /*
            state = "block_comment"
            i += 2
            continue
        if ch in (39, 34):  # ' or "
            state = "string"
            quote = ch
            i += 1
            continue
        if ch == 96:  # `
            state = "template"
            i += 1
            continue
        if ch == 123:  # {
            depth += 1
            if depth >= threshold and active_start is None:
                active_start = i
            if active_start is not None:
                active_max_depth = max(active_max_depth, depth)
            i += 1
            continue
        if ch == 125:  # }
            depth = max(0, depth - 1)
            if active_start is not None and depth < threshold:
                spans.append((active_start, i + 1, active_max_depth))
                active_start = None
                active_max_depth = 0
            if template_expr_depths and depth == template_expr_depths[-1]:
                template_expr_depths.pop()
                state = "template"
            i += 1
            continue
        i += 1

    if active_start is not None:
        spans.append((active_start, n, active_max_depth))
    return spans


def _lexical_structural_findings(unit: SourceUnit, lexical_metrics: dict[str, int]) -> tuple[Finding, ...]:
    """Produce deterministic, stdlib-only structural review signals labeled as lexical_structural."""
    findings: list[Finding] = []
    for start_byte, end_byte, peak_depth in _scan_deep_brace_spans(unit.content):
        findings.append(
            Finding(
                rule_id="JS-NESTING-001",
                rule_version="1.0.0",
                category="unnecessary_complexity",
                severity="info",
                path=unit.path,
                start_byte=start_byte,
                end_byte=end_byte,
                start_line=_line_at(unit.content, start_byte),
                end_line=_line_at(unit.content, max(start_byte, end_byte - 1)),
                evidence=f"brace nesting reached {peak_depth} levels (threshold {MAX_BRACE_NESTING_THRESHOLD}) in lexical scan",
                rationale="Deeply nested blocks increase cognitive load when tracking branch preconditions.",
                applicability="Deterministic lexical-structural brace scan outside strings and comments.",
                exceptions="Deeply nested configuration literals or callback pipelines may be intentional.",
                safety_risks="Flattening or extracting blocks can alter closures, evaluation order, or error handling.",
                remediation="Review whether early returns or helper extraction improve clarity while preserving interfaces and semantics.",
                evidence_kind="lexical_structural",
                confidence_limit="Lexical brace-depth evidence only; it does not establish AST semantics, runtime behavior, or authorship.",
            )
        )

    line_count = lexical_metrics["line_count"]
    if line_count > MAX_FILE_LINES_THRESHOLD:
        findings.append(
            Finding(
                rule_id="JS-FILE-SIZE-001",
                rule_version="1.0.0",
                category="unnecessary_complexity",
                severity="info",
                path=unit.path,
                start_byte=0,
                end_byte=unit.byte_count,
                start_line=1,
                end_line=line_count,
                evidence=f"file spans {line_count} lines (threshold {MAX_FILE_LINES_THRESHOLD})",
                rationale="Large modules can accumulate unrelated concerns that are harder to review safely.",
                applicability="Deterministic UTF-8 line count across committed JavaScript files.",
                exceptions="Generated data tables or cohesive protocol mappings may legitimately exceed 500 lines.",
                safety_risks="Splitting files without boundary analysis can introduce circular imports or alter module initialization.",
                remediation="Review module cohesion and boundaries; preserve exports, security checks, and initialization order.",
                evidence_kind="lexical_structural",
                confidence_limit="Line-count evidence only; file length alone does not imply poor design.",
            )
        )
    return tuple(findings)


def analyze_inventory(
    inventory: InventoryResult,
    *,
    deadline: float | None = None,
    memory_limit_bytes: int | None = CORE_MEMORY_LIMIT_BYTES,
    include_asbe: bool = False,
) -> AnalysisReport:
    files: list[FileAnalysis] = []
    findings: list[Finding] = []
    parser_states: Counter[str] = Counter()
    for unit in inventory.units:
        check_deadline(deadline)
        check_memory_budget(memory_limit_bytes)
        parse, ast_findings = analyze_javascript_ast(unit)
        metrics = _lexical_metrics(unit.content)
        lexical_findings = _lexical_structural_findings(unit, metrics)
        file_findings = tuple(ast_findings) + lexical_findings
        parser_states[parse.status] += 1
        findings.extend(file_findings)
        files.append(
            FileAnalysis(
                path=unit.path,
                source_sha256=unit.sha256,
                parse=parse,
                lexical_metrics=metrics,
                findings=file_findings,
            )
        )

    if not files:
        parser_capability = "no_eligible_files"
    elif parser_states == Counter({"ok": len(files)}):
        parser_capability = "tree_sitter_ast"
    else:
        parser_capability = "ast_with_explicit_lexical_fallback"

    asbe_payload = None
    if include_asbe:
        from .asbe import extract_inventory_asbe

        asbe_payload = extract_inventory_asbe(
            inventory,
            deadline=deadline,
            memory_limit_bytes=memory_limit_bytes,
        )

    limitations = (
        "Quality findings are independent of detector labels, score vectors, and thresholds.",
        "Lexical counts and lexical_structural findings are descriptive only and are not equivalent to AST analysis.",
        "A clean test result or parser success does not prove semantic equivalence or authorship.",
        "Naming, documentation accuracy, idioms, and repository conventions remain deferred without trusted contextual evidence.",
        "No source text is included in the report by default.",
    )
    return AnalysisReport(
        schema_version="0.1",
        tool_version=__version__,
        source_commit=inventory.source_commit,
        source_tree=inventory.source_tree,
        repository_name=inventory.repository_name,
        inventory=inventory.to_dict(),
        parser_capability=parser_capability,
        files=tuple(files),
        findings=tuple(findings),
        limitations=limitations,
        asbe=asbe_payload,
    )


def refinement_plan(report: AnalysisReport) -> dict[str, object]:
    """Turn evidence into suggestions only; this function cannot edit a checkout."""
    plans = []
    for index, finding in enumerate(report.findings, start=1):
        plans.append(
            {
                "plan_id": f"PLAN-{index:04d}",
                "rule_id": finding.rule_id,
                "category": finding.category,
                "severity": finding.severity,
                "source_commit": report.source_commit,
                "path": finding.path,
                "span": {
                    "start_byte": finding.start_byte,
                    "end_byte": finding.end_byte,
                    "start_line": finding.start_line,
                    "end_line": finding.end_line,
                },
                "evidence_kind": finding.evidence_kind,
                "evidence": finding.evidence,
                "rationale": finding.rationale,
                "exceptions": finding.exceptions,
                "safety_risks": finding.safety_risks,
                "confidence_limit": finding.confidence_limit,
                "proposal": finding.remediation,
                "requires_human_review": True,
                "behavior_preservation_status": "not_established",
                "preservation_checks": [
                    "verify runtime semantics and evaluation order remain unchanged",
                    "verify public module exports, function signatures, and error contracts are preserved",
                    "verify security checks, validation guards, and permission boundaries remain intact",
                    "preserve required copyright, license, and attribution notices",
                ],
                "required_before_acceptance": [
                    "review the exact candidate diff",
                    "run owner-approved regression commands against baseline and candidate",
                    "record candidate commit and validation evidence",
                ],
            }
        )
    return {
        "schema_version": "0.1",
        "source_commit": report.source_commit,
        "detector_feedback_used": False,
        "automatic_source_mutation": False,
        "behavior_preservation_status": "not_established",
        "plans": plans,
    }

