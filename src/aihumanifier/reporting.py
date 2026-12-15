# @codebase_provenance_JEO
"""Safe JSON/Markdown rendering without source text or implicit overwrite."""

from __future__ import annotations

import html
import json
import math
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from .contracts import AnalysisReport
from .errors import InputError, ScopeError
from .security import (
    _any_reparse_component,
    has_secret_indicator,
    is_reparse_or_symlink,
    safe_repo_path,
)

MAX_REPORT_BYTES = 4 * 1_048_576
MAX_FREE_TEXT_CHARS = 1024
MAX_JSON_NESTING_DEPTH = 32
MAX_JSON_NODE_COUNT = 250_000
_FORBIDDEN_REPORT_KEYS = frozenset({
    "source_code",
    "raw_source",
    "source_text",
    "code_snippet",
    "source_content",
    "raw_code",
    "file_content",
    "blob_content",
    "code_excerpt",
    "source_excerpt",
})
_DISALLOWED_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_ANY_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_KEY_CANONICAL_RE = re.compile(r"[^a-z0-9]+")
_HEX_COMMIT_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_HEX_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_RUN_ID_RE = re.compile(r"^[0-9a-f]{16,64}$")
_SOURCE_BEARING_PATTERNS = (
    re.compile(r"```"),
    re.compile(r"\bfunction\s*\*?\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\([^)]*\)\s*\{"),
    re.compile(r"\b(?:const|let|var)\s+[A-Za-z_$][A-Za-z0-9_$]*\s*="),
    re.compile(r"\bimport\s+(?:[^;'\"]+?\s+from\s+)?['\"][^'\"]+['\"]"),
    re.compile(r"\bexport\s+(?:default|const|let|var|function|class)\b"),
    re.compile(r"\bmodule\.exports\s*="),
    re.compile(r"\brequire\s*\(\s*['\"][^'\"]+['\"]\s*\)"),
    re.compile(r"\bclass\s+[A-Za-z_$][A-Za-z0-9_$]*(?:\s+extends\s+[A-Za-z_$][A-Za-z0-9_$]*)?\s*\{"),
    re.compile(r"=>\s*\{"),
    re.compile(r"\breturn\s+[^;]{1,200};"),
    re.compile(r"[;{}]\s*(?:if|for|while|switch|try|catch|return|const|let|var|function)\b"),
)
_TOOL_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:\.(?:dev|a|b|rc)[0-9]+)?$")
_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_PARSE_STATUSES = frozenset({
    "ok",
    "lexical_fallback",
    "partial_parse",
    "timeout",
    "depth_limit",
    "node_limit",
})
_PARSE_PARSERS = frozenset({"tree-sitter-javascript"})
_PARSE_MESSAGES_EXACT = frozenset({
    "optional parser extra is not installed",
    "parse exceeded its time budget; lexical metrics only",
    "syntax traversal exceeded its time budget",
    "syntax tree exceeded its depth budget; lexical metrics only",
    "syntax tree exceeded its node budget; lexical metrics only",
    "syntax tree exceeded its node budget",
    "parser recovered from malformed or partial JavaScript; AST findings suppressed",
    "syntax analysis exceeded its time budget",
})
_PARSE_MESSAGE_PATTERNS = (
    re.compile(r"^source exceeds the [0-9]{1,9}-byte AST limit$"),
    re.compile(r"^optional parser could not initialize \([A-Za-z][A-Za-z0-9_]{0,63}\)$"),
    re.compile(r"^parser rejected the input \([A-Za-z][A-Za-z0-9_]{0,63}\)$"),
)
_RULE_IDS = frozenset({
    "JS-COMPLEXITY-001",
    "JS-REDUNDANCY-001",
    "JS-NESTING-001",
    "JS-FILE-SIZE-001",
    "JS-NAMING-001",
    "JS-DOCUMENTATION-001",
    "JS-IDIOM-001",
    "JS-CONVENTION-001",
})
_RULE_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
_CATEGORIES = frozenset({
    "unnecessary_complexity",
    "redundancy",
    "meaningful_naming",
    "documentation_accuracy",
    "idiomatic_patterns",
    "repository_conventions",
})
_SEVERITIES = frozenset({"info"})
_EVIDENCE_KINDS = frozenset({"ast", "lexical_structural"})
_FINDING_EVIDENCE_PATTERNS = (
    re.compile(r"^nested conditional expression confirmed by the JavaScript AST$"),
    re.compile(r"^identical expression statement also occurs on line [1-9][0-9]{0,7}$"),
    re.compile(r"^brace nesting reached [1-9][0-9]{0,7} levels \(threshold [1-9][0-9]{0,7}\) in lexical scan$"),
    re.compile(r"^file spans [1-9][0-9]{0,7} lines \(threshold [1-9][0-9]{0,7}\)$"),
)
_FINDING_RATIONALES = frozenset({
    "Nested choices can be harder to scan, so review whether the surrounding control flow remains clear.",
    "Exact repetition in one statement block can be reviewed for accidental duplication.",
    "Deeply nested blocks increase cognitive load when tracking branch preconditions.",
    "Large modules can accumulate unrelated concerns that are harder to review safely.",
    "A conditional expression contains another conditional expression. Nested choices can be harder to scan, but this is a review signal rather than proof of poor design.",
    "Two identical expression statements occur in the same statement block.",
    "A brace-delimited block reaches a nesting depth of 6 or more levels, which can make control flow harder to follow.",
    "The file exceeds 500 lines, which may indicate mixed responsibilities or a candidate for modular review.",
})
_FINDING_APPLICABILITIES = frozenset({
    "Applies only to this AST-confirmed nested conditional expression.",
    "Applies to exact expression-statement text after whitespace normalization.",
    "Deterministic lexical-structural brace scan outside strings and comments.",
    "Deterministic UTF-8 line count across committed JavaScript files.",
    "AST-confirmed JavaScript conditional expressions only.",
    "AST-confirmed exact statement text after whitespace normalization; string and comment content remain significant.",
    "Deterministic lexical-structural brace scan outside string literals, template text, and comments.",
    "Deterministic UTF-8 line count across committed JavaScript source files.",
})
_FINDING_EXCEPTIONS = frozenset({
    "Compact expressions may match project style or make a simple mapping clearer.",
    "Compact expressions may match the surrounding project style or make a simple mapping clearer.",
    "Repeated logging, assertions, security checks, cleanup, or deliberately repeated calls may be intentional.",
    "Deeply nested configuration literals or callback pipelines may be intentional.",
    "Deeply nested object configurations, switch/callback structures, or state machines may be idiomatic in local modules.",
    "Generated data tables or cohesive protocol mappings may legitimately exceed 500 lines.",
    "Generated lookup tables, protocol definitions, or tightly cohesive state tables may reasonably span more than 500 lines.",
})
_FINDING_SAFETY_RISKS = frozenset({
    "Changing branch order can change evaluation order, side effects, or null handling.",
    "Splitting or reordering branches can change evaluation order, side effects, or null handling.",
    "Removing a repeated statement can remove a side effect, audit record, validation, or required ordering.",
    "Flattening or extracting blocks can alter closures, evaluation order, or error handling.",
    "Extracting helper functions or inverting conditions can alter closure bindings, evaluation order, or exception flow.",
    "Splitting files without boundary analysis can introduce circular imports or alter module initialization.",
    "Splitting a module carelessly can introduce circular imports, break exports, or alter module initialization order.",
})
_FINDING_REMEDIATIONS = frozenset({
    "Review readability and branch evaluation in context; no automatic fix is proposed.",
    "Check whether the repeated effects are intentional; no automatic fix is proposed.",
    "Review whether early returns or helper extraction improve clarity while preserving interfaces and semantics.",
    "Review module cohesion and boundaries; preserve exports, security checks, and initialization order.",
})
_FINDING_CONFIDENCE_LIMITS = frozenset({
    "Structural evidence only; it does not establish behavior, quality, or authorship.",
    "Lexical brace-depth evidence only; it does not establish AST semantics, runtime behavior, or authorship.",
    "Line-count evidence only; file length alone does not imply poor design.",
})
_DETECTOR_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_DETECTOR_SOURCE_RE = re.compile(r"^https://(?:huggingface\.co|github\.com)/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_DETECTOR_REASONS = frozenset({
    "checkpoint, official inference contract, label mapping, pooling, and runtime are not qualified in this candidate",
    "checkpoint and official inference semantics have not been reverified or loaded",
    "archived GPL-3.0 comparator; separate installation and licensing review are pending",
})
_CANONICAL_LIMITATIONS = frozenset({
    "Quality findings are independent of detector labels, score vectors, and thresholds.",
    "Lexical counts and lexical_structural findings are descriptive only and are not equivalent to AST analysis.",
    "A clean test result or parser success does not prove semantic equivalence or authorship.",
    "Naming, documentation accuracy, idioms, and repository conventions remain deferred without trusted contextual evidence.",
    "No source text is included in the report by default.",
})
_ASBE_RENDER_STATUS = "metadata_only; no rendered context is authorized or verified"
_ASBE_EXTRACTION_MODES = frozenset({"tree_sitter_ast", "lexical_fallback"})
_ASBE_BLOCK_ID_RE = re.compile(r"^[0-9a-f]{24}$")
_ASBE_BLOCK_KIND_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_ASBE_SYMBOL_HASH_RE = re.compile(r"^[0-9a-f]{16}$")
_ASBE_TOKENIZERS = frozenset({"deterministic_js_lexical_estimator_v1", "explicit_exact_tokenizer"})
_ASBE_SEGMENT_ID_RE = re.compile(r"^SEG-[0-9]{4,8}$")
_CONTEXT_QUAL_MODE = "synthetic_in_memory_metrics_only"
_PLAN_ID_RE = re.compile(r"^PLAN-[0-9]{4,8}$")
_PRESERVATION_STATUS = "not_established"
_CANONICAL_PRESERVATION_CHECKS = frozenset({
    "verify runtime semantics and evaluation order remain unchanged",
    "verify public module exports, function signatures, and error contracts are preserved",
    "verify security checks, validation guards, and permission boundaries remain intact",
    "preserve required copyright, license, and attribution notices",
})
_CANONICAL_REQUIRED_BEFORE_ACCEPTANCE = frozenset({
    "review the exact candidate diff",
    "run owner-approved regression commands against baseline and candidate",
    "record candidate commit and validation evidence",
})
_VALIDATION_CLAIM_LIMIT = (
    "This reports supplied evidence; it does not execute commands or independently prove behavior preservation."
)
_VALIDATION_CHECK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
_VALIDATION_COMMAND_RE = re.compile(r"^[A-Za-z0-9_./:=,@ +-]{1,256}$")
_VALIDATION_ENV_RE = re.compile(r"^[A-Za-z0-9_./:() +-]{1,128}$")
_COMPARISON_GROUND_TRUTH_STATUS = "not_supplied"
_COMPARISON_INTERPRETATION = (
    "Raw-label agreement only; agreement is not accuracy, authorship evidence, or calibration."
)
_COMPARISON_THRESHOLD_SENSITIVITY = (
    "not_computed; detector-specific threshold semantics must be explicitly qualified."
)
_COMPARISON_SIDE_RE = re.compile(r"^(?:left|right):[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_MD_ESCAPE_TABLE = str.maketrans({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#x27;",
    "\\": "&#92;",
    "|": "&#124;",
    "`": "&#96;",
    "[": "&#91;",
    "]": "&#93;",
    "(": "&#40;",
    ")": "&#41;",
    "!": "&#33;",
    "*": "&#42;",
    "_": "&#95;",
    "~": "&#126;",
    "#": "&#35;",
    ":": "&#58;",
})
_KNOWN_SKIP_REASONS = frozenset({
    "not_javascript_source",
    "vendor_or_build_output",
    "intentionally_invalid_fixture",
    "minified_or_generated",
    "invalid_path_encoding",
    "unsafe_path",
    "outside_authorized_path_scope",
    "symlink_submodule_or_non_regular",
    "oversized",
    "total_size_budget",
    "binary",
    "invalid_encoding",
    "secret_indicator",
})
_PARSER_CAPABILITIES = frozenset({"no_eligible_files", "tree_sitter_ast", "ast_with_explicit_lexical_fallback"})
_INVENTORY_MODES = frozenset({"full", "sampled"})
_TOKEN_COUNT_KINDS = frozenset({"estimated", "exact"})
_DETECTOR_STATUSES = frozenset({"available", "unavailable", "error", "abstained"})
_VALIDATION_STATUSES = frozenset({"PASS", "INCOMPLETE_OR_FAILED"})
_VALIDATION_CHECK_STATUSES = frozenset({"passed", "failed", "skipped", "not_run"})
_RELATION_KINDS = frozenset({"references_symbol", "imports_module"})
_RENDER_STATUSES = frozenset({"metadata_only", "degraded_oversize"})

_ANALYSIS_REQUIRED_KEYS = frozenset({
    "schema_version", "tool_version", "source", "inventory", "parser_capability",
    "files", "findings", "detectors", "limitations",
})
_ANALYSIS_OPTIONAL_KEYS = frozenset({"asbe"})
_SOURCE_KEYS = frozenset({"commit", "tree", "repository_name"})
_INVENTORY_KEYS = frozenset({
    "repository_name", "source_commit", "source_tree", "mode", "eligible_files",
    "selected_files", "total_bytes", "source_read_bytes", "authorization_scope_id",
    "whitespace_tokens", "skipped", "budget_limited", "entries",
    "working_tree_clean_before", "working_tree_clean_after",
    "working_tree_fingerprint_before", "working_tree_fingerprint_after",
})
_INVENTORY_ENTRY_KEYS = frozenset({"path", "sha256", "byte_count", "whitespace_tokens"})
_FILE_KEYS = frozenset({"path", "source_sha256", "parse", "lexical_metrics", "findings"})
_PARSE_KEYS = frozenset({
    "status", "parser", "node_count", "max_depth", "function_count",
    "decision_node_count", "has_parse_errors", "message",
})
_LEXICAL_KEYS = frozenset({"line_count", "control_keyword_occurrences", "whitespace_tokens"})
_FINDING_KEYS = frozenset({
    "rule_id", "rule_version", "category", "severity", "path",
    "start_byte", "end_byte", "start_line", "end_line",
    "evidence", "rationale", "applicability", "exceptions",
    "safety_risks", "remediation", "evidence_kind", "confidence_limit",
})
_DETECTOR_REQUIRED_KEYS = frozenset({"id", "source", "revision", "status", "reason"})
_DETECTOR_OPTIONAL_KEYS = frozenset({"expected_checkpoint_sha256"})
_ASBE_REQUIRED_KEYS = frozenset({
    "enabled", "render_status", "limits", "token_count_summary",
    "total_blocks", "total_segments", "coverage_verified_all", "files",
})
_ASBE_OPTIONAL_KEYS = frozenset({"context_qualification"})
_ASBE_LIMITS_KEYS = frozenset({
    "dependency_hops", "dependency_nodes_per_block", "dependency_edges_per_block",
    "context_bytes_per_block", "target_tokens",
})
_ASBE_TOKEN_SUMMARY_KEYS = frozenset({"count_kind", "estimated_tokens", "exact_tokens"})
_ASBE_FILE_KEYS = frozenset({
    "path", "source_sha256", "extraction_mode", "source_bytes",
    "covered_bytes", "coverage_verified", "blocks", "segments",
})
_ASBE_BLOCK_KEYS = frozenset({
    "block_id", "path", "kind", "start_byte", "end_byte", "start_line", "end_line",
    "byte_count", "content_sha256", "defined_symbol_hashes", "referenced_symbol_hashes",
    "tokens", "dependency_context",
})
_ASBE_BLOCK_TOKEN_KEYS = frozenset({"estimated_tokens", "exact_tokens", "active_count", "count_kind", "tokenizer"})
_ASBE_DEP_CONTEXT_KEYS = frozenset({
    "hops_limit", "nodes_limit", "edges_limit", "context_bytes_limit",
    "node_count", "edge_count", "context_bytes", "truncated", "nodes", "edges",
})
_ASBE_NODE_KEYS = frozenset({"block_id", "path", "hop", "byte_count"})
_ASBE_EDGE_KEYS = frozenset({"from_block_id", "to_block_id", "relation"})
_ASBE_SEGMENT_KEYS = frozenset({
    "segment_id", "path", "start_byte", "end_byte", "byte_count", "block_ids",
    "target_tokens", "exceeds_target_tokens", "render_status", "renderable",
    "rendered_budget_verified", "tokens",
})
_CONTEXT_QUAL_KEYS = frozenset({
    "qualification_mode", "selected_bytes", "selected_blocks",
    "estimated_tokens", "count_kind", "exact_tokens", "model_delivery",
})
_REFINEMENT_KEYS = frozenset({
    "schema_version", "source_commit", "detector_feedback_used",
    "automatic_source_mutation", "behavior_preservation_status", "plans",
})
_REFINEMENT_PLAN_KEYS = frozenset({
    "plan_id", "rule_id", "category", "severity", "source_commit", "path", "span",
    "evidence_kind", "evidence", "rationale", "exceptions", "safety_risks",
    "confidence_limit", "proposal", "requires_human_review",
    "behavior_preservation_status", "preservation_checks", "required_before_acceptance",
})
_SPAN_KEYS = frozenset({"start_byte", "end_byte", "start_line", "end_line"})
_VALIDATION_KEYS = frozenset({
    "schema_version", "candidate_commit", "checks", "counts",
    "status", "commands_executed_by_aihumanifier", "claim_limit",
})
_VALIDATION_CHECK_KEYS = frozenset({
    "id", "command", "status", "exit_code", "environment", "stdout_sha256", "stderr_sha256",
})
_VALIDATION_COUNTS_KEYS = frozenset({"passed", "failed", "skipped_or_not_run"})
_COMPARISON_KEYS = frozenset({
    "schema_version", "comparison_id", "source_commit", "pairs",
    "ground_truth_status", "accuracy_metrics", "interpretation", "threshold_sensitivity",
})
_COMPARISON_PAIR_KEYS = frozenset({
    "left", "right", "matched_regions", "available_on_both",
    "same_raw_label", "raw_label_agreement_fraction",
})


def _sanitize_string(text: str) -> str:
    if _SURROGATE_RE.search(text):
        raise ScopeError("report sanitization blocked lone Unicode surrogate")
    try:
        encoded = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ScopeError("report sanitization blocked invalid Unicode string") from exc
    if has_secret_indicator(encoded):
        raise ScopeError("report sanitization blocked a potential secret indicator")
    return _DISALLOWED_CONTROL_RE.sub("", text)


def _canonical_key(raw_key: str) -> str:
    return _KEY_CANONICAL_RE.sub("_", raw_key.strip().lower()).strip("_")


def sanitize_report_data(
    value: Any,
    *,
    max_depth: int = MAX_JSON_NESTING_DEPTH,
    max_nodes: int = MAX_JSON_NODE_COUNT,
) -> Any:
    """Iteratively reject circular/deep/oversized structures, forbidden keys, non-finite floats, and secrets."""
    if max_depth < 1 or max_nodes < 1:
        raise ScopeError("invalid sanitization bounds")

    active_ids: set[int] = set()
    node_count = 0
    result: Any = None
    stack: list[tuple[Any, ...]] = [("enter", value, 1, None, None)]

    while stack:
        frame = stack.pop()
        if frame[0] == "exit":
            _, obj_id, parent_container, parent_key, built = frame
            active_ids.discard(obj_id)
            if parent_container is None:
                result = built
            else:
                parent_container[parent_key] = built
            continue

        _, current, depth, parent_container, parent_key = frame
        node_count += 1
        if node_count > max_nodes:
            raise ScopeError(f"report sanitization blocked oversized structure (> {max_nodes} nodes)")

        if isinstance(current, dict):
            obj_id = id(current)
            if obj_id in active_ids:
                raise ScopeError("report sanitization blocked circular reference")
            if depth > max_depth:
                raise ScopeError(f"report sanitization blocked nesting depth > {max_depth}")
            active_ids.add(obj_id)
            new_dict: dict[str, Any] = {}
            stack.append(("exit", obj_id, parent_container, parent_key, new_dict))
            items = list(current.items())
            for raw_key, item in reversed(items):
                if not isinstance(raw_key, str):
                    raise ScopeError("report sanitization requires string keys")
                if not raw_key or raw_key != raw_key.strip() or _ANY_CONTROL_RE.search(raw_key):
                    raise ScopeError("report sanitization blocked malformed key")
                if _SURROGATE_RE.search(raw_key):
                    raise ScopeError("report sanitization blocked lone Unicode surrogate")
                try:
                    encoded_key = raw_key.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise ScopeError("report sanitization blocked invalid Unicode key") from exc
                if has_secret_indicator(encoded_key):
                    raise ScopeError("report sanitization blocked a potential secret indicator")
                canonical = _canonical_key(raw_key)
                if not canonical or canonical in _FORBIDDEN_REPORT_KEYS:
                    raise ScopeError(f"report sanitization blocked forbidden source field '{raw_key}'")
                stack.append(("enter", item, depth + 1, new_dict, raw_key))
            continue

        if isinstance(current, (list, tuple)):
            obj_id = id(current)
            if obj_id in active_ids:
                raise ScopeError("report sanitization blocked circular reference")
            if depth > max_depth:
                raise ScopeError(f"report sanitization blocked nesting depth > {max_depth}")
            active_ids.add(obj_id)
            new_list: list[Any] = [None] * len(current)
            stack.append(("exit", obj_id, parent_container, parent_key, new_list))
            for idx in range(len(current) - 1, -1, -1):
                stack.append(("enter", current[idx], depth + 1, new_list, idx))
            continue

        if isinstance(current, str):
            sanitized_val: Any = _sanitize_string(current)
        elif isinstance(current, float):
            if not math.isfinite(current):
                raise ScopeError("report sanitization blocked non-finite float")
            sanitized_val = current
        elif type(current) is int:
            if current.bit_length() > 14_000:
                try:
                    str(current)
                except ValueError as exc:
                    raise ScopeError("report sanitization blocked oversized integer") from exc
            sanitized_val = current
        else:
            sanitized_val = current

        if parent_container is None:
            result = sanitized_val
        else:
            parent_container[parent_key] = sanitized_val

    return result


def _validate_free_text(value: Any, field_name: str, *, allow_none: bool = False) -> str | None:
    if value is None and allow_none:
        return None
    if not isinstance(value, str):
        raise ScopeError(f"report field '{field_name}' must be a string")
    if "\n" in value or "\r" in value:
        raise ScopeError(f"report sanitization blocked multiline text in field '{field_name}'")
    if len(value) > MAX_FREE_TEXT_CHARS:
        raise ScopeError(f"report sanitization blocked oversized text in field '{field_name}'")
    for pattern in _SOURCE_BEARING_PATTERNS:
        if pattern.search(value):
            raise ScopeError(f"report sanitization blocked source-bearing text in field '{field_name}'")
    return value


def _req_str(value: Any, field_name: str, *, allow_empty: bool = False, allow_none: bool = False) -> str | None:
    if value is None and allow_none:
        return None
    if not isinstance(value, str) or (not allow_empty and not value):
        raise ScopeError(f"report field '{field_name}' must be a string")
    return value


def _req_int(value: Any, field_name: str, *, min_value: int = 0, allow_none: bool = False) -> int | None:
    if value is None and allow_none:
        return None
    if type(value) is not int or value < min_value:
        raise ScopeError(f"report field '{field_name}' must be an integer >= {min_value}")
    return value


def _req_bool(value: Any, field_name: str, *, allow_none: bool = False) -> bool | None:
    if value is None and allow_none:
        return None
    if type(value) is not bool:
        raise ScopeError(f"report field '{field_name}' must be a boolean")
    return value


def _req_hex(value: Any, field_name: str, *, commit: bool = False, allow_none: bool = False) -> str | None:
    if value is None and allow_none:
        return None
    pattern = _HEX_COMMIT_RE if commit else _HEX_SHA256_RE
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ScopeError(f"report field '{field_name}' must be a valid hex digest")
    return value


def _req_repo_path(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not safe_repo_path(value):
        raise ScopeError(f"report field '{field_name}' must be a safe repository path")
    return value


def _req_exact_keys(obj: Any, required: frozenset[str], label: str, *, optional: frozenset[str] = frozenset()) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ScopeError(f"report section '{label}' must be an object")
    keys = set(obj)
    missing = required - keys
    extra = keys - (required | optional)
    if missing or extra:
        raise ScopeError(f"report schema violation in '{label}'")
    return obj


def _req_enum(value: Any, allowed: frozenset[str], field_name: str, *, allow_none: bool = False) -> str | None:
    if value is None and allow_none:
        return None
    if not isinstance(value, str) or value not in allowed:
        raise ScopeError(f"report field '{field_name}' has an untrusted or unsupported value")
    return value


def _req_pattern(
    value: Any,
    pattern: re.Pattern[str],
    field_name: str,
    *,
    max_len: int | None = None,
    allow_none: bool = False,
) -> str | None:
    if value is None and allow_none:
        return None
    if not isinstance(value, str) or (max_len is not None and len(value) > max_len) or not pattern.fullmatch(value):
        raise ScopeError(f"report field '{field_name}' does not match its required format")
    return value


def _req_repo_name(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or value in {".", "..", ".git"} or not _REPO_NAME_RE.fullmatch(value):
        raise ScopeError(f"report field '{field_name}' must be a safe repository identifier")
    return value


def _req_parse_message(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ScopeError(f"report field '{field_name}' must be a string")
    if value in _PARSE_MESSAGES_EXACT or any(p.fullmatch(value) for p in _PARSE_MESSAGE_PATTERNS):
        return value
    raise ScopeError(f"report field '{field_name}' has an untrusted parser message")


def _req_finding_evidence(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not any(p.fullmatch(value) for p in _FINDING_EVIDENCE_PATTERNS):
        raise ScopeError(f"report field '{field_name}' has an untrusted finding evidence string")
    return value


def _validate_finding_fields(obj: dict[str, Any], label: str, *, remediation_key: str) -> None:
    _req_enum(obj["rule_id"], _RULE_IDS, f"{label}.rule_id")
    if "rule_version" in obj:
        _req_pattern(obj["rule_version"], _RULE_VERSION_RE, f"{label}.rule_version", max_len=16)
    _req_enum(obj["category"], _CATEGORIES, f"{label}.category")
    _req_enum(obj["severity"], _SEVERITIES, f"{label}.severity")
    _req_enum(obj["evidence_kind"], _EVIDENCE_KINDS, f"{label}.evidence_kind")
    _req_repo_path(obj["path"], f"{label}.path")
    _req_finding_evidence(obj["evidence"], f"{label}.evidence")
    _req_enum(obj["rationale"], _FINDING_RATIONALES, f"{label}.rationale")
    _req_enum(obj["applicability"], _FINDING_APPLICABILITIES, f"{label}.applicability") if "applicability" in obj else None
    _req_enum(obj["exceptions"], _FINDING_EXCEPTIONS, f"{label}.exceptions")
    _req_enum(obj["safety_risks"], _FINDING_SAFETY_RISKS, f"{label}.safety_risks")
    _req_enum(obj[remediation_key], _FINDING_REMEDIATIONS, f"{label}.{remediation_key}", allow_none=True)
    _req_enum(obj["confidence_limit"], _FINDING_CONFIDENCE_LIMITS, f"{label}.confidence_limit")


def _validate_finding_item(item: Any, label: str) -> None:
    obj = _req_exact_keys(item, _FINDING_KEYS, label)
    for k in ("start_byte", "end_byte", "start_line", "end_line"):
        _req_int(obj[k], f"{label}.{k}", min_value=0)
    _validate_finding_fields(obj, label, remediation_key="remediation")


def _validate_asbe(asbe_obj: Any) -> None:
    obj = _req_exact_keys(asbe_obj, _ASBE_REQUIRED_KEYS, "asbe", optional=_ASBE_OPTIONAL_KEYS)
    if _req_bool(obj["enabled"], "asbe.enabled") is not True:
        raise ScopeError("report field 'asbe.enabled' must be true")
    if obj["render_status"] != _ASBE_RENDER_STATUS:
        raise ScopeError("report field 'asbe.render_status' has an untrusted value")
    limits = _req_exact_keys(obj["limits"], _ASBE_LIMITS_KEYS, "asbe.limits")
    for k in _ASBE_LIMITS_KEYS:
        _req_int(limits[k], f"asbe.limits.{k}", min_value=1)
    summary = _req_exact_keys(obj["token_count_summary"], _ASBE_TOKEN_SUMMARY_KEYS, "asbe.token_count_summary")
    if summary["count_kind"] not in _TOKEN_COUNT_KINDS:
        raise ScopeError("report schema violation in 'asbe.token_count_summary.count_kind'")
    _req_int(summary["estimated_tokens"], "asbe.token_count_summary.estimated_tokens")
    _req_int(summary["exact_tokens"], "asbe.token_count_summary.exact_tokens", allow_none=True)
    _req_int(obj["total_blocks"], "asbe.total_blocks")
    _req_int(obj["total_segments"], "asbe.total_segments")
    _req_bool(obj["coverage_verified_all"], "asbe.coverage_verified_all")
    if not isinstance(obj["files"], list):
        raise ScopeError("report schema violation in 'asbe.files'")
    for idx, f_item in enumerate(obj["files"]):
        f_obj = _req_exact_keys(f_item, _ASBE_FILE_KEYS, f"asbe.files[{idx}]")
        _req_repo_path(f_obj["path"], f"asbe.files[{idx}].path")
        _req_hex(f_obj["source_sha256"], f"asbe.files[{idx}].source_sha256")
        _req_enum(f_obj["extraction_mode"], _ASBE_EXTRACTION_MODES, f"asbe.files[{idx}].extraction_mode")
        _req_int(f_obj["source_bytes"], f"asbe.files[{idx}].source_bytes")
        _req_int(f_obj["covered_bytes"], f"asbe.files[{idx}].covered_bytes")
        _req_bool(f_obj["coverage_verified"], f"asbe.files[{idx}].coverage_verified")
        if not isinstance(f_obj["blocks"], list) or not isinstance(f_obj["segments"], list):
            raise ScopeError(f"report schema violation in 'asbe.files[{idx}]'")
        for b_idx, b_item in enumerate(f_obj["blocks"]):
            b_obj = _req_exact_keys(b_item, _ASBE_BLOCK_KEYS, f"asbe.files[{idx}].blocks[{b_idx}]")
            _req_pattern(b_obj["block_id"], _ASBE_BLOCK_ID_RE, "block_id")
            _req_repo_path(b_obj["path"], "block.path")
            _req_pattern(b_obj["kind"], _ASBE_BLOCK_KIND_RE, "block.kind")
            for k in ("start_byte", "end_byte", "start_line", "end_line", "byte_count"):
                _req_int(b_obj[k], f"block.{k}")
            _req_hex(b_obj["content_sha256"], "block.content_sha256")
            for k in ("defined_symbol_hashes", "referenced_symbol_hashes"):
                if not isinstance(b_obj[k], list) or not all(
                    isinstance(h, str) and _ASBE_SYMBOL_HASH_RE.fullmatch(h) for h in b_obj[k]
                ):
                    raise ScopeError(f"report schema violation in 'block.{k}'")
            tok = _req_exact_keys(b_obj["tokens"], _ASBE_BLOCK_TOKEN_KEYS, "block.tokens")
            _req_int(tok["estimated_tokens"], "block.tokens.estimated_tokens")
            _req_int(tok["exact_tokens"], "block.tokens.exact_tokens", allow_none=True)
            _req_int(tok["active_count"], "block.tokens.active_count")
            if tok["count_kind"] not in _TOKEN_COUNT_KINDS:
                raise ScopeError("report schema violation in 'block.tokens.count_kind'")
            _req_enum(tok["tokenizer"], _ASBE_TOKENIZERS, "block.tokens.tokenizer")
            dep = _req_exact_keys(b_obj["dependency_context"], _ASBE_DEP_CONTEXT_KEYS, "block.dependency_context")
            for k in ("hops_limit", "nodes_limit", "edges_limit", "context_bytes_limit", "node_count", "edge_count", "context_bytes"):
                _req_int(dep[k], f"dependency_context.{k}")
            _req_bool(dep["truncated"], "dependency_context.truncated")
            if not isinstance(dep["nodes"], list) or not isinstance(dep["edges"], list):
                raise ScopeError("report schema violation in 'dependency_context'")
            for node in dep["nodes"]:
                n_obj = _req_exact_keys(node, _ASBE_NODE_KEYS, "dependency_context.node")
                _req_pattern(n_obj["block_id"], _ASBE_BLOCK_ID_RE, "node.block_id")
                _req_repo_path(n_obj["path"], "node.path")
                _req_int(n_obj["hop"], "node.hop")
                _req_int(n_obj["byte_count"], "node.byte_count")
            for edge in dep["edges"]:
                e_obj = _req_exact_keys(edge, _ASBE_EDGE_KEYS, "dependency_context.edge")
                _req_pattern(e_obj["from_block_id"], _ASBE_BLOCK_ID_RE, "edge.from_block_id")
                _req_pattern(e_obj["to_block_id"], _ASBE_BLOCK_ID_RE, "edge.to_block_id")
                if e_obj["relation"] not in _RELATION_KINDS:
                    raise ScopeError("report schema violation in 'dependency_context.edge.relation'")
        for s_idx, s_item in enumerate(f_obj["segments"]):
            s_obj = _req_exact_keys(s_item, _ASBE_SEGMENT_KEYS, f"asbe.files[{idx}].segments[{s_idx}]")
            _req_pattern(s_obj["segment_id"], _ASBE_SEGMENT_ID_RE, "segment.segment_id")
            _req_repo_path(s_obj["path"], "segment.path")
            for k in ("start_byte", "end_byte", "byte_count", "target_tokens"):
                _req_int(s_obj[k], f"segment.{k}")
            if not isinstance(s_obj["block_ids"], list) or not all(
                isinstance(bid, str) and _ASBE_BLOCK_ID_RE.fullmatch(bid) for bid in s_obj["block_ids"]
            ):
                raise ScopeError("report schema violation in 'segment.block_ids'")
            _req_bool(s_obj["exceeds_target_tokens"], "segment.exceeds_target_tokens")
            if _req_bool(s_obj["renderable"], "segment.renderable") is not False:
                raise ScopeError("forged ASBE capability flag: segment.renderable must be false")
            if _req_bool(s_obj["rendered_budget_verified"], "segment.rendered_budget_verified") is not False:
                raise ScopeError("forged ASBE capability flag: segment.rendered_budget_verified must be false")
            if s_obj["render_status"] not in _RENDER_STATUSES:
                raise ScopeError("report schema violation in 'segment.render_status'")
            stok = _req_exact_keys(s_obj["tokens"], {"estimated_tokens", "exact_tokens", "active_count", "count_kind"}, "segment.tokens")
            _req_int(stok["estimated_tokens"], "segment.tokens.estimated_tokens")
            _req_int(stok["exact_tokens"], "segment.tokens.exact_tokens", allow_none=True)
            _req_int(stok["active_count"], "segment.tokens.active_count")
            if stok["count_kind"] not in _TOKEN_COUNT_KINDS:
                raise ScopeError("report schema violation in 'segment.tokens.count_kind'")
    if "context_qualification" in obj:
        cq = _req_exact_keys(obj["context_qualification"], _CONTEXT_QUAL_KEYS, "asbe.context_qualification")
        if cq["qualification_mode"] != _CONTEXT_QUAL_MODE:
            raise ScopeError("unapproved ASBE context_qualification.qualification_mode")
        _req_int(cq["selected_bytes"], "context_qualification.selected_bytes")
        _req_int(cq["selected_blocks"], "context_qualification.selected_blocks")
        _req_int(cq["estimated_tokens"], "context_qualification.estimated_tokens")
        if cq["count_kind"] not in _TOKEN_COUNT_KINDS:
            raise ScopeError("report schema violation in 'context_qualification.count_kind'")
        _req_int(cq["exact_tokens"], "context_qualification.exact_tokens", allow_none=True)
        if _req_bool(cq["model_delivery"], "context_qualification.model_delivery") is not False:
            raise ScopeError("forged ASBE capability flag: context_qualification.model_delivery must be false")


def _validate_analysis_report(data: dict[str, Any]) -> None:
    obj = _req_exact_keys(data, _ANALYSIS_REQUIRED_KEYS, "analysis_report", optional=_ANALYSIS_OPTIONAL_KEYS)
    if obj["schema_version"] != "0.1":
        raise ScopeError("analysis report schema_version must be 0.1")
    _req_pattern(obj["tool_version"], _TOOL_VERSION_RE, "tool_version", max_len=32)
    src = _req_exact_keys(obj["source"], _SOURCE_KEYS, "source")
    src_commit = _req_hex(src["commit"], "source.commit", commit=True)
    src_tree = _req_hex(src["tree"], "source.tree", commit=True)
    src_repo = _req_repo_name(src["repository_name"], "source.repository_name")

    inv = _req_exact_keys(obj["inventory"], _INVENTORY_KEYS, "inventory")
    inv_repo = _req_repo_name(inv["repository_name"], "inventory.repository_name")
    inv_commit = _req_hex(inv["source_commit"], "inventory.source_commit", commit=True)
    inv_tree = _req_hex(inv["source_tree"], "inventory.source_tree", commit=True)
    if (src_repo, src_commit, src_tree) != (inv_repo, inv_commit, inv_tree):
        raise ScopeError("source and inventory metadata mismatch")
    if inv["mode"] not in _INVENTORY_MODES:
        raise ScopeError("report schema violation in 'inventory.mode'")
    for k in ("eligible_files", "selected_files", "total_bytes", "whitespace_tokens"):
        _req_int(inv[k], f"inventory.{k}")
    _req_int(inv["source_read_bytes"], "inventory.source_read_bytes", allow_none=True)
    _req_hex(inv["authorization_scope_id"], "inventory.authorization_scope_id", allow_none=True)
    _req_bool(inv["budget_limited"], "inventory.budget_limited")
    _req_bool(inv["working_tree_clean_before"], "inventory.working_tree_clean_before", allow_none=True)
    _req_bool(inv["working_tree_clean_after"], "inventory.working_tree_clean_after", allow_none=True)
    _req_hex(inv["working_tree_fingerprint_before"], "inventory.working_tree_fingerprint_before", allow_none=True)
    _req_hex(inv["working_tree_fingerprint_after"], "inventory.working_tree_fingerprint_after", allow_none=True)
    if not isinstance(inv["skipped"], dict):
        raise ScopeError("report schema violation in 'inventory.skipped'")
    for reason, count in inv["skipped"].items():
        if reason not in _KNOWN_SKIP_REASONS:
            raise ScopeError(f"report schema violation in 'inventory.skipped.{reason}'")
        _req_int(count, f"inventory.skipped.{reason}")
    if not isinstance(inv["entries"], list):
        raise ScopeError("report schema violation in 'inventory.entries'")
    for idx, entry in enumerate(inv["entries"]):
        e_obj = _req_exact_keys(entry, _INVENTORY_ENTRY_KEYS, f"inventory.entries[{idx}]")
        _req_repo_path(e_obj["path"], f"inventory.entries[{idx}].path")
        _req_hex(e_obj["sha256"], f"inventory.entries[{idx}].sha256")
        _req_int(e_obj["byte_count"], f"inventory.entries[{idx}].byte_count")
        _req_int(e_obj["whitespace_tokens"], f"inventory.entries[{idx}].whitespace_tokens")

    if obj["parser_capability"] not in _PARSER_CAPABILITIES:
        raise ScopeError("report schema violation in 'parser_capability'")
    if not isinstance(obj["files"], list) or not isinstance(obj["findings"], list) or not isinstance(obj["detectors"], list) or not isinstance(obj["limitations"], list):
        raise ScopeError("report schema violation in top-level lists")

    for idx, f_item in enumerate(obj["files"]):
        f_obj = _req_exact_keys(f_item, _FILE_KEYS, f"files[{idx}]")
        _req_repo_path(f_obj["path"], f"files[{idx}].path")
        _req_hex(f_obj["source_sha256"], f"files[{idx}].source_sha256")
        p_obj = _req_exact_keys(f_obj["parse"], _PARSE_KEYS, f"files[{idx}].parse")
        _req_enum(p_obj["status"], _PARSE_STATUSES, f"files[{idx}].parse.status")
        _req_enum(p_obj["parser"], _PARSE_PARSERS, f"files[{idx}].parse.parser")
        for k in ("node_count", "max_depth", "function_count", "decision_node_count"):
            _req_int(p_obj[k], f"files[{idx}].parse.{k}")
        _req_bool(p_obj["has_parse_errors"], f"files[{idx}].parse.has_parse_errors", allow_none=True)
        _req_parse_message(p_obj["message"], f"files[{idx}].parse.message")
        l_obj = _req_exact_keys(f_obj["lexical_metrics"], _LEXICAL_KEYS, f"files[{idx}].lexical_metrics")
        for k in _LEXICAL_KEYS:
            _req_int(l_obj[k], f"files[{idx}].lexical_metrics.{k}")
        if not isinstance(f_obj["findings"], list):
            raise ScopeError(f"report schema violation in 'files[{idx}].findings'")
        for j, finding in enumerate(f_obj["findings"]):
            _validate_finding_item(finding, f"files[{idx}].findings[{j}]")

    for idx, finding in enumerate(obj["findings"]):
        _validate_finding_item(finding, f"findings[{idx}]")

    for idx, det in enumerate(obj["detectors"]):
        d_obj = _req_exact_keys(det, _DETECTOR_REQUIRED_KEYS, f"detectors[{idx}]", optional=_DETECTOR_OPTIONAL_KEYS)
        _req_pattern(d_obj["id"], _DETECTOR_ID_RE, f"detectors[{idx}].id")
        _req_pattern(d_obj["source"], _DETECTOR_SOURCE_RE, f"detectors[{idx}].source", max_len=128)
        _req_hex(d_obj["revision"], f"detectors[{idx}].revision", commit=True)
        if d_obj["status"] not in _DETECTOR_STATUSES:
            raise ScopeError(f"report schema violation in 'detectors[{idx}].status'")
        _req_enum(d_obj["reason"], _DETECTOR_REASONS, f"detectors[{idx}].reason")
        if "expected_checkpoint_sha256" in d_obj:
            _req_hex(d_obj["expected_checkpoint_sha256"], f"detectors[{idx}].expected_checkpoint_sha256")

    for idx, item in enumerate(obj["limitations"]):
        _req_enum(item, _CANONICAL_LIMITATIONS, f"limitations[{idx}]")

    if "asbe" in obj and obj["asbe"] is not None:
        _validate_asbe(obj["asbe"])


def _validate_refinement_plan(data: dict[str, Any]) -> None:
    obj = _req_exact_keys(data, _REFINEMENT_KEYS, "refinement_plan")
    if obj["schema_version"] != "0.1":
        raise ScopeError("refinement plan schema_version must be 0.1")
    _req_hex(obj["source_commit"], "source_commit", commit=True)
    if _req_bool(obj["detector_feedback_used"], "detector_feedback_used") is not False:
        raise ScopeError("report field 'detector_feedback_used' must be false")
    if _req_bool(obj["automatic_source_mutation"], "automatic_source_mutation") is not False:
        raise ScopeError("report field 'automatic_source_mutation' must be false")
    if obj["behavior_preservation_status"] != _PRESERVATION_STATUS:
        raise ScopeError("report field 'behavior_preservation_status' must be 'not_established'")
    if not isinstance(obj["plans"], list):
        raise ScopeError("report schema violation in 'plans'")
    for idx, plan in enumerate(obj["plans"]):
        p_obj = _req_exact_keys(plan, _REFINEMENT_PLAN_KEYS, f"plans[{idx}]")
        _req_pattern(p_obj["plan_id"], _PLAN_ID_RE, f"plans[{idx}].plan_id")
        _req_hex(p_obj["source_commit"], f"plans[{idx}].source_commit", commit=True)
        span = _req_exact_keys(p_obj["span"], _SPAN_KEYS, f"plans[{idx}].span")
        for k in _SPAN_KEYS:
            _req_int(span[k], f"plans[{idx}].span.{k}")
        _validate_finding_fields(p_obj, f"plans[{idx}]", remediation_key="proposal")
        if _req_bool(p_obj["requires_human_review"], f"plans[{idx}].requires_human_review") is not True:
            raise ScopeError(f"report field 'plans[{idx}].requires_human_review' must be true")
        if p_obj["behavior_preservation_status"] != _PRESERVATION_STATUS:
            raise ScopeError(f"report field 'plans[{idx}].behavior_preservation_status' must be 'not_established'")
        for list_key, allowed in (
            ("preservation_checks", _CANONICAL_PRESERVATION_CHECKS),
            ("required_before_acceptance", _CANONICAL_REQUIRED_BEFORE_ACCEPTANCE),
        ):
            if not isinstance(p_obj[list_key], list):
                raise ScopeError(f"report schema violation in 'plans[{idx}].{list_key}'")
            for j, entry in enumerate(p_obj[list_key]):
                _req_enum(entry, allowed, f"plans[{idx}].{list_key}[{j}]")


def _validate_validation_summary(data: dict[str, Any]) -> None:
    obj = _req_exact_keys(data, _VALIDATION_KEYS, "validation_summary")
    if obj["schema_version"] != "0.1":
        raise ScopeError("validation summary schema_version must be 0.1")
    _req_hex(obj["candidate_commit"], "candidate_commit", commit=True)
    if obj["status"] not in _VALIDATION_STATUSES:
        raise ScopeError("report schema violation in 'status'")
    if _req_bool(obj["commands_executed_by_aihumanifier"], "commands_executed_by_aihumanifier") is not False:
        raise ScopeError("report field 'commands_executed_by_aihumanifier' must be false")
    if obj["claim_limit"] != _VALIDATION_CLAIM_LIMIT:
        raise ScopeError("report field 'claim_limit' has an untrusted value")
    counts = _req_exact_keys(obj["counts"], _VALIDATION_COUNTS_KEYS, "counts")
    for k in _VALIDATION_COUNTS_KEYS:
        _req_int(counts[k], f"counts.{k}")
    if not isinstance(obj["checks"], list):
        raise ScopeError("report schema violation in 'checks'")
    for idx, chk in enumerate(obj["checks"]):
        c_obj = _req_exact_keys(chk, _VALIDATION_CHECK_KEYS, f"checks[{idx}]")
        _req_pattern(c_obj["id"], _VALIDATION_CHECK_ID_RE, f"checks[{idx}].id")
        _validate_free_text(c_obj["command"], f"checks[{idx}].command")
        _req_pattern(c_obj["command"], _VALIDATION_COMMAND_RE, f"checks[{idx}].command", max_len=256)
        if c_obj["status"] not in _VALIDATION_CHECK_STATUSES:
            raise ScopeError(f"report schema violation in 'checks[{idx}].status'")
        if c_obj["exit_code"] is not None and type(c_obj["exit_code"]) is not int:
            raise ScopeError(f"report schema violation in 'checks[{idx}].exit_code'")
        _validate_free_text(c_obj["environment"], f"checks[{idx}].environment", allow_none=True)
        _req_pattern(c_obj["environment"], _VALIDATION_ENV_RE, f"checks[{idx}].environment", max_len=128, allow_none=True)
        _req_hex(c_obj["stdout_sha256"], f"checks[{idx}].stdout_sha256", allow_none=True)
        _req_hex(c_obj["stderr_sha256"], f"checks[{idx}].stderr_sha256", allow_none=True)


def _validate_comparison_report(data: dict[str, Any]) -> None:
    obj = _req_exact_keys(data, _COMPARISON_KEYS, "comparison_report")
    if obj["schema_version"] != "0.1":
        raise ScopeError("comparison report schema_version must be 0.1")
    _req_hex(obj["comparison_id"], "comparison_id")
    _req_hex(obj["source_commit"], "source_commit", commit=True)
    if obj["ground_truth_status"] != _COMPARISON_GROUND_TRUTH_STATUS:
        raise ScopeError("report field 'ground_truth_status' must be 'not_supplied'")
    if obj["accuracy_metrics"] is not None:
        raise ScopeError("report schema violation in 'accuracy_metrics'")
    if obj["interpretation"] != _COMPARISON_INTERPRETATION:
        raise ScopeError("report field 'interpretation' has an untrusted value")
    if obj["threshold_sensitivity"] != _COMPARISON_THRESHOLD_SENSITIVITY:
        raise ScopeError("report field 'threshold_sensitivity' has an untrusted value")
    if not isinstance(obj["pairs"], list):
        raise ScopeError("report schema violation in 'pairs'")
    for idx, pair in enumerate(obj["pairs"]):
        p_obj = _req_exact_keys(pair, _COMPARISON_PAIR_KEYS, f"pairs[{idx}]")
        _req_pattern(p_obj["left"], _COMPARISON_SIDE_RE, f"pairs[{idx}].left")
        _req_pattern(p_obj["right"], _COMPARISON_SIDE_RE, f"pairs[{idx}].right")
        for k in ("matched_regions", "available_on_both", "same_raw_label"):
            _req_int(p_obj[k], f"pairs[{idx}].{k}")
        frac = p_obj["raw_label_agreement_fraction"]
        if frac is not None and (isinstance(frac, bool) or not isinstance(frac, (int, float)) or not math.isfinite(frac)):
            raise ScopeError(f"report schema violation in 'pairs[{idx}].raw_label_agreement_fraction'")


def validate_report_document(
    data: Any,
    *,
    allowed_kinds: tuple[str, ...] = (
        "analysis_report",
        "refinement_plan",
        "validation_summary",
        "comparison_report",
    ),
) -> dict[str, Any]:
    """Enforce closed report schemas and source-bearing text rejection at report boundaries."""
    sanitized = sanitize_report_data(data)
    if not isinstance(sanitized, dict):
        raise ScopeError("report document must be a JSON object")
    keys = set(sanitized)
    if "inventory" in keys and "files" in keys:
        kind = "analysis_report"
        validator = _validate_analysis_report
    elif "plans" in keys and "detector_feedback_used" in keys:
        kind = "refinement_plan"
        validator = _validate_refinement_plan
    elif "checks" in keys and "candidate_commit" in keys:
        kind = "validation_summary"
        validator = _validate_validation_summary
    elif "pairs" in keys and "comparison_id" in keys:
        kind = "comparison_report"
        validator = _validate_comparison_report
    else:
        raise ScopeError("report document does not match any supported closed schema")
    if kind not in allowed_kinds:
        raise ScopeError(f"report document kind '{kind}' is not permitted here")
    validator(sanitized)
    return sanitized


def to_json_bytes(value: Any) -> bytes:
    validated = validate_report_document(value)
    try:
        data = json.dumps(validated, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False).encode("utf-8") + b"\n"
    except ValueError as exc:
        raise ScopeError("report serialization rejected invalid value") from exc
    if len(data) > MAX_REPORT_BYTES:
        raise ScopeError(f"report exceeds the {MAX_REPORT_BYTES}-byte output limit")
    return data


def _cell(value: object) -> str:
    text = _DISALLOWED_CONTROL_RE.sub("", str(value)).replace("\r", " ").replace("\n", " ")
    return text.translate(_MD_ESCAPE_TABLE)


def _code_token(value: object) -> str:
    text = _ANY_CONTROL_RE.sub("", str(value))
    return re.sub(r"[`<>|&\"'\\\[\]\(\)!*~#:]", "", text)


def render_markdown(report: AnalysisReport | dict[str, Any]) -> str:
    raw = report.to_dict() if isinstance(report, AnalysisReport) else report
    data = validate_report_document(raw, allowed_kinds=("analysis_report",))
    source = data.get("source", {})
    inventory = data.get("inventory", {})
    findings = data.get("findings", [])
    lines = [
        "# AiHumanifier analysis report",
        "",
        f"- Schema: `{_code_token(data.get('schema_version', 'unknown'))}`",
        f"- Tool: `{_code_token(data.get('tool_version', 'unknown'))}`",
        f"- Commit: `{_code_token(source.get('commit', 'unknown'))}`",
        f"- Tree: `{_code_token(source.get('tree', 'unknown'))}`",
        f"- Parser capability: `{_code_token(data.get('parser_capability', 'unknown'))}`",
        f"- Files selected: {_cell(inventory.get('selected_files', 0))} / {_cell(inventory.get('eligible_files', 0))}",
        f"- Bytes: {_cell(inventory.get('total_bytes', 0))}",
        f"- Whitespace tokens: {_cell(inventory.get('whitespace_tokens', 0))}",
        "",
        "## Findings",
        "",
        "| Rule | Severity | File | Lines | Evidence |",
        "| --- | --- | --- | --- | --- |",
    ]
    for finding in findings:
        span = f"{finding.get('start_line', '?')}–{finding.get('end_line', '?')}"
        lines.append(
            "| "
            + " | ".join(
                _cell(finding.get(key, ""))
                for key in ("rule_id", "severity", "path")
            )
            + f" | {_cell(span)} | {_cell(finding.get('evidence', ''))} |"
        )
    if not findings:
        lines.append("| None | — | — | — | No active rule produced a finding. |")

    asbe = data.get("asbe")
    if isinstance(asbe, dict):
        token_summary = asbe.get("token_count_summary", {})
        lines.extend(
            [
                "",
                "## ASBE summary",
                "",
                f"- Enabled: `{_code_token(asbe.get('enabled', False))}`",
                f"- Coverage verified: `{_code_token(asbe.get('coverage_verified_all', False))}`",
                f"- Files processed: {_cell(len(asbe.get('files', [])))}",
                f"- Total blocks: {_cell(asbe.get('total_blocks', 0))}",
                f"- Total segments: {_cell(asbe.get('total_segments', 0))}",
                f"- Token count kind: `{_code_token(token_summary.get('count_kind', 'estimated'))}`",
                f"- Estimated tokens: {_cell(token_summary.get('estimated_tokens', 0))}",
                f"- Exact tokens: {_cell(token_summary.get('exact_tokens', 'not_supplied'))}",
            ]
        )

    lines.extend(["", "## Limitations", ""])
    lines.extend(f"- {_cell(item)}" for item in data.get("limitations", []))
    lines.append("")
    rendered = "\n".join(lines)
    if len(rendered.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ScopeError(f"report exceeds the {MAX_REPORT_BYTES}-byte output limit")
    return rendered


def write_report_file(
    path: str | os.PathLike[str],
    content: bytes,
    *,
    overwrite: bool = False,
    run_id: str | None = None,
) -> Path:
    """Atomically create a report; replacement requires an explicit flag and retains failure residue."""
    if run_id is not None and (not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id)):
        raise InputError("run_id must be a lowercase 16-64 character hex identifier")
    raw_destination = Path(path).expanduser()
    if is_reparse_or_symlink(raw_destination) or _any_reparse_component(Path(os.path.abspath(os.fspath(raw_destination.parent)))):
        raise InputError("report destination cannot be a symbolic link or reparse point")
    destination = raw_destination.resolve(strict=False)
    if any(part.lower() == ".git" for part in destination.parts):
        raise ScopeError("reports cannot be written inside .git metadata")
    if destination.exists() and not overwrite:
        raise InputError("report destination exists; pass --overwrite to replace it")
    parent = destination.parent
    if not parent.is_dir():
        raise InputError("report parent directory does not exist")
    if len(content) > MAX_REPORT_BYTES:
        raise ScopeError(f"report exceeds the {MAX_REPORT_BYTES}-byte output limit")

    if not overwrite:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            handle = os.open(os.fspath(destination), flags, 0o600)
            with os.fdopen(handle, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
        except FileExistsError as exc:
            raise InputError("report destination exists; pass --overwrite to replace it") from exc
        except OSError as exc:
            raise InputError(
                "report could not be written atomically; inspect and remove any leftover file manually"
            ) from exc
        return destination

    prefix = f".aihumanifier-{run_id}-" if run_id is not None else ".aihumanifier-"
    handle, temporary_name = tempfile.mkstemp(prefix=prefix, suffix=".tmp", dir=parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    except OSError as exc:
        raise InputError(
            "report could not be written atomically; inspect and remove any leftover temporary file manually"
        ) from exc
    return destination


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise InputError("JSON input contains duplicate object keys")
        obj[key] = value
    return obj


def _reject_json_constant(constant: str) -> Any:
    raise InputError(f"JSON input contains unsupported constant '{constant}'")


def _check_raw_json_depth(raw_text: str, *, max_depth: int) -> None:
    """Iteratively verify container nesting depth before invoking json.loads()."""
    depth = 0
    in_string = False
    escaped = False
    for ch in raw_text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise InputError(f"JSON input exceeds maximum nesting depth ({max_depth})")
        elif ch in "}]":
            if depth > 0:
                depth -= 1


def _validate_decoded_json(value: Any, *, max_depth: int, max_nodes: int) -> None:
    """Iteratively verify decoded depth, aggregate node count, finite floats, and absence of lone surrogates."""
    node_count = 0
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        node_count += 1
        if node_count > max_nodes:
            raise InputError(f"JSON input exceeds maximum node count ({max_nodes})")
        if isinstance(current, dict):
            if depth > max_depth:
                raise InputError(f"JSON input exceeds maximum nesting depth ({max_depth})")
            for key, item in current.items():
                if isinstance(key, str) and _SURROGATE_RE.search(key):
                    raise InputError("JSON input contains lone Unicode surrogate code points")
                stack.append((item, depth + 1))
        elif isinstance(current, (list, tuple)):
            if depth > max_depth:
                raise InputError(f"JSON input exceeds maximum nesting depth ({max_depth})")
            for item in current:
                stack.append((item, depth + 1))
        elif isinstance(current, str):
            if _SURROGATE_RE.search(current):
                raise InputError("JSON input contains lone Unicode surrogate code points")
        elif isinstance(current, float):
            if not math.isfinite(current):
                raise InputError("JSON input contains non-finite numeric value")


def parse_strict_json_object(
    raw_text: str,
    *,
    max_bytes: int = MAX_REPORT_BYTES,
    max_depth: int = MAX_JSON_NESTING_DEPTH,
    max_nodes: int = MAX_JSON_NODE_COUNT,
) -> dict[str, Any]:
    """Parse a JSON object strictly under bounded byte, depth, node, duplicate-key, finite-number, and Unicode rules."""
    if not isinstance(raw_text, str):
        raise InputError("JSON input must be a UTF-8 string")
    if _SURROGATE_RE.search(raw_text):
        raise InputError("JSON input contains lone Unicode surrogate code points")
    try:
        encoded = raw_text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise InputError("input is not valid UTF-8 JSON") from exc
    if len(encoded) > max_bytes:
        raise ScopeError(f"input exceeds the {max_bytes}-byte limit")
    _check_raw_json_depth(raw_text, max_depth=max_depth)
    try:
        value = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise InputError("input is not valid UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise InputError("JSON input must be an object")
    _validate_decoded_json(value, max_depth=max_depth, max_nodes=max_nodes)
    return value


def load_json_file(path: str | os.PathLike[str], *, max_bytes: int = MAX_REPORT_BYTES) -> dict[str, Any]:
    raw_path = Path(path).expanduser()
    if is_reparse_or_symlink(raw_path):
        raise InputError("input cannot be a symbolic link or reparse point")
    candidate = raw_path.resolve(strict=True)
    if not candidate.is_file():
        raise InputError("input must be a regular JSON file")
    if candidate.stat().st_size > max_bytes:
        raise ScopeError(f"input exceeds the {max_bytes}-byte limit")
    try:
        raw_text = candidate.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise InputError("input is not valid UTF-8 JSON") from exc
    return parse_strict_json_object(raw_text, max_bytes=max_bytes)

