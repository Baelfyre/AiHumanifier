# @codebase_provenance_JEO
"""Strict closed-schema, exact-rational semantic validation, and safe Markdown rendering for v0.2 reports."""

from __future__ import annotations

import copy
import re
from fractions import Fraction
from typing import Any

from .errors import InputError
from .js_rules import catalog_sha256, load_catalog
from .proposals import (
    _ACCEPTANCE_CRITERIA,
    _PRESERVE_CONTRACTS,
    _RISK_TAGS_BY_FAMILY,
)
from .scoring import file_score_distribution, load_rubric, rubric_sha256, score_from_units
from .security import has_secret_indicator, safe_repo_path

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_-]{0,63}$")
_TOOL_VER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:\.(?:dev|a|b|rc)[0-9]+)?$")
_RULE_VER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
_SCOPE_ID_RE = re.compile(
    r"^(?:function_declaration|function_expression|arrow_function|method_definition|class_declaration):[^\x00-\x1f\x7f/<>\"'&\\;|{}()[\]=`!*]{1,128}#[0-9]{1,6}$"
)
_AST_KIND_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_PROP_ID_RE = re.compile(r"^prop_[0-9a-f]{16}$")
_REVIEWER_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")
_DECIMAL6_RE = re.compile(r"^-?[0-9]+\.[0-9]{6}$")
_FRACTION_RE = re.compile(r"^-?[0-9]+/[1-9][0-9]*$")
_REASON_SLUG_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_ASBE_BLOCK_ID_RE = re.compile(r"^[0-9a-f]{24}$")

_REQUIRED_TOP_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        "tool_version",
        "catalog_version",
        "catalog_sha256",
        "rubric_version",
        "rubric_sha256",
        "profile_id",
        "provenance",
        "snapshot_id",
        "deterministic_result_id",
        "source",
        "scope",
        "inventory",
        "coverage",
        "observations",
        "groups",
        "assessment",
        "maintainability_pattern_clusters",
        "proposals",
        "validation",
        "limitations",
    }
)
_OPTIONAL_TOP_KEYS = frozenset({"asbe"})

_SOURCE_KEYS = frozenset({"repository_name", "source_commit", "source_tree", "assessment_mode"})
_SCOPE_KEYS = frozenset(
    {"mode", "authorization_scope_id", "eligible_files", "selected_files", "total_bytes", "budget_limited", "skipped"}
)
_INVENTORY_KEYS = frozenset({"files"})
_INV_FILE_KEYS = frozenset(
    {
        "path",
        "sha256",
        "byte_count",
        "whitespace_tokens",
        "eligible_sloc",
        "parse_status",
        "node_count",
        "max_depth",
        "function_count",
        "decision_node_count",
    }
)
_COVERAGE_KEYS = frozenset(
    {
        "policy_id",
        "fully_assessed",
        "ast_parsed_bytes",
        "total_selected_bytes",
        "file_parse_status",
        "rules",
        "incomplete_dimensions",
        "incomplete_reasons",
        "contextual",
    }
)
_COV_RULE_REQ_KEYS = frozenset({"status", "opportunities", "reason"})
_COV_RULE_OPT_KEYS = frozenset({"opportunity_ids"})
_COV_CTX_REQ_KEYS = frozenset({"provided", "trust_policy", "criteria_assessed"})
_COV_CTX_OPT_KEYS = frozenset(
    {"verified_criteria", "attested_criteria", "coverage_claims_count", "review_mode", "reviewer_id", "model_id"}
)

_OBS_REQ_KEYS = frozenset(
    {
        "observation_id",
        "semantic_match_key",
        "rule_id",
        "rule_version",
        "ucqt_family",
        "primary_dimension",
        "severity",
        "disposition",
        "confidence",
        "confirmation_basis",
        "evidence_kind",
        "reason_code",
        "action_code",
        "principles",
        "path",
        "source_sha256",
        "start_byte",
        "end_byte",
        "start_line",
        "end_line",
        "scope_identity",
        "ancestor_kinds",
        "normalized_signature",
        "facts",
    }
)
_OBS_OPT_KEYS = frozenset({"proposed_severity", "decision", "existing_observation_refs", "reviewer_id"})
_FACT_REQ_KEYS = frozenset({"fact_code", "value"})
_FACT_OPT_KEYS = frozenset({"anchor_indices"})

_GROUP_KEYS = frozenset(
    {
        "group_id",
        "primary_observation_id",
        "member_observation_ids",
        "primary_rule_id",
        "ucqt_family",
        "primary_dimension",
        "severity",
        "severity_units",
        "scored_units",
        "confidence",
        "disposition",
        "confirmation_basis",
        "attestation_verified",
        "primary_path",
        "primary_span",
        "semantic_match_key",
        "action_code",
        "principles",
        "adjudications",
    }
)
_SPAN_KEYS = frozenset({"start_byte", "end_byte", "start_line", "end_line"})
_ADJ_KEYS = frozenset({"observation_id", "decision", "reason_code", "reviewer_id", "effect"})

_ASSESSMENT_REQ_KEYS = frozenset(
    {
        "status",
        "eligible_sloc",
        "exposure_kloc",
        "floor_active",
        "total_penalty",
        "total_penalty_exact",
        "classification",
        "critical_override",
        "dimensions",
        "conditional_ceiling",
        "scoring_policy",
        "confirmed_units_by_dimension",
        "attested_units_by_dimension",
        "unresolved_ledger",
        "file_distribution",
    }
)
_ASSESSMENT_OPT_KEYS = frozenset({"exposure_rational", "verified_conditional_ceiling", "attested_conditional_ceiling"})
_UNRESOLVED_LEDGER_KEYS = frozenset(
    {"group_id", "disposition", "primary_rule_id", "primary_dimension", "severity", "potential_units"}
)
_FILE_DIST_KEYS = frozenset({"scored_files", "excluded_files", "floor_active_files", "p50", "p90", "max"})

_CLUSTER_KEYS = frozenset({"cluster_id", "group_ids", "occurrence_count", "score_contribution", "limitation"})
_CLUSTER_IDS = frozenset(
    {
        "control_flow_complexity_cluster",
        "repetitive_structure_cluster",
        "speculative_or_unused_abstraction_cluster",
        "error_handling_boilerplate_cluster",
        "async_and_idiom_review_cluster",
    }
)
_CLUSTER_LIMITATION = "Descriptive structural cluster only; does not add penalty units or infer authorship."

_PROPOSAL_KEYS = frozenset(
    {
        "proposal_id",
        "group_ids",
        "priority",
        "disposition",
        "ucqt_family",
        "primary_dimension",
        "severity",
        "action_code",
        "summary",
        "affected_anchors",
        "parameters",
        "preconditions",
        "dependencies",
        "conflicts",
        "risk_tags",
        "dependency_impact",
        "preserve_contracts",
        "acceptance_criteria",
        "conditional_score_impact",
        "execution_authorized",
    }
)
_PROP_ANCHOR_KEYS = frozenset({"observation_id", "path", "start_byte", "end_byte", "start_line", "end_line"})
_PROP_PARAM_KEYS = frozenset({"occurrence_count", "rule_ids", "confirmation_basis"})
_DEP_IMPACT_KEYS = frozenset(
    {"status", "known_affected_blocks", "known_imported_paths", "known_dependent_paths", "graph_truncated", "completeness_note"}
)

_CANONICAL_PRECONDITIONS = frozenset(
    {
        "Confirm the pinned commit matches the active review target before editing.",
        "Run existing unit and integration tests for affected modules prior to modification.",
    }
)
_CANONICAL_CONDITIONAL_SCORE_IMPACT = (
    "Conditional on fixed exposure and verified defect resolution; "
    "behavioral correctness must be validated independently."
)
_CANONICAL_DEP_NOTES = frozenset(
    {
        (
            "ASBE dependency context was not enabled; caller impact, dynamic dispatch, "
            "reflection, and out-of-scope dependencies require downstream verification."
        ),
        (
            "Bounded in-scope static references only; graph truncation, dynamic dispatch, "
            "reflection, and out-of-scope callers require downstream verification."
        ),
    }
)
_CANONICAL_PRESERVE_ALL = frozenset(item for items in _PRESERVE_CONTRACTS.values() for item in items)
_CANONICAL_ACCEPTANCE_ALL = frozenset(item for items in _ACCEPTANCE_CRITERIA.values() for item in items)
_CANONICAL_RISK_ALL = frozenset(tag for tags in _RISK_TAGS_BY_FAMILY.values() for tag in tags)

_PARSE_STATUSES = frozenset({"ok", "lexical_fallback", "partial_parse", "timeout", "depth_limit", "node_limit"})
_VALID_DISPOSITIONS = frozenset(
    {"confirmed", "duplicate", "disputed", "inconclusive", "justified_exception", "not_assessed", "advisory"}
)
_VALID_SEVERITIES = frozenset({"informational", "minor", "moderate", "major", "critical"})
_VALID_PROVENANCE = frozenset({"local_verified_audit", "unverified_import"})
_VALID_PRIORITIES = frozenset({"critical", "high", "medium", "low", "advisory"})
_VALID_PRINCIPLES = frozenset(
    {
        "KISS",
        "Clean Code",
        "DRY",
        "SRP",
        "Separation of Concerns",
        "Correctness",
        "Reliability",
        "Security",
        "YAGNI",
        "Efficiency",
        "Idiomatic Quality",
        "Conventions",
        "SOLID",
        "Testability",
    }
)
_SKIP_REASONS = frozenset(
    {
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
        "lfs_pointer",
        "malformed_lfs_pointer",
    }
)
_EXPOSURE_UNKNOWN_SKIP_KEYS = frozenset(
    {"lfs_pointer", "malformed_lfs_pointer", "secret_indicator", "total_size_budget", "oversized", "invalid_encoding"}
)
_COV_RULE_STATUSES = frozenset({"assessed", "not_assessed", "not_applicable"})
_COV_RULE_REASONS = frozenset(
    {
        "deferred_in_profile",
        "contextual_packet_supplied",
        "contextual_attested_unverified",
        "contextual_input_not_provided",
        "missing_dependency_context",
        "empty_scope",
        "ast_evaluated",
        "no_applicable_opportunities",
        "incomplete_ast_parse",
        "lexical_evaluated",
    }
)

_CANONICAL_LIMITATION_EXACT = frozenset(
    {
        "Rubric weights, midpoint, and classification bands are proposed (UCQI-1.0-draft) and require empirical calibration.",
        "AiHumanifier does not execute target source, apply edits, or infer code authorship.",
    }
)
_LIMITATION_PATTERNS = (
    re.compile(r"^AST analysis was incomplete for [1-9][0-9]{0,7} file\(s\); missing findings do not indicate cleanliness\.$"),
    re.compile(r"^Source exposure is unknown due to skipped or sampled files \([a-z0-9_, ]{1,128}\); aggregate score is suppressed \(null\)\.$"),
    re.compile(r"^Deferred or contextual criteria remain unassessed in dimensions: [a-z0-9_, ]{1,512}\.$"),
)


def _scan_strings_safe(value: Any, label: str = "report") -> None:
    stack: list[Any] = [value]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if _CONTROL_RE.search(cur):
                raise InputError(f"{label} contains forbidden control characters")
            if has_secret_indicator(cur.encode("utf-8", errors="replace")):
                raise InputError(f"{label} contains a blocked secret indicator")
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)


def _req_exact(obj: Any, required: frozenset[str], label: str, *, optional: frozenset[str] = frozenset()) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise InputError(f"{label} must be an object")
    keys = set(obj.keys())
    missing = required - keys
    extra = keys - (required | optional)
    if missing or extra:
        raise InputError(f"{label} keys mismatch (missing={sorted(missing)}, extra={sorted(extra)})")
    return obj


def _req_str(obj: dict[str, Any], key: str, label: str) -> str:
    val = obj.get(key)
    if not isinstance(val, str) or not val:
        raise InputError(f"{label}.{key} must be a non-empty string")
    return val


def _req_int(obj: dict[str, Any], key: str, label: str, *, min_value: int = 0) -> int:
    val = obj.get(key)
    if type(val) is not int or val < min_value:
        raise InputError(f"{label}.{key} must be an integer >= {min_value}")
    return val


def _validate_scope_identity(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 600:
        raise InputError(f"{label} must be a non-empty bounded scope string")
    if value == "module":
        return value
    if value.startswith("module:"):
        rest = value[len("module:") :]
        if not safe_repo_path(rest):
            raise InputError(f"{label} contains unsafe module path")
        return value
    parts = value.split("/")
    if not parts or len(parts) > 32 or any(not _SCOPE_ID_RE.fullmatch(part) for part in parts):
        raise InputError(f"{label} contains untrusted scope segment")
    return value


def _req_bool(obj: dict[str, Any], key: str, label: str) -> bool:
    val = obj.get(key)
    if type(val) is not bool:
        raise InputError(f"{label}.{key} must be a boolean")
    return val


def _req_pat(value: Any, pattern: re.Pattern[str], label: str, *, allow_none: bool = False) -> str | None:
    if value is None and allow_none:
        return None
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise InputError(f"{label} does not match expected closed format")
    return value


def validate_v02_report(
    data: dict[str, Any],
    *,
    imported: bool = False,
) -> dict[str, Any]:
    """Structurally, lexically, and semantically validate a v0.2 unified audit report."""
    from .reporting import _validate_asbe, sanitize_report_data, validate_report_document

    try:
        cleaned = sanitize_report_data(data)
    except Exception as exc:
        raise InputError(f"v0.2 report sanitization failed: {exc}") from exc

    obj = _req_exact(cleaned, _REQUIRED_TOP_KEYS, "v0.2 report", optional=_OPTIONAL_TOP_KEYS)
    _scan_strings_safe(obj, "v0.2 report")

    if obj["schema_version"] != "0.2":
        raise InputError("schema_version must be '0.2'")
    if obj["kind"] != "unified_audit_report":
        raise InputError("kind must be 'unified_audit_report'")
    _req_pat(obj["tool_version"], _TOOL_VER_RE, "report.tool_version")

    rubric = load_rubric()
    catalog = load_catalog()
    rules_by_id = catalog["_rules_by_id"]
    dim_by_family: dict[str, str] = rubric["primary_dimension_by_family"]
    sev_units_map: dict[str, int] = rubric["severity_units"]
    dim_ids = [d["id"] for d in rubric["dimensions"]]
    valid_reasons = set(catalog["reason_codes"])
    valid_facts = set(catalog["fact_codes"])
    valid_actions = set(catalog["action_codes"])
    action_templates = catalog["action_templates"]

    if obj["catalog_version"] != catalog["catalog_version"]:
        raise InputError("unsupported catalog_version in v0.2 report")
    if obj["rubric_version"] != rubric["rubric_version"]:
        raise InputError("unsupported rubric_version in v0.2 report")
    if obj["profile_id"] != rubric["profile_id"]:
        raise InputError("unsupported profile_id in v0.2 report")
    if obj["provenance"] not in _VALID_PROVENANCE:
        raise InputError("invalid provenance value in v0.2 report")
    for hex_field in ("catalog_sha256", "rubric_sha256", "snapshot_id", "deterministic_result_id"):
        _req_pat(_req_str(obj, hex_field, "report"), _HEX64_RE, f"report.{hex_field}")
    if obj["catalog_sha256"] != catalog_sha256():
        raise InputError("unsupported or forged catalog_sha256 in v0.2 report")
    if obj["rubric_sha256"] != rubric_sha256():
        raise InputError("unsupported or forged rubric_sha256 in v0.2 report")

    # 1. Source
    source = _req_exact(obj["source"], _SOURCE_KEYS, "report.source")
    _req_pat(source["source_commit"], _COMMIT_RE, "source.source_commit")
    _req_pat(source["source_tree"], _COMMIT_RE, "source.source_tree")
    _req_pat(source["repository_name"], _REPO_NAME_RE, "source.repository_name")
    if source["repository_name"] in {".", "..", ".git"}:
        raise InputError("source.repository_name cannot be reserved")
    if source["assessment_mode"] not in {"deterministic_only", "deterministic_plus_contextual"}:
        raise InputError("source.assessment_mode is invalid")

    # 2. Scope
    scope = _req_exact(obj["scope"], _SCOPE_KEYS, "report.scope")
    if scope["mode"] not in {"full", "sampled"}:
        raise InputError("scope.mode is invalid")
    _req_pat(scope["authorization_scope_id"], _HEX64_RE, "scope.authorization_scope_id", allow_none=True)
    elig_files = _req_int(scope, "eligible_files", "scope", min_value=0)
    sel_files = _req_int(scope, "selected_files", "scope", min_value=0)
    _req_int(scope, "total_bytes", "scope", min_value=0)
    _req_bool(scope, "budget_limited", "scope")
    if not isinstance(scope["skipped"], dict):
        raise InputError("scope.skipped must be an object")
    for sk_key, sk_cnt in scope["skipped"].items():
        if sk_key not in _SKIP_REASONS or type(sk_cnt) is not int or sk_cnt < 0:
            raise InputError(f"invalid scope.skipped entry '{sk_key}'")

    # 3. Inventory
    inventory = _req_exact(obj["inventory"], _INVENTORY_KEYS, "report.inventory")
    if not isinstance(inventory["files"], list):
        raise InputError("report.inventory.files must be a list")
    inv_files: dict[str, dict[str, Any]] = {}
    recomputed_inv_sloc = 0
    recomputed_total_selected_bytes = 0
    recomputed_ast_bytes = 0
    for idx, frec_raw in enumerate(inventory["files"]):
        frec = _req_exact(frec_raw, _INV_FILE_KEYS, f"inventory.files[{idx}]")
        path = _req_str(frec, "path", f"inventory.files[{idx}]")
        if not safe_repo_path(path):
            raise InputError(f"inventory.files[{idx}].path is unsafe")
        if path in inv_files:
            raise InputError(f"duplicate inventory path '{path}'")
        _req_pat(frec["sha256"], _HEX64_RE, f"inventory.files[{idx}].sha256")
        b_cnt = _req_int(frec, "byte_count", f"inventory.files[{idx}]", min_value=0)
        _req_int(frec, "whitespace_tokens", f"inventory.files[{idx}]", min_value=0)
        f_sloc = _req_int(frec, "eligible_sloc", f"inventory.files[{idx}]", min_value=0)
        pst = _req_str(frec, "parse_status", f"inventory.files[{idx}]")
        if pst not in _PARSE_STATUSES:
            raise InputError(f"inventory.files[{idx}].parse_status is invalid")
        for k in ("node_count", "max_depth", "function_count", "decision_node_count"):
            _req_int(frec, k, f"inventory.files[{idx}]", min_value=0)
        inv_files[path] = frec
        recomputed_inv_sloc += f_sloc
        recomputed_total_selected_bytes += b_cnt
        if pst == "ok":
            recomputed_ast_bytes += b_cnt

    # 4. Coverage
    cov = _req_exact(obj["coverage"], _COVERAGE_KEYS, "report.coverage")
    if cov["policy_id"] != rubric["coverage"]["policy_id"]:
        raise InputError("coverage.policy_id mismatch")
    _req_bool(cov, "fully_assessed", "coverage")
    if _req_int(cov, "ast_parsed_bytes", "coverage", min_value=0) != recomputed_ast_bytes:
        raise InputError("coverage.ast_parsed_bytes does not match inventory")
    if _req_int(cov, "total_selected_bytes", "coverage", min_value=0) != recomputed_total_selected_bytes:
        raise InputError("coverage.total_selected_bytes does not match inventory")
    if not isinstance(cov["file_parse_status"], dict):
        raise InputError("coverage.file_parse_status must be an object")
    if set(cov["file_parse_status"]) != set(inv_files):
        raise InputError("coverage.file_parse_status keys mismatch inventory.files")
    for fpath, fst in cov["file_parse_status"].items():
        if fst not in _PARSE_STATUSES or fst != inv_files[fpath]["parse_status"]:
            raise InputError(f"coverage.file_parse_status mismatch for '{fpath}'")
    if not isinstance(cov["rules"], dict) or set(cov["rules"]) != set(rules_by_id):
        raise InputError("coverage.rules must cover exact catalog rule set")
    for crid, cinfo_raw in cov["rules"].items():
        cinfo = _req_exact(cinfo_raw, _COV_RULE_REQ_KEYS, f"coverage.rules[{crid}]", optional=_COV_RULE_OPT_KEYS)
        if cinfo["status"] not in _COV_RULE_STATUSES:
            raise InputError(f"invalid coverage rule status for '{crid}'")
        if cinfo["opportunities"] is not None:
            _req_int(cinfo, "opportunities", f"coverage.rules[{crid}]", min_value=0)
        if cinfo["reason"] not in _COV_RULE_REASONS:
            raise InputError(f"invalid coverage rule reason for '{crid}'")
        if "opportunity_ids" in cinfo:
            if not isinstance(cinfo["opportunity_ids"], list) or any(
                not isinstance(oid, str) or not _HEX64_RE.fullmatch(oid) for oid in cinfo["opportunity_ids"]
            ):
                raise InputError(f"invalid opportunity_ids in coverage.rules[{crid}]")
    if not isinstance(cov["incomplete_dimensions"], list) or any(d not in dim_ids for d in cov["incomplete_dimensions"]):
        raise InputError("coverage.incomplete_dimensions contains invalid dimension")
    if not isinstance(cov["incomplete_reasons"], list) or any(
        not isinstance(r, str) or not _REASON_SLUG_RE.fullmatch(r) for r in cov["incomplete_reasons"]
    ):
        raise InputError("coverage.incomplete_reasons contains invalid entry")
    ctx_cov = _req_exact(cov["contextual"], _COV_CTX_REQ_KEYS, "coverage.contextual", optional=_COV_CTX_OPT_KEYS)
    _req_bool(ctx_cov, "provided", "coverage.contextual")
    if ctx_cov["trust_policy"] not in {"verified_only", "attested_review"}:
        raise InputError("coverage.contextual.trust_policy is invalid")
    if not isinstance(ctx_cov["criteria_assessed"], list) or any(r not in rules_by_id for r in ctx_cov["criteria_assessed"]):
        raise InputError("coverage.contextual.criteria_assessed contains unknown rule")
    for ctx_list_key in ("verified_criteria", "attested_criteria"):
        if ctx_list_key in ctx_cov:
            if not isinstance(ctx_cov[ctx_list_key], list) or any(r not in rules_by_id for r in ctx_cov[ctx_list_key]):
                raise InputError(f"coverage.contextual.{ctx_list_key} contains unknown rule")
    if ctx_cov["trust_policy"] == "verified_only":
        for crid, cinfo in cov["rules"].items():
            if "contextual" in set(rules_by_id[crid].get("capabilities", [])) and cinfo["status"] == "assessed":
                raise InputError(f"contextual rule '{crid}' cannot be marked assessed without verified evidence under verified_only")
    if "coverage_claims_count" in ctx_cov:
        _req_int(ctx_cov, "coverage_claims_count", "coverage.contextual", min_value=0)
    if "review_mode" in ctx_cov and ctx_cov["review_mode"] not in {"host_agent", "human_reviewer", "hybrid"}:
        raise InputError("coverage.contextual.review_mode is invalid")
    if "reviewer_id" in ctx_cov:
        _req_pat(ctx_cov["reviewer_id"], _REVIEWER_ID_RE, "coverage.contextual.reviewer_id")
    if "model_id" in ctx_cov:
        _req_pat(ctx_cov["model_id"], _MODEL_ID_RE, "coverage.contextual.model_id", allow_none=True)

    # 5. Observations
    if not isinstance(obj["observations"], list):
        raise InputError("report.observations must be a list")
    obs_by_id: dict[str, dict[str, Any]] = {}
    for idx, obs_raw in enumerate(obj["observations"]):
        obs = _req_exact(obs_raw, _OBS_REQ_KEYS, f"observations[{idx}]", optional=_OBS_OPT_KEYS)
        oid = _req_pat(obs["observation_id"], _HEX64_RE, f"observations[{idx}].observation_id")
        assert oid is not None
        if oid in obs_by_id:
            raise InputError(f"duplicate observation_id '{oid}'")
        _req_pat(obs["semantic_match_key"], _HEX64_RE, f"observations[{idx}].semantic_match_key")
        rid = _req_str(obs, "rule_id", f"observations[{idx}]")
        if rid not in rules_by_id:
            raise InputError(f"unknown rule_id '{rid}' in observations[{idx}]")
        _req_pat(obs["rule_version"], _RULE_VER_RE, f"observations[{idx}].rule_version")
        fam = _req_str(obs, "ucqt_family", f"observations[{idx}]")
        dim = _req_str(obs, "primary_dimension", f"observations[{idx}]")
        if fam not in dim_by_family or dim_by_family[fam] != dim:
            raise InputError(f"invalid family/dimension mapping in observations[{idx}]")
        if obs["severity"] not in _VALID_SEVERITIES:
            raise InputError(f"invalid severity in observations[{idx}]")
        if obs["disposition"] not in _VALID_DISPOSITIONS:
            raise InputError(f"invalid disposition in observations[{idx}]")
        if obs["confidence"] not in {"low", "medium", "high"}:
            raise InputError(f"invalid confidence in observations[{idx}]")
        if obs["confirmation_basis"] not in {"deterministic_observation", "locally_verified", "reviewer_attested"}:
            raise InputError(f"invalid confirmation_basis in observations[{idx}]")
        if obs["evidence_kind"] not in {"ast", "lexical", "lexical_structural", "contextual_packet"}:
            raise InputError(f"invalid evidence_kind in observations[{idx}]")
        if obs["reason_code"] not in valid_reasons:
            raise InputError(f"unknown reason_code in observations[{idx}]")
        if obs["action_code"] not in valid_actions:
            raise InputError(f"unknown action_code in observations[{idx}]")
        if not isinstance(obs["principles"], list) or any(p not in _VALID_PRINCIPLES for p in obs["principles"]):
            raise InputError(f"invalid principles in observations[{idx}]")
        path = _req_str(obs, "path", f"observations[{idx}]")
        if not safe_repo_path(path) or path not in inv_files:
            raise InputError(f"observations[{idx}].path outside inventory")
        _req_pat(obs["source_sha256"], _HEX64_RE, f"observations[{idx}].source_sha256")
        if obs["source_sha256"] != inv_files[path]["sha256"]:
            raise InputError(f"observations[{idx}].source_sha256 mismatch with inventory")
        sb = _req_int(obs, "start_byte", f"observations[{idx}]", min_value=0)
        eb = _req_int(obs, "end_byte", f"observations[{idx}]", min_value=1)
        if sb >= eb or eb > inv_files[path]["byte_count"]:
            raise InputError(f"invalid byte span in observations[{idx}]")
        sl = _req_int(obs, "start_line", f"observations[{idx}]", min_value=1)
        el = _req_int(obs, "end_line", f"observations[{idx}]", min_value=1)
        if sl > el:
            raise InputError(f"invalid line span in observations[{idx}]")
        _validate_scope_identity(obs["scope_identity"], f"observations[{idx}].scope_identity")
        if not isinstance(obs["ancestor_kinds"], list) or any(
            not isinstance(a, str) or not _AST_KIND_RE.fullmatch(a) for a in obs["ancestor_kinds"]
        ):
            raise InputError(f"invalid ancestor_kinds in observations[{idx}]")
        _req_pat(obs["normalized_signature"], _HEX64_RE, f"observations[{idx}].normalized_signature")
        if not isinstance(obs["facts"], list) or not obs["facts"]:
            raise InputError(f"observations[{idx}].facts must be non-empty list")
        for f_idx, f_raw in enumerate(obs["facts"]):
            fact = _req_exact(f_raw, _FACT_REQ_KEYS, f"observations[{idx}].facts[{f_idx}]", optional=_FACT_OPT_KEYS)
            if fact["fact_code"] not in valid_facts:
                raise InputError(f"unknown fact_code in observations[{idx}].facts[{f_idx}]")
            fval = fact["value"]
            if type(fval) is bool:
                pass
            elif type(fval) is int:
                if not -1_000_000 <= fval <= 1_000_000:
                    raise InputError(f"integer fact value out of bounds in observations[{idx}].facts[{f_idx}]")
            elif isinstance(fval, str):
                _req_pat(fval, _CODE_RE, f"observations[{idx}].facts[{f_idx}].value")
            else:
                raise InputError(f"unsupported fact value type in observations[{idx}].facts[{f_idx}]")
        if "proposed_severity" in obs and obs["proposed_severity"] not in _VALID_SEVERITIES:
            raise InputError(f"invalid proposed_severity in observations[{idx}]")
        if "decision" in obs and obs["decision"] not in {"propose", "accept", "reject", "exception", "dispute", "advisory"}:
            raise InputError(f"invalid decision in observations[{idx}]")
        if "existing_observation_refs" in obs:
            if not isinstance(obs["existing_observation_refs"], list) or any(
                not isinstance(r, str) or not _HEX64_RE.fullmatch(r) for r in obs["existing_observation_refs"]
            ):
                raise InputError(f"invalid existing_observation_refs in observations[{idx}]")
        if "reviewer_id" in obs:
            _req_pat(obs["reviewer_id"], _REVIEWER_ID_RE, f"observations[{idx}].reviewer_id")
        obs_by_id[oid] = obs

    # 5b. Evidence-derived contextual trust state and coverage consistency (P14-R2-SUPP-003)
    locally_verified_ctx_rules = {
        obs["rule_id"]
        for obs in obs_by_id.values()
        if "contextual" in set(rules_by_id[obs["rule_id"]].get("capabilities", []))
        and obs["confirmation_basis"] in {"deterministic_observation", "locally_verified"}
    }
    expected_verified_criteria: list[str] = []
    expected_attested_criteria: list[str] = []
    expected_inc_dims: set[str] = set()
    for crid, cinfo in sorted(cov["rules"].items()):
        caps = set(rules_by_id[crid].get("capabilities", []))
        if cinfo["status"] == "not_assessed":
            expected_inc_dims.add(dim_by_family[rules_by_id[crid]["ucqt_family"]])
        if "contextual" in caps:
            if cinfo["status"] == "assessed":
                if crid not in locally_verified_ctx_rules:
                    raise InputError(
                        f"contextual rule '{crid}' marked assessed without locally verified observations"
                    )
                if cinfo["reason"] != "contextual_packet_supplied":
                    raise InputError(f"contextual rule '{crid}' assessed with invalid reason '{cinfo['reason']}'")
                expected_verified_criteria.append(crid)
            elif cinfo["reason"] == "contextual_attested_unverified":
                if cinfo["status"] != "not_assessed":
                    raise InputError(f"attested unverified contextual rule '{crid}' must remain not_assessed")
                expected_attested_criteria.append(crid)

    if set(expected_verified_criteria) & set(expected_attested_criteria):
        raise InputError("verified_criteria and attested_criteria must be disjoint")
    if sorted(ctx_cov["criteria_assessed"]) != expected_verified_criteria:
        raise InputError("forged or mismatched coverage.contextual.criteria_assessed")
    if "verified_criteria" in ctx_cov and sorted(ctx_cov["verified_criteria"]) != expected_verified_criteria:
        raise InputError("forged or mismatched coverage.contextual.verified_criteria")
    if "attested_criteria" in ctx_cov and sorted(ctx_cov["attested_criteria"]) != expected_attested_criteria:
        raise InputError("forged or mismatched coverage.contextual.attested_criteria")
    if not ctx_cov["provided"] and (
        expected_verified_criteria or expected_attested_criteria or ctx_cov.get("coverage_claims_count", 0) != 0
    ):
        raise InputError("coverage.contextual.provided=false contradicts contextual criteria or claims")
    if set(cov["incomplete_dimensions"]) != expected_inc_dims:
        raise InputError("forged or mismatched coverage.incomplete_dimensions")

    # 6. Groups + Scoring Consistency (SEC-P14-001)
    if not isinstance(obj["groups"], list):
        raise InputError("report.groups must be a list")
    assessment = _req_exact(obj["assessment"], _ASSESSMENT_REQ_KEYS, "report.assessment", optional=_ASSESSMENT_OPT_KEYS)
    scoring_policy = assessment["scoring_policy"]
    if scoring_policy not in {"verified_only", "attested_review"}:
        raise InputError("assessment.scoring_policy is invalid")

    group_ids: set[str] = set()
    grouped_obs_ids: set[str] = set()
    charged_obs_ids: set[str] = set()
    recomputed_units: dict[str, int] = {d: 0 for d in dim_ids}
    recomputed_attested: dict[str, int] = {d: 0 for d in dim_ids}
    recomputed_critical = False
    recomputed_disputes = False
    expected_unresolved_ledger: list[dict[str, Any]] = []
    file_units_by_path: dict[str, dict[str, int]] = {p: {d: 0 for d in dim_ids} for p in inv_files}

    for idx, grp_raw in enumerate(obj["groups"]):
        grp = _req_exact(grp_raw, _GROUP_KEYS, f"groups[{idx}]")
        gid = _req_pat(grp["group_id"], _HEX64_RE, f"groups[{idx}].group_id")
        assert gid is not None
        if gid in group_ids:
            raise InputError(f"duplicate group_id '{gid}'")
        group_ids.add(gid)

        disp = grp["disposition"]
        if disp not in _VALID_DISPOSITIONS:
            raise InputError(f"invalid disposition in groups[{idx}]")
        fam = _req_str(grp, "ucqt_family", f"groups[{idx}]")
        dim = _req_str(grp, "primary_dimension", f"groups[{idx}]")
        if fam not in dim_by_family or dim_by_family[fam] != dim:
            raise InputError(f"invalid family/dimension in groups[{idx}]")
        sev = grp["severity"]
        if sev not in _VALID_SEVERITIES:
            raise InputError(f"invalid severity in groups[{idx}]")
        prid = _req_str(grp, "primary_rule_id", f"groups[{idx}]")
        if prid not in rules_by_id:
            raise InputError(f"unknown primary_rule_id '{prid}' in groups[{idx}]")
        if grp["confidence"] not in {"low", "medium", "high"}:
            raise InputError(f"invalid confidence in groups[{idx}]")
        basis = grp["confirmation_basis"]
        if basis not in {"deterministic_observation", "locally_verified", "reviewer_attested"}:
            raise InputError(f"invalid confirmation_basis in groups[{idx}]")
        if grp["action_code"] not in valid_actions:
            raise InputError(f"unknown action_code in groups[{idx}]")
        if not isinstance(grp["principles"], list) or any(p not in _VALID_PRINCIPLES for p in grp["principles"]):
            raise InputError(f"invalid principles in groups[{idx}]")
        _req_pat(grp["semantic_match_key"], _HEX64_RE, f"groups[{idx}].semantic_match_key")
        ppath = _req_str(grp, "primary_path", f"groups[{idx}]")
        if not safe_repo_path(ppath) or ppath not in inv_files:
            raise InputError(f"groups[{idx}].primary_path outside inventory")
        pspan = _req_exact(grp["primary_span"], _SPAN_KEYS, f"groups[{idx}].primary_span")
        sb = _req_int(pspan, "start_byte", f"groups[{idx}].primary_span", min_value=0)
        eb = _req_int(pspan, "end_byte", f"groups[{idx}].primary_span", min_value=1)
        if sb >= eb or eb > inv_files[ppath]["byte_count"]:
            raise InputError(f"invalid primary_span byte bounds in groups[{idx}]")
        sl = _req_int(pspan, "start_line", f"groups[{idx}].primary_span", min_value=1)
        el = _req_int(pspan, "end_line", f"groups[{idx}].primary_span", min_value=1)
        if sl > el:
            raise InputError(f"invalid primary_span line bounds in groups[{idx}]")

        att_ver = _req_bool(grp, "attestation_verified", f"groups[{idx}]")
        if att_ver != (basis == "locally_verified"):
            raise InputError(f"groups[{idx}].attestation_verified contradicts confirmation_basis")

        oids = grp["member_observation_ids"]
        if not isinstance(oids, list) or not oids or len(set(oids)) != len(oids):
            raise InputError(f"groups[{idx}].member_observation_ids must be a non-empty unique list")
        prim_oid = _req_pat(grp["primary_observation_id"], _HEX64_RE, f"groups[{idx}].primary_observation_id")
        if prim_oid not in oids or prim_oid not in obs_by_id:
            raise InputError(f"groups[{idx}].primary_observation_id must belong to member_observation_ids and observations")
        for oid in oids:
            if oid not in obs_by_id:
                raise InputError(f"groups[{idx}] references unknown observation_id '{oid}'")
            grouped_obs_ids.add(oid)
            if disp == "confirmed":
                if oid in charged_obs_ids:
                    raise InputError(f"observation '{oid}' is charged in multiple confirmed groups")
                charged_obs_ids.add(oid)

        if not isinstance(grp["adjudications"], list):
            raise InputError(f"groups[{idx}].adjudications must be a list")
        for a_idx, adj_raw in enumerate(grp["adjudications"]):
            adj = _req_exact(adj_raw, _ADJ_KEYS, f"groups[{idx}].adjudications[{a_idx}]")
            _req_pat(adj["observation_id"], _HEX64_RE, f"groups[{idx}].adjudications[{a_idx}].observation_id")
            if adj["decision"] not in {"propose", "accept", "reject", "exception", "dispute", "advisory"}:
                raise InputError("invalid adjudication decision")
            if adj["reason_code"] not in valid_reasons:
                raise InputError("unknown adjudication reason_code")
            _req_pat(adj["reviewer_id"], _REVIEWER_ID_RE, f"groups[{idx}].adjudications[{a_idx}].reviewer_id")
            _req_pat(adj["effect"], _REASON_SLUG_RE, f"groups[{idx}].adjudications[{a_idx}].effect")

        expected_sev_units = int(sev_units_map[sev])
        if _req_int(grp, "severity_units", f"groups[{idx}]", min_value=0) != expected_sev_units:
            raise InputError(f"groups[{idx}].severity_units mismatch")
        if disp == "confirmed":
            expected_scored = 0 if (basis == "reviewer_attested" and scoring_policy != "attested_review") else expected_sev_units
        else:
            expected_scored = 0
        if _req_int(grp, "scored_units", f"groups[{idx}]", min_value=0) != expected_scored:
            raise InputError(f"groups[{idx}].scored_units mismatch")

        if disp == "confirmed":
            if basis == "reviewer_attested":
                recomputed_attested[dim] += expected_sev_units
            recomputed_units[dim] += expected_scored
            if expected_scored > 0:
                if sev == "critical":
                    recomputed_critical = True
                file_units_by_path[ppath][dim] += expected_scored
        elif disp in {"disputed", "inconclusive"}:
            if disp == "disputed":
                recomputed_disputes = True
            expected_unresolved_ledger.append(
                {
                    "group_id": gid,
                    "disposition": disp,
                    "primary_rule_id": prid,
                    "primary_dimension": dim,
                    "severity": sev,
                    "potential_units": expected_sev_units,
                }
            )

    if grouped_obs_ids != set(obs_by_id):
        raise InputError("orphan or ungrouped observations detected; every observation must map to a group")

    # 7. Exact Exposure, Unit & Rational Score Recomputation (SEC-P14-001)
    unknown_exp_reasons = [k for k, cnt in scope["skipped"].items() if cnt > 0 and k in _EXPOSURE_UNKNOWN_SKIP_KEYS]
    if scope["mode"] == "sampled" and elig_files > sel_files:
        unknown_exp_reasons.append("sampled_scope")
    expected_empty_scope = len(inv_files) == 0 and not unknown_exp_reasons
    expected_sloc: int | None = None if unknown_exp_reasons else recomputed_inv_sloc

    eligible_sloc = assessment["eligible_sloc"]
    if eligible_sloc is not None and type(eligible_sloc) is not int:
        raise InputError("assessment.eligible_sloc must be a non-negative integer or null")
    if eligible_sloc != expected_sloc:
        raise InputError(
            f"forged or mismatched assessment.eligible_sloc: expected {expected_sloc}, got {eligible_sloc}"
        )

    claimed_units = assessment["confirmed_units_by_dimension"]
    if not isinstance(claimed_units, dict) or set(claimed_units) != set(dim_ids):
        raise InputError("assessment.confirmed_units_by_dimension must cover exact rubric dimensions")
    for dim in dim_ids:
        if claimed_units.get(dim) != recomputed_units[dim]:
            raise InputError(
                f"forged or mismatched confirmed_units_by_dimension for '{dim}': "
                f"expected {recomputed_units[dim]}, got {claimed_units.get(dim)}"
            )

    claimed_att = assessment["attested_units_by_dimension"]
    if not isinstance(claimed_att, dict) or set(claimed_att) != set(dim_ids):
        raise InputError("assessment.attested_units_by_dimension must cover exact rubric dimensions")
    for dim in dim_ids:
        if claimed_att.get(dim) != recomputed_attested[dim]:
            raise InputError(f"mismatched attested_units_by_dimension for '{dim}'")

    if _req_bool(assessment, "critical_override", "assessment") != recomputed_critical:
        raise InputError("assessment.critical_override does not match confirmed critical groups")

    if not isinstance(assessment["unresolved_ledger"], list):
        raise InputError("assessment.unresolved_ledger must be a list")
    for u_idx, ul_raw in enumerate(assessment["unresolved_ledger"]):
        _req_exact(ul_raw, _UNRESOLVED_LEDGER_KEYS, f"assessment.unresolved_ledger[{u_idx}]")
    if assessment["unresolved_ledger"] != expected_unresolved_ledger:
        raise InputError("assessment.unresolved_ledger does not match groups")

    non_ok_files = [p for p, rec in inv_files.items() if rec["parse_status"] != "ok"]
    inc_dims = set(cov["incomplete_dimensions"])
    expected_fully_assessed = (
        not expected_empty_scope
        and not unknown_exp_reasons
        and not non_ok_files
        and not inc_dims
        and not recomputed_disputes
        and (scoring_policy != "attested_review" or sum(recomputed_attested.values()) == 0)
    )
    if cov["fully_assessed"] != expected_fully_assessed:
        raise InputError("coverage.fully_assessed contradicts scope/parse/rule/dispute state")

    recomputed = score_from_units(
        expected_sloc,
        recomputed_units,
        critical_override=recomputed_critical,
        fully_assessed=expected_fully_assessed,
        has_disputes=recomputed_disputes,
        empty_scope=expected_empty_scope,
        incomplete_dimensions=inc_dims,
        rubric=rubric,
    )

    for exact_key in (
        "status",
        "eligible_sloc",
        "exposure_kloc",
        "floor_active",
        "total_penalty",
        "total_penalty_exact",
        "classification",
        "critical_override",
        "dimensions",
        "conditional_ceiling",
    ):
        if assessment.get(exact_key) != recomputed[exact_key]:
            raise InputError(f"forged or mismatched assessment.{exact_key}")
    if "exposure_rational" in assessment and assessment["exposure_rational"] != recomputed.get("exposure_rational"):
        raise InputError("forged or mismatched assessment.exposure_rational")
    if "verified_conditional_ceiling" in assessment and assessment["verified_conditional_ceiling"] != recomputed["conditional_ceiling"]:
        raise InputError("forged or mismatched assessment.verified_conditional_ceiling")
    if "attested_conditional_ceiling" in assessment:
        att_inc_dims: set[str] = set()
        attested_ctx_set = set(ctx_cov.get("attested_criteria", ()))
        for crid, cinfo in cov["rules"].items():
            if cinfo["status"] == "not_assessed":
                if not ("contextual" in set(rules_by_id[crid].get("capabilities", [])) and crid in attested_ctx_set):
                    att_inc_dims.add(dim_by_family[rules_by_id[crid]["ucqt_family"]])
        recomputed_att = score_from_units(
            expected_sloc,
            recomputed_units,
            critical_override=recomputed_critical,
            fully_assessed=expected_fully_assessed,
            has_disputes=recomputed_disputes,
            empty_scope=expected_empty_scope,
            incomplete_dimensions=att_inc_dims,
            rubric=rubric,
        )
        if assessment["attested_conditional_ceiling"] != recomputed_att["conditional_ceiling"]:
            raise InputError("forged or mismatched assessment.attested_conditional_ceiling")

    # Verify per-file distribution against recomputed inventory/group units
    fdist = _req_exact(assessment["file_distribution"], _FILE_DIST_KEYS, "assessment.file_distribution")
    file_score_entries: list[tuple[str, Fraction, bool]] = []
    excluded_file_scores = 0
    for fpath, frec in inv_files.items():
        if frec["parse_status"] != "ok":
            excluded_file_scores += 1
            continue
        f_score = score_from_units(frec["eligible_sloc"], file_units_by_path[fpath], rubric=rubric)
        file_score_entries.append((fpath, Fraction(f_score["total_penalty_exact"]), bool(f_score["floor_active"])))
    expected_fdist = file_score_distribution(file_score_entries, excluded_count=excluded_file_scores)
    if fdist != expected_fdist:
        raise InputError("forged or mismatched assessment.file_distribution")

    # 8. Maintainability Pattern Clusters
    if not isinstance(obj["maintainability_pattern_clusters"], list):
        raise InputError("report.maintainability_pattern_clusters must be a list")
    for c_idx, cl_raw in enumerate(obj["maintainability_pattern_clusters"]):
        cl = _req_exact(cl_raw, _CLUSTER_KEYS, f"maintainability_pattern_clusters[{c_idx}]")
        if cl["cluster_id"] not in _CLUSTER_IDS:
            raise InputError(f"unknown cluster_id in maintainability_pattern_clusters[{c_idx}]")
        if not isinstance(cl["group_ids"], list) or not cl["group_ids"] or any(g not in group_ids for g in cl["group_ids"]):
            raise InputError(f"invalid group_ids in maintainability_pattern_clusters[{c_idx}]")
        if _req_int(cl, "occurrence_count", f"clusters[{c_idx}]", min_value=1) != len(cl["group_ids"]):
            raise InputError(f"occurrence_count mismatch in maintainability_pattern_clusters[{c_idx}]")
        if _req_int(cl, "score_contribution", f"clusters[{c_idx}]", min_value=0) != 0:
            raise InputError(f"score_contribution must be 0 in maintainability_pattern_clusters[{c_idx}]")
        if cl["limitation"] != _CLUSTER_LIMITATION:
            raise InputError(f"untrusted limitation string in maintainability_pattern_clusters[{c_idx}]")

    # 9. Proposals (closed schemas + catalog-trusted summary/contracts; SEC-P14-002 / SEC-P14-003)
    if not isinstance(obj["proposals"], list):
        raise InputError("report.proposals must be a list")
    prop_ids: set[str] = set()
    for p_idx, prop_raw in enumerate(obj["proposals"]):
        prop = _req_exact(prop_raw, _PROPOSAL_KEYS, f"proposals[{p_idx}]")
        pid = _req_pat(prop["proposal_id"], _PROP_ID_RE, f"proposals[{p_idx}].proposal_id")
        assert pid is not None
        if pid in prop_ids:
            raise InputError(f"duplicate proposal_id '{pid}'")
        prop_ids.add(pid)
        if prop["execution_authorized"] is not False:
            raise InputError(f"proposals[{p_idx}].execution_authorized must be false")
        if prop["priority"] not in _VALID_PRIORITIES:
            raise InputError(f"invalid priority in proposals[{p_idx}]")
        if prop["disposition"] not in _VALID_DISPOSITIONS:
            raise InputError(f"invalid disposition in proposals[{p_idx}]")
        fam = _req_str(prop, "ucqt_family", f"proposals[{p_idx}]")
        dim = _req_str(prop, "primary_dimension", f"proposals[{p_idx}]")
        if fam not in dim_by_family or dim_by_family[fam] != dim:
            raise InputError(f"invalid family/dimension in proposals[{p_idx}]")
        if prop["severity"] not in _VALID_SEVERITIES:
            raise InputError(f"invalid severity in proposals[{p_idx}]")
        acode = prop["action_code"]
        if acode not in valid_actions:
            raise InputError(f"proposals[{p_idx}].action_code is not registered in catalog")
        if prop["summary"] != action_templates[acode]:
            raise InputError(f"proposals[{p_idx}].summary does not match trusted catalog template")
        gids = prop["group_ids"]
        if not isinstance(gids, list) or not gids or any(g not in group_ids for g in gids):
            raise InputError(f"proposals[{p_idx}].group_ids references unknown group")
        anchors = prop["affected_anchors"]
        if not isinstance(anchors, list) or not anchors:
            raise InputError(f"proposals[{p_idx}].affected_anchors must be a non-empty list")
        for a_idx, anc_raw in enumerate(anchors):
            anc = _req_exact(anc_raw, _PROP_ANCHOR_KEYS, f"proposals[{p_idx}].affected_anchors[{a_idx}]")
            a_oid = _req_pat(anc["observation_id"], _HEX64_RE, f"proposals[{p_idx}].anchor.observation_id")
            if a_oid not in obs_by_id:
                raise InputError(f"proposals[{p_idx}] anchor references unknown observation_id")
            apath = _req_str(anc, "path", f"proposals[{p_idx}].anchor")
            if not safe_repo_path(apath) or apath not in inv_files:
                raise InputError(f"proposals[{p_idx}] contains unsafe anchor path")
            asb = _req_int(anc, "start_byte", f"proposals[{p_idx}].anchor", min_value=0)
            aeb = _req_int(anc, "end_byte", f"proposals[{p_idx}].anchor", min_value=1)
            if asb >= aeb or aeb > inv_files[apath]["byte_count"]:
                raise InputError(f"proposals[{p_idx}] anchor byte bounds invalid")
            asl = _req_int(anc, "start_line", f"proposals[{p_idx}].anchor", min_value=1)
            ael = _req_int(anc, "end_line", f"proposals[{p_idx}].anchor", min_value=1)
            if asl > ael:
                raise InputError(f"proposals[{p_idx}] anchor line bounds invalid")

        params = _req_exact(prop["parameters"], _PROP_PARAM_KEYS, f"proposals[{p_idx}].parameters")
        _req_int(params, "occurrence_count", f"proposals[{p_idx}].parameters", min_value=1)
        if not isinstance(params["rule_ids"], list) or not params["rule_ids"] or any(r not in rules_by_id for r in params["rule_ids"]):
            raise InputError(f"proposals[{p_idx}].parameters.rule_ids invalid")
        if params["confirmation_basis"] not in {"deterministic_observation", "locally_verified", "reviewer_attested"}:
            raise InputError(f"proposals[{p_idx}].parameters.confirmation_basis invalid")
        if not isinstance(prop["preconditions"], list) or any(p not in _CANONICAL_PRECONDITIONS for p in prop["preconditions"]):
            raise InputError(f"proposals[{p_idx}].preconditions contains untrusted prose")
        for list_k in ("dependencies", "conflicts"):
            if not isinstance(prop[list_k], list) or any(
                not isinstance(x, str) or not _PROP_ID_RE.fullmatch(x) for x in prop[list_k]
            ):
                raise InputError(f"proposals[{p_idx}].{list_k} contains invalid proposal id")
        if not isinstance(prop["risk_tags"], list) or any(t not in _CANONICAL_RISK_ALL for t in prop["risk_tags"]):
            raise InputError(f"proposals[{p_idx}].risk_tags contains unknown risk tag")
        dep_imp = _req_exact(prop["dependency_impact"], _DEP_IMPACT_KEYS, f"proposals[{p_idx}].dependency_impact")
        if dep_imp["status"] not in {"unknown", "bounded_asbe"}:
            raise InputError(f"proposals[{p_idx}].dependency_impact.status invalid")
        if not isinstance(dep_imp["known_affected_blocks"], list) or any(
            not isinstance(b, str) or not _ASBE_BLOCK_ID_RE.fullmatch(b) for b in dep_imp["known_affected_blocks"]
        ):
            raise InputError(f"proposals[{p_idx}].dependency_impact.known_affected_blocks invalid")
        for pk in ("known_imported_paths", "known_dependent_paths"):
            if not isinstance(dep_imp[pk], list) or any(not isinstance(p, str) or not safe_repo_path(p) for p in dep_imp[pk]):
                raise InputError(f"proposals[{p_idx}].dependency_impact.{pk} contains unsafe path")
        _req_bool(dep_imp, "graph_truncated", f"proposals[{p_idx}].dependency_impact")
        if dep_imp["completeness_note"] not in _CANONICAL_DEP_NOTES:
            raise InputError(f"proposals[{p_idx}].dependency_impact.completeness_note untrusted")
        if not isinstance(prop["preserve_contracts"], list) or any(c not in _CANONICAL_PRESERVE_ALL for c in prop["preserve_contracts"]):
            raise InputError(f"proposals[{p_idx}].preserve_contracts untrusted")
        if not isinstance(prop["acceptance_criteria"], list) or any(c not in _CANONICAL_ACCEPTANCE_ALL for c in prop["acceptance_criteria"]):
            raise InputError(f"proposals[{p_idx}].acceptance_criteria untrusted")
        if prop["conditional_score_impact"] != _CANONICAL_CONDITIONAL_SCORE_IMPACT:
            raise InputError(f"proposals[{p_idx}].conditional_score_impact untrusted")

    # 10. Validation
    val = obj["validation"]
    if not isinstance(val, dict):
        raise InputError("report.validation must be an object")
    if val.get("status") == "not_established":
        _req_exact(val, frozenset({"status", "note"}), "report.validation")
        if val["note"] != "AiHumanifier does not execute target tests; behavioral preservation is not established.":
            raise InputError("report.validation.note untrusted")
    elif val.get("status") == "reported":
        _req_exact(val, frozenset({"status", "summary"}), "report.validation")
        try:
            validate_report_document(val["summary"], allowed_kinds=("validation_summary",))
        except Exception as exc:
            raise InputError(f"report.validation.summary invalid: {exc}") from exc
    else:
        raise InputError("report.validation.status is invalid")

    # 11. ASBE
    if obj["asbe"] is not None:
        try:
            _validate_asbe(obj["asbe"])
        except Exception as exc:
            raise InputError(f"report.asbe invalid: {exc}") from exc

    # 12. Limitations
    if not isinstance(obj["limitations"], list):
        raise InputError("report.limitations must be a list")
    for l_idx, lim in enumerate(obj["limitations"]):
        if not isinstance(lim, str) or (
            lim not in _CANONICAL_LIMITATION_EXACT and not any(p.fullmatch(lim) for p in _LIMITATION_PATTERNS)
        ):
            raise InputError(f"report.limitations[{l_idx}] contains untrusted prose")

    out = copy.deepcopy(obj)
    if imported:
        out["provenance"] = "unverified_import"
    return out


_CMP_TOP_KEYS = frozenset(
    {"schema_version", "kind", "comparability", "noncomparable_reasons", "baseline", "candidate", "scope_changes", "paired_score", "transitions", "limitations"}
)
_CMP_SIDE_KEYS = frozenset(
    {"source_commit", "snapshot_id", "provenance", "eligible_sloc", "critical_override", "confirmed_units_by_dimension", "total_penalty", "classification"}
)
_CMP_SCOPE_KEYS = frozenset({"common_paths_count", "added_paths", "removed_paths", "lost_parse_paths", "lost_rules", "mapped_renames"})
_CMP_PAIRED_KEYS = frozenset(
    {"baseline_matched_eligible_sloc", "paired_exposure_kloc", "floor_active", "baseline_paired", "candidate_paired", "paired_delta", "paired_delta_exact", "raw_unit_delta_by_dimension", "raw_unit_delta_total"}
)
_CMP_TRANS_KEYS = frozenset({"persisting", "resolved", "unverified", "introduced", "ambiguous", "counts"})
_CMP_LIMITATIONS = (
    "Paired score comparison holds exposure fixed to baseline eligible SLOC (E_pair = max(baseline_sloc / 1000, 0.5)).",
    "Missing findings whose file or rule lost coverage are marked 'unverified', never 'resolved'.",
    "Quality score changes do not establish behavioral preservation; external test validation is required.",
)


def validate_v02_comparison(data: dict[str, Any]) -> dict[str, Any]:
    """Close nested schemas and reject untrusted strings in v0.2 audit comparison documents."""
    from .reporting import sanitize_report_data

    try:
        cleaned = sanitize_report_data(data)
    except Exception as exc:
        raise InputError(f"audit_comparison sanitization failed: {exc}") from exc
    obj = _req_exact(cleaned, _CMP_TOP_KEYS, "audit_comparison")
    _scan_strings_safe(obj, "audit_comparison")
    if obj["schema_version"] != "0.2" or obj["kind"] != "audit_comparison":
        raise InputError("audit_comparison schema_version/kind mismatch")
    if obj["comparability"] not in {"COMPARABLE", "NONCOMPARABLE"}:
        raise InputError("audit_comparison.comparability invalid")
    if not isinstance(obj["noncomparable_reasons"], list) or any(
        not isinstance(r, str) or not _REASON_SLUG_RE.fullmatch(r) for r in obj["noncomparable_reasons"]
    ):
        raise InputError("audit_comparison.noncomparable_reasons invalid")
    rubric = load_rubric()
    dim_ids = {d["id"] for d in rubric["dimensions"]}
    for side_key in ("baseline", "candidate"):
        side = _req_exact(obj[side_key], _CMP_SIDE_KEYS, f"audit_comparison.{side_key}")
        _req_pat(side["source_commit"], _COMMIT_RE, f"{side_key}.source_commit")
        _req_pat(side["snapshot_id"], _HEX64_RE, f"{side_key}.snapshot_id")
        if side["provenance"] not in _VALID_PROVENANCE:
            raise InputError(f"{side_key}.provenance invalid")
        if side["eligible_sloc"] is not None:
            _req_int(side, "eligible_sloc", side_key, min_value=0)
        _req_bool(side, "critical_override", side_key)
        cunits = side["confirmed_units_by_dimension"]
        if not isinstance(cunits, dict) or set(cunits) != dim_ids or any(type(v) is not int or v < 0 for v in cunits.values()):
            raise InputError(f"{side_key}.confirmed_units_by_dimension invalid")
        if side["total_penalty"] is not None:
            _req_pat(side["total_penalty"], _DECIMAL6_RE, f"{side_key}.total_penalty")
        if side["classification"] is not None and not isinstance(side["classification"], str):
            raise InputError(f"{side_key}.classification invalid")
    sc = _req_exact(obj["scope_changes"], _CMP_SCOPE_KEYS, "audit_comparison.scope_changes")
    _req_int(sc, "common_paths_count", "scope_changes", min_value=0)
    for pk in ("added_paths", "removed_paths", "lost_parse_paths"):
        if not isinstance(sc[pk], list) or any(not isinstance(p, str) or not safe_repo_path(p) for p in sc[pk]):
            raise InputError(f"scope_changes.{pk} invalid")
    if not isinstance(sc["lost_rules"], list) or any(not isinstance(r, str) or r not in load_catalog()["_rules_by_id"] for r in sc["lost_rules"]):
        raise InputError("scope_changes.lost_rules invalid")
    if not isinstance(sc["mapped_renames"], dict) or any(
        not isinstance(k, str) or not safe_repo_path(k) or not isinstance(v, str) or not safe_repo_path(v)
        for k, v in sc["mapped_renames"].items()
    ):
        raise InputError("scope_changes.mapped_renames invalid")
    if obj["paired_score"] is not None:
        ps = _req_exact(obj["paired_score"], _CMP_PAIRED_KEYS, "audit_comparison.paired_score")
        _req_int(ps, "baseline_matched_eligible_sloc", "paired_score", min_value=0)
        _req_pat(ps["paired_exposure_kloc"], _DECIMAL6_RE, "paired_score.paired_exposure_kloc")
        _req_bool(ps, "floor_active", "paired_score")
        for dk in ("baseline_paired", "candidate_paired", "paired_delta"):
            _req_pat(ps[dk], _DECIMAL6_RE, f"paired_score.{dk}")
        _req_pat(ps["paired_delta_exact"], _FRACTION_RE, "paired_score.paired_delta_exact")
    tr = _req_exact(obj["transitions"], _CMP_TRANS_KEYS, "audit_comparison.transitions")
    counts = _req_exact(tr["counts"], frozenset({"persisting", "resolved", "unverified", "introduced", "ambiguous"}), "transitions.counts")
    for bucket in ("persisting", "resolved", "unverified", "introduced", "ambiguous"):
        if not isinstance(tr[bucket], list) or _req_int(counts, bucket, "transitions.counts", min_value=0) != len(tr[bucket]):
            raise InputError(f"transitions.{bucket} count mismatch")
        for item in tr[bucket]:
            if not isinstance(item, dict):
                raise InputError(f"transitions.{bucket} entry must be an object")
            _req_pat(item.get("semantic_match_key"), _HEX64_RE, f"transitions.{bucket}.semantic_match_key")
            if bucket == "persisting":
                _req_exact(
                    item,
                    frozenset({"semantic_match_key", "baseline_group_id", "candidate_group_id", "rule_id", "path", "baseline_severity", "candidate_severity", "baseline_disposition", "candidate_disposition"}),
                    "transitions.persisting",
                )
            elif bucket in {"resolved", "unverified"}:
                _req_exact(
                    item,
                    frozenset({"semantic_match_key", "baseline_group_id", "rule_id", "path", "severity", "disposition", "status"}) | (frozenset({"reason"}) if bucket == "unverified" else frozenset()),
                    f"transitions.{bucket}",
                )
            elif bucket == "introduced":
                _req_exact(
                    item,
                    frozenset({"semantic_match_key", "candidate_group_id", "rule_id", "path", "severity", "disposition", "status"}),
                    "transitions.introduced",
                )
            else:
                _req_exact(
                    item,
                    frozenset({"semantic_match_key", "baseline_group_ids", "candidate_group_ids", "reason"}),
                    "transitions.ambiguous",
                )
    if obj["limitations"] != list(_CMP_LIMITATIONS):
        raise InputError("audit_comparison.limitations untrusted")
    return copy.deepcopy(obj)


def _escape_cell(value: object) -> str:
    from .reporting import _cell

    return _cell(value)


def _escape_code(value: object) -> str:
    from .reporting import _code_token

    return _code_token(value)


def render_v02_markdown(report: dict[str, Any], *, imported: bool = False) -> str:
    """Validate and render an HTML/Markdown-neutralized summary for a v0.2 unified audit report."""
    validated = validate_v02_report(report, imported=imported)
    catalog = load_catalog()
    action_templates: dict[str, str] = catalog["action_templates"]

    src = validated["source"]
    assess = validated["assessment"]
    cov = validated["coverage"]
    groups = validated["groups"]
    proposals = validated["proposals"]
    clusters = validated["maintainability_pattern_clusters"]
    limitations = validated["limitations"]

    provenance = validated["provenance"]
    prov_note = (
        " (imported report: internal consistency verified, source authenticity unverified)"
        if provenance == "unverified_import"
        else ""
    )

    lines: list[str] = [
        "# AiHumanifier Unified Code Review Report (v0.2)",
        "",
        f"- **Repository**: `{_escape_code(src['repository_name'])}`",
        f"- **Commit**: `{_escape_code(src['source_commit'])}`",
        f"- **Profile / Rubric / Catalog**: `{_escape_code(validated['profile_id'])}` / `{_escape_code(validated['rubric_version'])}` / `{_escape_code(validated['catalog_version'])}`",
        f"- **Provenance**: `{_escape_code(provenance)}`{prov_note}",
        f"- **Assessment Status**: `{_escape_code(assess['status'])}` (policy: `{_escape_code(assess['scoring_policy'])}`)",
        f"- **UCQI Penalty**: `{_escape_code(assess['total_penalty'])}` (Classification: `{_escape_code(assess['classification'])}`, Critical Override: `{_escape_code(assess['critical_override'])}`)",
        f"- **Eligible SLOC**: `{_escape_code(assess['eligible_sloc'])}` (AST parsed bytes: `{_escape_cell(cov['ast_parsed_bytes'])}` / `{_escape_cell(cov['total_selected_bytes'])}`)",
        "",
        "## Dimension Penalties",
        "",
        "| Dimension | Confirmed Units | Penalty |",
        "| --- | ---: | ---: |",
    ]
    dim_details = assess.get("dimensions") or {}
    dim_units = assess.get("confirmed_units_by_dimension") or {}
    for dim_id in sorted(dim_units.keys()):
        dinfo = dim_details.get(dim_id, {})
        pen = dinfo.get("penalty", "null") if isinstance(dinfo, dict) else "null"
        lines.append(f"| `{_escape_code(dim_id)}` | {_escape_cell(dim_units[dim_id])} | `{_escape_code(pen)}` |")

    lines.extend(["", "## Finding Groups", ""])
    if not groups:
        lines.append("No finding groups recorded in the assessed scope.")
    else:
        lines.extend(
            [
                "| Group ID | Rule | Family | Severity | Disposition | Basis |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for grp in groups:
            lines.append(
                f"| `{_escape_code(grp['group_id'])}` | `{_escape_code(grp['primary_rule_id'])}` "
                f"| `{_escape_code(grp['ucqt_family'])}` | `{_escape_code(grp['severity'])}` "
                f"| `{_escape_code(grp['disposition'])}` | `{_escape_code(grp['confirmation_basis'])}` |"
            )

    lines.extend(["", "## Revision Proposals (Non-Mutating)", ""])
    if not proposals:
        lines.append("No revision proposals generated.")
    else:
        for prop in proposals:
            anchors_str = ", ".join(
                f"`{_escape_code(a['path'])}:{_escape_cell(a['start_line'])}-{_escape_cell(a['end_line'])}`"
                for a in prop["affected_anchors"]
            )
            trusted_summary = _escape_cell(action_templates[prop["action_code"]])
            lines.append(
                f"- **`{_escape_code(prop['proposal_id'])}`** (`{_escape_code(prop['priority'])}`, "
                f"`{_escape_code(prop['action_code'])}`, `execution_authorized: false`): "
                f"{trusted_summary} Anchors: {anchors_str}."
            )

    if clusters:
        lines.extend(
            [
                "",
                "## Maintainability Pattern Clusters (Non-Scoring, Non-Authorship)",
                "",
            ]
        )
        for cl in clusters:
            lines.append(
                f"- `{_escape_code(cl['cluster_id'])}`: `{_escape_code(cl['cluster_id'])}` "
                f"(groups: {', '.join(_escape_code(g) for g in cl['group_ids'])}, score_contribution: 0)"
            )

    lines.extend(["", "## Limitations", ""])
    if provenance == "unverified_import":
        lines.append("- Imported report provenance is unverified against live source.")
    for lim in limitations:
        lines.append(f"- {_escape_cell(lim)}")
    lines.append("")
    return "\n".join(lines)
