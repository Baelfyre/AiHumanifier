# @codebase_provenance_JEO
"""End-to-end v0.2 unified code review, correlation, scoring, and proposal pipeline."""

from __future__ import annotations

from collections import defaultdict
from fractions import Fraction
from typing import Any

from . import __version__
from .analyzer import _lexical_metrics, _lexical_structural_findings
from .asbe import extract_inventory_asbe
from .contextual import validate_contextual_packet
from .contracts import InventoryResult
from .correlation import canonical_digest, correlate_observations
from .errors import InputError
from .js_rules import catalog_sha256, evaluate_static_import_graph_scc, load_catalog
from .proposals import build_proposals
from .scoring import (
    compute_eligible_sloc,
    file_score_distribution,
    load_rubric,
    rubric_sha256,
    score_from_units,
)
from .security import check_deadline
from .tree_sitter_adapter import analyze_javascript_ast_unified
from .validation import summarize_validation_manifest

_EXPOSURE_UNKNOWN_SKIP_KEYS = frozenset(
    {
        "lfs_pointer",
        "malformed_lfs_pointer",
        "secret_indicator",
        "total_size_budget",
        "oversized",
        "invalid_encoding",
    }
)


def compute_snapshot_id(inventory: InventoryResult) -> str:
    """Compute immutable snapshot identity from pinned Git commit, tree, scope, and file manifest."""
    manifest = [
        {"path": e.path, "sha256": e.sha256, "byte_count": e.byte_count}
        for e in sorted(inventory.entries, key=lambda item: item.path)
    ]
    return canonical_digest(
        {
            "source_commit": inventory.source_commit,
            "source_tree": inventory.source_tree,
            "mode": inventory.mode,
            "authorization_scope_id": inventory.authorization_scope_id,
            "manifest": manifest,
        }
    )


_LEGACY_FALLBACK_REASON_CODES: dict[str, str] = {
    "JS-FILE-SIZE-001": "LARGE_FILE_SIZE_SIGNAL",
    "JS-NESTING-001": "DEEP_BRACE_NESTING",
}


def _legacy_finding_to_obs(
    finding: Any,
    unit_sha256: str,
    rules_by_id: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    rule = rules_by_id.get(finding.rule_id, {})
    reason_code = _LEGACY_FALLBACK_REASON_CODES.get(finding.rule_id)
    if reason_code is None:
        raise InputError(f"unsupported lexical fallback rule_id '{finding.rule_id}'")
    return {
        "rule_id": finding.rule_id,
        "rule_version": rule.get("version", finding.rule_version),
        "ucqt_family": rule.get("ucqt_family", "CMP"),
        "severity": rule.get("default_severity", "informational"),
        "disposition": rule.get("default_disposition", "advisory"),
        "confidence": "medium" if finding.evidence_kind == "lexical" else "high",
        "confirmation_basis": "deterministic_observation",
        "evidence_kind": finding.evidence_kind,
        "reason_code": reason_code,
        "action_code": rule.get("action_code", "SIMPLIFY_CONTROL_FLOW"),
        "principles": list(rule.get("principles", [])),
        "path": finding.path,
        "source_sha256": unit_sha256,
        "start_byte": finding.start_byte,
        "end_byte": finding.end_byte,
        "start_line": finding.start_line,
        "end_line": finding.end_line,
        "scope_identity": f"module:{finding.path}",
        "ancestor_kinds": [],
        "normalized_signature": canonical_digest(
            {"rule_id": finding.rule_id, "start": finding.start_byte, "end": finding.end_byte}
        ),
        "facts": [{"fact_code": "LEXICAL_FALLBACK_OBSERVED", "value": True}],
    }


def run_unified_audit(
    inventory: InventoryResult,
    *,
    include_asbe: bool = False,
    contextual_packet: dict[str, Any] | None = None,
    trust_policy: str = "verified_only",
    validation_manifest: dict[str, Any] | None = None,
    deadline: float | None = None,
) -> dict[str, Any]:
    """Run the v0.2 unified deterministic (+ optional contextual) audit pipeline."""
    if trust_policy not in {"verified_only", "attested_review"}:
        raise InputError("trust_policy must be 'verified_only' or 'attested_review'")

    rubric = load_rubric()
    catalog = load_catalog()
    rules_by_id = catalog["_rules_by_id"]
    dim_by_family: dict[str, str] = rubric["primary_dimension_by_family"]
    cat_digest = catalog_sha256()
    rub_digest = rubric_sha256()
    snapshot_id = compute_snapshot_id(inventory)

    file_records: list[dict[str, Any]] = []
    file_parse_status: dict[str, str] = {}
    file_sloc_by_path: dict[str, int] = {}
    ast_spans_by_path: dict[str, list[tuple[int, int, str]]] = {}
    scope_spans_by_path: dict[str, list[tuple[int, int, str]]] = {}
    imports_by_path: dict[str, dict[str, Any]] = {}
    raw_det_observations: list[dict[str, Any]] = []
    opportunity_totals: dict[str, int] = defaultdict(int)
    ast_parsed_bytes = 0
    total_selected_bytes = 0

    for unit in inventory.units:
        check_deadline(deadline)
        total_selected_bytes += unit.byte_count
        sloc = compute_eligible_sloc(unit.content)
        file_sloc_by_path[unit.path] = sloc

        top_spans: list[tuple[int, int, str]] = []
        sc_spans: list[tuple[int, int, str]] = []
        file_imports: dict[str, Any] = {}
        parse_summary, _legacy_ast_findings, p14_obs, p14_opps = analyze_javascript_ast_unified(
            unit,
            top_level_spans=top_spans,
            scope_spans=sc_spans,
            static_imports=file_imports,
        )
        file_parse_status[unit.path] = parse_summary.status
        if parse_summary.status == "ok":
            ast_parsed_bytes += unit.byte_count
            if top_spans:
                ast_spans_by_path[unit.path] = top_spans
            if sc_spans:
                scope_spans_by_path[unit.path] = sc_spans
            imports_by_path[unit.path] = file_imports
            raw_det_observations.extend(p14_obs)
            for rid, count in p14_opps.items():
                opportunity_totals[rid] += int(count)
        else:
            lex_metrics = _lexical_metrics(unit.content)
            for lf in _lexical_structural_findings(unit, lex_metrics):
                raw_det_observations.append(_legacy_finding_to_obs(lf, unit.sha256, rules_by_id))

        file_records.append(
            {
                "path": unit.path,
                "sha256": unit.sha256,
                "byte_count": unit.byte_count,
                "whitespace_tokens": unit.whitespace_tokens,
                "eligible_sloc": sloc,
                "parse_status": parse_summary.status,
                "node_count": parse_summary.node_count,
                "max_depth": parse_summary.max_depth,
                "function_count": parse_summary.function_count,
                "decision_node_count": parse_summary.decision_node_count,
            }
        )

    all_files_ast_ok = bool(inventory.units) and all(st == "ok" for st in file_parse_status.values())
    arc_scope_incomplete = (
        inventory.skipped.get("outside_authorized_path_scope", 0) > 0
        or (inventory.selected_files < inventory.eligible_files)
        or any(inventory.skipped.get(k, 0) > 0 for k in _EXPOSURE_UNKNOWN_SKIP_KEYS)
    )
    units_by_path = {u.path: u for u in inventory.units}
    arc_obs, arc_cov = evaluate_static_import_graph_scc(
        units_by_path,
        imports_by_path,
        scope_incomplete=arc_scope_incomplete,
    )
    if all_files_ast_ok:
        raw_det_observations.extend(arc_obs)

    det_observations, _det_groups, _det_clusters = correlate_observations(
        snapshot_id,
        raw_det_observations,
        trust_policy="verified_only",
    )
    deterministic_result_id = canonical_digest(
        {
            "snapshot_id": snapshot_id,
            "catalog_sha256": cat_digest,
            "rubric_sha256": rub_digest,
            "observation_ids": [o["observation_id"] for o in det_observations],
        }
    )

    known_opportunities: dict[str, str] = {}
    contextual_opps_by_rule: dict[str, list[str]] = defaultdict(list)
    for rule in catalog["rules"]:
        rid = rule["id"]
        if "contextual" in set(rule.get("capabilities", [])) and rule.get("status", "active") != "deferred":
            for unit in inventory.units:
                oid = canonical_digest({"v": "opp-v1", "snapshot_id": snapshot_id, "rule_id": rid, "path": unit.path})
                known_opportunities[oid] = rid
                contextual_opps_by_rule[rid].append(oid)
            scope_oid = canonical_digest({"v": "opp-v1", "snapshot_id": snapshot_id, "rule_id": rid, "path": "*"})
            known_opportunities[scope_oid] = rid
            contextual_opps_by_rule[rid].append(scope_oid)

    contextual_summary: dict[str, Any] = {
        "provided": False,
        "trust_policy": trust_policy,
        "criteria_assessed": [],
        "verified_criteria": [],
        "attested_criteria": [],
        "coverage_claims_count": 0,
    }
    combined_raw_obs = list(raw_det_observations)
    contextual_decisions: list[dict[str, Any]] = []
    verified_assessed_ctx_rules: set[str] = set()
    attested_ctx_rules: set[str] = set()
    ctx_claims_by_rule: dict[str, list[dict[str, Any]]] = defaultdict(list)

    if contextual_packet is not None:
        existing_obs_by_id = {o["observation_id"]: o for o in det_observations}
        existing_ids = set(existing_obs_by_id)
        ctx_obs, ctx_decisions, ctx_claims, ctx_meta = validate_contextual_packet(
            contextual_packet,
            inventory=inventory,
            snapshot_id=snapshot_id,
            deterministic_result_id=deterministic_result_id,
            existing_observation_ids=existing_ids,
            existing_observations=existing_obs_by_id,
            trust_policy=trust_policy,
            known_opportunities=known_opportunities,
            scope_spans_by_path=scope_spans_by_path,
        )
        combined_raw_obs.extend(ctx_obs)
        contextual_decisions.extend(ctx_decisions)
        for o in ctx_obs:
            # Contextual observations are host-attested; they never self-certify verified coverage under verified_only
            attested_ctx_rules.add(o["rule_id"])
        for cl in ctx_claims:
            cl_rid = known_opportunities[cl["opportunity_id"]]
            ctx_claims_by_rule[cl_rid].append(cl)
            if cl["status"] in {"assessed", "not_applicable"}:
                attested_ctx_rules.add(cl_rid)
        contextual_summary = {
            "provided": True,
            "trust_policy": trust_policy,
            "criteria_assessed": sorted(verified_assessed_ctx_rules),
            "verified_criteria": sorted(verified_assessed_ctx_rules),
            "attested_criteria": sorted(attested_ctx_rules),
            "coverage_claims_count": len(ctx_claims),
            **ctx_meta,
        }

    observations, groups, pattern_clusters = correlate_observations(
        snapshot_id,
        combined_raw_obs,
        contextual_decisions=contextual_decisions,
        trust_policy=trust_policy,
    )

    rule_coverage: dict[str, dict[str, Any]] = {}
    incomplete_dimensions: set[str] = set()
    attested_incomplete_dimensions: set[str] = set()
    incomplete_reasons: list[str] = []

    for rule in catalog["rules"]:
        rid = rule["id"]
        fam = rule["ucqt_family"]
        dim = dim_by_family[fam]
        caps = set(rule.get("capabilities", []))
        status_flag = rule.get("status", "active")
        if status_flag == "deferred":
            rule_coverage[rid] = {
                "status": "not_assessed",
                "opportunities": None,
                "reason": "deferred_in_profile",
            }
            incomplete_dimensions.add(dim)
            attested_incomplete_dimensions.add(dim)
        elif "contextual" in caps:
            opp_ids = contextual_opps_by_rule.get(rid, [])
            if rid in verified_assessed_ctx_rules:
                rule_coverage[rid] = {
                    "status": "assessed",
                    "opportunities": len(opp_ids),
                    "opportunity_ids": opp_ids,
                    "reason": "contextual_packet_supplied",
                }
            elif rid in attested_ctx_rules:
                rule_coverage[rid] = {
                    "status": "not_assessed",
                    "opportunities": len(opp_ids),
                    "opportunity_ids": opp_ids,
                    "reason": "contextual_attested_unverified",
                }
                incomplete_dimensions.add(dim)
            else:
                rule_coverage[rid] = {
                    "status": "not_assessed",
                    "opportunities": len(opp_ids),
                    "opportunity_ids": opp_ids,
                    "reason": "contextual_input_not_provided",
                }
                incomplete_dimensions.add(dim)
                attested_incomplete_dimensions.add(dim)
        elif "module_graph" in caps:
            if not inventory.units:
                rule_coverage[rid] = {
                    "status": "not_applicable",
                    "opportunities": 0,
                    "reason": "empty_scope",
                }
            elif not all_files_ast_ok:
                rule_coverage[rid] = {
                    "status": "not_assessed",
                    "opportunities": None,
                    "reason": "incomplete_ast_parse",
                }
                incomplete_dimensions.add(dim)
                attested_incomplete_dimensions.add(dim)
            else:
                rule_coverage[rid] = dict(arc_cov)
                if arc_cov["status"] == "not_assessed":
                    incomplete_dimensions.add(dim)
                    attested_incomplete_dimensions.add(dim)
        elif "ast" in caps:
            if not inventory.units:
                rule_coverage[rid] = {
                    "status": "not_applicable",
                    "opportunities": 0,
                    "reason": "empty_scope",
                }
            elif all_files_ast_ok:
                opps = int(opportunity_totals.get(rid, 0))
                rule_coverage[rid] = {
                    "status": "assessed" if opps > 0 else "not_applicable",
                    "opportunities": opps,
                    "reason": "ast_evaluated" if opps > 0 else "no_applicable_opportunities",
                }
            else:
                rule_coverage[rid] = {
                    "status": "not_assessed",
                    "opportunities": None,
                    "reason": "incomplete_ast_parse",
                }
                incomplete_dimensions.add(dim)
                attested_incomplete_dimensions.add(dim)
        else:
            rule_coverage[rid] = {
                "status": "assessed" if inventory.units else "not_applicable",
                "opportunities": len(inventory.units),
                "reason": "lexical_evaluated" if inventory.units else "empty_scope",
            }

    unknown_exposure_reasons = sorted(
        key for key, count in inventory.skipped.items()
        if count > 0 and key in _EXPOSURE_UNKNOWN_SKIP_KEYS
    )
    if inventory.mode == "sampled" and inventory.eligible_files > inventory.selected_files:
        unknown_exposure_reasons.append("sampled_scope")

    non_ok_files = sorted(p for p, st in file_parse_status.items() if st != "ok")
    if non_ok_files:
        incomplete_reasons.append("partial_or_fallback_parse")
    if unknown_exposure_reasons:
        incomplete_reasons.extend(unknown_exposure_reasons)
    if incomplete_dimensions:
        incomplete_reasons.append("unassessed_or_deferred_criteria")

    empty_scope = len(inventory.units) == 0 and not unknown_exposure_reasons
    total_sloc: int | None = None if unknown_exposure_reasons else sum(file_sloc_by_path.values())

    dim_ids = [d["id"] for d in rubric["dimensions"]]
    confirmed_units: dict[str, int] = {d: 0 for d in dim_ids}
    attested_units: dict[str, int] = {d: 0 for d in dim_ids}
    critical_override = False
    has_disputes = False
    unresolved_ledger: list[dict[str, Any]] = []

    file_units_by_path: dict[str, dict[str, int]] = defaultdict(lambda: {d: 0 for d in dim_ids})

    for grp in groups:
        disp = grp["disposition"]
        dim = grp["primary_dimension"]
        sev = grp["severity"]
        scored_u = int(grp.get("scored_units", 0))
        sev_u = int(grp.get("severity_units", 0))
        basis = grp["confirmation_basis"]
        if disp == "confirmed":
            if basis == "reviewer_attested":
                attested_units[dim] += sev_u
                if trust_policy == "attested_review":
                    confirmed_units[dim] += scored_u
            else:
                confirmed_units[dim] += scored_u
            if sev == "critical" and scored_u > 0:
                critical_override = True
            if scored_u > 0:
                file_units_by_path[grp["primary_path"]][dim] += scored_u
        elif disp in {"disputed", "inconclusive"}:
            if disp == "disputed":
                has_disputes = True
            unresolved_ledger.append(
                {
                    "group_id": grp["group_id"],
                    "disposition": disp,
                    "primary_rule_id": grp["primary_rule_id"],
                    "primary_dimension": dim,
                    "severity": sev,
                    "potential_units": sev_u,
                }
            )

    fully_assessed = (
        not empty_scope
        and not unknown_exposure_reasons
        and not non_ok_files
        and not incomplete_dimensions
        and not has_disputes
        and (trust_policy != "attested_review" or sum(attested_units.values()) == 0)
    )

    assessment = score_from_units(
        total_sloc,
        confirmed_units,
        critical_override=critical_override,
        fully_assessed=fully_assessed,
        has_disputes=has_disputes,
        empty_scope=empty_scope,
        incomplete_dimensions=incomplete_dimensions,
        rubric=rubric,
    )
    attested_view = score_from_units(
        total_sloc,
        confirmed_units,
        critical_override=critical_override,
        fully_assessed=fully_assessed,
        has_disputes=has_disputes,
        empty_scope=empty_scope,
        incomplete_dimensions=attested_incomplete_dimensions,
        rubric=rubric,
    )
    assessment["verified_conditional_ceiling"] = assessment["conditional_ceiling"]
    assessment["attested_conditional_ceiling"] = attested_view["conditional_ceiling"]
    assessment["scoring_policy"] = trust_policy
    assessment["confirmed_units_by_dimension"] = confirmed_units
    assessment["attested_units_by_dimension"] = attested_units
    assessment["unresolved_ledger"] = unresolved_ledger

    file_score_entries: list[tuple[str, Fraction, bool]] = []
    excluded_file_scores = 0
    for rec in file_records:
        path = rec["path"]
        if rec["parse_status"] != "ok":
            excluded_file_scores += 1
            continue
        f_score = score_from_units(
            rec["eligible_sloc"],
            file_units_by_path[path],
            rubric=rubric,
        )
        exact_total = Fraction(f_score["total_penalty_exact"])
        file_score_entries.append((path, exact_total, bool(f_score["floor_active"])))

    assessment["file_distribution"] = file_score_distribution(
        file_score_entries,
        excluded_count=excluded_file_scores,
    )

    asbe_dict: dict[str, Any] | None = None
    if include_asbe:
        asbe_obj = extract_inventory_asbe(
            inventory,
            deadline=deadline,
        )
        asbe_dict = asbe_obj.to_dict() if hasattr(asbe_obj, "to_dict") else asbe_obj

    proposals = build_proposals(
        groups,
        observations,
        asbe_report=asbe_dict,
        catalog=catalog,
    )

    if validation_manifest is not None:
        validation_section: dict[str, Any] = {
            "status": "reported",
            "summary": summarize_validation_manifest(validation_manifest, inventory.source_commit),
        }
    else:
        validation_section = {
            "status": "not_established",
            "note": "AiHumanifier does not execute target tests; behavioral preservation is not established.",
        }

    limitations: list[str] = [
        "Rubric weights, midpoint, and classification bands are proposed (UCQI-1.0-draft) and require empirical calibration.",
        "AiHumanifier does not execute target source, apply edits, or infer code authorship.",
    ]
    if non_ok_files:
        limitations.append(
            f"AST analysis was incomplete for {len(non_ok_files)} file(s); missing findings do not indicate cleanliness."
        )
    if unknown_exposure_reasons:
        limitations.append(
            "Source exposure is unknown due to skipped or sampled files ("
            + ", ".join(unknown_exposure_reasons)
            + "); aggregate score is suppressed (null)."
        )
    if incomplete_dimensions:
        limitations.append(
            "Deferred or contextual criteria remain unassessed in dimensions: "
            + ", ".join(sorted(incomplete_dimensions))
            + "."
        )

    return {
        "schema_version": "0.2",
        "kind": "unified_audit_report",
        "tool_version": __version__,
        "catalog_version": catalog["catalog_version"],
        "catalog_sha256": cat_digest,
        "rubric_version": rubric["rubric_version"],
        "rubric_sha256": rub_digest,
        "profile_id": rubric["profile_id"],
        "provenance": "local_verified_audit",
        "snapshot_id": snapshot_id,
        "deterministic_result_id": deterministic_result_id,
        "source": {
            "repository_name": inventory.repository_name,
            "source_commit": inventory.source_commit,
            "source_tree": inventory.source_tree,
            "assessment_mode": "deterministic_plus_contextual" if contextual_packet is not None else "deterministic_only",
        },
        "scope": {
            "mode": inventory.mode,
            "authorization_scope_id": inventory.authorization_scope_id,
            "eligible_files": inventory.eligible_files,
            "selected_files": inventory.selected_files,
            "total_bytes": inventory.total_bytes,
            "budget_limited": inventory.budget_limited,
            "skipped": dict(inventory.skipped),
        },
        "inventory": {
            "files": file_records,
        },
        "coverage": {
            "policy_id": rubric["coverage"]["policy_id"],
            "fully_assessed": fully_assessed,
            "ast_parsed_bytes": ast_parsed_bytes,
            "total_selected_bytes": total_selected_bytes,
            "file_parse_status": file_parse_status,
            "rules": rule_coverage,
            "incomplete_dimensions": sorted(incomplete_dimensions),
            "incomplete_reasons": sorted(set(incomplete_reasons)),
            "contextual": contextual_summary,
        },
        "observations": observations,
        "groups": groups,
        "assessment": assessment,
        "maintainability_pattern_clusters": pattern_clusters,
        "proposals": proposals,
        "validation": validation_section,
        "asbe": asbe_dict,
        "limitations": limitations,
    }
