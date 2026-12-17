# @codebase_provenance_JEO
"""Paired, fixed-exposure quality comparison between two v0.2 unified audit reports."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .correlation import compute_semantic_match_key
from .errors import InputError
from .js_rules import catalog_sha256
from .scoring import load_rubric, paired_score_delta, rubric_sha256


def _file_parse_map(report: dict[str, Any]) -> dict[str, str]:
    coverage = report.get("coverage", {})
    file_status = coverage.get("file_parse_status", {})
    if isinstance(file_status, dict):
        return {str(k): str(v) for k, v in file_status.items()}
    return {}


def _assessed_rules(report: dict[str, Any]) -> set[str]:
    coverage = report.get("coverage", {})
    rules = coverage.get("rules", {})
    if not isinstance(rules, dict):
        return set()
    return {
        rule_id
        for rule_id, info in rules.items()
        if isinstance(info, dict) and info.get("status") == "assessed"
    }


def _group_semantic_key(
    group: dict[str, Any],
    obs_by_id: dict[str, dict[str, Any]],
    *,
    path_map: dict[str, str] | None = None,
) -> tuple[str, str]:
    primary_oid = group["primary_observation_id"]
    obs = obs_by_id.get(primary_oid)
    if obs is None:
        return (str(group.get("semantic_match_key") or group["group_id"]), str(group.get("primary_path", "")))
    orig_path = str(obs["path"])
    mapped = path_map.get(orig_path, orig_path) if path_map else orig_path
    if path_map and orig_path in path_map:
        key = compute_semantic_match_key(obs, mapped_path=mapped)
    else:
        key = str(group.get("semantic_match_key") or obs.get("semantic_match_key") or compute_semantic_match_key(obs))
    return (key, mapped)


def compare_audit_reports(
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    *,
    path_map: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Compare two validated v0.2 unified audit reports under fixed paired exposure."""
    if not isinstance(baseline, dict) or not isinstance(candidate, dict):
        raise InputError("baseline and candidate reports must be JSON objects")
    if baseline.get("schema_version") != "0.2" or candidate.get("schema_version") != "0.2":
        raise InputError("compare-audit requires schema_version '0.2' reports")

    rubric = load_rubric()
    dim_ids = [d["id"] for d in rubric["dimensions"]]
    noncomparable_reasons: list[str] = []

    for field in ("catalog_version", "catalog_sha256", "rubric_version", "rubric_sha256", "profile_id"):
        if baseline.get(field) != candidate.get(field):
            noncomparable_reasons.append(f"{field}_mismatch")

    trusted_cat_sha = catalog_sha256()
    trusted_rub_sha = rubric_sha256()
    if baseline.get("catalog_sha256") != trusted_cat_sha or candidate.get("catalog_sha256") != trusted_cat_sha:
        noncomparable_reasons.append("untrusted_catalog_sha256")
    if baseline.get("rubric_sha256") != trusted_rub_sha or candidate.get("rubric_sha256") != trusted_rub_sha:
        noncomparable_reasons.append("untrusted_rubric_sha256")

    b_assess = baseline.get("assessment", {})
    c_assess = candidate.get("assessment", {})
    if b_assess.get("scoring_policy") != c_assess.get("scoring_policy"):
        noncomparable_reasons.append("scoring_policy_mismatch")

    b_sloc = b_assess.get("eligible_sloc")
    c_sloc = c_assess.get("eligible_sloc")
    if b_sloc is None or not isinstance(b_sloc, int) or isinstance(b_sloc, bool):
        noncomparable_reasons.append("unknown_baseline_exposure")

    b_parse = _file_parse_map(baseline)
    c_parse = _file_parse_map(candidate)
    b_rules = _assessed_rules(baseline)
    c_rules = _assessed_rules(candidate)

    effective_map = dict(path_map or {})
    b_paths_mapped = {effective_map.get(p, p) for p in b_parse}
    c_paths = set(c_parse)
    common_paths = sorted(b_paths_mapped & c_paths)
    added_paths = sorted(c_paths - b_paths_mapped)
    removed_paths = sorted(b_paths_mapped - c_paths)

    lost_parse_paths: list[str] = []
    for orig_p, b_st in sorted(b_parse.items()):
        mapped_p = effective_map.get(orig_p, orig_p)
        c_st = c_parse.get(mapped_p)
        if b_st == "ok" and c_st is not None and c_st != "ok":
            lost_parse_paths.append(mapped_p)

    lost_rules = sorted(b_rules - c_rules)
    if lost_parse_paths:
        noncomparable_reasons.append("lost_ast_coverage")
    if lost_rules:
        noncomparable_reasons.append("lost_rule_coverage")
    if added_paths or removed_paths:
        noncomparable_reasons.append("scope_changed")

    b_obs_by_id = {o["observation_id"]: o for o in baseline.get("observations", [])}
    c_obs_by_id = {o["observation_id"]: o for o in candidate.get("observations", [])}

    b_active = [
        g for g in baseline.get("groups", [])
        if g.get("disposition") in {"confirmed", "disputed", "advisory"}
    ]
    c_active = [
        g for g in candidate.get("groups", [])
        if g.get("disposition") in {"confirmed", "disputed", "advisory"}
    ]

    b_by_key: dict[str, list[tuple[dict[str, Any], str]]] = defaultdict(list)
    for grp in b_active:
        key, mapped_p = _group_semantic_key(grp, b_obs_by_id, path_map=effective_map)
        b_by_key[key].append((grp, mapped_p))

    c_by_key: dict[str, list[tuple[dict[str, Any], str]]] = defaultdict(list)
    for grp in c_active:
        key, mapped_p = _group_semantic_key(grp, c_obs_by_id)
        c_by_key[key].append((grp, mapped_p))

    persisting: list[dict[str, Any]] = []
    resolved: list[dict[str, Any]] = []
    unverified: list[dict[str, Any]] = []
    introduced: list[dict[str, Any]] = []
    ambiguous: list[dict[str, Any]] = []

    all_keys = sorted(set(b_by_key) | set(c_by_key))
    for key in all_keys:
        b_list = b_by_key.get(key, [])
        c_list = c_by_key.get(key, [])
        if len(b_list) == 1 and len(c_list) == 1:
            bg, _bp = b_list[0]
            cg, cp = c_list[0]
            persisting.append(
                {
                    "semantic_match_key": key,
                    "baseline_group_id": bg["group_id"],
                    "candidate_group_id": cg["group_id"],
                    "rule_id": bg["primary_rule_id"],
                    "path": cp,
                    "baseline_severity": bg["severity"],
                    "candidate_severity": cg["severity"],
                    "baseline_disposition": bg["disposition"],
                    "candidate_disposition": cg["disposition"],
                }
            )
        elif len(b_list) > 0 and len(c_list) > 0:
            ambiguous.append(
                {
                    "semantic_match_key": key,
                    "baseline_group_ids": [g["group_id"] for g, _ in b_list],
                    "candidate_group_ids": [g["group_id"] for g, _ in c_list],
                    "reason": "multiple_candidates_share_semantic_key",
                }
            )
        elif len(b_list) > 0 and len(c_list) == 0:
            for bg, mapped_p in b_list:
                rule_id = bg["primary_rule_id"]
                path_lost = (
                    mapped_p in lost_parse_paths
                    or mapped_p in removed_paths
                    or c_parse.get(mapped_p) != "ok"
                    or rule_id not in c_rules
                )
                entry = {
                    "semantic_match_key": key,
                    "baseline_group_id": bg["group_id"],
                    "rule_id": rule_id,
                    "path": mapped_p,
                    "severity": bg["severity"],
                    "disposition": bg["disposition"],
                }
                if path_lost:
                    entry["status"] = "unverified"
                    entry["reason"] = "lost_coverage_or_removed_from_scope"
                    unverified.append(entry)
                else:
                    entry["status"] = "resolved"
                    resolved.append(entry)
        else:
            for cg, cp in c_list:
                introduced.append(
                    {
                        "semantic_match_key": key,
                        "candidate_group_id": cg["group_id"],
                        "rule_id": cg["primary_rule_id"],
                        "path": cp,
                        "severity": cg["severity"],
                        "disposition": cg["disposition"],
                        "status": "introduced",
                    }
                )

    comparability = "COMPARABLE" if not noncomparable_reasons else "NONCOMPARABLE"

    b_units = {
        dim: int(b_assess.get("confirmed_units_by_dimension", {}).get(dim, 0))
        for dim in dim_ids
    }
    c_units = {
        dim: int(c_assess.get("confirmed_units_by_dimension", {}).get(dim, 0))
        for dim in dim_ids
    }

    paired_result: dict[str, Any] | None = None
    if comparability == "COMPARABLE" and isinstance(b_sloc, int):
        paired_result = paired_score_delta(
            b_sloc,
            b_units,
            c_units,
            rubric=rubric,
        )

    return {
        "schema_version": "0.2",
        "kind": "audit_comparison",
        "comparability": comparability,
        "noncomparable_reasons": sorted(set(noncomparable_reasons)),
        "baseline": {
            "source_commit": baseline.get("source", {}).get("source_commit"),
            "snapshot_id": baseline.get("snapshot_id"),
            "provenance": baseline.get("provenance", "unverified_import"),
            "eligible_sloc": b_sloc,
            "critical_override": bool(b_assess.get("critical_override", False)),
            "confirmed_units_by_dimension": b_units,
            "total_penalty": b_assess.get("total_penalty"),
            "classification": b_assess.get("classification"),
        },
        "candidate": {
            "source_commit": candidate.get("source", {}).get("source_commit"),
            "snapshot_id": candidate.get("snapshot_id"),
            "provenance": candidate.get("provenance", "unverified_import"),
            "eligible_sloc": c_sloc,
            "critical_override": bool(c_assess.get("critical_override", False)),
            "confirmed_units_by_dimension": c_units,
            "total_penalty": c_assess.get("total_penalty"),
            "classification": c_assess.get("classification"),
        },
        "scope_changes": {
            "common_paths_count": len(common_paths),
            "added_paths": added_paths,
            "removed_paths": removed_paths,
            "lost_parse_paths": sorted(lost_parse_paths),
            "lost_rules": lost_rules,
            "mapped_renames": dict(sorted(effective_map.items())),
        },
        "paired_score": paired_result,
        "transitions": {
            "persisting": persisting,
            "resolved": resolved,
            "unverified": unverified,
            "introduced": introduced,
            "ambiguous": ambiguous,
            "counts": {
                "persisting": len(persisting),
                "resolved": len(resolved),
                "unverified": len(unverified),
                "introduced": len(introduced),
                "ambiguous": len(ambiguous),
            },
        },
        "limitations": [
            "Paired score comparison holds exposure fixed to baseline eligible SLOC (E_pair = max(baseline_sloc / 1000, 0.5)).",
            "Missing findings whose file or rule lost coverage are marked 'unverified', never 'resolved'.",
            "Quality score changes do not establish behavioral preservation; external test validation is required.",
        ],
    }
