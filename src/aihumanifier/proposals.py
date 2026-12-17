# @codebase_provenance_JEO
"""Root-cause grouped, non-mutating revision proposals from trusted catalog templates."""

from __future__ import annotations

from typing import Any

from .correlation import canonical_digest
from .js_rules import load_catalog

_SEVERITY_PRIORITY = {
    "critical": ("critical", 1),
    "major": ("high", 2),
    "moderate": ("medium", 3),
    "minor": ("low", 4),
    "informational": ("advisory", 6),
}

_PRESERVE_CONTRACTS: dict[str, list[str]] = {
    "REMOVE_UNREACHABLE_CODE": [
        "Preserve all reachable branch outcomes, return values, and thrown errors.",
        "Confirm no intentionally hoisted function declarations are removed.",
    ],
    "HANDLE_OR_DOCUMENT_ERROR": [
        "Preserve existing failure propagation or documented intentional recovery semantics.",
        "Ensure sensitive error internals are not leaked across trust boundaries.",
    ],
    "REMOVE_OR_GUARD_DYNAMIC_EXECUTION": [
        "Preserve valid domain input handling while eliminating arbitrary code execution.",
        "Reject malformed or untrusted dynamic expressions fail-closed.",
    ],
    "SANITIZE_OR_AVOID_HTML_SINK": [
        "Preserve intended visible text rendering without interpreting untrusted HTML/script markup.",
        "Maintain existing DOM structure and event handlers.",
    ],
    "SIMPLIFY_CONTROL_FLOW": [
        "Preserve branch evaluation order, short-circuit side effects, and null/undefined handling.",
        "Preserve return values and exception paths across all boundary inputs.",
    ],
    "CONSOLIDATE_DUPLICATE_LOGIC": [
        "Preserve evaluation order, side effects, exception semantics, and absence of intervening mutation.",
        "Do not collapse distinct side-effecting calls or security/audit checks.",
    ],
    "REMOVE_UNUSED_LOCAL_BINDING": [
        "Preserve any initializer side effects before removing the unused binding.",
        "Confirm no dynamic evaluation or exported contract depends on the binding.",
    ],
    "REVIEW_ASYNC_EXECUTION_ORDER": [
        "Preserve required sequential ordering, rate-limit compliance, and partial-failure semantics.",
        "Verify whether iteration steps share mutable state or depend on prior results.",
    ],
    "REVIEW_ASYNC_CONTRACT": [
        "Preserve Promise rejection propagation and caller expectations for settled states.",
        "Avoid unhandled rejections when refactoring executor or callback flow.",
    ],
    "REVIEW_MODULE_BOUNDARIES": [
        "Preserve public module exports, import contracts, and initialization order.",
    ],
    "REVIEW_RESOURCE_CLEANUP": [
        "Preserve resource ownership transfers and ensure teardown executes safely on all exit paths.",
    ],
    "HANDLE_OR_RETURN_PROMISE": [
        "Preserve intended asynchronous concurrency and ensure rejections are handled or propagated to callers.",
    ],
    "REFINE_IDENTIFIER_OR_DOC": [
        "Preserve runtime behavior, serialized property names, and public API signatures.",
    ],
    "ADD_CONTRACT_VERIFICATION_TESTS": [
        "Verify contract behavior under nominal, boundary, and failure inputs without altering production logic.",
    ],
    "INVESTIGATE_MISSING_CONTEXT": [
        "Do not alter behavior until missing architectural, caller, or test context is verified.",
    ],
}

_ACCEPTANCE_CRITERIA: dict[str, list[str]] = {
    "REMOVE_UNREACHABLE_CODE": [
        "All existing unit/integration tests pass with unchanged observable outputs.",
        "Re-audit on the candidate commit confirms the unreachable-code group is resolved.",
    ],
    "HANDLE_OR_DOCUMENT_ERROR": [
        "Negative/failure-path tests verify explicit error handling, propagation, or documented policy.",
        "Re-audit confirms the error-handling group is resolved without introducing new defects.",
    ],
    "REMOVE_OR_GUARD_DYNAMIC_EXECUTION": [
        "Security regression tests verify untrusted payloads cannot execute arbitrary code.",
        "Functional tests verify legitimate inputs still produce expected outputs.",
    ],
    "SANITIZE_OR_AVOID_HTML_SINK": [
        "Security regression tests verify script/HTML payloads are escaped or rendered as text.",
        "UI/DOM rendering tests confirm expected display behavior.",
    ],
    "SIMPLIFY_CONTROL_FLOW": [
        "Branch-coverage tests exercise all decision outcomes and edge cases.",
        "Re-audit on fixed paired exposure confirms control-flow complexity group is resolved.",
    ],
    "CONSOLIDATE_DUPLICATE_LOGIC": [
        "Tests verify identical return values, exception behavior, and side-effect count.",
        "Re-audit confirms duplicate group is resolved without shifting complexity elsewhere.",
    ],
    "REMOVE_UNUSED_LOCAL_BINDING": [
        "Unit tests confirm unchanged runtime behavior and no reference errors.",
    ],
    "REVIEW_ASYNC_EXECUTION_ORDER": [
        "Async integration tests verify ordering, concurrency limits, and error propagation.",
    ],
    "REVIEW_ASYNC_CONTRACT": [
        "Async rejection and resolution tests verify no unhandled Promise rejections.",
    ],
    "REVIEW_MODULE_BOUNDARIES": [
        "Module import and contract tests pass across all in-scope dependents.",
    ],
    "REVIEW_RESOURCE_CLEANUP": [
        "Lifecycle tests verify acquired timers, listeners, or handles are released on normal and error paths.",
    ],
    "HANDLE_OR_RETURN_PROMISE": [
        "Async tests verify rejected promises are handled or propagated without unhandled rejection events.",
    ],
    "REFINE_IDENTIFIER_OR_DOC": [
        "Lint, type, and unit tests pass with all references updated consistently.",
    ],
    "ADD_CONTRACT_VERIFICATION_TESTS": [
        "New deterministic tests cover nominal and failure contracts and pass in CI.",
    ],
    "INVESTIGATE_MISSING_CONTEXT": [
        "Supply verified contextual evidence or operator adjudication before implementing changes.",
    ],
}

_RISK_TAGS_BY_FAMILY: dict[str, list[str]] = {
    "COR": ["behavioral_correctness"],
    "SEC": ["security_trust_boundary"],
    "CMP": ["control_flow_semantics"],
    "ARC": ["module_boundary_contract"],
    "RED": ["side_effect_preservation"],
    "ABS": ["api_surface_compatibility"],
    "LIF": ["resource_lifecycle"],
    "ERR": ["error_handling_policy"],
    "NAM": ["symbol_reference_integrity"],
    "DOC": ["documentation_accuracy"],
    "IDI": ["async_or_idiom_semantics"],
    "CON": ["repository_convention"],
    "EFF": ["async_ordering_and_performance"],
    "TST": ["verification_coverage"],
}


def _dependency_impact_for_paths(
    paths: set[str],
    asbe_report: dict[str, Any] | None,
) -> dict[str, Any]:
    if not isinstance(asbe_report, dict) or not asbe_report.get("enabled"):
        return {
            "status": "unknown",
            "known_affected_blocks": [],
            "known_imported_paths": [],
            "known_dependent_paths": [],
            "graph_truncated": True,
            "completeness_note": (
                "ASBE dependency context was not enabled; caller impact, dynamic dispatch, "
                "reflection, and out-of-scope dependencies require downstream verification."
            ),
        }

    blocks_by_file = asbe_report.get("blocks", [])
    dep_contexts = asbe_report.get("dependency_contexts", [])
    known_blocks: list[str] = []
    known_imports: set[str] = set()
    known_dependents: set[str] = set()
    truncated = bool(asbe_report.get("truncated", False))

    if isinstance(blocks_by_file, list):
        for blk in blocks_by_file:
            if not isinstance(blk, dict):
                continue
            if blk.get("path") in paths:
                bid = blk.get("block_id")
                if isinstance(bid, str) and len(known_blocks) < 16:
                    known_blocks.append(bid)
                for imp in blk.get("imports", []) or []:
                    if isinstance(imp, str):
                        known_imports.add(imp)

    if isinstance(dep_contexts, list):
        for ctx in dep_contexts:
            if not isinstance(ctx, dict):
                continue
            if ctx.get("truncated"):
                truncated = True
            src_path = ctx.get("path")
            neighbors = ctx.get("neighbors", []) or []
            if src_path in paths:
                for nb in neighbors:
                    if isinstance(nb, dict) and isinstance(nb.get("path"), str):
                        known_imports.add(nb["path"])
            else:
                for nb in neighbors:
                    if isinstance(nb, dict) and nb.get("path") in paths and isinstance(src_path, str):
                        known_dependents.add(src_path)

    return {
        "status": "bounded_asbe",
        "known_affected_blocks": sorted(set(known_blocks))[:16],
        "known_imported_paths": sorted(known_imports)[:16],
        "known_dependent_paths": sorted(known_dependents)[:16],
        "graph_truncated": truncated,
        "completeness_note": (
            "Bounded in-scope static references only; graph truncation, dynamic dispatch, "
            "reflection, and out-of-scope callers require downstream verification."
        ),
    }


def _spans_overlap(a: dict[str, Any], b: dict[str, Any]) -> bool:
    if a["path"] != b["path"]:
        return False
    return a["start_byte"] < b["end_byte"] and b["start_byte"] < a["end_byte"]


def build_proposals(
    groups: list[dict[str, Any]],
    observations: list[dict[str, Any]],
    *,
    asbe_report: dict[str, Any] | None = None,
    catalog: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Build root-cause grouped non-mutating revision proposals from trusted templates."""
    cat = catalog or load_catalog()
    rules_by_id = cat["_rules_by_id"]
    action_templates: dict[str, str] = cat["action_templates"]
    obs_by_id = {o["observation_id"]: o for o in observations}

    raw_proposals: list[tuple[int, str, dict[str, Any]]] = []
    for grp in groups:
        disp = grp["disposition"]
        if disp not in {"confirmed", "disputed", "advisory"}:
            continue
        member_ids = grp.get("member_observation_ids", [])
        member_obs = [obs_by_id[oid] for oid in member_ids if oid in obs_by_id]
        if not member_obs:
            continue

        primary_rule_id = grp["primary_rule_id"]
        rule_def = rules_by_id.get(primary_rule_id, {})
        if disp == "disputed":
            action_code = "INVESTIGATE_MISSING_CONTEXT"
            priority_label, priority_rank = "medium", 5
        else:
            action_code = grp.get("action_code") or rule_def.get("action_code", "INVESTIGATE_MISSING_CONTEXT")
            if action_code not in action_templates:
                action_code = "INVESTIGATE_MISSING_CONTEXT"
            sev = grp["severity"]
            if disp == "advisory":
                priority_label, priority_rank = "advisory", 6
            else:
                priority_label, priority_rank = _SEVERITY_PRIORITY.get(sev, ("low", 4))

        anchors = sorted(
            [
                {
                    "observation_id": o["observation_id"],
                    "path": o["path"],
                    "start_byte": o["start_byte"],
                    "end_byte": o["end_byte"],
                    "start_line": o["start_line"],
                    "end_line": o["end_line"],
                }
                for o in member_obs
            ],
            key=lambda a: (a["path"], a["start_byte"], a["end_byte"], a["observation_id"]),
        )
        affected_paths = {a["path"] for a in anchors}
        proposal_id = "prop_" + canonical_digest(
            {
                "group_id": grp["group_id"],
                "action_code": action_code,
                "anchors": [(a["path"], a["start_byte"], a["end_byte"]) for a in anchors],
            }
        )[:16]

        family = grp["ucqt_family"]
        proposal = {
            "proposal_id": proposal_id,
            "group_ids": [grp["group_id"]],
            "priority": priority_label,
            "disposition": disp,
            "ucqt_family": family,
            "primary_dimension": grp["primary_dimension"],
            "severity": grp["severity"],
            "action_code": action_code,
            "summary": action_templates[action_code],
            "affected_anchors": anchors,
            "parameters": {
                "occurrence_count": len(anchors),
                "rule_ids": sorted({o["rule_id"] for o in member_obs}),
                "confirmation_basis": grp["confirmation_basis"],
            },
            "preconditions": [
                "Confirm the pinned commit matches the active review target before editing.",
                "Run existing unit and integration tests for affected modules prior to modification.",
            ],
            "dependencies": [],
            "conflicts": [],
            "risk_tags": list(_RISK_TAGS_BY_FAMILY.get(family, ["behavioral_correctness"])),
            "dependency_impact": _dependency_impact_for_paths(affected_paths, asbe_report),
            "preserve_contracts": list(_PRESERVE_CONTRACTS.get(action_code, _PRESERVE_CONTRACTS["INVESTIGATE_MISSING_CONTEXT"])),
            "acceptance_criteria": list(_ACCEPTANCE_CRITERIA.get(action_code, _ACCEPTANCE_CRITERIA["INVESTIGATE_MISSING_CONTEXT"])),
            "conditional_score_impact": (
                "Conditional on fixed exposure and verified defect resolution; "
                "behavioral correctness must be validated independently."
            ),
            "execution_authorized": False,
        }
        raw_proposals.append((priority_rank, proposal_id, proposal))

    raw_proposals.sort(key=lambda item: (item[0], item[1]))
    proposals = [item[2] for item in raw_proposals]

    for i, prop_a in enumerate(proposals):
        for j in range(i + 1, len(proposals)):
            prop_b = proposals[j]
            overlaps = any(
                _spans_overlap(anc_a, anc_b)
                for anc_a in prop_a["affected_anchors"]
                for anc_b in prop_b["affected_anchors"]
            )
            if overlaps:
                prop_a["conflicts"].append(prop_b["proposal_id"])
                prop_b["conflicts"].append(prop_a["proposal_id"])

    return proposals
