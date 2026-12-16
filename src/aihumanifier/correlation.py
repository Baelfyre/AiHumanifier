# @codebase_provenance_JEO
"""Observation identity, semantic match keys, root-cause correlation, and pattern clusters."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from typing import Any

from .scoring import load_rubric


def canonical_digest(payload: Any) -> str:
    """Deterministic SHA-256 over canonical sorted UTF-8 JSON."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_observation_id(snapshot_id: str, obs: dict[str, Any], ordinal: int) -> str:
    """Full SHA-256 over versioned canonical fields (changes with snapshot)."""
    return canonical_digest(
        {
            "v": "obs-v1",
            "snapshot_id": snapshot_id,
            "rule_id": obs["rule_id"],
            "rule_version": obs["rule_version"],
            "path": obs["path"],
            "source_sha256": obs["source_sha256"],
            "start_byte": obs["start_byte"],
            "end_byte": obs["end_byte"],
            "ordinal": ordinal,
            "reason_code": obs["reason_code"],
        }
    )


def compute_semantic_match_key(obs: dict[str, Any], *, mapped_path: str | None = None) -> str:
    """Versioned digest excluding commit, absolute byte offsets, and raw line numbers."""
    return canonical_digest(
        {
            "v": "sem-v1",
            "path": mapped_path or obs["path"],
            "rule_id": obs["rule_id"],
            "ucqt_family": obs["ucqt_family"],
            "scope_identity": obs.get("scope_identity", "module"),
            "ancestor_kinds": obs.get("ancestor_kinds", []),
            "normalized_signature": obs.get("normalized_signature", ""),
        }
    )


def _spans_overlap(a: dict[str, Any], b: dict[str, Any]) -> bool:
    if a["path"] != b["path"]:
        return False
    return a["start_byte"] < b["end_byte"] and b["start_byte"] < a["end_byte"]


def _correlation_bucket(obs: dict[str, Any]) -> str | None:
    """Explicit catalog of permitted correlation relationships (Section 6.2)."""
    fam = obs["ucqt_family"]
    rid = obs["rule_id"]
    if fam == "CMP" and rid in {"JS-COMPLEXITY-001", "JS-NESTING-001", "JS-CMP-002", "CTX-CMP-001"}:
        return f"CMP_CTRL:{obs['path']}:{obs.get('scope_identity', 'module')}"
    if fam == "RED" and rid in {"JS-REDUNDANCY-001", "JS-RED-002"}:
        return f"RED_DUP:{obs['path']}:{obs.get('scope_identity', 'module')}:{obs.get('normalized_signature', '')}"
    if rid in {"JS-FILE-SIZE-001", "CTX-ARC-001"}:
        return f"ARC_SIZE:{obs['path']}"
    if fam == "ABS" and rid in {"JS-ABS-001", "CTX-ABS-001"}:
        return f"ABS_SPEC:{obs['path']}:{obs.get('scope_identity', 'module')}:{obs.get('normalized_signature', '')}"
    if fam == "ERR" and rid in {"JS-ERR-001"}:
        return f"ERR_FLOW:{obs['path']}:{obs.get('scope_identity', 'module')}:{obs.get('start_byte')}"
    return None


def _share_root_cause(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """True only when two observations in a permitted bucket share common-root-cause evidence."""
    a_id = a.get("observation_id", "")
    b_id = b.get("observation_id", "")
    if a_id in b.get("existing_observation_refs", ()) or b_id in a.get("existing_observation_refs", ()):
        return True
    if a.get("evidence_kind") == "contextual_packet" and b.get("evidence_kind") == "contextual_packet":
        return _spans_overlap(a, b) and a.get("scope_identity") == b.get("scope_identity")
    # File-size supporting signal never merges two unrelated non-overlapping CTX-ARC defects
    if {a.get("rule_id"), b.get("rule_id")} == {"JS-FILE-SIZE-001", "CTX-ARC-001"}:
        return _spans_overlap(a, b)
    if a.get("ucqt_family") == "RED" and a.get("normalized_signature") == b.get("normalized_signature"):
        return True
    if a.get("ucqt_family") == "ABS" and a.get("normalized_signature") == b.get("normalized_signature"):
        return True
    return _spans_overlap(a, b)


def _split_bucket_by_root_cause(members: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    if len(members) <= 1:
        return [members]
    clusters: list[list[dict[str, Any]]] = []
    visited = [False] * len(members)
    for start in range(len(members)):
        if visited[start]:
            continue
        visited[start] = True
        comp = [members[start]]
        queue = [members[start]]
        while queue:
            cur = queue.pop()
            for j, cand in enumerate(members):
                if not visited[j] and _share_root_cause(cur, cand):
                    visited[j] = True
                    comp.append(cand)
                    queue.append(cand)
        clusters.append(comp)
    return clusters


def correlate_observations(
    snapshot_id: str,
    raw_observations: list[dict[str, Any]],
    *,
    contextual_decisions: list[dict[str, Any]] | None = None,
    trust_policy: str = "verified_only",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Assign stable IDs, consolidate permitted overlaps, apply contextual disputes, and derive pattern clusters."""
    rubric = load_rubric()
    dim_by_fam = rubric["primary_dimension_by_family"]
    sev_units = rubric["severity_units"]

    # Split standalone observations from referenced decision records (preserve caller safety if mixed)
    standalone_input: list[dict[str, Any]] = []
    decision_input: list[dict[str, Any]] = list(contextual_decisions or [])
    for obs in raw_observations:
        if obs.get("existing_observation_refs"):
            decision_input.append(obs)
        else:
            standalone_input.append(obs)

    # Sort deterministically and assign observation_id + semantic_match_key
    ordered = sorted(
        standalone_input,
        key=lambda o: (o["path"], o["start_byte"], o["end_byte"], o["rule_id"], o["reason_code"]),
    )
    enriched: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, obs in enumerate(ordered):
        item = dict(obs)
        if item.get("evidence_kind") == "contextual_packet" and item.get("observation_id"):
            oid = str(item["observation_id"])
        else:
            oid = compute_observation_id(snapshot_id, item, idx)
        if oid in seen_ids:
            raise ValueError(f"duplicate observation_id {oid}")
        seen_ids.add(oid)
        item["observation_id"] = oid
        item["semantic_match_key"] = compute_semantic_match_key(item)
        item["primary_dimension"] = dim_by_fam[item["ucqt_family"]]
        enriched.append(item)

    # Index contextual decisions targeting existing observation IDs
    disputes_by_obs: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for dec in decision_input:
        refs = dec.get("existing_observation_refs", [])
        for ref in refs:
            disputes_by_obs[ref].append(dec)

    # Group observations using explicit correlation catalog + common-root-cause proof
    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    singles: list[dict[str, Any]] = []
    for item in enriched:
        bkey = _correlation_bucket(item)
        if bkey is not None:
            buckets[bkey].append(item)
        else:
            singles.append(item)

    raw_clusters: list[list[dict[str, Any]]] = []
    for members in buckets.values():
        raw_clusters.extend(_split_bucket_by_root_cause(members))
    for item in singles:
        raw_clusters.append([item])

    groups: list[dict[str, Any]] = []
    for members in raw_clusters:
        member_ids = sorted(m["observation_id"] for m in members)
        # Pick primary member deterministically: confirmed > disputed > advisory; higher severity first; ARC over file-size
        def _rank(m: dict[str, Any]) -> tuple[int, int, int, str]:
            disp_rank = {"confirmed": 3, "disputed": 2, "inconclusive": 1, "advisory": 0, "justified_exception": 0}.get(
                m["disposition"], 0
            )
            arc_bonus = 1 if m["ucqt_family"] == "ARC" else 0
            return (disp_rank, sev_units.get(m["severity"], 0), arc_bonus, m["observation_id"])

        primary = max(members, key=_rank)
        primary_family = primary["ucqt_family"]
        primary_dim = dim_by_fam[primary_family]
        disposition = primary["disposition"]
        severity = primary["severity"]
        confirmation_basis = primary.get("confirmation_basis", "deterministic_observation")
        adjudications: list[dict[str, Any]] = []

        # Apply contextual decisions referencing any member without erasing locally verified defects
        for m in members:
            for dec in disputes_by_obs.get(m["observation_id"], []):
                d_action = dec["decision"]
                adjudications.append(
                    {
                        "observation_id": dec["observation_id"],
                        "decision": d_action,
                        "reason_code": dec["reason_code"],
                        "reviewer_id": dec.get("reviewer_id", "UNKNOWN"),
                    }
                )
                if d_action in {"exception", "reject", "dispute"}:
                    if m["disposition"] == "confirmed" and m.get("confirmation_basis") == "locally_verified":
                        # Never erase a locally verified defect on host assertion alone
                        adjudications[-1]["effect"] = "dispute_recorded_local_penalty_preserved"
                    elif trust_policy == "verified_only" and m.get("evidence_kind") in {"ast", "lexical", "lexical_structural"}:
                        # Host claims cannot override established deterministic evidence under verified_only
                        adjudications[-1]["effect"] = "dispute_recorded_deterministic_preserved"
                    elif trust_policy == "attested_review" and d_action == "exception":
                        disposition = "justified_exception"
                        confirmation_basis = "reviewer_attested"
                        adjudications[-1]["effect"] = "attested_exception_applied"
                    else:
                        disposition = "disputed"
                        adjudications[-1]["effect"] = "dispute_recorded"
                elif d_action == "accept" and trust_policy == "attested_review":
                    if disposition != "confirmed":
                        disposition = "confirmed"
                        severity = dec["proposed_severity"]
                        confirmation_basis = "reviewer_attested"
                        adjudications[-1]["effect"] = "attested_confirmation_applied"

        group_id = canonical_digest(
            {
                "v": "grp-v1",
                "primary_rule_id": primary["rule_id"],
                "primary_family": primary_family,
                "member_ids": member_ids,
            }
        )
        scored_units = sev_units[severity] if disposition == "confirmed" else 0
        groups.append(
            {
                "group_id": group_id,
                "primary_observation_id": primary["observation_id"],
                "member_observation_ids": member_ids,
                "primary_rule_id": primary["rule_id"],
                "ucqt_family": primary_family,
                "primary_dimension": primary_dim,
                "severity": severity,
                "severity_units": sev_units[severity],
                "scored_units": scored_units,
                "confidence": primary["confidence"],
                "disposition": disposition,
                "confirmation_basis": confirmation_basis,
                "attestation_verified": confirmation_basis == "locally_verified",
                "primary_path": primary["path"],
                "primary_span": {
                    "start_byte": primary["start_byte"],
                    "end_byte": primary["end_byte"],
                    "start_line": primary["start_line"],
                    "end_line": primary["end_line"],
                },
                "semantic_match_key": primary["semantic_match_key"],
                "action_code": primary["action_code"],
                "principles": sorted({p for m in members for p in m.get("principles", [])}),
                "adjudications": adjudications,
            }
        )

    groups.sort(key=lambda g: (g["primary_path"], g["primary_span"]["start_byte"], g["group_id"]))

    # Non-scoring descriptive maintainability_pattern_clusters
    cluster_defs = (
        ("control_flow_complexity_cluster", {"CMP"}),
        ("repetitive_structure_cluster", {"RED"}),
        ("speculative_or_unused_abstraction_cluster", {"ABS"}),
        ("error_handling_boilerplate_cluster", {"ERR"}),
        ("async_and_idiom_review_cluster", {"EFF", "IDI"}),
    )
    pattern_clusters: list[dict[str, Any]] = []
    for cname, fams in cluster_defs:
        gids = [g["group_id"] for g in groups if g["ucqt_family"] in fams]
        if gids:
            pattern_clusters.append(
                {
                    "cluster_id": cname,
                    "group_ids": gids,
                    "occurrence_count": len(gids),
                    "score_contribution": 0,
                    "limitation": "Descriptive structural cluster only; does not add penalty units or infer authorship.",
                }
            )

    return enriched, groups, pattern_clusters
