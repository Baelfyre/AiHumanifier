# @codebase_provenance_JEO
"""Strict closed-schema local contextual packet ingestion and trust-boundary enforcement."""

from __future__ import annotations

import re
import sys
from typing import Any

from .contracts import InventoryResult
from .correlation import canonical_digest
from .errors import InputError, ScopeError
from .js_rules import load_catalog
from .reporting import MAX_REPORT_BYTES, parse_strict_json_object
from .scoring import load_rubric
from .security import has_secret_indicator, safe_repo_path

_HEX_COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_-]{0,63}$")
_REVIEWER_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")
_ALLOWED_TOP = frozenset(
    {
        "schema_version",
        "source_commit",
        "snapshot_id",
        "deterministic_result_id",
        "catalog_version",
        "rubric_version",
        "profile_id",
        "reviewer",
        "observations",
        "coverage_claims",
    }
)
_ALLOWED_OBS = frozenset(
    {
        "observation_id",
        "rule_id",
        "opportunity_id",
        "anchors",
        "facts",
        "proposed_severity",
        "confidence",
        "decision",
        "reason_code",
        "action_code",
        "existing_observation_refs",
    }
)
_ALLOWED_ANCHOR = frozenset({"path", "source_sha256", "start_byte", "end_byte"})
_ALLOWED_FACT = frozenset({"fact_code", "value", "anchor_indices"})
_ALLOWED_COV = frozenset({"opportunity_id", "status", "reason_code", "observation_refs"})
_DECISIONS = frozenset({"propose", "accept", "reject", "exception", "dispute", "advisory"})
_CONFIDENCES = frozenset({"low", "medium", "high"})
_COV_STATUSES = frozenset({"assessed", "not_applicable", "not_assessed", "inconclusive", "disputed"})


def _is_utf8_char_boundary(buf: bytes, offset: int) -> bool:
    return offset == 0 or offset == len(buf) or (buf[offset] & 0xC0) != 0x80


def _resolve_scope_identity(
    path: str,
    start_byte: int,
    end_byte: int,
    scope_spans_by_path: dict[str, list[tuple[int, int, str]]] | None,
) -> str:
    spans = (scope_spans_by_path or {}).get(path, ())
    best_span: tuple[int, str] | None = None
    for s_start, s_end, scope_id in spans:
        if s_start <= start_byte and end_byte <= s_end:
            width = s_end - s_start
            if best_span is None or width < best_span[0]:
                best_span = (width, scope_id)
    return best_span[1] if best_span is not None else f"module:{path}"


def load_contextual_packet_source(source: str) -> dict[str, Any]:
    """Load contextual packet exclusively from bounded stdin ('-') reading at most MAX_REPORT_BYTES + 1."""
    if source != "-":
        raise InputError("contextual input only supports stdin ('-'); file paths are not permitted")

    raw = sys.stdin.buffer.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES:
        raise ScopeError(f"contextual input exceeds the {MAX_REPORT_BYTES}-byte limit")
    if not raw.strip():
        raise InputError("contextual input stdin is empty or incomplete")
    if has_secret_indicator(raw):
        raise InputError("contextual input contains secret indicators")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise InputError("contextual input is not valid UTF-8 JSON") from exc
    return parse_strict_json_object(text, max_bytes=MAX_REPORT_BYTES)


def validate_contextual_packet(
    packet: dict[str, Any],
    *,
    inventory: InventoryResult,
    snapshot_id: str,
    deterministic_result_id: str,
    existing_observation_ids: set[str],
    existing_observations: dict[str, dict[str, Any]] | None = None,
    trust_policy: str = "verified_only",
    known_opportunities: dict[str, str] | None = None,
    scope_spans_by_path: dict[str, list[tuple[int, int, str]]] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Validate structure, snapshot binding, source anchors, catalog codes, and trust policy."""
    if trust_policy not in {"verified_only", "attested_review"}:
        raise InputError("invalid trust_policy")
    if not isinstance(packet, dict) or set(packet) != _ALLOWED_TOP:
        raise InputError("contextual packet keys do not match closed v0.2 schema")

    rubric = load_rubric()
    catalog = load_catalog()
    rules_by_id = catalog["_rules_by_id"]
    valid_reasons = set(catalog["reason_codes"])
    valid_facts = set(catalog["fact_codes"])
    valid_actions = set(catalog["action_codes"])
    valid_sevs = set(rubric["severity_units"])

    if packet["schema_version"] != "0.2":
        raise InputError("contextual packet schema_version must be 0.2")
    if not isinstance(packet["source_commit"], str) or not _HEX_COMMIT_RE.fullmatch(packet["source_commit"]):
        raise InputError("invalid source_commit in contextual packet")
    if packet["source_commit"].lower() != inventory.source_commit.lower():
        raise InputError("contextual packet source_commit does not match current audit")
    if packet["snapshot_id"] != snapshot_id:
        raise InputError("contextual packet snapshot_id is stale or mismatched")
    if packet["deterministic_result_id"] != deterministic_result_id:
        raise InputError("contextual packet deterministic_result_id is stale or mismatched")
    if packet["catalog_version"] != catalog["catalog_version"]:
        raise InputError("contextual packet catalog_version mismatch")
    if packet["rubric_version"] != rubric["rubric_version"]:
        raise InputError("contextual packet rubric_version mismatch")
    if packet["profile_id"] != rubric["profile_id"]:
        raise InputError("contextual packet profile_id mismatch")

    rev = packet["reviewer"]
    if not isinstance(rev, dict) or set(rev) != {"review_mode", "reviewer_id", "model_id"}:
        raise InputError("invalid reviewer object in contextual packet")
    if rev["review_mode"] not in {"host_agent", "human_reviewer", "hybrid"}:
        raise InputError("invalid review_mode")
    if not isinstance(rev["reviewer_id"], str) or not _REVIEWER_ID_RE.fullmatch(rev["reviewer_id"]):
        raise InputError("invalid reviewer_id")
    if rev["model_id"] is not None and (not isinstance(rev["model_id"], str) or not _MODEL_ID_RE.fullmatch(rev["model_id"])):
        raise InputError("invalid model_id")

    units_by_path = {u.path: u for u in inventory.units}
    raw_obs = packet["observations"]
    raw_cov = packet["coverage_claims"]
    if not isinstance(raw_obs, list) or len(raw_obs) > 5000:
        raise InputError("invalid observations list in contextual packet")
    if not isinstance(raw_cov, list) or len(raw_cov) > 10000:
        raise InputError("invalid coverage_claims list in contextual packet")

    standalone_obs: list[dict[str, Any]] = []
    observation_decisions: list[dict[str, Any]] = []
    seen_obs_ids: set[str] = set()
    for obs in raw_obs:
        if not isinstance(obs, dict):
            raise InputError("observation entry must be an object")
        extra = set(obs) - _ALLOWED_OBS
        missing = (_ALLOWED_OBS - {"existing_observation_refs"}) - set(obs)
        if extra or missing:
            raise InputError("observation keys do not match closed v0.2 schema")
        oid = obs["observation_id"]
        if not isinstance(oid, str) or not _HEX64_RE.fullmatch(oid) or oid in seen_obs_ids:
            raise InputError("invalid or duplicate contextual observation_id")
        seen_obs_ids.add(oid)
        rid = obs["rule_id"]
        if rid not in rules_by_id:
            raise InputError(f"unknown catalog rule_id {rid!r}")
        opp_id = obs["opportunity_id"]
        if not isinstance(opp_id, str) or not _HEX64_RE.fullmatch(opp_id):
            raise InputError("invalid opportunity_id")
        if obs["proposed_severity"] not in valid_sevs:
            raise InputError("invalid proposed_severity")
        if obs["confidence"] not in _CONFIDENCES:
            raise InputError("invalid confidence")
        if obs["decision"] not in _DECISIONS:
            raise InputError("invalid decision")
        if obs["reason_code"] not in valid_reasons:
            raise InputError(f"unknown reason_code {obs['reason_code']!r}")
        if obs["action_code"] is not None and obs["action_code"] not in valid_actions:
            raise InputError(f"unknown action_code {obs['action_code']!r}")

        refs = obs.get("existing_observation_refs", [])
        if not isinstance(refs, list) or len(refs) > 64:
            raise InputError("invalid existing_observation_refs")
        for ref in refs:
            if not isinstance(ref, str) or ref not in existing_observation_ids:
                raise InputError("existing_observation_refs references unknown observation")

        anchors = obs["anchors"]
        if not isinstance(anchors, list) or not 1 <= len(anchors) <= 32:
            raise InputError("invalid anchors list")
        validated_anchors: list[dict[str, Any]] = []
        for anc in anchors:
            if not isinstance(anc, dict) or set(anc) != _ALLOWED_ANCHOR:
                raise InputError("invalid anchor keys")
            try:
                if not safe_repo_path(anc["path"]): raise InputError("anchor path failed safe_repo_path confinement")
                norm_path = anc["path"]
            except ScopeError as exc:
                raise InputError("anchor path failed safe_repo_path confinement") from exc
            if norm_path not in units_by_path:
                raise InputError("anchor path is outside audited scope")
            unit = units_by_path[norm_path]
            if anc["source_sha256"] != unit.sha256:
                raise InputError("anchor source_sha256 does not match audited blob")
            sb, eb = anc["start_byte"], anc["end_byte"]
            if type(sb) is not int or type(eb) is not int or not (0 <= sb < eb <= unit.byte_count):
                raise InputError("anchor byte span is invalid or inverted")
            if not _is_utf8_char_boundary(unit.content, sb) or not _is_utf8_char_boundary(unit.content, eb):
                raise InputError("anchor byte span splits a UTF-8 code point")
            try:
                unit.content[sb:eb].decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise InputError("anchor byte span does not slice valid UTF-8") from exc
            validated_anchors.append(
                {
                    "path": norm_path,
                    "source_sha256": unit.sha256,
                    "start_byte": sb,
                    "end_byte": eb,
                    "start_line": unit.content.count(b"\n", 0, sb) + 1,
                    "end_line": unit.content.count(b"\n", 0, max(sb, eb - 1)) + 1,
                }
            )

        facts = obs["facts"]
        if not isinstance(facts, list) or not 1 <= len(facts) <= 64:
            raise InputError("facts must contain 1 to 64 typed items")
        for fact in facts:
            if not isinstance(fact, dict) or not set(fact).issubset(_ALLOWED_FACT) or not {"fact_code", "value"}.issubset(fact):
                raise InputError("invalid fact object")
            if fact["fact_code"] not in valid_facts:
                raise InputError(f"unknown fact_code {fact['fact_code']!r}")
            val = fact["value"]
            if isinstance(val, bool):
                pass
            elif type(val) is int:
                if not -1_000_000 <= val <= 1_000_000:
                    raise InputError("integer fact value out of bounds")
            elif isinstance(val, str):
                if not _CODE_RE.fullmatch(val):
                    raise InputError("string fact value must be a registered code token")
            else:
                raise InputError("unsupported fact value type")

        rule = rules_by_id[rid]
        primary_anc = validated_anchors[0]
        if known_opportunities is not None:
            if refs and existing_observations is not None:
                is_ctx_opp = opp_id in known_opportunities and known_opportunities[opp_id] == rid
                for ref in refs:
                    target = existing_observations[ref]
                    if (
                        primary_anc["path"] != target["path"]
                        or primary_anc["source_sha256"] != target["source_sha256"]
                        or primary_anc["end_byte"] <= target["start_byte"]
                        or target["end_byte"] <= primary_anc["start_byte"]
                    ):
                        raise InputError("adjudication anchor does not match referenced observation")
                    if is_ctx_opp:
                        if target["ucqt_family"] != rule["ucqt_family"]:
                            raise InputError("adjudication rule_id family does not match referenced observation")
                        # A registered contextual opportunity must cover the referenced file
                        # or the explicitly registered repository-wide scope.
                        if opp_id not in {
                            canonical_digest({"v": "opp-v1", "snapshot_id": snapshot_id, "rule_id": rid, "path": path})
                            for path in (target["path"], "*")
                        }:
                            raise InputError("adjudication opportunity scope does not match referenced observation")
                    else:
                        if target["rule_id"] != rid:
                            raise InputError("adjudication rule_id does not match referenced observation")
                        expected_opp = canonical_digest(
                            {"v": "opp-v1", "snapshot_id": snapshot_id, "rule_id": rid, "path": target["path"]}
                        )
                        if opp_id != expected_opp:
                            raise InputError("observation opportunity_id is unknown or mismatched for rule_id")
            else:
                if opp_id not in known_opportunities or known_opportunities[opp_id] != rid:
                    raise InputError("observation opportunity_id is unknown or mismatched for rule_id")
        if trust_policy == "attested_review" and obs["decision"] == "accept":
            disp = "confirmed"
            basis = "reviewer_attested"
        elif obs["decision"] == "advisory":
            disp = "advisory"
            basis = "reviewer_attested"
        elif obs["decision"] == "dispute":
            disp = "disputed"
            basis = "reviewer_attested"
        else:
            disp = "inconclusive"
            basis = "reviewer_attested"

        scope_identity = _resolve_scope_identity(
            primary_anc["path"],
            primary_anc["start_byte"],
            primary_anc["end_byte"],
            scope_spans_by_path,
        )
        entry = {
            "observation_id": oid,
            "rule_id": rid,
            "rule_version": rule["version"],
            "ucqt_family": rule["ucqt_family"],
            "severity": obs["proposed_severity"],
            "proposed_severity": obs["proposed_severity"],
            "disposition": disp,
            "decision": obs["decision"],
            "confidence": obs["confidence"],
            "confirmation_basis": basis,
            "evidence_kind": "contextual_packet",
            "reason_code": obs["reason_code"],
            "action_code": obs["action_code"] or rule["action_code"],
            "principles": list(rule.get("principles", [])),
            "path": primary_anc["path"],
            "source_sha256": primary_anc["source_sha256"],
            "start_byte": primary_anc["start_byte"],
            "end_byte": primary_anc["end_byte"],
            "start_line": primary_anc["start_line"],
            "end_line": primary_anc["end_line"],
            "scope_identity": scope_identity,
            "ancestor_kinds": ["contextual"],
            "normalized_signature": oid,
            "facts": facts,
            "existing_observation_refs": refs,
            "reviewer_id": rev["reviewer_id"],
        }
        if refs:
            observation_decisions.append(entry)
        else:
            standalone_obs.append(entry)

    known_obs_for_claims = existing_observation_ids | seen_obs_ids
    parsed_cov: list[dict[str, Any]] = []
    for claim in raw_cov:
        if not isinstance(claim, dict) or set(claim) != _ALLOWED_COV:
            raise InputError("invalid coverage_claim keys")
        opp_id = claim["opportunity_id"]
        if not isinstance(opp_id, str) or not _HEX64_RE.fullmatch(opp_id):
            raise InputError("invalid coverage_claim opportunity_id")
        if known_opportunities is not None and opp_id not in known_opportunities:
            raise InputError("coverage_claim references unknown opportunity_id")
        if claim["status"] not in _COV_STATUSES:
            raise InputError("invalid coverage_claim status")
        if claim["reason_code"] not in valid_reasons:
            raise InputError("unknown coverage_claim reason_code")
        orefs = claim["observation_refs"]
        if not isinstance(orefs, list) or len(orefs) > 64 or any(
            not isinstance(r, str) or r not in known_obs_for_claims for r in orefs
        ):
            raise InputError("coverage_claim observation_refs references unknown observation")
        parsed_cov.append(dict(claim))

    return standalone_obs, observation_decisions, parsed_cov, dict(rev)
