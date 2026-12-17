"""Comprehensive tests for A15.3 contextual adjudication and trust boundaries."""

from __future__ import annotations

import hashlib
import unittest

from aihumanifier.contracts import InventoryResult, SourceUnit
from aihumanifier.correlation import canonical_digest, correlate_observations
from aihumanifier.errors import InputError
from aihumanifier.reporting_v02 import validate_v02_report
from aihumanifier.unified import run_unified_audit


def _inv(files: dict[str, bytes]) -> InventoryResult:
    units = tuple(
        SourceUnit(
            path=path,
            content=content,
            sha256=hashlib.sha256(content).hexdigest(),
            byte_count=len(content),
            whitespace_tokens=len(content.split()),
        )
        for path, content in files.items()
    )
    return InventoryResult(
        repository_name="synth-a15-3",
        source_commit="1" * 40,
        source_tree="2" * 40,
        mode="full",
        eligible_files=len(units),
        selected_files=len(units),
        total_bytes=sum(u.byte_count for u in units),
        whitespace_tokens=sum(u.whitespace_tokens for u in units),
        skipped={},
        budget_limited=False,
        entries=(),
        working_tree_clean_before=True,
        working_tree_clean_after=True,
        working_tree_fingerprint_before="4" * 64,
        working_tree_fingerprint_after="4" * 64,
        units=units,
        source_read_bytes=sum(u.byte_count for u in units),
        authorization_scope_id="3" * 64,
    )


def _opp_id(snapshot_id: str, rule_id: str, path: str) -> str:
    return canonical_digest({"v": "opp-v1", "snapshot_id": snapshot_id, "rule_id": rule_id, "path": path})


def _pkt(
    base_rep: dict,
    observations: list[dict],
    *,
    coverage_claims: list[dict] | None = None,
    snapshot_id: str | None = None,
    deterministic_result_id: str | None = None,
) -> dict:
    return {
        "schema_version": "0.2",
        "source_commit": "1" * 40,
        "snapshot_id": snapshot_id or base_rep["snapshot_id"],
        "deterministic_result_id": deterministic_result_id or base_rep["deterministic_result_id"],
        "catalog_version": base_rep["catalog_version"],
        "rubric_version": base_rep["rubric_version"],
        "profile_id": base_rep["profile_id"],
        "reviewer": {"review_mode": "human_reviewer", "reviewer_id": "rev-a15-3", "model_id": None},
        "observations": observations,
        "coverage_claims": coverage_claims or [],
    }


def _adj_entry(
    target_obs: dict,
    *,
    snapshot_id: str,
    decision: str,
    reason_code: str,
    fact_code: str = "CONTEXTUAL_OBSERVATION",
    rule_id: str | None = None,
    opportunity_id: str | None = None,
    proposed_severity: str = "informational",
    anchor_override: dict | None = None,
    refs_override: list[str] | None = None,
    salt: str = "",
) -> dict:
    rid = rule_id or target_obs["rule_id"]
    oid = hashlib.sha256(f"{target_obs['observation_id']}:{rid}:{decision}:{salt}".encode()).hexdigest()
    anchor = anchor_override or {
        "path": target_obs["path"],
        "source_sha256": target_obs["source_sha256"],
        "start_byte": target_obs["start_byte"],
        "end_byte": target_obs["end_byte"],
    }
    refs = [target_obs["observation_id"]] if refs_override is None else refs_override
    return {
        "observation_id": oid,
        "rule_id": rid,
        "opportunity_id": opportunity_id or _opp_id(snapshot_id, rid, target_obs["path"]),
        "anchors": [anchor],
        "facts": [{"fact_code": fact_code, "value": True}],
        "proposed_severity": proposed_severity,
        "confidence": "high",
        "decision": decision,
        "reason_code": reason_code,
        "action_code": None,
        "existing_observation_refs": refs,
    }


class A15ContextualDecisionTests(unittest.TestCase):
    def test_target_binding_rejects_standalone_forged_stale_and_mismatched_ast_claims(self) -> None:
        code = b"async function f(x) { if (!x) throw new Error('bad'); return x; }\n"
        other = b"function g(el, s) { el.innerHTML = s; }\n"
        inv = _inv({"src/a.js": code, "src/b.js": other})
        base = run_unified_audit(inv)
        idi_obs = next(o for o in base["observations"] if o["rule_id"] == "JS-IDI-001")
        sec_obs = next(o for o in base["observations"] if o["rule_id"] == "JS-SEC-002")

        # AST rules are not registered as general contextual opportunities
        self.assertNotIn("opportunity_ids", base["coverage"]["rules"]["JS-IDI-001"])
        self.assertEqual(base["coverage"]["rules"]["JS-IDI-001"]["reason"], "ast_evaluated")

        # 1. Standalone AST observation (no existing_observation_refs) rejected
        standalone = _pkt(base, [_adj_entry(idi_obs, snapshot_id=base["snapshot_id"], decision="accept", reason_code="CONTEXTUAL_DEFECT_CONFIRMED", refs_override=[])])
        with self.assertRaisesRegex(InputError, "opportunity_id"):
            run_unified_audit(inv, contextual_packet=standalone, trust_policy="attested_review")

        # 2. Fabricated coverage_claim for AST rule rejected
        cov_claim = _pkt(
            base,
            [],
            coverage_claims=[
                {
                    "opportunity_id": _opp_id(base["snapshot_id"], "JS-SEC-002", "src/b.js"),
                    "status": "assessed",
                    "reason_code": "CONTEXTUAL_ADVISORY_ONLY",
                    "observation_refs": [sec_obs["observation_id"]],
                }
            ],
        )
        with self.assertRaisesRegex(InputError, "coverage_claim"):
            run_unified_audit(inv, contextual_packet=cov_claim, trust_policy="attested_review")

        # 3. Mismatched rule_id referencing another rule's observation rejected
        wrong_rule = _pkt(base, [_adj_entry(idi_obs, snapshot_id=base["snapshot_id"], rule_id="JS-SEC-002", decision="exception", reason_code="INTENTIONAL_CONTRACT")])
        with self.assertRaisesRegex(InputError, "rule_id"):
            run_unified_audit(inv, contextual_packet=wrong_rule, trust_policy="attested_review")

        # 4. Forged opportunity_id rejected
        forged_opp = _pkt(base, [_adj_entry(idi_obs, snapshot_id=base["snapshot_id"], opportunity_id="f" * 64, decision="exception", reason_code="INTENTIONAL_CONTRACT")])
        with self.assertRaisesRegex(InputError, "opportunity_id"):
            run_unified_audit(inv, contextual_packet=forged_opp, trust_policy="attested_review")

        # 5. Stale snapshot_id rejected
        stale = _pkt(base, [_adj_entry(idi_obs, snapshot_id=base["snapshot_id"], decision="exception", reason_code="INTENTIONAL_CONTRACT")], snapshot_id="e" * 64)
        with self.assertRaisesRegex(InputError, "snapshot_id"):
            run_unified_audit(inv, contextual_packet=stale, trust_policy="attested_review")

        # 6. Anchor pointing to wrong file/span rejected
        wrong_anchor = {
            "path": sec_obs["path"],
            "source_sha256": sec_obs["source_sha256"],
            "start_byte": sec_obs["start_byte"],
            "end_byte": sec_obs["end_byte"],
        }
        bad_anchor_pkt = _pkt(base, [_adj_entry(idi_obs, snapshot_id=base["snapshot_id"], decision="exception", reason_code="INTENTIONAL_CONTRACT", anchor_override=wrong_anchor)])
        with self.assertRaisesRegex(InputError, "anchor"):
            run_unified_audit(inv, contextual_packet=bad_anchor_pkt, trust_policy="attested_review")

    def test_priority_rules_all_decisions_under_both_trust_policies(self) -> None:
        cases = [
            ("JS-IDI-001", b"async function f(x) { if (!x) throw new Error('bad'); return x; }\n", "INTENTIONAL_CONTRACT"),
            ("JS-SEC-002", b"function f(el, s) { el.innerHTML = DOMPurify.sanitize(s); }\n", "TRUST_BOUNDARY_GUARD"),
            ("JS-LIF-001", b"function attach(el, cb) { el.addEventListener('click', cb); }\n", "INTENTIONAL_CONTRACT"),
            ("JS-COR-002", b"async function track(x) { return x; }\nfunction f(x) { track(x); }\n", "INTENTIONAL_CONTRACT"),
        ]
        decisions = [
            ("exception", "INTENTIONAL_CONTRACT", "informational"),
            ("dispute", "INSUFFICIENT_CONTEXT_EVIDENCE", "informational"),
            ("reject", "INSUFFICIENT_CONTEXT_EVIDENCE", "informational"),
            ("propose", "CONTEXTUAL_ADVISORY_ONLY", "informational"),
            ("advisory", "CONTEXTUAL_ADVISORY_ONLY", "informational"),
            ("accept", "CONTEXTUAL_DEFECT_CONFIRMED", "minor"),
        ]
        for rule_id, code, fact_code in cases:
            inv = _inv({"src/case.js": code})
            base = run_unified_audit(inv)
            target = next(o for o in base["observations"] if o["rule_id"] == rule_id)
            for policy in ("verified_only", "attested_review"):
                for dec, rsn, sev in decisions:
                    with self.subTest(rule=rule_id, policy=policy, decision=dec):
                        pkt = _pkt(base, [_adj_entry(target, snapshot_id=base["snapshot_id"], decision=dec, reason_code=rsn, fact_code=fact_code, proposed_severity=sev)])
                        rep = run_unified_audit(inv, contextual_packet=pkt, trust_policy=policy)

                        # Deterministic snapshot & result IDs remain unchanged
                        self.assertEqual(rep["snapshot_id"], base["snapshot_id"])
                        self.assertEqual(rep["deterministic_result_id"], base["deterministic_result_id"])

                        # Validated locally and as imported report
                        validate_v02_report(rep)
                        validate_v02_report(rep, imported=True)

                        grp = next(g for g in rep["groups"] if g["primary_rule_id"] == rule_id)
                        self.assertEqual(len(grp["adjudications"]), 1)
                        effect = grp["adjudications"][0]["effect"]
                        self.assertTrue(effect)

                        if policy == "verified_only":
                            self.assertEqual(grp["disposition"], "advisory")
                            self.assertEqual(rep["assessment"]["total_penalty"], "0.000000")
                            if dec in {"exception", "dispute", "reject"}:
                                self.assertEqual(effect, "dispute_recorded_deterministic_preserved")
                            elif dec == "accept":
                                self.assertEqual(effect, "accept_ignored_under_verified_only")
                            else:
                                self.assertEqual(effect, "advisory_decision_recorded_no_change")
                        else:
                            if dec == "exception":
                                self.assertEqual(grp["disposition"], "justified_exception")
                                self.assertEqual(effect, "attested_exception_applied")
                                self.assertEqual(rep["assessment"]["total_penalty"], "0.000000")
                                self.assertEqual([p for p in rep["proposals"] if rule_id in p["parameters"]["rule_ids"]], [])
                            elif dec in {"dispute", "reject"}:
                                self.assertEqual(grp["disposition"], "disputed")
                                self.assertEqual(effect, "dispute_recorded")
                                self.assertEqual(rep["assessment"]["total_penalty"], "0.000000")
                            elif dec == "accept":
                                self.assertEqual(grp["disposition"], "confirmed")
                                self.assertEqual(effect, "attested_confirmation_applied")
                            else:
                                self.assertEqual(grp["disposition"], "advisory")
                                self.assertEqual(effect, "advisory_decision_recorded_no_change")
                                self.assertEqual(rep["assessment"]["total_penalty"], "0.000000")

    def test_order_independent_conflicting_and_compatible_decision_permutations(self) -> None:
        sec_inv = _inv({"src/sec.js": b"function f(el, s) { el.innerHTML = DOMPurify.sanitize(s); }\n"})
        sec_base = run_unified_audit(sec_inv)
        sec_obs = next(o for o in sec_base["observations"] if o["rule_id"] == "JS-SEC-002")

        def run_seq(seq: list[tuple[str, str]], policy: str = "attested_review") -> dict:
            entries = [
                _adj_entry(
                    sec_obs,
                    snapshot_id=sec_base["snapshot_id"],
                    decision=dec,
                    reason_code="INTENTIONAL_CONTRACT" if dec == "exception" else "CONTEXTUAL_DEFECT_CONFIRMED",
                    proposed_severity=sev,
                    salt=f"{idx}-{dec}-{sev}",
                )
                for idx, (dec, sev) in enumerate(seq)
            ]
            rep = run_unified_audit(sec_inv, contextual_packet=_pkt(sec_base, entries), trust_policy=policy)
            validate_v02_report(rep)
            validate_v02_report(rep, imported=True)
            self.assertEqual(rep["snapshot_id"], sec_base["snapshot_id"])
            self.assertEqual(rep["deterministic_result_id"], sec_base["deterministic_result_id"])
            return rep

        def summary(rep: dict) -> dict:
            grp = next(g for g in rep["groups"] if g["primary_rule_id"] == "JS-SEC-002")
            return {
                "disposition": grp["disposition"],
                "severity": grp["severity"],
                "scored_units": grp["scored_units"],
                "confirmation_basis": grp["confirmation_basis"],
                "total_penalty": rep["assessment"]["total_penalty"],
                "effects": sorted(a["effect"] for a in grp["adjudications"]),
            }

        # 1. Conflicting pairs must produce identical substantive outcomes regardless of order
        conflict_pairs = [
            ([("accept", "minor"), ("exception", "informational")], [("exception", "informational"), ("accept", "minor")]),
            ([("accept", "minor"), ("dispute", "informational")], [("dispute", "informational"), ("accept", "minor")]),
            ([("accept", "minor"), ("accept", "major")], [("accept", "major"), ("accept", "minor")]),
        ]
        for seq_a, seq_b in conflict_pairs:
            with self.subTest(seq_a=seq_a, seq_b=seq_b):
                res_a = summary(run_seq(seq_a, "attested_review"))
                res_b = summary(run_seq(seq_b, "attested_review"))
                self.assertEqual(res_a, res_b)
                self.assertEqual(res_a["disposition"], "disputed")
                self.assertEqual(res_a["severity"], "informational")
                self.assertEqual(res_a["confirmation_basis"], "deterministic_observation")
                self.assertEqual(res_a["scored_units"], 0)
                self.assertEqual(res_a["total_penalty"], "0.000000")

                # Under verified_only, both orders keep deterministic advisory intact
                v_a = summary(run_seq(seq_a, "verified_only"))
                v_b = summary(run_seq(seq_b, "verified_only"))
                self.assertEqual(v_a, v_b)
                self.assertEqual(v_a["disposition"], "advisory")
                self.assertEqual(v_a["total_penalty"], "0.000000")

        # 2. Repeated compatible exceptions produce justified_exception (not disputed)
        rep_exc = run_seq([("exception", "informational"), ("exception", "informational")], "attested_review")
        s_exc = summary(rep_exc)
        self.assertEqual(s_exc["disposition"], "justified_exception")
        self.assertEqual(s_exc["confirmation_basis"], "reviewer_attested")
        self.assertEqual(s_exc["total_penalty"], "0.000000")
        self.assertEqual(s_exc["effects"], ["attested_exception_applied", "attested_exception_applied"])
        self.assertEqual([p for p in rep_exc["proposals"] if "JS-SEC-002" in p["parameters"]["rule_ids"]], [])

        # 3. Repeated compatible accepts with unanimous severity produce confirmed
        rep_acc = run_seq([("accept", "minor"), ("accept", "minor")], "attested_review")
        s_acc = summary(rep_acc)
        self.assertEqual(s_acc["disposition"], "confirmed")
        self.assertEqual(s_acc["severity"], "minor")
        self.assertEqual(s_acc["confirmation_basis"], "reviewer_attested")
        self.assertEqual(s_acc["effects"], ["attested_confirmation_applied", "attested_confirmation_applied"])

    def test_mixed_member_locally_verified_group_preserves_penalty_unconditionally(self) -> None:
        snapshot_id = "a" * 64
        src_sha = "b" * 64
        raw_obs = [
            {
                "rule_id": "JS-CMP-002",
                "rule_version": "2.0.0",
                "ucqt_family": "CMP",
                "severity": "major",
                "disposition": "confirmed",
                "confidence": "high",
                "confirmation_basis": "locally_verified",
                "evidence_kind": "ast",
                "reason_code": "HIGH_FUNCTION_COMPLEXITY",
                "action_code": "SIMPLIFY_CONTROL_FLOW",
                "principles": ["KISS"],
                "path": "src/complex.js",
                "source_sha256": src_sha,
                "start_byte": 0,
                "end_byte": 120,
                "start_line": 1,
                "end_line": 10,
                "scope_identity": "function_declaration:fn#0",
                "ancestor_kinds": ["function_declaration"],
                "normalized_signature": "fn_complex",
                "facts": [{"fact_code": "AST_NODE_CONFIRMED", "value": True}],
            },
            {
                "rule_id": "JS-COMPLEXITY-001",
                "rule_version": "2.0.0",
                "ucqt_family": "CMP",
                "severity": "informational",
                "disposition": "advisory",
                "confidence": "high",
                "confirmation_basis": "deterministic_observation",
                "evidence_kind": "ast",
                "reason_code": "NESTED_CONDITIONAL_EXPRESSION",
                "action_code": "SIMPLIFY_CONTROL_FLOW",
                "principles": ["KISS"],
                "path": "src/complex.js",
                "source_sha256": src_sha,
                "start_byte": 20,
                "end_byte": 60,
                "start_line": 3,
                "end_line": 5,
                "scope_identity": "function_declaration:fn#0",
                "ancestor_kinds": ["function_declaration"],
                "normalized_signature": "nested_tern",
                "facts": [{"fact_code": "AST_NODE_CONFIRMED", "value": True}],
            },
        ]
        base_obs, base_groups, _ = correlate_observations(snapshot_id, raw_obs, trust_policy="attested_review")
        self.assertEqual(len(base_groups), 1)
        self.assertEqual(len(base_groups[0]["member_observation_ids"]), 2)
        self.assertEqual(base_groups[0]["disposition"], "confirmed")
        self.assertGreater(base_groups[0]["scored_units"], 0)

        verified_oid = next(o["observation_id"] for o in base_obs if o["rule_id"] == "JS-CMP-002")
        advisory_oid = next(o["observation_id"] for o in base_obs if o["rule_id"] == "JS-COMPLEXITY-001")

        for policy in ("verified_only", "attested_review"):
            for target_oid in (verified_oid, advisory_oid):
                for dec in ("exception", "dispute", "reject"):
                    with self.subTest(policy=policy, target_oid=target_oid, dec=dec):
                        decisions = [
                            {
                                "observation_id": hashlib.sha256(f"{policy}:{target_oid}:{dec}".encode()).hexdigest(),
                                "decision": dec,
                                "reason_code": "INTENTIONAL_CONTRACT",
                                "reviewer_id": "rev-1",
                                "proposed_severity": "informational",
                                "existing_observation_refs": [target_oid],
                            }
                        ]
                        _obs, groups, _ = correlate_observations(
                            snapshot_id, raw_obs, contextual_decisions=decisions, trust_policy=policy
                        )
                        self.assertEqual(len(groups), 1)
                        grp = groups[0]
                        self.assertEqual(grp["disposition"], "confirmed")
                        self.assertEqual(grp["confirmation_basis"], "locally_verified")
                        self.assertEqual(grp["scored_units"], base_groups[0]["scored_units"])
                        self.assertEqual(grp["adjudications"][0]["effect"], "dispute_recorded_local_penalty_preserved")


    def test_contextual_opportunity_scope_matches_referenced_file_or_repository(self) -> None:
        inv = _inv({
            "src/a.js": b'async function work(){await fetch("x");} function go(){work();}',
            "src/b.js": b"function f(){return 1;}",
        })
        base = run_unified_audit(inv)
        target = next(o for o in base["observations"] if o["rule_id"] == "JS-COR-002")
        self.assertEqual(target["path"], "src/a.js")
        for policy in ("verified_only", "attested_review"):
            for path in ("src/a.js", "src/b.js", "*"):
                with self.subTest(policy=policy, path=path):
                    entry = _adj_entry(
                        target, snapshot_id=base["snapshot_id"], decision="exception",
                        reason_code="INTENTIONAL_CONTRACT", rule_id="CTX-COR-001",
                        opportunity_id=_opp_id(base["snapshot_id"], "CTX-COR-001", path),
                    )
                    packet = _pkt(base, [entry])
                    if path == "src/b.js":
                        with self.assertRaisesRegex(InputError, "opportunity scope"):
                            run_unified_audit(inv, contextual_packet=packet, trust_policy=policy)
                    else:
                        report = run_unified_audit(inv, contextual_packet=packet, trust_policy=policy)
                        validate_v02_report(report)
                        validate_v02_report(report, imported=True)
                        self.assertEqual(report["deterministic_result_id"], base["deterministic_result_id"])
                        self.assertEqual(report["observations"], base["observations"])
                        group = next(g for g in report["groups"]
                                     if target["observation_id"] in g["member_observation_ids"])
                        self.assertEqual(group["disposition"], "justified_exception"
                                         if policy == "attested_review" else "advisory")
                        self.assertEqual(group["scored_units"], 0)


if __name__ == "__main__":
    unittest.main()
