# @codebase_provenance_JEO
"""Targeted regression tests for P14-R1 findings (SEC-P14-001 through SEC-P14-010) and review challenges."""

from __future__ import annotations

import copy
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aihumanifier.contextual import load_contextual_packet_source, validate_contextual_packet
from aihumanifier.contracts import InventoryResult, SourceUnit
from aihumanifier.diff_audit import compare_audit_reports
from aihumanifier.errors import InputError, ScopeError
from aihumanifier.reporting import MAX_REPORT_BYTES, render_markdown, to_json_bytes, validate_report_document
from aihumanifier.reporting_v02 import render_v02_markdown, validate_v02_report
from aihumanifier.scoring import compute_eligible_sloc, score_from_units
from aihumanifier.tree_sitter_adapter import analyze_javascript_ast_unified
from aihumanifier.unified import run_unified_audit


def _inv_for_files(files: dict[str, bytes], *, skipped: dict[str, int] | None = None) -> InventoryResult:
    units = []
    tot = 0
    wtok = 0
    for path, content in sorted(files.items()):
        sha = hashlib.sha256(content).hexdigest()
        units.append(
            SourceUnit(
                path=path,
                content=content,
                sha256=sha,
                byte_count=len(content),
                whitespace_tokens=len(content.split()),
            )
        )
        tot += len(content)
        wtok += len(content.split())
    return InventoryResult(
        repository_name="synth-p14-r1",
        source_commit="1" * 40,
        source_tree="2" * 40,
        mode="full",
        eligible_files=len(units),
        selected_files=len(units),
        total_bytes=tot,
        whitespace_tokens=wtok,
        skipped=dict(skipped or {}),
        budget_limited=False,
        entries=(),
        working_tree_clean_before=True,
        working_tree_clean_after=True,
        working_tree_fingerprint_before="4" * 64,
        working_tree_fingerprint_after="4" * 64,
        units=tuple(units),
        source_read_bytes=tot,
        authorization_scope_id="3" * 64,
    )


def _packet_for(inv: InventoryResult, rep: dict, *, observations: list[dict] | None = None, coverage_claims: list[dict] | None = None) -> dict:
    return {
        "schema_version": "0.2",
        "source_commit": inv.source_commit,
        "snapshot_id": rep["snapshot_id"],
        "deterministic_result_id": rep["deterministic_result_id"],
        "catalog_version": rep["catalog_version"],
        "rubric_version": rep["rubric_version"],
        "profile_id": rep["profile_id"],
        "reviewer": {"review_mode": "host_agent", "reviewer_id": "reviewer-1", "model_id": "test-model"},
        "observations": observations or [],
        "coverage_claims": coverage_claims or [],
    }


class P14R1RemediationTests(unittest.TestCase):
    def _sample_attested_report(self) -> tuple[InventoryResult, dict]:
        code = b"function demo(a) {\n  return 1;\n}\n"
        inv = _inv_for_files({"src/demo.js": code})
        base = run_unified_audit(inv)
        opp_id = base["coverage"]["rules"]["CTX-ARC-001"]["opportunity_ids"][0]
        pkt = _packet_for(
            inv,
            base,
            observations=[
                {
                    "observation_id": "a" * 64,
                    "rule_id": "CTX-ARC-001",
                    "opportunity_id": opp_id,
                    "anchors": [{"path": "src/demo.js", "source_sha256": inv.units[0].sha256, "start_byte": 0, "end_byte": len(code)}],
                    "facts": [{"fact_code": "CONTEXTUAL_OBSERVATION", "value": True}],
                    "proposed_severity": "moderate",
                    "confidence": "medium",
                    "decision": "accept",
                    "reason_code": "CONTEXTUAL_DEFECT_CONFIRMED",
                    "action_code": "REVIEW_MODULE_BOUNDARIES",
                }
            ],
        )
        rep = run_unified_audit(inv, contextual_packet=pkt, trust_policy="attested_review")
        return inv, rep

    def test_sec_p14_001_rejects_denominator_tampering_stale_exact_and_orphan_groups(self) -> None:
        _inv, rep = self._sample_attested_report()

        # 1. Tampering eligible_sloc even with internally recomputed penalty/classification rejected
        bad_sloc = copy.deepcopy(rep)
        res = score_from_units(
            1_000_000,
            bad_sloc["assessment"]["confirmed_units_by_dimension"],
            fully_assessed=False,
            incomplete_dimensions={"readability_and_documentation"},
        )
        bad_sloc["assessment"]["eligible_sloc"] = 1_000_000
        bad_sloc["assessment"]["total_penalty"] = res["total_penalty"]
        bad_sloc["assessment"]["total_penalty_exact"] = res["total_penalty_exact"]
        bad_sloc["assessment"]["exposure_kloc"] = res["exposure_kloc"]
        bad_sloc["assessment"]["floor_active"] = res["floor_active"]
        bad_sloc["assessment"]["classification"] = res["classification"]
        bad_sloc["assessment"]["dimensions"] = res["dimensions"]
        with self.assertRaisesRegex(InputError, "eligible_sloc"):
            validate_v02_report(bad_sloc, imported=True)

        # 2. Stale exact fraction rejected even if 6-decimal display matches
        bad_exact = copy.deepcopy(rep)
        bad_exact["assessment"]["total_penalty_exact"] = "999/1"
        with self.assertRaisesRegex(InputError, "total_penalty_exact"):
            validate_v02_report(bad_exact, imported=True)

        # 3. Deleting groups/proposals while leaving observations rejected
        orphan = copy.deepcopy(rep)
        orphan["groups"] = []
        orphan["proposals"] = []
        orphan["assessment"]["confirmed_units_by_dimension"] = {k: 0 for k in orphan["assessment"]["confirmed_units_by_dimension"]}
        orphan["assessment"]["attested_units_by_dimension"] = {k: 0 for k in orphan["assessment"]["attested_units_by_dimension"]}
        zero = score_from_units(orphan["assessment"]["eligible_sloc"], orphan["assessment"]["confirmed_units_by_dimension"], fully_assessed=False)
        orphan["assessment"].update({k: zero[k] for k in ("status", "total_penalty", "total_penalty_exact", "classification", "dimensions")})
        with self.assertRaisesRegex(InputError, "orphan"):
            validate_v02_report(orphan, imported=True)

        # 4. Imported provenance cannot falsely claim local_verified_audit
        imp = validate_v02_report(rep, imported=True)
        self.assertEqual(imp["provenance"], "unverified_import")

    def test_sec_p14_002_closes_nested_schemas_and_rejects_source_prose(self) -> None:
        _inv, rep = self._sample_attested_report()

        nested_injections = [
            ("scope", "raw_excerpt", "const secretLeak = 1;"),
            ("source", "raw_code", "function f(){}"),
            ("inventory", "extra", "leak"),
            ("coverage", "extra_field", "x"),
        ]
        for section, key, val in nested_injections:
            bad = copy.deepcopy(rep)
            bad[section][key] = val
            with self.assertRaises(InputError):
                validate_v02_report(bad)
            with self.assertRaises(InputError):
                to_json_bytes(bad)

        bad_prop_summary = copy.deepcopy(rep)
        bad_prop_summary["proposals"][0]["summary"] = "Custom attacker prose"
        with self.assertRaisesRegex(InputError, "trusted catalog template"):
            validate_v02_report(bad_prop_summary)

        bad_anchor = copy.deepcopy(rep)
        bad_anchor["proposals"][0]["affected_anchors"][0]["extra_code"] = "return 1;"
        with self.assertRaises(InputError):
            validate_v02_report(bad_anchor)

        bad_lim = copy.deepcopy(rep)
        bad_lim["limitations"].append("arbitrary free text injection")
        with self.assertRaisesRegex(InputError, "untrusted prose"):
            validate_v02_report(bad_lim)

        # Audit comparison nested keys also closed
        cmp_rep = compare_audit_reports(rep, rep)
        self.assertIsInstance(to_json_bytes(cmp_rep), bytes)
        bad_cmp = copy.deepcopy(cmp_rep)
        bad_cmp["baseline"]["secret_leak"] = "const x = 1;"
        with self.assertRaises(InputError):
            validate_report_document(bad_cmp)

    def test_sec_p14_003_markdown_neutralizes_html_and_links_everywhere(self) -> None:
        _inv, rep = self._sample_attested_report()
        # 1. Injecting HTML into proposal summary is rejected at validation boundary
        xss = copy.deepcopy(rep)
        xss["proposals"][0]["summary"] = "<img src=x onerror=alert(1)> [click](javascript:alert(1))"
        with self.assertRaises(InputError):
            render_v02_markdown(xss, imported=True)

        # 2. Valid imported report renders with escaped cells and unverified provenance notice
        md = render_markdown(rep, imported=True)
        self.assertIn("unverified_import", md)
        self.assertIn("source authenticity unverified", md)
        self.assertNotIn("<img", md)
        self.assertNotIn("<script", md)

    def test_sec_p14_004_contextual_reader_never_reads_past_cap_plus_one_or_through_reparse(self) -> None:
        import io
        import sys

        with tempfile.TemporaryDirectory() as td:
            big = Path(td) / "oversized.json"
            big.write_bytes(b" " * (5 * 1024 * 1024))

            def forbid_open(*args, **kwargs):
                raise AssertionError("contextual loader must not open file paths")

            with patch.object(Path, "open", forbid_open):
                with self.assertRaises(InputError):
                    load_contextual_packet_source(str(big))

        read_sizes: list[int] = []

        class _SpyBuffer:
            def __init__(self, data: bytes) -> None:
                self._buf = io.BytesIO(data)

            def read(self, size: int = -1) -> bytes:
                read_sizes.append(size)
                return self._buf.read(size)

        class _SpyStdin:
            def __init__(self, data: bytes) -> None:
                self.buffer = _SpyBuffer(data)

        with patch.object(sys, "stdin", _SpyStdin(b" " * (5 * 1024 * 1024))):
            with self.assertRaises(ScopeError):
                load_contextual_packet_source("-")
        self.assertEqual(read_sizes, [MAX_REPORT_BYTES + 1])

    def test_sec_p14_005_coverage_claims_routed_safely_and_validated_against_known_opportunities(self) -> None:
        code = b"export function ok(x) { return x + 1; }\n"
        inv = _inv_for_files({"src/ok.js": code})
        base = run_unified_audit(inv)
        valid_opp = base["coverage"]["rules"]["CTX-ARC-001"]["opportunity_ids"][0]

        # Valid coverage claim succeeds without KeyError and updates coverage (never confirmed score)
        good_pkt = _packet_for(
            inv,
            base,
            coverage_claims=[
                {
                    "opportunity_id": valid_opp,
                    "status": "assessed",
                    "reason_code": "CONTEXTUAL_ADVISORY_ONLY",
                    "observation_refs": [],
                }
            ],
        )
        res = run_unified_audit(inv, contextual_packet=good_pkt)
        self.assertEqual(res["coverage"]["rules"]["CTX-ARC-001"]["status"], "not_assessed")
        self.assertEqual(res["coverage"]["rules"]["CTX-ARC-001"]["reason"], "contextual_attested_unverified")
        self.assertEqual(res["coverage"]["contextual"]["verified_criteria"], [])
        self.assertEqual(res["coverage"]["contextual"]["attested_criteria"], ["CTX-ARC-001"])
        self.assertEqual(res["coverage"]["contextual"]["coverage_claims_count"], 1)
        self.assertEqual(res["assessment"]["total_penalty"], "0.000000")
        self.assertEqual(res["assessment"]["verified_conditional_ceiling"], base["assessment"]["conditional_ceiling"])

        # Unknown opportunity_id rejected with controlled InputError
        bad_opp_pkt = _packet_for(
            inv,
            base,
            coverage_claims=[
                {
                    "opportunity_id": "9" * 64,
                    "status": "assessed",
                    "reason_code": "CONTEXTUAL_ADVISORY_ONLY",
                    "observation_refs": [],
                }
            ],
        )
        with self.assertRaisesRegex(InputError, "unknown opportunity_id"):
            run_unified_audit(inv, contextual_packet=bad_opp_pkt)

    def test_sec_p14_006_independent_contextual_cmp_findings_preserved_across_scopes(self) -> None:
        code = b"function alpha(x) {\n  return x ? 1 : 2;\n}\nfunction beta(y) {\n  return y ? 3 : 4;\n}\n"
        inv = _inv_for_files({"f6.js": code})
        base = run_unified_audit(inv)
        opp_id = base["coverage"]["rules"]["CTX-CMP-001"]["opportunity_ids"][0]
        sha = inv.units[0].sha256

        pkt = _packet_for(
            inv,
            base,
            observations=[
                {
                    "observation_id": "a" * 64,
                    "rule_id": "CTX-CMP-001",
                    "opportunity_id": opp_id,
                    "anchors": [{"path": "f6.js", "source_sha256": sha, "start_byte": 0, "end_byte": 39}],
                    "facts": [{"fact_code": "CONTEXTUAL_OBSERVATION", "value": True}],
                    "proposed_severity": "minor",
                    "confidence": "medium",
                    "decision": "accept",
                    "reason_code": "CONTEXTUAL_DEFECT_CONFIRMED",
                    "action_code": "SIMPLIFY_CONTROL_FLOW",
                },
                {
                    "observation_id": "b" * 64,
                    "rule_id": "CTX-CMP-001",
                    "opportunity_id": opp_id,
                    "anchors": [{"path": "f6.js", "source_sha256": sha, "start_byte": 40, "end_byte": len(code)}],
                    "facts": [{"fact_code": "CONTEXTUAL_OBSERVATION", "value": True}],
                    "proposed_severity": "minor",
                    "confidence": "medium",
                    "decision": "accept",
                    "reason_code": "CONTEXTUAL_DEFECT_CONFIRMED",
                    "action_code": "SIMPLIFY_CONTROL_FLOW",
                },
            ],
        )
        res = run_unified_audit(inv, contextual_packet=pkt, trust_policy="attested_review")
        ctx_groups = [g for g in res["groups"] if g["primary_rule_id"] == "CTX-CMP-001"]
        self.assertEqual(len(ctx_groups), 2)
        scopes = {o["scope_identity"] for o in res["observations"] if o["rule_id"] == "CTX-CMP-001"}
        self.assertEqual(len(scopes), 2)
        self.assertFalse(any(g["attestation_verified"] for g in ctx_groups))

    def test_sec_p14_008_rejects_utf8_split_anchors_and_accepts_aligned(self) -> None:
        code = "const x = '😀';\n".encode("utf-8")
        emoji_start = code.index("😀".encode("utf-8"))
        inv = _inv_for_files({"f8.js": code})
        base = run_unified_audit(inv)
        opp_id = base["coverage"]["rules"]["CTX-ARC-001"]["opportunity_ids"][0]
        sha = inv.units[0].sha256

        for bad_sb, bad_eb in ((emoji_start + 1, emoji_start + 4), (emoji_start, emoji_start + 2)):
            bad_pkt = _packet_for(
                inv,
                base,
                observations=[
                    {
                        "observation_id": "7" * 64,
                        "rule_id": "CTX-ARC-001",
                        "opportunity_id": opp_id,
                        "anchors": [{"path": "f8.js", "source_sha256": sha, "start_byte": bad_sb, "end_byte": bad_eb}],
                        "facts": [{"fact_code": "CONTEXTUAL_OBSERVATION", "value": True}],
                        "proposed_severity": "minor",
                        "confidence": "medium",
                        "decision": "advisory",
                        "reason_code": "CONTEXTUAL_ADVISORY_ONLY",
                        "action_code": None,
                    }
                ],
            )
            with self.assertRaisesRegex(InputError, "UTF-8"):
                validate_contextual_packet(
                    bad_pkt,
                    inventory=inv,
                    snapshot_id=base["snapshot_id"],
                    deterministic_result_id=base["deterministic_result_id"],
                    existing_observation_ids=set(),
                )

        ok_pkt = _packet_for(
            inv,
            base,
            observations=[
                {
                    "observation_id": "7" * 64,
                    "rule_id": "CTX-ARC-001",
                    "opportunity_id": opp_id,
                    "anchors": [{"path": "f8.js", "source_sha256": sha, "start_byte": emoji_start, "end_byte": emoji_start + 4}],
                    "facts": [{"fact_code": "CONTEXTUAL_OBSERVATION", "value": True}],
                    "proposed_severity": "minor",
                    "confidence": "medium",
                    "decision": "advisory",
                    "reason_code": "CONTEXTUAL_ADVISORY_ONLY",
                    "action_code": None,
                }
            ],
        )
        obs, _decs, _cov, _rev = validate_contextual_packet(
            ok_pkt,
            inventory=inv,
            snapshot_id=base["snapshot_id"],
            deterministic_result_id=base["deterministic_result_id"],
            existing_observation_ids=set(),
        )
        self.assertEqual(len(obs), 1)

    def test_sec_p14_009_ecmascript_whitespace_and_line_terminators(self) -> None:
        self.assertEqual(compute_eligible_sloc("\u00a0\u00a0\nconst a = 1;\n".encode("utf-8")), 1)
        self.assertEqual(compute_eligible_sloc(b"const a = 1;\rconst b = 2;\r"), 2)
        self.assertEqual(compute_eligible_sloc("const a = 1;\u2028const b = 2;\u2029const c = 3;".encode("utf-8")), 3)
        self.assertEqual(compute_eligible_sloc(b"const a = 1;\r\n// c\r\nconst b = 2;\r\n"), 2)
        self.assertEqual(compute_eligible_sloc("\u3000\ufeff// comment\u2028/* block\rline */\n".encode("utf-8")), 0)

    def test_sec_p14_010_and_unreachable_unused_decl_single_root_cause(self) -> None:
        samples = {
            "var_init.js": b"function f() { return 1; var x = sideEffect(); }\n",
            "class_decl.js": b"function g(Base) { return 1; class Sub extends Base {} }\n",
            "bare_hoisted.js": b"function h() { return helper(); var x; function helper() { return 1; } }\n",
            "unreachable_const.js": b"function u() { return 1; const dead = 2; }\n",
        }
        res_rules: dict[str, list[str]] = {}
        for name, code in samples.items():
            unit = SourceUnit(name, code, hashlib.sha256(code).hexdigest(), len(code), len(code.split()))
            summary, _leg, obs, _opps = analyze_javascript_ast_unified(unit)
            self.assertEqual(summary.status, "ok")
            res_rules[name] = [str(o["rule_id"]) for o in obs]

        self.assertIn("JS-COR-001", res_rules["var_init.js"])
        self.assertIn("JS-COR-001", res_rules["class_decl.js"])
        self.assertNotIn("JS-COR-001", res_rules["bare_hoisted.js"])
        self.assertIn("JS-COR-001", res_rules["unreachable_const.js"])
        self.assertNotIn("JS-ABS-001", res_rules["unreachable_const.js"])

    def test_attested_critical_override_paired_delta_and_reachable_abs_001(self) -> None:
        code_abs = b"function clean(a) {\n  const unused = 123;\n  return a + 1;\n}\n"
        inv_abs = _inv_for_files({"src/abs.js": code_abs})
        rep_abs = run_unified_audit(inv_abs)
        abs_rules = [g["primary_rule_id"] for g in rep_abs["groups"]]
        self.assertEqual(abs_rules, ["JS-ABS-001"])
        self.assertEqual(rep_abs["groups"][0]["disposition"], "advisory")

        # Critical override remains visible despite low aggregate penalty & produces non-zero paired delta
        base_inv = _inv_for_files({"src/app.js": code_abs})
        base_det = run_unified_audit(base_inv, trust_policy="attested_review")
        opp_sec = base_det["coverage"]["rules"]["CTX-SEC-001"]["opportunity_ids"][0]
        crit_pkt = _packet_for(
            base_inv,
            base_det,
            observations=[
                {
                    "observation_id": "e" * 64,
                    "rule_id": "CTX-SEC-001",
                    "opportunity_id": opp_sec,
                    "anchors": [{"path": "src/app.js", "source_sha256": base_inv.units[0].sha256, "start_byte": 0, "end_byte": len(code_abs)}],
                    "facts": [{"fact_code": "UNTRUSTED_INPUT_FLOW", "value": True}],
                    "proposed_severity": "critical",
                    "confidence": "high",
                    "decision": "accept",
                    "reason_code": "UNSAFE_DYNAMIC_FLOW_CONFIRMED",
                    "action_code": "REMOVE_OR_GUARD_DYNAMIC_EXECUTION",
                }
            ],
        )
        rep_crit = run_unified_audit(base_inv, contextual_packet=crit_pkt, trust_policy="attested_review")
        self.assertTrue(rep_crit["assessment"]["critical_override"])
        self.assertIsNone(rep_crit["assessment"]["classification"])
        self.assertGreater(float(rep_crit["assessment"]["total_penalty"]), 0.0)

        clean_pkt = _packet_for(
            base_inv,
            base_det,
            coverage_claims=[
                {
                    "opportunity_id": opp_sec,
                    "status": "not_applicable",
                    "reason_code": "EVIDENCE_NOT_REPRODUCED",
                    "observation_refs": [],
                }
            ],
        )
        base_clean = run_unified_audit(base_inv, contextual_packet=clean_pkt, trust_policy="attested_review")
        cmp_fixed = compare_audit_reports(rep_crit, base_clean)
        self.assertEqual(cmp_fixed["comparability"], "COMPARABLE")
        self.assertLess(float(cmp_fixed["paired_score"]["paired_delta"]), 0.0)


if __name__ == "__main__":
    unittest.main()
