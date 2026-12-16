# @codebase_provenance_JEO
"""Targeted regression, adversarial, and fixture tests for P14-R2 remediations."""

from __future__ import annotations

import copy
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aihumanifier import security as sec_mod
from aihumanifier.contextual import load_contextual_packet_source
from aihumanifier.contracts import InventoryResult, SourceUnit
from aihumanifier.diff_audit import compare_audit_reports
from aihumanifier.errors import InputError, ScopeError
from aihumanifier.js_rules import catalog_sha256, load_catalog
from aihumanifier.reporting_v02 import validate_v02_report
from aihumanifier.scoring import rubric_sha256
from aihumanifier.unified import run_unified_audit


def _inv(files: dict[str, bytes], *, skipped: dict[str, int] | None = None) -> InventoryResult:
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
        repository_name="synth-p14-r2",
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


def _packet(inv: InventoryResult, rep: dict, *, observations: list[dict] | None = None, coverage_claims: list[dict] | None = None) -> dict:
    return {
        "schema_version": "0.2",
        "source_commit": inv.source_commit,
        "snapshot_id": rep["snapshot_id"],
        "deterministic_result_id": rep["deterministic_result_id"],
        "catalog_version": rep["catalog_version"],
        "rubric_version": rep["rubric_version"],
        "profile_id": rep["profile_id"],
        "reviewer": {"review_mode": "host_agent", "reviewer_id": "rev-r2", "model_id": "test-model"},
        "observations": observations or [],
        "coverage_claims": coverage_claims or [],
    }


class P14R2RemediationTests(unittest.TestCase):
    # --- SEC-P14-R1-001: Trusted artifact content identity & comparison binding ---

    def test_sec_p14_r1_001_rejects_forged_catalog_and_rubric_hashes_and_marks_noncomparable(self) -> None:
        inv = _inv({"src/a.js": b"export function ok(x) {\n  return x + 1;\n}\n"})
        base = run_unified_audit(inv)
        self.assertEqual(base["catalog_sha256"], catalog_sha256())
        self.assertEqual(base["rubric_sha256"], rubric_sha256())

        # Identical trusted hashes compare cleanly
        same_cmp = compare_audit_reports(base, base)
        self.assertEqual(same_cmp["comparability"], "COMPARABLE")
        self.assertEqual(same_cmp["noncomparable_reasons"], [])

        # Valid imported report retains unverified_import provenance
        imp = validate_v02_report(base, imported=True)
        self.assertEqual(imp["provenance"], "unverified_import")

        # Mutate catalog_sha256 only
        bad_cat = copy.deepcopy(base)
        bad_cat["catalog_sha256"] = "a" * 64
        with self.assertRaisesRegex(InputError, "catalog_sha256"):
            validate_v02_report(bad_cat, imported=True)
        cmp_cat = compare_audit_reports(base, bad_cat)
        self.assertEqual(cmp_cat["comparability"], "NONCOMPARABLE")
        self.assertIn("catalog_sha256_mismatch", cmp_cat["noncomparable_reasons"])
        self.assertIn("untrusted_catalog_sha256", cmp_cat["noncomparable_reasons"])

        # Mutate rubric_sha256 only
        bad_rub = copy.deepcopy(base)
        bad_rub["rubric_sha256"] = "b" * 64
        with self.assertRaisesRegex(InputError, "rubric_sha256"):
            validate_v02_report(bad_rub, imported=True)
        cmp_rub = compare_audit_reports(base, bad_rub)
        self.assertEqual(cmp_rub["comparability"], "NONCOMPARABLE")
        self.assertIn("rubric_sha256_mismatch", cmp_rub["noncomparable_reasons"])
        self.assertIn("untrusted_rubric_sha256", cmp_rub["noncomparable_reasons"])

        # Mutate both identically to forged hashes -> still NONCOMPARABLE
        both_forged_a = copy.deepcopy(base)
        both_forged_b = copy.deepcopy(base)
        both_forged_a["catalog_sha256"] = both_forged_b["catalog_sha256"] = "c" * 64
        both_forged_a["rubric_sha256"] = both_forged_b["rubric_sha256"] = "d" * 64
        cmp_both = compare_audit_reports(both_forged_a, both_forged_b)
        self.assertEqual(cmp_both["comparability"], "NONCOMPARABLE")
        self.assertIn("untrusted_catalog_sha256", cmp_both["noncomparable_reasons"])
        self.assertIn("untrusted_rubric_sha256", cmp_both["noncomparable_reasons"])

    # --- SEC-P14-R1-002: Contextual input check/open race elimination ---

    def test_sec_p14_r1_002_blocks_leaf_file_symlink_swap_race(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = root / "outside_canary.json"
            outside.write_text('{"canary": "outside_secret"}', encoding="utf-8")
            pkt_path = root / "packet.json"
            pkt_path.write_text('{"canary": "inside_ok"}', encoding="utf-8")

            if os.name == "nt":
                orig_win_open = sec_mod._read_regular_file_windows_no_follow

                def swap_before_createfile(abs_p, exp_p, *, max_bytes, label):
                    pkt_path.unlink()
                    os.symlink(outside, pkt_path)
                    return orig_win_open(abs_p, exp_p, max_bytes=max_bytes, label=label)

                with patch.object(sec_mod, "_read_regular_file_windows_no_follow", swap_before_createfile):
                    with self.assertRaises(InputError):
                        load_contextual_packet_source(str(pkt_path))
            else:
                orig_posix_open = sec_mod._read_regular_file_posix_no_follow

                def swap_before_open(abs_p, *, max_bytes, label):
                    pkt_path.unlink()
                    os.symlink(outside, pkt_path)
                    return orig_posix_open(abs_p, max_bytes=max_bytes, label=label)

                with patch.object(sec_mod, "_read_regular_file_posix_no_follow", swap_before_open):
                    with self.assertRaises(InputError):
                        load_contextual_packet_source(str(pkt_path))

    def test_sec_p14_r1_002_blocks_ancestor_directory_swap_race(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside_dir = root / "outside_dir"
            outside_dir.mkdir()
            (outside_dir / "packet.json").write_text('{"canary": "outside_dir_secret"}', encoding="utf-8")

            sub_dir = root / "sub_dir"
            sub_dir.mkdir()
            pkt_path = sub_dir / "packet.json"
            pkt_path.write_text('{"canary": "inside_ok"}', encoding="utf-8")

            if os.name == "nt":
                orig_win_open = sec_mod._read_regular_file_windows_no_follow

                def swap_ancestor_before_createfile(abs_p, exp_p, *, max_bytes, label):
                    pkt_path.unlink()
                    sub_dir.rmdir()
                    os.symlink(outside_dir, sub_dir, target_is_directory=True)
                    return orig_win_open(abs_p, exp_p, max_bytes=max_bytes, label=label)

                with patch.object(sec_mod, "_read_regular_file_windows_no_follow", swap_ancestor_before_createfile):
                    with self.assertRaises(InputError):
                        load_contextual_packet_source(str(pkt_path))
            else:
                orig_posix_open = sec_mod._read_regular_file_posix_no_follow

                def swap_ancestor_before_open(abs_p, *, max_bytes, label):
                    pkt_path.unlink()
                    sub_dir.rmdir()
                    os.symlink(outside_dir, sub_dir, target_is_directory=True)
                    return orig_posix_open(abs_p, max_bytes=max_bytes, label=label)

                with patch.object(sec_mod, "_read_regular_file_posix_no_follow", swap_ancestor_before_open):
                    with self.assertRaises(InputError):
                        load_contextual_packet_source(str(pkt_path))

    # --- SEC-P14-R1-003: Coverage trust under verified_only and deterministic precedence ---

    def test_sec_p14_r1_003_empty_contextual_claims_do_not_lower_verified_ceiling(self) -> None:
        inv = _inv({"src/a.js": b"export function ok(x) {\n  return x + 1;\n}\n"})
        base = run_unified_audit(inv)
        claims = [
            {
                "opportunity_id": oid,
                "status": "assessed",
                "reason_code": "CONTEXTUAL_ADVISORY_ONLY",
                "observation_refs": [],
            }
            for rid, cinfo in sorted(base["coverage"]["rules"].items())
            if rid.startswith("CTX-")
            for oid in cinfo.get("opportunity_ids", [])
        ]
        self.assertEqual(len(claims), 14)

        pkt = _packet(inv, base, coverage_claims=claims)
        ver_rep = run_unified_audit(inv, contextual_packet=pkt, trust_policy="verified_only")
        self.assertEqual(ver_rep["assessment"]["conditional_ceiling"], base["assessment"]["conditional_ceiling"])
        self.assertEqual(ver_rep["assessment"]["verified_conditional_ceiling"], base["assessment"]["conditional_ceiling"])
        self.assertNotEqual(ver_rep["assessment"]["attested_conditional_ceiling"], ver_rep["assessment"]["verified_conditional_ceiling"])
        self.assertEqual(ver_rep["coverage"]["contextual"]["verified_criteria"], [])
        self.assertEqual(len(ver_rep["coverage"]["contextual"]["attested_criteria"]), 7)
        for rid, cinfo in ver_rep["coverage"]["rules"].items():
            if rid.startswith("CTX-"):
                self.assertEqual(cinfo["status"], "not_assessed")
                self.assertEqual(cinfo["reason"], "contextual_attested_unverified")

        # Validating a forged report claiming CTX assessed under verified_only fails closed
        forged = copy.deepcopy(ver_rep)
        forged["coverage"]["rules"]["CTX-ARC-001"]["status"] = "assessed"
        with self.assertRaisesRegex(InputError, "verified_only"):
            validate_v02_report(forged, imported=True)

        # Valid report passes v0.2 validation cleanly
        validated = validate_v02_report(ver_rep, imported=True)
        self.assertEqual(validated["provenance"], "unverified_import")

    def test_sec_p14_r1_003_host_claims_cannot_override_deterministic_observations(self) -> None:
        code = b"export function bad() {\n  return 1;\n  const dead = 2;\n}\n"
        inv = _inv({"src/dead.js": code})
        base = run_unified_audit(inv)
        cor_obs = [o for o in base["observations"] if o["rule_id"] == "JS-COR-001"]
        self.assertEqual(len(cor_obs), 1)
        det_oid = cor_obs[0]["observation_id"]
        opp_id = base["coverage"]["rules"]["CTX-COR-001"]["opportunity_ids"][0]
        pkt = _packet(
            inv,
            base,
            observations=[
                {
                    "observation_id": "9" * 64,
                    "rule_id": "CTX-COR-001",
                    "opportunity_id": opp_id,
                    "anchors": [{"path": "src/dead.js", "source_sha256": inv.units[0].sha256, "start_byte": 0, "end_byte": len(code)}],
                    "facts": [{"fact_code": "INTENTIONAL_CONTRACT", "value": True}],
                    "proposed_severity": "informational",
                    "confidence": "high",
                    "decision": "reject",
                    "reason_code": "INTENTIONAL_CONTRACT",
                    "action_code": "INVESTIGATE_MISSING_CONTEXT",
                    "existing_observation_refs": [det_oid],
                }
            ],
        )
        rep = run_unified_audit(inv, contextual_packet=pkt, trust_policy="verified_only")
        cor_grps = [g for g in rep["groups"] if g["primary_rule_id"] == "JS-COR-001"]
        self.assertEqual(len(cor_grps), 1)
        self.assertEqual(cor_grps[0]["disposition"], "advisory")
        self.assertEqual(cor_grps[0]["adjudications"][0]["effect"], "dispute_recorded_deterministic_preserved")

    # --- SCOPE-P14-R1-004: JS-ARC-001, JS-LIF-001, JS-COR-002 registered, implemented, advisory ---

    def test_scope_p14_r1_004_catalog_registers_all_three_p1_rules_as_advisory(self) -> None:
        cat = load_catalog()
        self.assertEqual(cat["catalog_version"], "2.1.0")
        for rid in ("JS-ARC-001", "JS-LIF-001", "JS-COR-002"):
            self.assertIn(rid, cat["_rules_by_id"])
            self.assertEqual(cat["_rules_by_id"][rid]["default_disposition"], "advisory")
            self.assertEqual(cat["_rules_by_id"][rid]["status"], "active")

    def test_scope_p14_r1_004_js_arc_001_cycle_dag_and_missing_context(self) -> None:
        # Positive: 2-module static import cycle
        inv_cycle = _inv(
            {
                "src/a.js": b"import { b } from './b.js';\nexport const a = () => b();\n",
                "src/b.js": b"import { a } from './a.js';\nexport const b = () => a();\n",
            }
        )
        rep_cycle = run_unified_audit(inv_cycle)
        arc_obs = [o for o in rep_cycle["observations"] if o["rule_id"] == "JS-ARC-001"]
        self.assertEqual(len(arc_obs), 1)
        self.assertEqual(arc_obs[0]["disposition"], "advisory")
        self.assertEqual(rep_cycle["coverage"]["rules"]["JS-ARC-001"]["status"], "assessed")
        self.assertEqual(rep_cycle["assessment"]["total_penalty"], "0.000000")

        # Negative: acyclic DAG
        inv_dag = _inv(
            {
                "src/a.js": b"import { b } from './b.js';\nexport const a = () => b();\n",
                "src/b.js": b"export const b = () => 42;\n",
            }
        )
        rep_dag = run_unified_audit(inv_dag)
        self.assertEqual([o for o in rep_dag["observations"] if o["rule_id"] == "JS-ARC-001"], [])
        self.assertEqual(rep_dag["coverage"]["rules"]["JS-ARC-001"]["status"], "assessed")

        # Missing local dependency / dynamic import -> not_assessed
        inv_missing = _inv({"src/a.js": b"import { missing } from './excluded.js';\nexport const a = missing;\n"})
        rep_missing = run_unified_audit(inv_missing)
        self.assertEqual(rep_missing["coverage"]["rules"]["JS-ARC-001"]["status"], "not_assessed")
        self.assertEqual(rep_missing["coverage"]["rules"]["JS-ARC-001"]["reason"], "missing_dependency_context")

        inv_dyn = _inv({"src/a.js": b"export async function load(name) { return import(name); }\n"})
        rep_dyn = run_unified_audit(inv_dyn)
        self.assertEqual(rep_dyn["coverage"]["rules"]["JS-ARC-001"]["status"], "not_assessed")
        self.assertEqual(rep_dyn["coverage"]["rules"]["JS-ARC-001"]["reason"], "missing_dependency_context")

        # Scoped single-file audit with excluded siblings -> not_assessed
        inv_scoped = _inv({"services/geoapify.js": b"export function geo() { return 1; }\n"}, skipped={"outside_authorized_path_scope": 5})
        rep_scoped = run_unified_audit(inv_scoped)
        self.assertEqual(rep_scoped["coverage"]["rules"]["JS-ARC-001"]["status"], "not_assessed")
        self.assertEqual(rep_scoped["coverage"]["rules"]["JS-ARC-001"]["reason"], "missing_dependency_context")

    def test_scope_p14_r1_004_js_lif_001_resource_acquisition_and_cleanup_fixtures(self) -> None:
        pos_code = b"""
function startPoller(fn) {
  setInterval(fn, 1000);
}
function attach(el, cb) {
  el.addEventListener('click', cb);
}
function leakStream(fs, p) {
  const s = fs.createReadStream(p);
  s.on('data', () => {});
}
"""
        neg_code = b"""
function managedPoller(fn) {
  const id = setInterval(fn, 1000);
  clearInterval(id);
}
function managedListener(el, cb) {
  el.addEventListener('click', cb);
  el.removeEventListener('click', cb);
}
function transferOwnership(fs, p) {
  const s = fs.createReadStream(p);
  return s;
}
"""
        rep_pos = run_unified_audit(_inv({"src/pos.js": pos_code}))
        lif_pos = [o for o in rep_pos["observations"] if o["rule_id"] == "JS-LIF-001"]
        self.assertEqual(len(lif_pos), 3)
        self.assertTrue(all(o["disposition"] == "advisory" for o in lif_pos))
        self.assertEqual(rep_pos["assessment"]["total_penalty"], "0.000000")

        rep_neg = run_unified_audit(_inv({"src/neg.js": neg_code}))
        lif_neg = [o for o in rep_neg["observations"] if o["rule_id"] == "JS-LIF-001"]
        self.assertEqual(lif_neg, [])

    def test_scope_p14_r1_004_js_cor_002_detached_promise_fixtures(self) -> None:
        pos_code = b"""
async function work() { return 1; }
function badCallers(p) {
  work();
  p.then((v) => v + 1);
  new Promise((resolve) => resolve(1));
}
"""
        neg_code = b"""
async function work() { return 1; }
async function goodCallers(p) {
  await work();
  void work();
  p.then((v) => v + 1).catch(() => {});
  p.then((v) => v + 1, () => {});
  return new Promise((resolve) => resolve(1));
}
"""
        rep_pos = run_unified_audit(_inv({"src/pos.js": pos_code}))
        cor2_pos = [o for o in rep_pos["observations"] if o["rule_id"] == "JS-COR-002"]
        self.assertEqual(len(cor2_pos), 3)
        self.assertTrue(all(o["disposition"] == "advisory" for o in cor2_pos))
        self.assertEqual(rep_pos["assessment"]["total_penalty"], "0.000000")

        rep_neg = run_unified_audit(_inv({"src/neg.js": neg_code}))
        cor2_neg = [o for o in rep_neg["observations"] if o["rule_id"] == "JS-COR-002"]
        self.assertEqual(cor2_neg, [])


if __name__ == "__main__":
    unittest.main()
