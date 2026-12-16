# @codebase_provenance_JEO
"""P14 acceptance tests for correlation (A04), coverage (A05), contextual packets (A06), diff-audit (A08/A09/P03), exceptions (A11), proposals (A12), and CLI."""

from __future__ import annotations

import copy
import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from aihumanifier.cli import main as cli_main
from aihumanifier.diff_audit import compare_audit_reports
from aihumanifier.errors import InputError
from aihumanifier.inventory import inventory_git
from aihumanifier.unified import run_unified_audit


def _init_repo(root: Path, files: dict[str, bytes]) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    subprocess.run(["git", "init"], cwd=root, check=True, capture_output=True, env=env)
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    subprocess.run(["git", "add", "."], cwd=root, check=True, capture_output=True, env=env)
    subprocess.run(["git", "commit", "-m", "init"], cwd=root, check=True, capture_output=True, env=env)
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, check=True, capture_output=True, text=True, env=env).stdout.strip()


def _commit_files(root: Path, files: dict[str, bytes], msg: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    subprocess.run(["git", "add", "."], cwd=root, check=True, capture_output=True, env=env)
    subprocess.run(["git", "commit", "-m", msg], cwd=root, check=True, capture_output=True, env=env)
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, check=True, capture_output=True, text=True, env=env).stdout.strip()


class P14UnifiedPipelineTests(unittest.TestCase):
    def test_a04_a12_colocated_independent_defects_and_proposals(self) -> None:
        src = (
            b"function handle(input) {\n"
            b"  const unusedVal = 42;\n"
            b"  try {\n"
            b"    return eval(input);\n"
            b"    const unreachable = 1;\n"
            b"  } catch (e) {}\n"
            b"}\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            commit = _init_repo(root, {"handler.js": src})
            inv = inventory_git(root, commit, allowed_roots=[root])
            report = run_unified_audit(inv, include_asbe=True)

            all_rules = {g["primary_rule_id"] for g in report["groups"]}
            confirmed_rules = {g["primary_rule_id"] for g in report["groups"] if g["disposition"] == "confirmed"}
            # Unqualified deterministic rules stay advisory pending independent calibration
            self.assertEqual(confirmed_rules, set())
            self.assertIn("JS-COR-001", all_rules)
            self.assertIn("JS-SEC-001", all_rules)
            self.assertIn("JS-ERR-001", all_rules)
            # unreachable = 1 after return is not double-counted under JS-ABS-001 (and eval suppresses JS-ABS-001)
            self.assertNotIn("JS-ABS-001", all_rules)

            props = report["proposals"]
            self.assertGreaterEqual(len(props), 3)
            for p in props:
                self.assertIs(p["execution_authorized"], False)
                self.assertTrue(p["preserve_contracts"])
                self.assertTrue(p["acceptance_criteria"])
                self.assertEqual(p["dependency_impact"]["status"], "bounded_asbe")

    def test_a05_partial_parse_reduces_coverage_and_never_claims_clean(self) -> None:
        broken_js = b"function broken( { return (((;\n"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            commit = _init_repo(root, {"broken.js": broken_js})
            inv = inventory_git(root, commit, allowed_roots=[root])
            report = run_unified_audit(inv)

            self.assertEqual(report["coverage"]["file_parse_status"]["broken.js"], "partial_parse")
            self.assertFalse(report["coverage"]["fully_assessed"])
            self.assertIn("partial_or_fallback_parse", report["coverage"]["incomplete_reasons"])
            self.assertNotEqual(report["assessment"]["status"], "ASSESSED_WITHIN_PROFILE")

    def test_a06_contextual_packet_trust_policies_and_rejections(self) -> None:
        src = b"export function run(x) {\n  return 1;\n  const dead = 2;\n}\n"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            commit = _init_repo(root, {"mod.js": src})
            inv = inventory_git(root, commit, allowed_roots=[root])
            base_report = run_unified_audit(inv)
            unit_sha = inv.units[0].sha256

            valid_packet = {
                "schema_version": "0.2",
                "source_commit": commit,
                "snapshot_id": base_report["snapshot_id"],
                "deterministic_result_id": base_report["deterministic_result_id"],
                "catalog_version": base_report["catalog_version"],
                "rubric_version": base_report["rubric_version"],
                "profile_id": base_report["profile_id"],
                "reviewer": {
                    "review_mode": "host_agent",
                    "reviewer_id": "host-review-1",
                    "model_id": "gemini-test",
                },
                "observations": [
                    {
                        "observation_id": "1" * 64,
                        "rule_id": "CTX-ARC-001",
                        "opportunity_id": base_report["coverage"]["rules"]["CTX-ARC-001"]["opportunity_ids"][0],
                        "proposed_severity": "moderate",
                        "confidence": "medium",
                        "decision": "accept",
                        "reason_code": "CONTEXTUAL_DEFECT_CONFIRMED",
                        "action_code": "REVIEW_MODULE_BOUNDARIES",
                        "anchors": [
                            {
                                "path": "mod.js",
                                "source_sha256": unit_sha,
                                "start_byte": 0,
                                "end_byte": 20,
                            }
                        ],
                        "facts": [{"fact_code": "AST_NODE_CONFIRMED", "value": True}],
                    }
                ],
                "coverage_claims": [],
            }

            # Under verified_only: host contextual observation cannot add to confirmed score; uncalibrated JS-COR-001 stays advisory
            r_ver = run_unified_audit(inv, contextual_packet=valid_packet, trust_policy="verified_only")
            self.assertEqual(r_ver["assessment"]["confirmed_units_by_dimension"]["architecture_and_design"], 0)
            self.assertEqual(r_ver["assessment"]["confirmed_units_by_dimension"]["correctness_and_reliability"], 0)
            self.assertIn("JS-COR-001", {g["primary_rule_id"] for g in r_ver["groups"]})

            # Under attested_review: attested units tracked separately and status stays PROVISIONAL
            r_att = run_unified_audit(inv, contextual_packet=valid_packet, trust_policy="attested_review")
            self.assertEqual(r_att["assessment"]["attested_units_by_dimension"]["architecture_and_design"], 3)
            self.assertEqual(r_att["assessment"]["confirmed_units_by_dimension"]["architecture_and_design"], 3)
            self.assertEqual(r_att["assessment"]["status"], "PROVISIONAL")

            # Stale commit rejected
            stale = copy.deepcopy(valid_packet)
            stale["source_commit"] = "0" * 40
            with self.assertRaises(InputError):
                run_unified_audit(inv, contextual_packet=stale)

            # Path traversal rejected
            trav = copy.deepcopy(valid_packet)
            trav["observations"][0]["anchors"][0]["path"] = "../outside.js"
            with self.assertRaises(InputError):
                run_unified_audit(inv, contextual_packet=trav)

            # Equal/inverted byte span rejected
            bad_span = copy.deepcopy(valid_packet)
            bad_span["observations"][0]["anchors"][0]["start_byte"] = 10
            bad_span["observations"][0]["anchors"][0]["end_byte"] = 10
            with self.assertRaises(InputError):
                run_unified_audit(inv, contextual_packet=bad_span)

            # Forged observation ID ref rejected
            bad_ref = copy.deepcopy(valid_packet)
            bad_ref["observations"][0]["existing_observation_refs"] = ["f" * 64]
            with self.assertRaises(InputError):
                run_unified_audit(inv, contextual_packet=bad_ref)

    def test_a08_a09_p03_compare_audit_line_shift_padding_and_lost_coverage(self) -> None:
        base_src = b"export function f() {\n  return 1;\n  const dead = 2;\n}\n"
        padded_src = b"// added header\nconst a = 1;\nconst b = 2;\nexport function f() {\n  return 1;\n  const dead = 2;\n}\n"
        broken_src = b"export function f() { return (((;\n"

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            c1 = _init_repo(root, {"app.js": base_src})
            c2 = _commit_files(root, {"app.js": padded_src}, "pad")
            c3 = _commit_files(root, {"app.js": broken_src}, "break")

            r1 = run_unified_audit(inventory_git(root, c1, allowed_roots=[root]))
            r2 = run_unified_audit(inventory_git(root, c2, allowed_roots=[root]))
            r3 = run_unified_audit(inventory_git(root, c3, allowed_roots=[root]))

            cmp_pad = compare_audit_reports(r1, r2)
            self.assertEqual(cmp_pad["comparability"], "COMPARABLE")
            self.assertEqual(cmp_pad["paired_score"]["paired_delta"], "0.000000")
            self.assertEqual(cmp_pad["transitions"]["counts"]["persisting"], 1)
            self.assertEqual(cmp_pad["transitions"]["counts"]["resolved"], 0)

            cmp_lost = compare_audit_reports(r1, r3)
            self.assertEqual(cmp_lost["comparability"], "NONCOMPARABLE")
            self.assertIn("lost_ast_coverage", cmp_lost["noncomparable_reasons"])
            self.assertIsNone(cmp_lost["paired_score"])
            self.assertEqual(cmp_lost["transitions"]["counts"]["unverified"], 1)
            self.assertEqual(cmp_lost["transitions"]["counts"]["resolved"], 0)

    def test_a11_purposeful_exception_fixtures_not_penalized(self) -> None:
        clean_js = (
            b"export function compute(items) {\n"
            b"  if (!Array.isArray(items)) { throw new TypeError('invalid'); }\n"
            b"  let sum = 0;\n"
            b"  for (let i = 0; i < items.length; i++) {\n"
            b"    sum += items[i];\n"
            b"  }\n"
            b"  try {\n"
            b"    return sum;\n"
            b"  } catch (err) {\n"
            b"    // intentional fallback documented\n"
            b"    return 0;\n"
            b"  }\n"
            b"}\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            commit = _init_repo(root, {"clean.js": clean_js})
            report = run_unified_audit(inventory_git(root, commit, allowed_roots=[root]))
            confirmed = [g for g in report["groups"] if g["disposition"] == "confirmed"]
            self.assertEqual(confirmed, [])

    def test_cli_v02_audit_critique_report_and_compare_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            c1 = _init_repo(root, {"a.js": b"function f() { return 1; const dead = 2; }\n"})
            c2 = _commit_files(root, {"a.js": b"function f() { return 1; }\n"}, "fix")

            def run_cli(argv):
                raw = io.BytesIO()
                wrapper = io.TextIOWrapper(raw, encoding="utf-8")
                with redirect_stdout(wrapper):
                    rc = cli_main(argv)
                wrapper.flush()
                return rc, raw.getvalue().decode("utf-8")

            rc1, out1 = run_cli(["audit", "--root", str(root), "--commit", c1, "--allowed-root", str(root), "--schema-version", "0.2"])
            self.assertEqual(rc1, 0)
            rep1 = json.loads(out1)
            self.assertEqual(rep1["schema_version"], "0.2")

            rc2, out2 = run_cli(["audit", "--root", str(root), "--commit", c2, "--allowed-root", str(root), "--schema-version", "0.2"])
            self.assertEqual(rc2, 0)
            rep2 = json.loads(out2)

            with tempfile.TemporaryDirectory() as out_td:
                p1 = Path(out_td) / "r1.json"
                p2 = Path(out_td) / "r2.json"
                p1.write_text(json.dumps(rep1), encoding="utf-8")
                p2.write_text(json.dumps(rep2), encoding="utf-8")

                rc_cmp, out_cmp = run_cli(["compare-audit", str(p1), str(p2)])
                self.assertEqual(rc_cmp, 0)
                cmp_data = json.loads(out_cmp)
                self.assertEqual(cmp_data["comparability"], "COMPARABLE")
                self.assertEqual(cmp_data["transitions"]["counts"]["resolved"], 1)

                rc_md, out_md = run_cli(["report", str(p1), "--format", "markdown"])
                self.assertEqual(rc_md, 0)
                self.assertIn("unverified_import", out_md)


if __name__ == "__main__":
    unittest.main()
