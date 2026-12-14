# @codebase_provenance_JEO
"""Adversarial regression tests for AIHUMANIFIER-SECURITY-REMEDIATION-57."""

from __future__ import annotations

import copy
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aihumanifier.analyzer import analyze_inventory, refinement_plan
from aihumanifier.authorization import validate_request
from aihumanifier.comparison import compare_prediction_reports
from aihumanifier.context_qualification import qualify_context
from aihumanifier.errors import ScopeError
from aihumanifier.inventory import inventory_git
from aihumanifier.reporting import _cell, render_markdown, to_json_bytes, write_report_file
from aihumanifier.security import recover_run_orphans
from aihumanifier.validation import summarize_validation_manifest
from tests.helpers import authorized_inventory, make_repository, make_request

REPO_ROOT = Path(__file__).resolve().parents[1]


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.fspath(REPO_ROOT / "src") + os.pathsep + os.fspath(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-m", "aihumanifier", *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


class SecurityRemediation57Tests(unittest.TestCase):
    def _sample_analysis_and_plan(self) -> tuple[dict, dict, str]:
        temporary, root, commit = make_repository({
            "src/sample.js": "function nested(a) { return a ? (a > 1 ? 1 : 2) : 0; }\n",
        })
        self.addCleanup(temporary.cleanup)
        inv = authorized_inventory(root, commit)
        report = analyze_inventory(inv, include_asbe=True)
        return report.to_dict(), refinement_plan(report), commit

    def test_sec_51_001_rejects_untrusted_metadata_and_pattern_evasion(self) -> None:
        report_dict, plan_dict, commit = self._sample_analysis_and_plan()

        # Legitimate reports serialize cleanly
        self.assertIn(b'"schema_version": "0.1"', to_json_bytes(report_dict))
        self.assertIn(b'"plans"', to_json_bytes(plan_dict))

        # 1. Untrusted tool_version and repository_name
        bad_ver = copy.deepcopy(report_dict)
        bad_ver["tool_version"] = "function leak(){return 1;}"
        with self.assertRaises(ScopeError):
            to_json_bytes(bad_ver)

        bad_repo = copy.deepcopy(report_dict)
        bad_repo["source"]["repository_name"] = "repo with spaces; eval(x)"
        bad_repo["inventory"]["repository_name"] = "repo with spaces; eval(x)"
        with self.assertRaises(ScopeError):
            to_json_bytes(bad_repo)

        mismatch_repo = copy.deepcopy(report_dict)
        mismatch_repo["inventory"]["repository_name"] = "other-repo"
        with self.assertRaises(ScopeError):
            to_json_bytes(mismatch_repo)

        # 2. Untrusted parse fields
        bad_parse_status = copy.deepcopy(report_dict)
        bad_parse_status["files"][0]["parse"]["status"] = "custom_status"
        with self.assertRaises(ScopeError):
            to_json_bytes(bad_parse_status)

        bad_parse_msg = copy.deepcopy(report_dict)
        bad_parse_msg["files"][0]["parse"]["message"] = "fetch('https://evil.example')"
        with self.assertRaises(ScopeError):
            to_json_bytes(bad_parse_msg)

        # 3. One-line code outside _SOURCE_BEARING_PATTERNS in limitations, findings, and detectors
        for payload in ("fetch('https://evil.example')", "x = a + b", "eval(atob('YWJj'))"):
            bad_lim = copy.deepcopy(report_dict)
            bad_lim["limitations"] = [payload]
            with self.assertRaises(ScopeError):
                to_json_bytes(bad_lim)

            if report_dict["findings"]:
                bad_ev = copy.deepcopy(report_dict)
                bad_ev["findings"][0]["evidence"] = payload
                with self.assertRaises(ScopeError):
                    to_json_bytes(bad_ev)

                bad_rat = copy.deepcopy(report_dict)
                bad_rat["findings"][0]["rationale"] = payload
                with self.assertRaises(ScopeError):
                    to_json_bytes(bad_rat)

                bad_rem = copy.deepcopy(report_dict)
                bad_rem["findings"][0]["remediation"] = payload
                with self.assertRaises(ScopeError):
                    to_json_bytes(bad_rem)

        bad_det = copy.deepcopy(report_dict)
        bad_det["detectors"] = [{
            "id": "droiddetect",
            "source": "https://evil.example/a/b",
            "revision": "a" * 40,
            "status": "unavailable",
            "reason": "checkpoint, official inference contract, label mapping, pooling, and runtime are not qualified in this candidate",
        }]
        with self.assertRaises(ScopeError):
            to_json_bytes(bad_det)

        bad_det_reason = copy.deepcopy(report_dict)
        bad_det_reason["detectors"] = [{
            "id": "droiddetect",
            "source": "https://huggingface.co/project-droid/DroidDetect-Base",
            "revision": "a" * 40,
            "status": "unavailable",
            "reason": "arbitrary untrusted reason",
        }]
        with self.assertRaises(ScopeError):
            to_json_bytes(bad_det_reason)

        # 4. ASBE metadata fields
        bad_asbe_status = copy.deepcopy(report_dict)
        bad_asbe_status["asbe"]["render_status"] = "arbitrary text"
        with self.assertRaises(ScopeError):
            to_json_bytes(bad_asbe_status)

        bad_sym = copy.deepcopy(report_dict)
        bad_sym["asbe"]["files"][0]["blocks"][0]["defined_symbol_hashes"] = ["not-a-hex-digest"]
        with self.assertRaises(ScopeError):
            to_json_bytes(bad_sym)

        # 5. RefinementPlan, ValidationSummary, ComparisonReport semantic checks
        if plan_dict["plans"]:
            bad_plan = copy.deepcopy(plan_dict)
            bad_plan["plans"][0]["proposal"] = "eval(atob('YWJj'))"
            with self.assertRaises(ScopeError):
                to_json_bytes(bad_plan)

            bad_plan_flags = copy.deepcopy(plan_dict)
            bad_plan_flags["automatic_source_mutation"] = True
            with self.assertRaises(ScopeError):
                to_json_bytes(bad_plan_flags)

        val_summary = summarize_validation_manifest({
            "schema_version": "0.1",
            "candidate_commit": commit,
            "results": [{"id": "unit", "command": "python3 -m unittest", "status": "passed", "exit_code": 0}],
        })
        self.assertIn(b'"candidate_commit"', to_json_bytes(val_summary))
        bad_val = copy.deepcopy(val_summary)
        bad_val["checks"][0]["command"] = "python3 -c 'fetch(1)'; rm -rf /"
        with self.assertRaises(ScopeError):
            to_json_bytes(bad_val)

        comp = compare_prediction_reports(
            {"schema_version": "0.1", "source_commit": commit, "detectors": [{"id": "d1", "predictions": []}]},
            {"schema_version": "0.1", "source_commit": commit, "detectors": [{"id": "d2", "predictions": []}]},
        )
        self.assertIn(b'"comparison_id"', to_json_bytes(comp))
        bad_comp = copy.deepcopy(comp)
        bad_comp["interpretation"] = "forged interpretation"
        with self.assertRaises(ScopeError):
            to_json_bytes(bad_comp)

    def test_rejects_forged_asbe_capability_flags(self) -> None:
        temporary, root, commit = make_repository({
            "src/sample.js": "function nested(a) { return a ? (a > 1 ? 1 : 2) : 0; }\n",
        })
        self.addCleanup(temporary.cleanup)
        req = make_request(root, commit)
        req["synthetic_render_qualification"] = {
            "mode": "in_memory_metrics_only",
            "path": "src/sample.js",
            "start_byte": 0,
            "byte_budget": 4096,
        }
        inv = inventory_git(root, commit, authorization=req, allowed_roots=[root])
        report = analyze_inventory(inv, include_asbe=True).to_dict()

        # Legitimate qualify_context result with model_delivery=False passes
        cq = qualify_context(inv, req, root, commit)
        report_with_cq = copy.deepcopy(report)
        report_with_cq["asbe"]["context_qualification"] = cq
        self.assertIn(b'"model_delivery": false', to_json_bytes(report_with_cq))

        # Forged segment.renderable = True
        bad_renderable = copy.deepcopy(report)
        bad_renderable["asbe"]["files"][0]["segments"][0]["renderable"] = True
        with self.assertRaisesRegex(ScopeError, "renderable"):
            to_json_bytes(bad_renderable)

        # Forged segment.rendered_budget_verified = True
        bad_budget = copy.deepcopy(report)
        bad_budget["asbe"]["files"][0]["segments"][0]["rendered_budget_verified"] = True
        with self.assertRaisesRegex(ScopeError, "rendered_budget_verified"):
            to_json_bytes(bad_budget)

        # Forged context_qualification.model_delivery = True
        bad_delivery = copy.deepcopy(report_with_cq)
        bad_delivery["asbe"]["context_qualification"]["model_delivery"] = True
        with self.assertRaisesRegex(ScopeError, "model_delivery"):
            to_json_bytes(bad_delivery)

        # Unapproved qualification_mode
        bad_mode = copy.deepcopy(report_with_cq)
        bad_mode["asbe"]["context_qualification"]["qualification_mode"] = "remote_delivery"
        with self.assertRaisesRegex(ScopeError, "qualification_mode"):
            to_json_bytes(bad_mode)

    def test_markdown_and_html_injection_neutralized(self) -> None:
        # Direct _cell neutralization check for Markdown links, images, HTML, and autolinks
        for payload in (
            "![beacon](https://evil.example/p.png)",
            "[click](javascript:alert(1))",
            "<img src=x onerror=alert(1)>",
            "<script>alert(1)</script>",
            "https://evil.example/leak",
        ):
            escaped = _cell(payload)
            self.assertNotIn("<", escaped)
            self.assertNotIn(">", escaped)
            self.assertNotIn("[", escaped)
            self.assertNotIn("]", escaped)
            self.assertNotIn("(", escaped)
            self.assertNotIn(")", escaped)
            self.assertNotIn("!", escaped)

        # End-to-end synthetic repository with hostile committed file path
        hostile_rel = "src/![beacon](https___evil.example_p.png)_<img_src=x>.js"
        temporary, root, commit = make_repository({
            hostile_rel: "function nested(a) { return a ? (a > 1 ? 1 : 2) : 0; }\n",
        })
        self.addCleanup(temporary.cleanup)
        inv = authorized_inventory(root, commit)
        report = analyze_inventory(inv).to_dict()
        md = render_markdown(report)
        self.assertNotIn("![beacon]", md)
        self.assertNotIn("<img", md)
        self.assertIn("&#33;&#91;beacon&#93;&#40;", md)
        self.assertIn("&lt;img&#95;src=x&gt;", md)

    @unittest.skipUnless(hasattr(os, "geteuid"), "POSIX UID recovery required")
    def test_concurrent_directory_replacement_and_fd_recovery(self) -> None:
        ws_dir = Path(tempfile.mkdtemp(prefix="aihumanifier-race-ws-"))
        self.addCleanup(lambda: os.system(f"rm -rf {os.fspath(ws_dir)!r}"))
        os.chmod(ws_dir, 0o700)

        report_parent = ws_dir / "reports"
        report_parent.mkdir(mode=0o700)
        decoy_parent = ws_dir / "decoy"
        decoy_parent.mkdir(mode=0o700)
        old_parent = ws_dir / "old_reports"

        run_id = "abcdef0123456789"
        orphan_name = f".aihumanifier-{run_id}-orphan1.tmp"
        real_orphan = report_parent / orphan_name
        real_orphan.write_text("orphan", encoding="utf-8")
        decoy_file = decoy_parent / orphan_name
        decoy_file.write_text("do-not-delete", encoding="utf-8")

        real_os_stat = os.stat
        swapped = False

        def racing_stat(path, *args, **kwargs):
            nonlocal swapped
            res = real_os_stat(path, *args, **kwargs)
            if not swapped and path == orphan_name and "dir_fd" in kwargs:
                swapped = True
                report_parent.rename(old_parent)
                decoy_parent.rename(report_parent)
            return res

        with patch("aihumanifier.security.os.stat", side_effect=racing_stat):
            with self.assertRaisesRegex(ScopeError, "identity changed"):
                recover_run_orphans(ws_dir, report_parent=report_parent, run_id=run_id)

        self.assertTrue(swapped)
        # Neither the original orphan (now in old_reports) nor the decoy file (now at reports/orphan_name) was deleted
        self.assertTrue((old_parent / orphan_name).exists())
        self.assertTrue((report_parent / orphan_name).exists())

    @unittest.skipUnless(hasattr(os, "geteuid"), "POSIX UID recovery required")
    def test_recovery_rejects_ancestry_symlinks_bad_modes_and_recovers_sigkill(self) -> None:
        temporary, root, commit = make_repository({"src/a.js": "export const a = 1;\n"})
        self.addCleanup(temporary.cleanup)
        ws_dir = Path(tempfile.mkdtemp(prefix="aihumanifier-57-ws-"))
        self.addCleanup(lambda: os.system(f"rm -rf {os.fspath(ws_dir)!r}"))
        os.chmod(ws_dir, 0o700)

        outside = Path(tempfile.mkdtemp(prefix="aihumanifier-57-out-"))
        self.addCleanup(lambda: os.system(f"rm -rf {os.fspath(outside)!r}"))
        os.chmod(outside, 0o700)

        run_id = "abcdef0123456789"

        # 1. Symlink in report_parent ancestry
        sym_parent = ws_dir / "sym_reports"
        sym_parent.symlink_to(outside)
        with self.assertRaisesRegex(ScopeError, "CLEANUP_INCOMPLETE"):
            recover_run_orphans(ws_dir, report_parent=sym_parent, run_id=run_id)

        # 2. Group-writable orphan rejected
        bad_mode_orphan = ws_dir / f".aihumanifier-{run_id}-group.tmp"
        bad_mode_orphan.write_text("group", encoding="utf-8")
        os.chmod(bad_mode_orphan, 0o640)
        with self.assertRaisesRegex(ScopeError, "CLEANUP_INCOMPLETE"):
            recover_run_orphans(ws_dir, report_parent=ws_dir, run_id=run_id)
        self.assertTrue(bad_mode_orphan.exists())
        bad_mode_orphan.unlink()

        # 3. Symlink scratch rejected
        sym_scratch = ws_dir / "sym_scratch"
        sym_scratch.symlink_to(outside)
        with self.assertRaisesRegex(ScopeError, "CLEANUP_INCOMPLETE"):
            recover_run_orphans(ws_dir, report_parent=ws_dir, run_id=run_id, scratch_path=sym_scratch)
        self.assertTrue(sym_scratch.is_symlink())
        sym_scratch.unlink()

        # 4. Forced SIGKILL during write_report_file + clean recovery
        report_path = ws_dir / "report.json"
        req = make_request(root, commit, report=report_path)
        req_path = ws_dir / "request.json"
        req_path.write_text(json.dumps(req), encoding="utf-8")
        scope = validate_request(req, root, commit)
        child_run_id = scope.scope_id[:16]

        child_code = (
            "import os, signal; from pathlib import Path; "
            "import aihumanifier.reporting as r; "
            "r.os.link = lambda s, d: os.kill(os.getpid(), signal.SIGKILL); "
            f"r.write_report_file(Path({repr(os.fspath(report_path))}), b'{{}}\\n', run_id={repr(child_run_id)})"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = os.fspath(REPO_ROOT / "src")
        killed = subprocess.run([sys.executable, "-c", child_code], env=env, capture_output=True, check=False)
        self.assertEqual(killed.returncode, -signal.SIGKILL)

        rec = _run_cli("recover", "--request", os.fspath(req_path), "--root", os.fspath(root), "--commit", commit)
        self.assertEqual(rec.returncode, 0, msg=rec.stderr)
        self.assertEqual(json.loads(rec.stdout)["status"], "CLEAN")


if __name__ == "__main__":
    unittest.main()
