# @codebase_provenance_JEO
"""Synthetic security remediation tests for SEC-51-001 and SEC-51-003 (native Windows + POSIX)."""

from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aihumanifier.analyzer import analyze_inventory, refinement_plan
from aihumanifier.authorization import build_audit_scope
from aihumanifier.comparison import compare_prediction_reports
from aihumanifier.errors import ScopeError
from aihumanifier.reporting import render_markdown, sanitize_report_data, to_json_bytes, write_report_file
from aihumanifier.security import recover_run_orphans
from aihumanifier.validation import summarize_validation_manifest
from tests.helpers import (
    authorized_inventory,
    make_dir_junction_or_symlink,
    make_repository,
    remove_dir_junction_or_symlink,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.fspath(REPO_ROOT / "src") + os.pathsep + os.fspath(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-B", "-m", "aihumanifier", *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


class SecurityRemediation52Tests(unittest.TestCase):
    def _sample_analysis_report(self) -> tuple[dict, dict]:
        temporary, root, commit = make_repository({
            "src/sample.js": "function nested(a) { return a ? (a > 1 ? 1 : 2) : 0; }\n",
        })
        self.addCleanup(temporary.cleanup)
        inv = authorized_inventory(root, commit)
        report = analyze_inventory(inv, include_asbe=True)
        return report.to_dict(), refinement_plan(report)

    def test_valid_closed_schemas_serialize_and_render(self) -> None:
        report_dict, plan_dict = self._sample_analysis_report()
        self.assertIn(b'"schema_version": "0.1"', to_json_bytes(report_dict))
        self.assertIn("# AiHumanifier analysis report", render_markdown(report_dict))
        self.assertIn(b'"plans"', to_json_bytes(plan_dict))

        commit = report_dict["source"]["commit"]
        val_summary = summarize_validation_manifest(
            {
                "schema_version": "0.1",
                "candidate_commit": commit,
                "results": [
                    {
                        "id": "unit",
                        "command": "python3 -m unittest",
                        "status": "passed",
                        "exit_code": 0,
                    }
                ],
            }
        )
        self.assertIn(b'"candidate_commit"', to_json_bytes(val_summary))

        comp = compare_prediction_reports(
            {"schema_version": "0.1", "source_commit": commit, "detectors": [{"id": "d1", "predictions": []}]},
            {"schema_version": "0.1", "source_commit": commit, "detectors": [{"id": "d2", "predictions": []}]},
        )
        self.assertIn(b'"comparison_id"', to_json_bytes(comp))

    def test_rejects_noncanonical_unknown_and_nested_source_fields(self) -> None:
        report_dict, plan_dict = self._sample_analysis_report()

        for bad_key in ("source_code ", " source_code", "Source-Code", "RAW_SOURCE", "code_snippet\n"):
            with self.assertRaises(ScopeError):
                sanitize_report_data({bad_key: "const x = 1;"})

        unknown_top = copy.deepcopy(report_dict)
        unknown_top["extra"] = {"snippet": "const x = 1;"}
        with self.assertRaises(ScopeError):
            to_json_bytes(unknown_top)
        with self.assertRaises(ScopeError):
            render_markdown(unknown_top)

        unknown_nested = copy.deepcopy(report_dict)
        unknown_nested["source"]["raw"] = "const y = 2;"
        with self.assertRaises(ScopeError):
            to_json_bytes(unknown_nested)

        bad_plan = copy.deepcopy(plan_dict)
        bad_plan["plans"][0]["extra_code"] = "return 1;"
        with self.assertRaises(ScopeError):
            to_json_bytes(bad_plan)

        bad_type = copy.deepcopy(report_dict)
        bad_type["inventory"]["selected_files"] = True
        with self.assertRaises(ScopeError):
            to_json_bytes(bad_type)

        with tempfile.TemporaryDirectory(prefix="aihumanifier-bad-report-") as tmp:
            bad_path = Path(tmp) / "bad.json"
            bad_path.write_text(json.dumps(unknown_top), encoding="utf-8")
            for fmt in ("json", "markdown"):
                proc = _run_cli("report", os.fspath(bad_path), "--format", fmt)
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(proc.stdout, "")

    def test_rejects_source_bearing_values_in_permitted_free_text_fields(self) -> None:
        report_dict, plan_dict = self._sample_analysis_report()

        bad_lim = copy.deepcopy(report_dict)
        bad_lim["limitations"] = ["const leaked = require('fs');"]
        with self.assertRaises(ScopeError):
            to_json_bytes(bad_lim)

        if bad_lim["findings"]:
            bad_ev = copy.deepcopy(report_dict)
            bad_ev["findings"][0]["evidence"] = "function steal() { return 42; }"
            with self.assertRaises(ScopeError):
                to_json_bytes(bad_ev)

        if plan_dict["plans"]:
            bad_prop = copy.deepcopy(plan_dict)
            bad_prop["plans"][0]["proposal"] = "line 1\nline 2"
            with self.assertRaises(ScopeError):
                to_json_bytes(bad_prop)

    def test_abandoned_temp_residue_manual_recovery_and_retry(self) -> None:
        temporary, root, commit = make_repository({"src/a.js": "export const a = 1;\n"})
        self.addCleanup(temporary.cleanup)
        ws_dir = Path(tempfile.mkdtemp(prefix="aihumanifier-recover-ws-"))
        self.addCleanup(shutil.rmtree, ws_dir, True)
        if os.name == "posix":
            os.chmod(ws_dir, 0o700)

        report_path = ws_dir / "report.json"
        report_path.write_text("{}\n", encoding="utf-8")
        scope = build_audit_scope(root, commit)
        run_id = scope.scope_id[:16]

        unrelated_file = ws_dir / "keep-me.txt"
        unrelated_file.write_text("do not delete", encoding="utf-8")
        other_run_orphan = ws_dir / ".aihumanifier-0123456789abcdef-other.tmp"
        other_run_orphan.write_text("other run", encoding="utf-8")

        # Simulate abrupt termination during atomic overwrite replacement
        child_code = (
            "import os; from pathlib import Path; "
            "import aihumanifier.reporting as r; "
            "r.os.replace = lambda s, d: os._exit(137); "
            f"r.write_report_file(Path({repr(os.fspath(report_path))}), b'{{}}\\n', overwrite=True, run_id={repr(run_id)})"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = os.fspath(REPO_ROOT / "src")
        killed = subprocess.run([sys.executable, "-B", "-c", child_code], env=env, capture_output=True, check=False)
        self.assertEqual(killed.returncode, 137)

        orphans_before = [p for p in ws_dir.iterdir() if p.name.startswith(f".aihumanifier-{run_id}-")]
        self.assertEqual(len(orphans_before), 1)

        scratch_dir = ws_dir / "scratch"
        scratch_dir.mkdir(mode=0o700, exist_ok=False)

        rec = _run_cli(
            "recover",
            "--dir", os.fspath(ws_dir),
            "--run-id", run_id,
            "--scratch", os.fspath(scratch_dir),
        )
        self.assertEqual(rec.returncode, 0, msg=rec.stderr)
        rec_data = json.loads(rec.stdout)
        self.assertEqual(rec_data["status"], "MANUAL_CLEANUP_REQUIRED")
        self.assertFalse(rec_data["automatic_deletion_performed"])
        self.assertFalse(rec_data["directory_enumerated"])
        self.assertEqual(rec_data["orphan_filename_pattern"], f".aihumanifier-{run_id}-*.tmp")
        self.assertTrue(orphans_before[0].exists())
        self.assertTrue(unrelated_file.exists())
        self.assertTrue(other_run_orphan.exists())
        self.assertTrue(scratch_dir.exists())

        retry_out = ws_dir / "retry-report.json"
        retry = _run_cli(
            "audit",
            "--root", os.fspath(root),
            "--commit", commit,
            "--allowed-root", os.fspath(root),
            "--output", os.fspath(retry_out),
        )
        self.assertEqual(retry.returncode, 0, msg=retry.stderr)
        self.assertTrue(retry_out.is_file())

    def test_manual_recovery_rejects_reparse_and_preserves_hardlinks_and_nonempty_scratch(self) -> None:
        ws_dir = Path(tempfile.mkdtemp(prefix="aihumanifier-unsafe-recover-"))
        self.addCleanup(shutil.rmtree, ws_dir, True)
        if os.name == "posix":
            os.chmod(ws_dir, 0o700)
        outside = Path(tempfile.mkdtemp(prefix="aihumanifier-outside-target-"))
        self.addCleanup(shutil.rmtree, outside, True)
        victim = outside / "victim.txt"
        victim.write_text("precious", encoding="utf-8")

        run_id = "abcdef0123456789"
        # 1. Reparse/junction target directory is rejected without deleting anything
        sym_dir = ws_dir / "sym_reports"
        make_dir_junction_or_symlink(sym_dir, outside)
        self.addCleanup(remove_dir_junction_or_symlink, sym_dir)
        with self.assertRaisesRegex(ScopeError, "MANUAL_CLEANUP_REQUIRED"):
            recover_run_orphans(ws_dir, report_parent=sym_dir, run_id=run_id)
        self.assertEqual(victim.read_text(encoding="utf-8"), "precious")
        remove_dir_junction_or_symlink(sym_dir)

        # 2. Hard-linked orphan and non-empty scratch remain untouched under non-destructive recovery
        real_file = ws_dir / "original.txt"
        real_file.write_text("keep", encoding="utf-8")
        hard = ws_dir / f".aihumanifier-{run_id}-hard.tmp"
        os.link(real_file, hard)
        scratch = ws_dir / "scratch"
        scratch.mkdir(mode=0o700)
        nested = scratch / "unexpected.txt"
        nested.write_text("retain me", encoding="utf-8")

        res = recover_run_orphans(ws_dir, report_parent=ws_dir, run_id=run_id, scratch_path=scratch)
        self.assertEqual(res["status"], "MANUAL_CLEANUP_REQUIRED")
        self.assertFalse(res["automatic_deletion_performed"])
        self.assertTrue(hard.exists())
        self.assertTrue(real_file.exists())
        self.assertTrue(nested.exists())


if __name__ == "__main__":
    unittest.main()
