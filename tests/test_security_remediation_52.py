# @codebase_provenance_JEO
"""Synthetic security remediation tests for SEC-51-001 and SEC-51-003."""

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

from aihumanifier.analyzer import analyze_inventory, refinement_plan
from aihumanifier.authorization import validate_request
from aihumanifier.comparison import compare_prediction_reports
from aihumanifier.errors import ScopeError
from aihumanifier.reporting import render_markdown, sanitize_report_data, to_json_bytes, write_report_file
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

        # Leading/trailing whitespace & punctuation variants on forbidden keys
        for bad_key in ("source_code ", " source_code", "Source-Code", "RAW_SOURCE", "code_snippet\n"):
            with self.assertRaises(ScopeError):
                sanitize_report_data({bad_key: "const x = 1;"})

        # Unknown top-level field
        unknown_top = copy.deepcopy(report_dict)
        unknown_top["extra"] = {"snippet": "const x = 1;"}
        with self.assertRaises(ScopeError):
            to_json_bytes(unknown_top)
        with self.assertRaises(ScopeError):
            render_markdown(unknown_top)

        # Unknown nested field inside source and inventory
        unknown_nested = copy.deepcopy(report_dict)
        unknown_nested["source"]["raw"] = "const y = 2;"
        with self.assertRaises(ScopeError):
            to_json_bytes(unknown_nested)

        # Unknown field inside refinement plan
        bad_plan = copy.deepcopy(plan_dict)
        bad_plan["plans"][0]["extra_code"] = "return 1;"
        with self.assertRaises(ScopeError):
            to_json_bytes(bad_plan)

        # Bool masquerading as int in schema
        bad_type = copy.deepcopy(report_dict)
        bad_type["inventory"]["selected_files"] = True
        with self.assertRaises(ScopeError):
            to_json_bytes(bad_type)

        # CLI report command must fail closed with zero stdout bytes on invalid schema
        with tempfile.TemporaryDirectory(prefix="aihumanifier-bad-report-") as tmp:
            bad_path = Path(tmp) / "bad.json"
            bad_path.write_text(json.dumps(unknown_top), encoding="utf-8")
            for fmt in ("json", "markdown"):
                proc = _run_cli("report", os.fspath(bad_path), "--format", fmt)
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(proc.stdout, "")

    def test_rejects_source_bearing_values_in_permitted_free_text_fields(self) -> None:
        report_dict, plan_dict = self._sample_analysis_report()

        # Source-bearing value in limitations
        bad_lim = copy.deepcopy(report_dict)
        bad_lim["limitations"] = ["const leaked = require('fs');"]
        with self.assertRaises(ScopeError):
            to_json_bytes(bad_lim)

        # Source-bearing value in finding evidence
        if bad_lim["findings"]:
            bad_ev = copy.deepcopy(report_dict)
            bad_ev["findings"][0]["evidence"] = "function steal() { return 42; }"
            with self.assertRaises(ScopeError):
                to_json_bytes(bad_ev)

        # Multiline excerpt in refinement proposal
        if plan_dict["plans"]:
            bad_prop = copy.deepcopy(plan_dict)
            bad_prop["plans"][0]["proposal"] = "line 1\nline 2"
            with self.assertRaises(ScopeError):
                to_json_bytes(bad_prop)

    @unittest.skipUnless(hasattr(os, "geteuid"), "POSIX UID recovery required")
    def test_forced_termination_orphan_recovery_and_retry(self) -> None:
        temporary, root, commit = make_repository({"src/a.js": "export const a = 1;\n"})
        self.addCleanup(temporary.cleanup)
        ws_dir = Path(tempfile.mkdtemp(prefix="aihumanifier-recover-ws-"))
        self.addCleanup(lambda: os.system(f"rm -rf {os.fspath(ws_dir)!r}"))
        os.chmod(ws_dir, 0o700)

        report_path = ws_dir / "report.json"
        req = make_request(root, commit, report=report_path)
        req_path = ws_dir / "request.json"
        req_path.write_text(json.dumps(req), encoding="utf-8")
        scope = validate_request(req, root, commit)
        run_id = scope.scope_id[:16]

        unrelated_file = ws_dir / "keep-me.txt"
        unrelated_file.write_text("do not delete", encoding="utf-8")
        other_run_orphan = ws_dir / ".aihumanifier-0123456789abcdef-other.tmp"
        other_run_orphan.write_text("other run", encoding="utf-8")

        # Simulate SIGKILL during atomic publication (pre_link)
        child_code = (
            "import os, signal; from pathlib import Path; "
            "import aihumanifier.reporting as r; "
            "r.os.link = lambda s, d: os.kill(os.getpid(), signal.SIGKILL); "
            f"r.write_report_file(Path({repr(os.fspath(report_path))}), b'{{}}\\n', run_id={repr(run_id)})"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = os.fspath(REPO_ROOT / "src")
        killed = subprocess.run([sys.executable, "-c", child_code], env=env, capture_output=True, check=False)
        self.assertEqual(killed.returncode, -signal.SIGKILL)

        orphans_before = [p.name for p in ws_dir.iterdir() if p.name.startswith(f".aihumanifier-{run_id}-")]
        self.assertEqual(len(orphans_before), 1)

        # Also leave an empty run-owned scratch directory as if SIGKILL hit mid-analysis
        scope.scratch.mkdir(mode=0o700, exist_ok=False)

        rec = _run_cli(
            "recover",
            "--request", os.fspath(req_path),
            "--root", os.fspath(root),
            "--commit", commit,
        )
        self.assertEqual(rec.returncode, 0, msg=rec.stderr)
        rec_data = json.loads(rec.stdout)
        self.assertEqual(rec_data["status"], "CLEAN")
        self.assertEqual(rec_data["removed_orphans"], orphans_before)
        self.assertTrue(rec_data["scratch_removed"])
        self.assertTrue(unrelated_file.exists())
        self.assertTrue(other_run_orphan.exists())
        self.assertFalse(scope.scratch.exists())

        # Retry audit succeeds cleanly after recovery
        retry = _run_cli(
            "audit",
            "--request", os.fspath(req_path),
            "--root", os.fspath(root),
            "--commit", commit,
            "--allowed-root", os.fspath(root),
        )
        self.assertEqual(retry.returncode, 0, msg=retry.stderr)
        self.assertTrue(report_path.is_file())

    @unittest.skipUnless(hasattr(os, "geteuid"), "POSIX UID recovery required")
    def test_recovery_rejects_symlinks_hardlinks_and_nonempty_scratch(self) -> None:
        ws_dir = Path(tempfile.mkdtemp(prefix="aihumanifier-unsafe-recover-"))
        self.addCleanup(lambda: os.system(f"rm -rf {os.fspath(ws_dir)!r}"))
        os.chmod(ws_dir, 0o700)
        outside = Path(tempfile.mkdtemp(prefix="aihumanifier-outside-target-"))
        self.addCleanup(lambda: os.system(f"rm -rf {os.fspath(outside)!r}"))
        victim = outside / "victim.txt"
        victim.write_text("precious", encoding="utf-8")

        run_id = "abcdef0123456789"
        # 1. Symlink masquerading as run-owned orphan
        sym = ws_dir / f".aihumanifier-{run_id}-sym.tmp"
        sym.symlink_to(victim)
        with self.assertRaisesRegex(ScopeError, "CLEANUP_INCOMPLETE"):
            recover_run_orphans(ws_dir, report_parent=ws_dir, run_id=run_id)
        self.assertTrue(sym.is_symlink())
        self.assertEqual(victim.read_text(encoding="utf-8"), "precious")
        sym.unlink()

        # 2. Hard-linked file masquerading as run-owned orphan
        real_file = ws_dir / "original.txt"
        real_file.write_text("keep", encoding="utf-8")
        hard = ws_dir / f".aihumanifier-{run_id}-hard.tmp"
        os.link(real_file, hard)
        with self.assertRaisesRegex(ScopeError, "CLEANUP_INCOMPLETE"):
            recover_run_orphans(ws_dir, report_parent=ws_dir, run_id=run_id)
        self.assertTrue(hard.exists())
        self.assertTrue(real_file.exists())
        hard.unlink()

        # 3. Non-empty scratch directory must never be recursively deleted
        scratch = ws_dir / "scratch"
        scratch.mkdir(mode=0o700)
        nested = scratch / "unexpected.txt"
        nested.write_text("retain me", encoding="utf-8")
        with self.assertRaisesRegex(ScopeError, "CLEANUP_INCOMPLETE"):
            recover_run_orphans(ws_dir, report_parent=ws_dir, run_id=run_id, scratch_path=scratch)
        self.assertTrue(nested.exists())


if __name__ == "__main__":
    unittest.main()
