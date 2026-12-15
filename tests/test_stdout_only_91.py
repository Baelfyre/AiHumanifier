# @codebase_provenance_JEO
"""Regression tests for AIHUMANIFIER-P13-STDOUT-ONLY-91 (SEC-90-001 and REPORT-90-002)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import aihumanifier.reporting as reporting
from tests.helpers import (
    git_status,
    make_dir_junction_or_symlink,
    make_repository,
    remove_dir_junction_or_symlink,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
REPORTING_COMMANDS = ("audit", "analyze", "critique", "refine", "validate", "compare", "report")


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


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class StdoutOnly91Tests(unittest.TestCase):
    def test_no_report_writer_or_deletion_primitives_in_source(self) -> None:
        self.assertFalse(hasattr(reporting, "write_report_file"))
        forbidden_tokens = (
            "write_report_file",
            "mkstemp",
            "os.open",
            "os.replace",
            "os.link",
            "unlink",
            "rmdir",
            "rmtree",
            "write_text",
            "write_bytes",
            "tempfile",
        )
        src_dir = REPO_ROOT / "src" / "aihumanifier"
        for py_file in sorted(src_dir.glob("*.py")):
            text = py_file.read_text(encoding="utf-8")
            for token in forbidden_tokens:
                self.assertNotIn(token, text, msg=f"unexpected {token!r} in {py_file.name}")

    def test_help_hides_legacy_output_and_overwrite_flags(self) -> None:
        for cmd in REPORTING_COMMANDS:
            proc = _run_cli(cmd, "--help")
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertNotIn("--output", proc.stdout)
            self.assertNotIn("--overwrite", proc.stdout)

    def test_legacy_output_and_overwrite_rejected_on_all_commands_before_filesystem_access(self) -> None:
        temporary, root, commit = make_repository(
            {"src/sample.js": "function nested(a) { return a ? (a > 1 ? 1 : 2) : 0; }\n"}
        )
        self.addCleanup(temporary.cleanup)
        before = git_status(root)

        base_audit = _run_cli("audit", "--root", os.fspath(root), "--commit", commit, "--asbe")
        self.assertEqual(base_audit.returncode, 0, msg=base_audit.stderr)
        analysis_dict = json.loads(base_audit.stdout)

        work_dir = tempfile.TemporaryDirectory(prefix="aihumanifier-stdout91-")
        self.addCleanup(work_dir.cleanup)
        work = Path(work_dir.name)

        report_input = work / "report-input.json"
        report_input.write_text(base_audit.stdout, encoding="utf-8")
        manifest_input = work / "manifest-input.json"
        manifest_input.write_text(
            json.dumps({
                "schema_version": "0.1",
                "candidate_commit": commit,
                "results": [{"id": "unit", "command": "python3 -m unittest", "status": "passed", "exit_code": 0}],
            }),
            encoding="utf-8",
        )
        left_input = work / "left.json"
        right_input = work / "right.json"
        left_input.write_text(
            json.dumps({"schema_version": "0.1", "source_commit": commit, "detectors": [{"id": "d1", "predictions": []}]}),
            encoding="utf-8",
        )
        right_input.write_text(
            json.dumps({"schema_version": "0.1", "source_commit": commit, "detectors": [{"id": "d2", "predictions": []}]}),
            encoding="utf-8",
        )

        existing_dest = work / "existing-dest.json"
        existing_dest.write_text('{"sentinel": true}\n', encoding="utf-8")
        existing_hash = _sha256(existing_dest)
        missing_dest = work / "missing-dest.json"

        command_invocations: dict[str, list[str]] = {
            "audit": ["audit", "--root", os.fspath(root), "--commit", commit],
            "analyze": ["analyze", "--root", os.fspath(root), "--commit", commit],
            "critique": ["critique", "--root", os.fspath(root), "--commit", commit],
            "refine": ["refine", "--root", os.fspath(root), "--commit", commit],
            "validate": ["validate", os.fspath(manifest_input), "--commit", commit],
            "compare": ["compare", os.fspath(left_input), os.fspath(right_input)],
            "report": ["report", os.fspath(report_input), "--format", "markdown"],
        }
        flag_matrix = (
            ["--output", os.fspath(missing_dest)],
            ["--output", os.fspath(existing_dest)],
            ["--output", os.fspath(existing_dest), "--overwrite"],
            ["--output", ""],
            ["--overwrite"],
        )

        for cmd, base_args in command_invocations.items():
            for flags in flag_matrix:
                proc = _run_cli(*base_args, *flags)
                self.assertEqual(proc.returncode, 2, msg=f"{cmd} {flags}: {proc.stderr}")
                self.assertEqual(proc.stdout, "")
                self.assertIn("stdout only", proc.stderr.lower())

        # Also verify malformed/nonexistent paths fail on the flag check before filesystem access
        nonexistent_in = work / "does-not-exist.json"
        for bad_args in (
            ["audit", "--root", os.fspath(nonexistent_in), "--output", os.fspath(missing_dest)],
            ["report", os.fspath(nonexistent_in), "--output", os.fspath(missing_dest)],
            ["validate", os.fspath(nonexistent_in), "--overwrite"],
        ):
            proc = _run_cli(*bad_args)
            self.assertEqual(proc.returncode, 2)
            self.assertEqual(proc.stdout, "")
            self.assertIn("stdout only", proc.stderr.lower())

        self.assertFalse(missing_dest.exists())
        self.assertEqual(_sha256(existing_dest), existing_hash)
        self.assertEqual([p.name for p in work.iterdir() if p.name.endswith(".tmp")], [])
        self.assertEqual(before, git_status(root))
        self.assertEqual(analysis_dict["source"]["commit"], commit)

    def test_sec_90_001_junction_parent_swap_cannot_write_or_overwrite_sentinel(self) -> None:
        temporary, root, commit = make_repository(
            {"src/sample.js": "function nested(a) { return a ? (a > 1 ? 1 : 2) : 0; }\n"}
        )
        self.addCleanup(temporary.cleanup)

        outside_dir = tempfile.TemporaryDirectory(prefix="aihumanifier-sec90-outside-")
        self.addCleanup(outside_dir.cleanup)
        outside = Path(outside_dir.name)
        sentinel = outside / "sentinel.json"
        sentinel.write_text('{"protected": "outside"}\n', encoding="utf-8")
        sentinel_hash = _sha256(sentinel)

        race_dir = tempfile.TemporaryDirectory(prefix="aihumanifier-sec90-race-")
        self.addCleanup(race_dir.cleanup)
        race_root = Path(race_dir.name)
        junction_parent = race_root / "reports"
        make_dir_junction_or_symlink(junction_parent, outside)
        self.addCleanup(remove_dir_junction_or_symlink, junction_parent)

        for flags in (
            ("--output", os.fspath(junction_parent / "sentinel.json")),
            ("--output", os.fspath(junction_parent / "sentinel.json"), "--overwrite"),
            ("--output", os.fspath(junction_parent / "new-outside.json")),
        ):
            proc = _run_cli("audit", "--root", os.fspath(root), "--commit", commit, *flags)
            self.assertEqual(proc.returncode, 2, msg=proc.stderr)
            self.assertEqual(proc.stdout, "")
            self.assertIn("stdout only", proc.stderr.lower())

        from aihumanifier.cli import main as cli_main

        stderr_bytes = io.BytesIO()
        stderr_wrapper = io.TextIOWrapper(stderr_bytes, encoding="utf-8")
        with (
            patch("sys.stderr", stderr_wrapper),
            patch("pathlib.Path.resolve", side_effect=AssertionError("destination resolve must not run")),
            patch("aihumanifier.cli.inventory_git", side_effect=AssertionError("repository access must not run")),
            patch("aihumanifier.cli.load_json_file", side_effect=AssertionError("file read must not run")),
        ):
            rc = cli_main([
                "audit",
                "--root",
                os.fspath(root),
                "--output",
                os.fspath(junction_parent / "sentinel.json"),
                "--overwrite",
            ])
            self.assertEqual(rc, 2)
            rc_report = cli_main(["report", "nonexistent.json", "--output", os.fspath(sentinel)])
            self.assertEqual(rc_report, 2)
        self.assertIn("stdout only", stderr_bytes.getvalue().decode("utf-8").lower())

        self.assertEqual(_sha256(sentinel), sentinel_hash)
        self.assertFalse((outside / "new-outside.json").exists())
        self.assertEqual([p.name for p in outside.iterdir()], ["sentinel.json"])

    def test_stdout_only_workflow_for_all_commands(self) -> None:
        temporary, root, commit = make_repository(
            {"src/sample.js": "function nested(a) { return a ? (a > 1 ? 1 : 2) : 0; }\n"}
        )
        self.addCleanup(temporary.cleanup)
        before = git_status(root)

        work_dir = tempfile.TemporaryDirectory(prefix="aihumanifier-workflow91-")
        self.addCleanup(work_dir.cleanup)
        work = Path(work_dir.name)

        audit_proc = _run_cli("audit", "--root", os.fspath(root), "--commit", commit, "--asbe")
        self.assertEqual(audit_proc.returncode, 0, msg=audit_proc.stderr)
        audit_data = json.loads(audit_proc.stdout)
        self.assertTrue(audit_data["asbe"]["enabled"])

        analyze_proc = _run_cli("analyze", "--root", os.fspath(root), "--commit", commit)
        self.assertEqual(analyze_proc.returncode, 0, msg=analyze_proc.stderr)
        self.assertEqual(json.loads(analyze_proc.stdout)["source"]["commit"], commit)

        critique_proc = _run_cli("critique", "--root", os.fspath(root), "--commit", commit)
        self.assertEqual(critique_proc.returncode, 0, msg=critique_proc.stderr)
        self.assertIn("# AiHumanifier analysis report", critique_proc.stdout)

        refine_proc = _run_cli("refine", "--root", os.fspath(root), "--commit", commit)
        self.assertEqual(refine_proc.returncode, 0, msg=refine_proc.stderr)
        plan_data = json.loads(refine_proc.stdout)
        self.assertFalse(plan_data["automatic_source_mutation"])

        saved_report = work / "saved-report.json"
        saved_report.write_text(audit_proc.stdout, encoding="utf-8")
        report_md = _run_cli("report", os.fspath(saved_report), "--format", "markdown")
        self.assertEqual(report_md.returncode, 0, msg=report_md.stderr)
        self.assertIn("## ASBE summary", report_md.stdout)
        report_json = _run_cli("report", os.fspath(saved_report), "--format", "json")
        self.assertEqual(report_json.returncode, 0, msg=report_json.stderr)
        self.assertEqual(json.loads(report_json.stdout)["source"]["commit"], commit)

        manifest_input = work / "manifest.json"
        manifest_input.write_text(
            json.dumps({
                "schema_version": "0.1",
                "candidate_commit": commit,
                "results": [{"id": "unit", "command": "python3 -m unittest", "status": "passed", "exit_code": 0}],
            }),
            encoding="utf-8",
        )
        val_proc = _run_cli("validate", os.fspath(manifest_input), "--commit", commit)
        self.assertEqual(val_proc.returncode, 0, msg=val_proc.stderr)
        self.assertEqual(json.loads(val_proc.stdout)["status"], "PASS")

        left_input = work / "left.json"
        right_input = work / "right.json"
        left_input.write_text(
            json.dumps({"schema_version": "0.1", "source_commit": commit, "detectors": [{"id": "d1", "predictions": []}]}),
            encoding="utf-8",
        )
        right_input.write_text(
            json.dumps({"schema_version": "0.1", "source_commit": commit, "detectors": [{"id": "d2", "predictions": []}]}),
            encoding="utf-8",
        )
        cmp_proc = _run_cli("compare", os.fspath(left_input), os.fspath(right_input))
        self.assertEqual(cmp_proc.returncode, 0, msg=cmp_proc.stderr)
        self.assertEqual(json.loads(cmp_proc.stdout)["source_commit"], commit)

        rec_proc = _run_cli("recover", "--dir", os.fspath(work), "--run-id", "0123456789abcdef")
        self.assertEqual(rec_proc.returncode, 0, msg=rec_proc.stderr)
        rec_data = json.loads(rec_proc.stdout)
        self.assertEqual(rec_data["status"], "MANUAL_CLEANUP_REQUIRED")
        self.assertFalse(rec_data["automatic_deletion_performed"])
        self.assertEqual(before, git_status(root))


if __name__ == "__main__":
    unittest.main()
