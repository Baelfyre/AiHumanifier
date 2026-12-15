# @codebase_provenance_JEO
"""Regression tests for non-destructive recovery and immunity to Task 86 & Task 88 races."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from aihumanifier.errors import InputError, ScopeError
from aihumanifier.security import recover_run_orphans
from tests.helpers import make_dir_junction_or_symlink, remove_dir_junction_or_symlink

REPO_ROOT = Path(__file__).resolve().parents[1]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def _deny_destructive_and_enumeration(stack: ExitStack) -> None:
    """Assert zero destructive filesystem operations or directory enumerations occur."""
    for target, err in (
        ("aihumanifier.security.os.unlink", "unlink must not be called"),
        ("aihumanifier.security.os.rmdir", "rmdir must not be called"),
        ("aihumanifier.security.os.remove", "remove must not be called"),
        ("aihumanifier.security.os.rename", "rename must not be called"),
        ("aihumanifier.security.os.listdir", "listdir must not be called"),
        ("aihumanifier.security.os.scandir", "scandir must not be called"),
    ):
        stack.enter_context(patch(target, side_effect=AssertionError(err)))


class NondestructiveRecovery89Tests(unittest.TestCase):
    def test_task86_parent_junction_race_cannot_delete_outside_sentinel(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="aihumanifier-t86-nondestr-"))
        self.addCleanup(shutil.rmtree, root, True)
        workspace = root / "workspace"
        report_parent = workspace / "reports"
        moved_parent = workspace / "reports-original"
        outside = root / "outside-workspace"
        workspace.mkdir()
        report_parent.mkdir()
        outside.mkdir()

        run_id = "86a5c2d91f7043be"
        orphan_name = f".aihumanifier-{run_id}-orphan.tmp"
        orphan = report_parent / orphan_name
        outside_sentinel = outside / orphan_name
        outside_control = outside / "preserve.txt"
        orphan.write_bytes(b"synthetic orphan fixture\n")
        outside_sentinel.write_bytes(b"synthetic outside-workspace sentinel\n")
        outside_control.write_bytes(b"preserve\n")

        orphan_hash = _sha256(orphan)
        sentinel_hash = _sha256(outside_sentinel)
        control_hash = _sha256(outside_control)

        report_parent.rename(moved_parent)
        make_dir_junction_or_symlink(report_parent, outside)
        self.addCleanup(remove_dir_junction_or_symlink, report_parent)

        with ExitStack() as stack:
            _deny_destructive_and_enumeration(stack)
            with self.assertRaisesRegex(ScopeError, "MANUAL_CLEANUP_REQUIRED"):
                recover_run_orphans(workspace, report_parent=report_parent, run_id=run_id)

        remove_dir_junction_or_symlink(report_parent)
        self.assertTrue(outside_sentinel.exists())
        self.assertEqual(_sha256(outside_sentinel), sentinel_hash)
        self.assertEqual(_sha256(outside_control), control_hash)
        self.assertEqual(_sha256(moved_parent / orphan_name), orphan_hash)

    def test_task88_ancestor_junction_race_cannot_delete_outside_sentinel(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="aihumanifier-t88-nondestr-"))
        self.addCleanup(shutil.rmtree, root, True)
        anchor = root / "anchor"
        moved_anchor = root / "anchor-original"
        outside_anchor = root / "outside-anchor"
        workspace = anchor / "workspace"
        reports = workspace / "reports"
        outside_reports = outside_anchor / "workspace" / "reports"
        reports.mkdir(parents=True)
        outside_reports.mkdir(parents=True)

        run_id = "e088f1a7b6d4902c"
        orphan_name = f".aihumanifier-{run_id}-orphan.tmp"
        original_orphan = reports / orphan_name
        outside_sentinel = outside_reports / orphan_name
        original_orphan.write_bytes(b"synthetic authorized-workspace orphan\n")
        outside_sentinel.write_bytes(b"synthetic outside-workspace sentinel\n")

        orig_hash = _sha256(original_orphan)
        sentinel_hash = _sha256(outside_sentinel)

        anchor.rename(moved_anchor)
        make_dir_junction_or_symlink(anchor, outside_anchor)
        self.addCleanup(remove_dir_junction_or_symlink, anchor)

        with ExitStack() as stack:
            _deny_destructive_and_enumeration(stack)
            with self.assertRaisesRegex(ScopeError, "MANUAL_CLEANUP_REQUIRED"):
                recover_run_orphans(workspace, report_parent=reports, run_id=run_id)

        remove_dir_junction_or_symlink(anchor)
        self.assertTrue(outside_sentinel.exists())
        self.assertEqual(_sha256(outside_sentinel), sentinel_hash)
        self.assertEqual(_sha256(moved_anchor / "workspace" / "reports" / orphan_name), orig_hash)

    def test_recovery_is_bounded_and_independent_of_directory_size(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="aihumanifier-500-nondestr-"))
        self.addCleanup(shutil.rmtree, root, True)
        ws = root / "ws"
        reports = ws / "reports"
        reports.mkdir(parents=True)
        run_id = "0123456789abcdef"
        for idx in range(500):
            (reports / f".aihumanifier-{run_id}-{idx:04d}.tmp").write_bytes(b"x")

        with ExitStack() as stack:
            _deny_destructive_and_enumeration(stack)
            res = recover_run_orphans(ws, report_parent=reports, run_id=run_id)

        self.assertEqual(res["status"], "MANUAL_CLEANUP_REQUIRED")
        self.assertFalse(res["automatic_deletion_performed"])
        self.assertFalse(res["directory_enumerated"])
        self.assertNotEqual(res["status"], "CLEAN")
        for idx in range(500):
            self.assertTrue((reports / f".aihumanifier-{run_id}-{idx:04d}.tmp").exists())

    def test_normal_manual_recovery_and_malformed_inputs(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="aihumanifier-valid-nondestr-"))
        self.addCleanup(shutil.rmtree, root, True)
        ws = root / "ws"
        reports = ws / "reports"
        scratch = ws / "scratch"
        reports.mkdir(parents=True)
        scratch.mkdir()
        run_id = "0123456789abcdef"

        res = recover_run_orphans(ws, report_parent=reports, run_id=run_id, scratch_path=scratch)
        self.assertEqual(res["status"], "MANUAL_CLEANUP_REQUIRED")
        self.assertFalse(res["automatic_deletion_performed"])
        self.assertFalse(res["directory_enumerated"])
        self.assertEqual(res["orphan_filename_pattern"], f".aihumanifier-{run_id}-*.tmp")
        self.assertTrue(any(run_id in line for line in res["instructions"]))

        # Malformed inputs & containment violations
        for bad_run_id in ("short", "UPPERCASE01234567", "../escape", ""):
            with self.assertRaises(InputError):
                recover_run_orphans(ws, report_parent=reports, run_id=bad_run_id)
        with self.assertRaises(ScopeError):
            recover_run_orphans(ws, report_parent=reports, run_id=run_id, timeout_seconds=0)
        with self.assertRaises(ScopeError):
            recover_run_orphans(ws, report_parent=root, run_id=run_id)
        with self.assertRaises(ScopeError):
            recover_run_orphans(ws, report_parent=reports, run_id=run_id, scratch_path=ws)

        git_dir = ws / ".git"
        git_dir.mkdir()
        with self.assertRaises(ScopeError):
            recover_run_orphans(ws, report_parent=git_dir, run_id=run_id)

        # CLI invocation produces explicit non-destructive JSON output cleanly
        env = dict(os.environ)
        env["PYTHONPATH"] = os.fspath(REPO_ROOT / "src")
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "aihumanifier", "recover", "--dir", os.fspath(ws), "--run-id", run_id],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        cli_data = json.loads(proc.stdout)
        self.assertEqual(cli_data["status"], "MANUAL_CLEANUP_REQUIRED")
        self.assertFalse(cli_data["automatic_deletion_performed"])


if __name__ == "__main__":
    unittest.main()
