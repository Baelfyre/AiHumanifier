# @codebase_provenance_JEO
"""Regression tests for SEC-86-001: Windows handle-pinned and handle-relative orphan/scratch recovery."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import aihumanifier.security as security
from aihumanifier.errors import ScopeError
from aihumanifier.security import empty_run_scratch, recover_run_orphans


def _mk_junction(link_path: Path, target_dir: Path) -> None:
    subprocess.run(
        ["cmd", "/c", "mklink", "/J", os.fspath(link_path), os.fspath(target_dir)],
        check=True,
        capture_output=True,
        text=True,
    )


def _rm_junction(link_path: Path) -> None:
    if link_path.is_junction():
        os.rmdir(link_path)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


@unittest.skipUnless(os.name == "nt", "Windows handle-pinned recovery checks require Windows")
class WindowsRecovery87Tests(unittest.TestCase):
    def _fixture(self) -> tuple[Path, Path, Path, Path, str, str]:
        root = Path(tempfile.mkdtemp(prefix="aihumanifier-win87-"))
        self.addCleanup(shutil.rmtree, root, True)
        workspace = root / "workspace"
        report_parent = workspace / "reports"
        outside = root / "outside-workspace"
        workspace.mkdir()
        report_parent.mkdir()
        outside.mkdir()
        run_id = "86a5c2d91f7043be"
        orphan_name = f".aihumanifier-{run_id}-orphan.tmp"
        (report_parent / orphan_name).write_bytes(b"synthetic orphan\n")
        (outside / orphan_name).write_bytes(b"outside sentinel payload\n")
        (outside / "preserve.txt").write_bytes(b"keep outside control\n")
        return root, workspace, report_parent, outside, run_id, orphan_name

    def test_post_check_pre_delete_junction_race_blocked_and_confined(self) -> None:
        root, workspace, report_parent, outside, run_id, orphan_name = self._fixture()
        moved = workspace / "reports-moved"
        outside_sentinel = outside / orphan_name
        sentinel_hash = _sha256(outside_sentinel)
        control_hash = _sha256(outside / "preserve.txt")

        real_delete = security._win_delete_handle
        swap_errors: list[BaseException] = []

        def hook_delete(handle: int) -> None:
            try:
                report_parent.rename(moved)
                _mk_junction(report_parent, outside)
            except BaseException as exc:
                swap_errors.append(exc)
            real_delete(handle)

        self.addCleanup(_rm_junction, report_parent)
        with patch("aihumanifier.security._win_delete_handle", side_effect=hook_delete):
            res = recover_run_orphans(workspace, report_parent=report_parent, run_id=run_id)

        self.assertEqual(res["status"], "CLEAN")
        self.assertEqual(res["removed_orphans"], [orphan_name])
        self.assertEqual(len(swap_errors), 1)
        self.assertIsInstance(swap_errors[0], PermissionError)
        self.assertEqual(getattr(swap_errors[0], "winerror", None), 32)
        self.assertTrue(outside_sentinel.exists())
        self.assertEqual(_sha256(outside_sentinel), sentinel_hash)
        self.assertEqual(_sha256(outside / "preserve.txt"), control_hash)
        self.assertFalse((report_parent / orphan_name).exists())

    def test_ancestor_workspace_substitution_blocked_while_pinned(self) -> None:
        root, workspace, report_parent, outside, run_id, orphan_name = self._fixture()
        moved_ws = root / "workspace-moved"
        outside_sentinel = outside / orphan_name
        sentinel_hash = _sha256(outside_sentinel)

        real_delete = security._win_delete_handle
        swap_errors: list[BaseException] = []

        def hook_delete(handle: int) -> None:
            try:
                workspace.rename(moved_ws)
                _mk_junction(workspace, outside)
            except BaseException as exc:
                swap_errors.append(exc)
            real_delete(handle)

        self.addCleanup(_rm_junction, workspace)
        with patch("aihumanifier.security._win_delete_handle", side_effect=hook_delete):
            res = recover_run_orphans(workspace, report_parent=report_parent, run_id=run_id)

        self.assertEqual(res["status"], "CLEAN")
        self.assertEqual(res["removed_orphans"], [orphan_name])
        self.assertEqual(len(swap_errors), 1)
        self.assertIsInstance(swap_errors[0], PermissionError)
        self.assertEqual(getattr(swap_errors[0], "winerror", None), 32)
        self.assertEqual(_sha256(outside_sentinel), sentinel_hash)

    def test_pre_open_parent_junction_substitution_fails_closed(self) -> None:
        _, workspace, report_parent, outside, run_id, orphan_name = self._fixture()
        moved = workspace / "reports-original"
        outside_sentinel = outside / orphan_name
        sentinel_hash = _sha256(outside_sentinel)

        real_open_rel = security._win_open_relative
        swapped = False

        def hook_open(parent_h: int, name: str, **kwargs: int) -> int:
            nonlocal swapped
            if not swapped and name == "reports":
                swapped = True
                report_parent.rename(moved)
                _mk_junction(report_parent, outside)
            return real_open_rel(parent_h, name, **kwargs)

        self.addCleanup(_rm_junction, report_parent)
        with patch("aihumanifier.security._win_open_relative", side_effect=hook_open):
            with self.assertRaisesRegex(ScopeError, "CLEANUP_INCOMPLETE"):
                recover_run_orphans(workspace, report_parent=report_parent, run_id=run_id)

        self.assertTrue(swapped)
        self.assertTrue((moved / orphan_name).exists())
        self.assertEqual(_sha256(outside_sentinel), sentinel_hash)

    def test_concurrent_target_substitution_to_hardlink_and_junction_rejected(self) -> None:
        _, workspace, report_parent, outside, run_id, orphan_name = self._fixture()
        outside_sentinel = outside / orphan_name
        sentinel_hash = _sha256(outside_sentinel)

        # (a) Swap target file to a hardlink right before opening target handle
        linked_source = report_parent / "keep-hardlink-source.txt"
        linked_source.write_bytes(b"precious hardlinked source\n")
        real_open_rel = security._win_open_relative
        swapped_hardlink = False

        def hook_hardlink(parent_h: int, name: str, **kwargs: int) -> int:
            nonlocal swapped_hardlink
            if not swapped_hardlink and name == orphan_name:
                swapped_hardlink = True
                (report_parent / orphan_name).unlink()
                os.link(linked_source, report_parent / orphan_name)
            return real_open_rel(parent_h, name, **kwargs)

        with patch("aihumanifier.security._win_open_relative", side_effect=hook_hardlink):
            with self.assertRaisesRegex(ScopeError, "CLEANUP_INCOMPLETE"):
                recover_run_orphans(workspace, report_parent=report_parent, run_id=run_id)

        self.assertTrue(swapped_hardlink)
        self.assertTrue(linked_source.exists())
        self.assertTrue((report_parent / orphan_name).exists())
        (report_parent / orphan_name).unlink()

        # (b) Swap target name to an NTFS junction right before opening target handle
        junc_name = f".aihumanifier-{run_id}-junc.tmp"
        (report_parent / junc_name).write_bytes(b"temporary\n")
        swapped_junc = False

        def hook_junc(parent_h: int, name: str, **kwargs: int) -> int:
            nonlocal swapped_junc
            if not swapped_junc and name == junc_name:
                swapped_junc = True
                (report_parent / junc_name).unlink()
                _mk_junction(report_parent / junc_name, outside)
            return real_open_rel(parent_h, name, **kwargs)

        self.addCleanup(_rm_junction, report_parent / junc_name)
        with patch("aihumanifier.security._win_open_relative", side_effect=hook_junc):
            with self.assertRaisesRegex(ScopeError, "CLEANUP_INCOMPLETE"):
                recover_run_orphans(workspace, report_parent=report_parent, run_id=run_id)

        self.assertTrue(swapped_junc)
        self.assertEqual(_sha256(outside_sentinel), sentinel_hash)
        self.assertEqual(_sha256(outside / "preserve.txt"), _sha256(outside / "preserve.txt"))

    def test_scratch_removal_race_and_nonempty_preservation(self) -> None:
        _, workspace, report_parent, outside, run_id, orphan_name = self._fixture()
        (report_parent / orphan_name).unlink()
        scratch = workspace / "scratch"
        scratch.mkdir()
        moved_scratch = workspace / "scratch-moved"
        outside_sentinel = outside / orphan_name
        sentinel_hash = _sha256(outside_sentinel)

        real_delete = security._win_delete_handle
        swap_errors: list[BaseException] = []

        def hook_scratch_delete(handle: int) -> None:
            try:
                scratch.rename(moved_scratch)
                _mk_junction(scratch, outside)
            except BaseException as exc:
                swap_errors.append(exc)
            real_delete(handle)

        self.addCleanup(_rm_junction, scratch)
        with patch("aihumanifier.security._win_delete_handle", side_effect=hook_scratch_delete):
            res = recover_run_orphans(workspace, report_parent=report_parent, run_id=run_id, scratch_path=scratch)

        self.assertTrue(res["scratch_removed"])
        self.assertFalse(scratch.exists())
        self.assertEqual(len(swap_errors), 1)
        self.assertIsInstance(swap_errors[0], PermissionError)
        self.assertEqual(getattr(swap_errors[0], "winerror", None), 32)
        self.assertEqual(_sha256(outside_sentinel), sentinel_hash)

        # empty_run_scratch also pins handle across block and refuses unexpected entries
        live_scratch = workspace / "live-scratch"
        live_errors: list[BaseException] = []
        with empty_run_scratch(live_scratch):
            try:
                live_scratch.rename(workspace / "live-moved")
            except BaseException as exc:
                live_errors.append(exc)
        self.assertFalse(live_scratch.exists())
        self.assertEqual(len(live_errors), 1)
        self.assertEqual(getattr(live_errors[0], "winerror", None), 32)

        nonempty_scratch = workspace / "nonempty-scratch"
        with self.assertRaisesRegex(ScopeError, "CLEANUP_INCOMPLETE"):
            with empty_run_scratch(nonempty_scratch):
                (nonempty_scratch / "unexpected.txt").write_bytes(b"keep me\n")
        self.assertTrue((nonempty_scratch / "unexpected.txt").exists())

    def test_handle_api_failure_fails_closed_without_path_fallback(self) -> None:
        _, workspace, report_parent, outside, run_id, orphan_name = self._fixture()
        orphan = report_parent / orphan_name

        with (
            patch("aihumanifier.security._win_open_dir_root", side_effect=OSError("handle open denied")),
            patch("aihumanifier.security.os.unlink") as path_unlink,
        ):
            with self.assertRaisesRegex(ScopeError, "CLEANUP_INCOMPLETE"):
                recover_run_orphans(workspace, report_parent=report_parent, run_id=run_id)
            path_unlink.assert_not_called()
        self.assertTrue(orphan.exists())

        with (
            patch("aihumanifier.security._win_delete_handle", side_effect=OSError("delete handle failed")),
            patch("aihumanifier.security.os.unlink") as path_unlink,
        ):
            with self.assertRaisesRegex(ScopeError, "CLEANUP_INCOMPLETE"):
                recover_run_orphans(workspace, report_parent=report_parent, run_id=run_id)
            path_unlink.assert_not_called()
        self.assertTrue(orphan.exists())
        self.assertTrue((outside / orphan_name).exists())


if __name__ == "__main__":
    unittest.main()
