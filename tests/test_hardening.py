# @codebase_provenance_JEO
"""Independent negative fixtures for Git and local-runtime hardening."""
from __future__ import annotations

import hashlib
import shutil
import signal
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from aihumanifier.asbe import extract_semantic_blocks
from aihumanifier.contracts import ParseSummary, SourceUnit
from aihumanifier.errors import ScopeError
from aihumanifier.inventory import _bounded_git, inventory_git
from aihumanifier.security import audit_wall_guard
from tests.helpers import (
    authorized_inventory,
    make_dir_junction_or_symlink,
    make_repository,
    remove_dir_junction_or_symlink,
)


class HardeningTests(unittest.TestCase):
    def test_redirected_object_directory_denied_before_git(self) -> None:
        tmp, root, commit = make_repository({"a.js": "const a=1;"})
        self.addCleanup(tmp.cleanup)
        objects = root / ".git" / "objects"
        moved = root.parent / "external-objects"
        objects.rename(moved)
        make_dir_junction_or_symlink(objects, moved)
        self.addCleanup(remove_dir_junction_or_symlink, objects)
        with patch("aihumanifier.inventory._bounded_git") as run:
            with self.assertRaises(ScopeError):
                authorized_inventory(root, commit)
            run.assert_not_called()

    def test_config_includes_and_hooks_denied_before_object_commands(self) -> None:
        for snippet in (
            "\n[include]\n\tpath = ../outside-config\n",
            "\n[core]\n\thooksPath = ./evil-hooks\n",
        ):
            tmp, root, commit = make_repository({"a.js": "const a=1;"})
            self.addCleanup(tmp.cleanup)
            config = root / ".git" / "config"
            with config.open("a", encoding="utf-8") as stream:
                stream.write(snippet)
            with patch("aihumanifier.inventory._git") as run:
                with self.assertRaises(ScopeError):
                    authorized_inventory(root, commit)
                run.assert_not_called()

    def test_no_worktree_status_and_literal_path_scope(self) -> None:
        import aihumanifier.inventory as module

        tmp, root, commit = make_repository({"allowed/a.js": "const a=1;", "unrelated/b.js": "const b=2;"})
        self.addCleanup(tmp.cleanup)
        (root / "untracked.js").write_text("untracked fixture", encoding="utf-8")
        calls = []
        original = module._git

        def tracked(*args, **kwargs):
            calls.append(args[1:])
            return original(*args, **kwargs)

        with patch.object(module, "_git", tracked):
            result = inventory_git(root, commit, include_paths=["allowed"], allowed_roots=[root])
        self.assertEqual([e.path for e in result.entries], ["allowed/a.js"])
        self.assertEqual(result.eligible_files, 1)
        self.assertIsNone(result.working_tree_clean_before)
        self.assertFalse(any(a[0] == "status" for a in calls))
        self.assertTrue(any(a[0] == "ls-tree" and a[-2:] == ("--", "allowed") for a in calls))

    def test_output_cap_stops_child(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ScopeError):
                _bounded_git(
                    Path(tmp),
                    [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * 8192); sys.stdout.buffer.flush()"],
                    timeout=2,
                    limit=64,
                    deadline=None,
                )

    def test_wall_guard_enforces_budget(self) -> None:
        with self.assertRaises(ScopeError):
            with audit_wall_guard(0.03):
                time.sleep(0.15)
        if hasattr(signal, "getitimer") and hasattr(signal, "ITIMER_REAL"):
            self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))

    def test_destructive_scratch_and_win32_recovery_helpers_removed(self) -> None:
        import aihumanifier.security as security_mod

        repo_root = Path(__file__).resolve().parents[1]
        for symbol in (
            "empty_run_scratch",
            "bounded_scratch_dir",
            "_recover_run_orphans_portable",
            "_win_delete_handle",
            "_win_open_dir_root",
        ):
            self.assertFalse(hasattr(security_mod, symbol), f"{symbol} should be removed")

        for rel in ("src/aihumanifier/security.py", "src/aihumanifier/reporting.py"):
            src = (repo_root / rel).read_text(encoding="utf-8")
            for forbidden in ("unlink", "rmdir", "rmtree", "SetFileInformationByHandle", "NtOpenFile"):
                self.assertNotIn(forbidden, src, f"{forbidden} unexpectedly found in {rel}")

    def test_asbe_uses_bounded_adapter_and_explicit_fallback(self) -> None:
        blob = b"const x=1;"
        unit = SourceUnit("a.js", blob, hashlib.sha256(blob).hexdigest(), len(blob), 1)
        with patch("aihumanifier.asbe.analyze_javascript_ast", return_value=(ParseSummary(status="timeout", parser="synthetic"), ())) as parser:
            mode, blocks, complete = extract_semantic_blocks(unit)
        parser.assert_called_once()
        self.assertEqual(mode, "lexical_fallback")
        self.assertTrue(complete)
        self.assertEqual(sum(b.byte_count for b in blocks), len(blob))


if __name__ == "__main__":
    unittest.main()
