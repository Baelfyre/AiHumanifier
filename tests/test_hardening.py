# @codebase_provenance_JEO
"""Independent negative fixtures for Git and local-runtime hardening."""
from __future__ import annotations
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from aihumanifier.errors import ScopeError
from aihumanifier.security import audit_wall_guard, empty_run_scratch
from aihumanifier.inventory import inventory_git, _bounded_git
from aihumanifier.contracts import ParseSummary
from tests.helpers import make_repository, make_request, authorized_inventory


class HardeningTests(unittest.TestCase):
    def test_redirected_object_directory_denied_before_git(self):
        tmp, root, commit = make_repository({"a.js": "const a=1;"})
        self.addCleanup(tmp.cleanup)
        objects = root / ".git" / "objects"
        moved = root.parent / "external-objects"
        objects.rename(moved)
        objects.symlink_to(moved, target_is_directory=True)
        with patch("aihumanifier.inventory._bounded_git") as run:
            with self.assertRaises(ScopeError):
                authorized_inventory(root, commit)
            run.assert_not_called()

    def test_config_includes_denied_before_object_commands(self):
        tmp, root, commit = make_repository({"a.js": "const a=1;"})
        self.addCleanup(tmp.cleanup)
        config = root / ".git" / "config"
        with config.open("a", encoding="utf-8") as stream:
            stream.write("\n[include]\n\tpath = ../outside-config\n")
        with patch("aihumanifier.inventory._git") as run:
            with self.assertRaises(ScopeError):
                authorized_inventory(root, commit)
            run.assert_not_called()

    def test_no_worktree_status_and_literal_path_scope(self):
        import aihumanifier.inventory as module
        tmp, root, commit = make_repository({"allowed/a.js": "const a=1;", "unrelated/b.js": "const b=2;"})
        self.addCleanup(tmp.cleanup)
        (root / "untracked.js").write_text("untracked fixture")
        calls = []
        original = module._git
        def tracked(*args, **kwargs):
            calls.append(args[1:])
            return original(*args, **kwargs)
        with patch.object(module, "_git", tracked):
            result = inventory_git(root, commit, authorization=make_request(root, commit, include=["allowed"]), allowed_roots=[root])
        self.assertEqual([e.path for e in result.entries], ["allowed/a.js"])
        self.assertEqual(result.eligible_files, 1)
        self.assertIsNone(result.working_tree_clean_before)
        self.assertFalse(any(a[0] == "status" for a in calls))
        self.assertTrue(any(a[0] == "ls-tree" and a[-2:] == ("--", "allowed") for a in calls))

    def test_output_cap_stops_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ScopeError):
                _bounded_git(Path(tmp), [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x'*8192)"], timeout=2, limit=64, deadline=None)

    def test_wall_guard_and_timer_restoration(self):
        import signal
        with self.assertRaises(ScopeError):
            with audit_wall_guard(0.03):
                time.sleep(0.3)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))

    def test_scratch_lifecycle_refuses_unexpected_contents(self):
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp) / "scratch"
            with empty_run_scratch(scratch):
                self.assertTrue(scratch.is_dir())
            self.assertFalse(scratch.exists())
            with self.assertRaisesRegex(ScopeError, "CLEANUP_INCOMPLETE"):
                with empty_run_scratch(scratch):
                    (scratch / "synthetic.txt").write_text("fixture")
            self.assertTrue((scratch / "synthetic.txt").exists())

    def test_asbe_uses_bounded_adapter_and_explicit_fallback(self):
        from aihumanifier.asbe import extract_semantic_blocks
        from aihumanifier.contracts import SourceUnit
        import hashlib
        blob = b"const x=1;"
        unit = SourceUnit("a.js", blob, hashlib.sha256(blob).hexdigest(), len(blob), 1)
        with patch("aihumanifier.asbe.analyze_javascript_ast", return_value=(ParseSummary(status="timeout", parser="synthetic"), ())) as parser:
            mode, blocks, complete = extract_semantic_blocks(unit)
        parser.assert_called_once()
        self.assertEqual(mode, "lexical_fallback")
        self.assertTrue(complete)
        self.assertEqual(sum(b.byte_count for b in blocks), len(blob))
