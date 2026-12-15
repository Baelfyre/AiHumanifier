# @codebase_provenance_JEO

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aihumanifier.analyzer import analyze_inventory
from aihumanifier.errors import InputError, ScopeError
from aihumanifier.inventory import inventory_git
from aihumanifier.reporting import MAX_REPORT_BYTES, render_markdown, sanitize_report_data, to_json_bytes, write_report_file
from aihumanifier.security import (
    check_deadline,
    check_memory_budget,
    safe_repo_path,
    validate_authorized_root,
    validate_repository_ownership,
)
from tests.helpers import (
    authorized_inventory,
    make_dir_junction_or_symlink,
    make_repository,
    remove_dir_junction_or_symlink,
)


class SecurityControlsTests(unittest.TestCase):
    def test_scoped_authorization_and_fail_closed_allowlist(self) -> None:
        temporary, root, commit = make_repository({"src/app.js": "export const ok = 1;\n"})
        self.addCleanup(temporary.cleanup)
        outside = tempfile.TemporaryDirectory(prefix="aihumanifier-outside-")
        self.addCleanup(outside.cleanup)

        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AIHUMANIFIER_ALLOWED_ROOTS", None)
            with self.assertRaises(ScopeError):
                validate_authorized_root(root, require_allowlist=True)

        with patch.dict(os.environ, {"AIHUMANIFIER_ALLOWED_ROOTS": outside.name}):
            with self.assertRaises(ScopeError):
                inventory_git(root, commit)

        result = authorized_inventory(root, commit)
        self.assertEqual(result.selected_files, 1)

    def test_git_traversal_alternates_and_symlink_rejection(self) -> None:
        self.assertFalse(safe_repo_path(".git/config"))
        self.assertFalse(safe_repo_path("sub/.GIT/hooks/pre-commit"))
        self.assertFalse(safe_repo_path("C:secret.js"))

        temporary, root, commit = make_repository({"src/app.js": "export const ok = 1;\n"})
        self.addCleanup(temporary.cleanup)

        with self.assertRaises(ScopeError):
            validate_authorized_root(root / ".git")

        alternates = root / ".git" / "objects" / "info" / "alternates"
        alternates.parent.mkdir(parents=True, exist_ok=True)
        alternates.write_text("/tmp/external-objects\n", encoding="utf-8")
        with self.assertRaises(ScopeError):
            authorized_inventory(root, commit)

    def test_repository_ownership_and_reparse_integrity(self) -> None:
        temporary, root, _commit = make_repository({"src/app.js": "export const ok = 1;\n"})
        self.addCleanup(temporary.cleanup)
        validate_repository_ownership(root)

        if hasattr(os, "geteuid"):
            validate_repository_ownership(root, expected_uid=os.geteuid())
            with self.assertRaises(ScopeError):
                validate_repository_ownership(root, expected_uid=os.geteuid() + 1)

        # Reparse/symlink root rejected fail-closed
        outside = tempfile.TemporaryDirectory(prefix="aihumanifier-link-root-")
        self.addCleanup(outside.cleanup)
        linked_root = Path(outside.name) / "linked-repo"
        make_dir_junction_or_symlink(linked_root, root)
        self.addCleanup(remove_dir_junction_or_symlink, linked_root)
        with self.assertRaises(ScopeError):
            validate_authorized_root(linked_root)

    def test_resource_limits_time_memory_and_output(self) -> None:
        with self.assertRaises(ScopeError):
            check_deadline(0.0, label="audit")

        with self.assertRaises(ScopeError):
            check_memory_budget(limit_bytes=1024, current_bytes=2048)

        temporary, root, commit = make_repository({"src/app.js": "export const ok = 1;\n"})
        self.addCleanup(temporary.cleanup)
        with patch("aihumanifier.inventory.time.monotonic", side_effect=[100.0, 200.0]):
            with self.assertRaises(ScopeError):
                authorized_inventory(root, commit, timeout_seconds=1.0)

        oversized = {"items": "x" * (MAX_REPORT_BYTES + 10)}
        with self.assertRaises(ScopeError):
            to_json_bytes(oversized)

    def test_write_report_file_atomic_and_retains_failure_residue(self) -> None:
        out_dir = tempfile.TemporaryDirectory(prefix="aihumanifier-atomic-out-")
        self.addCleanup(out_dir.cleanup)
        out_root = Path(out_dir.name)
        target = out_root / "report.json"

        # overwrite=False uses O_CREAT | O_EXCL with zero leftover .tmp files
        write_report_file(target, b'{"v":1}\n', overwrite=False)
        self.assertEqual(target.read_bytes(), b'{"v":1}\n')
        self.assertEqual([p.name for p in out_root.iterdir()], ["report.json"])
        with self.assertRaises(InputError):
            write_report_file(target, b'{"v":2}\n', overwrite=False)
        self.assertEqual(target.read_bytes(), b'{"v":1}\n')

        # overwrite=True succeeds cleanly and leaves no temp file
        write_report_file(target, b'{"v":3}\n', overwrite=True)
        self.assertEqual(target.read_bytes(), b'{"v":3}\n')

        # Simulated os.replace failure during overwrite retains failure residue instead of unsafe path unlink
        with patch("aihumanifier.reporting.os.replace", side_effect=OSError("simulated replace failure")):
            with self.assertRaisesRegex(InputError, "inspect and remove"):
                write_report_file(target, b'{"v":4}\n', overwrite=True, run_id="0123456789abcdef")
        leftovers = [p for p in out_root.iterdir() if p.name.startswith(".aihumanifier-0123456789abcdef-")]
        self.assertEqual(len(leftovers), 1)
        self.assertEqual(target.read_bytes(), b'{"v":3}\n')

        # Ancestor reparse/junction rejected fail-closed
        outside = tempfile.TemporaryDirectory(prefix="aihumanifier-outside-parent-")
        self.addCleanup(outside.cleanup)
        linked_parent = out_root / "linked_parent"
        make_dir_junction_or_symlink(linked_parent, Path(outside.name))
        self.addCleanup(remove_dir_junction_or_symlink, linked_parent)
        with self.assertRaises(InputError):
            write_report_file(linked_parent / "sub.json", b"{}\n")

    def test_report_sanitization_and_output_guards(self) -> None:
        with self.assertRaises(ScopeError):
            sanitize_report_data({"source_code": "const x = 1;"})
        with self.assertRaises(ScopeError):
            sanitize_report_data({"evidence": "leak AKIAABCDEFGHIJKLMNOP"})
        cleaned = sanitize_report_data({"note": "hello\x00world\nkeep"})
        self.assertEqual(cleaned["note"], "helloworld\nkeep")

        out_dir = tempfile.TemporaryDirectory(prefix="aihumanifier-out-")
        self.addCleanup(out_dir.cleanup)
        out_path = Path(out_dir.name) / "report.json"
        write_report_file(out_path, b"{}\n")
        with self.assertRaises(InputError):
            write_report_file(out_path, b"{}\n", overwrite=False)
        write_report_file(out_path, b'{"updated":true}\n', overwrite=True)

        fake_git_out = Path(out_dir.name) / ".git" / "report.json"
        fake_git_out.parent.mkdir(parents=True)
        with self.assertRaises(ScopeError):
            write_report_file(fake_git_out, b"{}\n")

    def test_lexical_structural_findings_preserve_small_file_parity(self) -> None:
        deep_source = (
            b"function deep() {\n"
            b"  if (a) {\n"
            b"    if (b) {\n"
            b"      if (c) {\n"
            b"        if (d) {\n"
            b"          if (e) {\n"
            b"            return 1;\n"
            b"          }\n"
            b"        }\n"
            b"      }\n"
            b"    }\n"
            b"  }\n"
            b"}\n"
        )
        long_source = b"\n".join(f"const line{i} = {i};".encode("utf-8") for i in range(505)) + b"\n"
        temporary, root, commit = make_repository(
            {
                "src/deep.js": deep_source,
                "src/long.js": long_source,
                "src/small.js": "export const x = 1;\n",
            }
        )
        self.addCleanup(temporary.cleanup)
        inv = authorized_inventory(root, commit)
        report = analyze_inventory(inv)
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("JS-NESTING-001", rule_ids)
        self.assertIn("JS-FILE-SIZE-001", rule_ids)
        self.assertTrue(all(f.evidence_kind == "lexical_structural" for f in report.findings))
        self.assertEqual([f for f in report.findings if f.path == "src/small.js"], [])
        md = render_markdown(report)
        self.assertIn("JS-NESTING-001", md)


if __name__ == "__main__":
    unittest.main()
