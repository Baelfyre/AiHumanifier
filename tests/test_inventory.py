# @codebase_provenance_JEO

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from aihumanifier.errors import InputError
from aihumanifier.inventory import inventory_git, resolve_head_commit
from tests.helpers import authorized_inventory, git_status, make_repository


class InventoryTests(unittest.TestCase):
    def test_read_only_commit_inventory_and_untracked_exclusion(self) -> None:
        temporary, root, commit = make_repository({
            "src/app.js": "export const message = 'synthetic';\n",
            "src/other.cjs": "module.exports = 1;\n",
            "src/module.mjs": "export default 2;\n",
            "README.md": "not in source inventory\n",
        })
        self.addCleanup(temporary.cleanup)
        (root / "untracked.js").write_text("console.log('not committed');\n", encoding="utf-8")
        before = git_status(root)
        result = authorized_inventory(root, commit)
        after = git_status(root)
        self.assertEqual(before, after)
        self.assertEqual(result.working_tree_fingerprint_before, result.working_tree_fingerprint_after)
        self.assertIsNone(result.working_tree_clean_before)
        self.assertIsNone(result.working_tree_clean_after)
        self.assertEqual([entry.path for entry in result.entries], ["src/app.js", "src/module.mjs", "src/other.cjs"])
        self.assertNotIn("untracked.js", [entry.path for entry in result.entries])
        serialized = json.dumps(result.to_dict())
        self.assertNotIn("synthetic';", serialized)
        self.assertEqual(result.selected_files, 3)

    def test_explicit_exclusions_and_secret_values_are_not_reported(self) -> None:
        temporary, root, commit = make_repository({
            "src/app.js": "const safe = 1;\n",
            "vendor/lib.js": "const vendor = 1;\n",
            "fixtures/invalid/partial.js": "const = ;\n",
            "src/secret.js": "const token = 'AKIAABCDEFGHIJKLMNOP';\n",
            "src/binary.js": b"\x00\xff",
            "src/invalid-encoding.js": b"\xff\xfe",
            "src/app.min.js": "a" * 100,
        })
        self.addCleanup(temporary.cleanup)
        result = authorized_inventory(root, commit)
        self.assertEqual([entry.path for entry in result.entries], ["src/app.js"])
        self.assertGreaterEqual(result.skipped.get("vendor_or_build_output", 0), 1)
        self.assertEqual(result.skipped.get("intentionally_invalid_fixture"), 1)
        self.assertEqual(result.skipped.get("secret_indicator"), 1)
        self.assertEqual(result.skipped.get("binary"), 1)
        self.assertEqual(result.skipped.get("invalid_encoding"), 1)
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", json.dumps(result.to_dict()))

    def test_deterministic_sample_and_denominator(self) -> None:
        files = {f"src/file-{index:02d}.js": f"export const value{index} = {index};\n" for index in range(12)}
        temporary, root, commit = make_repository(files)
        self.addCleanup(temporary.cleanup)
        first = authorized_inventory(root, commit, mode="sampled", sample_count=4)
        second = authorized_inventory(root, commit, mode="sampled", sample_count=4)
        self.assertEqual(first.eligible_files, 12)
        self.assertEqual(first.selected_files, 4)
        self.assertEqual([entry.path for entry in first.entries], [entry.path for entry in second.entries])

    def test_binary_paths_and_invalid_ref_are_safe(self) -> None:
        temporary, root, commit = make_repository({"src/app.js": "export const x = 1;\n"})
        self.addCleanup(temporary.cleanup)
        self.assertEqual(resolve_head_commit(root, allowed_roots=[root]), commit)
        with self.assertRaises(InputError):
            inventory_git(root, "--help")
        with self.assertRaises(InputError):
            inventory_git(root, "main")
        with self.assertRaises(InputError):
            authorized_inventory(root, "f" * 40)

    def test_total_budget_is_explicit(self) -> None:
        from unittest.mock import patch

        temporary, root, commit = make_repository({"src/app.js": "export const x = 1;\n"})
        self.addCleanup(temporary.cleanup)
        with patch("aihumanifier.inventory.MAX_TOTAL_BYTES", 1):
            result = authorized_inventory(root, commit)
        self.assertTrue(result.budget_limited)
        self.assertEqual(result.selected_files, 0)
        self.assertEqual(result.skipped["total_size_budget"], 1)


if __name__ == "__main__":
    unittest.main()

