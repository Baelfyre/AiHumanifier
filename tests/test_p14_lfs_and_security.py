# @codebase_provenance_JEO
"""P14 acceptance tests for Git LFS narrow allowlisting/pointer detection (A10) and v0.2 report security (A07)."""

from __future__ import annotations

import copy
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from aihumanifier.errors import InputError, ScopeError
from aihumanifier.inventory import classify_lfs_pointer, inventory_git, resolve_head_commit
from aihumanifier.reporting import render_markdown
from aihumanifier.reporting_v02 import validate_v02_report
from aihumanifier.unified import run_unified_audit


def _init_repo(root: Path, files: dict[str, bytes]) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    subprocess.run(["git", "init"], cwd=root, check=True, capture_output=True, env=env)
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    subprocess.run(["git", "add", "."], cwd=root, check=True, capture_output=True, env=env)
    subprocess.run(["git", "commit", "-m", "init"], cwd=root, check=True, capture_output=True, env=env)
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, check=True, capture_output=True, text=True, env=env).stdout.strip()


class P14LfsAndSecurityTests(unittest.TestCase):
    def test_a10_classify_lfs_pointer_valid_malformed_and_near_match(self) -> None:
        valid_ptr = (
            b"version https://git-lfs.github.com/spec/v1\n"
            b"oid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\n"
            b"size 12345\n"
        )
        self.assertEqual(classify_lfs_pointer(valid_ptr), "lfs_pointer")

        malformed_missing_size = (
            b"version https://git-lfs.github.com/spec/v1\n"
            b"oid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\n"
        )
        self.assertEqual(classify_lfs_pointer(malformed_missing_size), "malformed_lfs_pointer")

        malformed_trailing_js = valid_ptr + b"console.log('injected');\n"
        self.assertEqual(classify_lfs_pointer(malformed_trailing_js), "malformed_lfs_pointer")

        near_match_js = b'const spec = "version https://git-lfs.github.com/spec/v1";\nexport default spec;\n'
        self.assertIsNone(classify_lfs_pointer(near_match_js))

    def test_a10_narrow_lfs_config_accepted_and_dangerous_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            commit = _init_repo(root, {"app.js": b"export function add(a, b) { return a + b; }\n"})
            cfg_path = root / ".git" / "config"
            base_cfg = cfg_path.read_text(encoding="utf-8")

            cfg_path.write_text(base_cfg + "\n[lfs]\n\trepositoryformatversion = 0\n", encoding="utf-8")
            self.assertEqual(resolve_head_commit(root, allowed_roots=[root]), commit)
            inv = inventory_git(root, commit, allowed_roots=[root])
            self.assertEqual(inv.selected_files, 1)

            cfg_path.write_text(base_cfg + "\n[lfs]\n\trepositoryformatversion = 1\n", encoding="utf-8")
            with self.assertRaises(ScopeError):
                inventory_git(root, commit, allowed_roots=[root])

            cfg_path.write_text(
                base_cfg + "\n[lfs]\n\trepositoryformatversion = 0\n\trepositoryformatversion = 0\n",
                encoding="utf-8",
            )
            with self.assertRaises(ScopeError):
                inventory_git(root, commit, allowed_roots=[root])

            cfg_path.write_text(
                base_cfg + "\n[lfs]\n\trepositoryformatversion = 0\n\turl = https://example.invalid\n",
                encoding="utf-8",
            )
            with self.assertRaises(ScopeError):
                inventory_git(root, commit, allowed_roots=[root])

            cfg_path.write_text(
                base_cfg + '\n[filter "lfs"]\n\tsmudge = git-lfs smudge -- %f\n',
                encoding="utf-8",
            )
            with self.assertRaises(ScopeError):
                inventory_git(root, commit, allowed_roots=[root])

    def test_a10_pointer_file_skipped_and_yields_unknown_exposure(self) -> None:
        ptr = (
            b"version https://git-lfs.github.com/spec/v1\n"
            b"oid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\n"
            b"size 9999\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            commit = _init_repo(
                root,
                {
                    "real.js": b"export function ok(x) { return x + 1; }\n",
                    "pointer.js": ptr,
                },
            )
            inv = inventory_git(root, commit, allowed_roots=[root])
            self.assertEqual(inv.selected_files, 1)
            self.assertEqual(inv.skipped.get("lfs_pointer"), 1)
            report = run_unified_audit(inv)
            self.assertIsNone(report["assessment"]["eligible_sloc"])
            self.assertIsNone(report["assessment"]["total_penalty"])

    def test_a07_v02_semantic_recomputation_rejects_forged_totals_and_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            commit = _init_repo(
                root,
                {
                    "bad.js": b"function f(x) {\n  return eval(x);\n  const dead = 1;\n}\n",
                },
            )
            inv = inventory_git(root, commit, allowed_roots=[root])
            report = run_unified_audit(inv)
            validated = validate_v02_report(report)
            self.assertEqual(validated["provenance"], "local_verified_audit")

            imported = validate_v02_report(report, imported=True)
            self.assertEqual(imported["provenance"], "unverified_import")

            forged = copy.deepcopy(report)
            forged["assessment"]["total_penalty"] = "99.999999"
            with self.assertRaises(InputError):
                validate_v02_report(forged)

            forged_exec = copy.deepcopy(report)
            self.assertTrue(len(forged_exec["proposals"]) > 0)
            forged_exec["proposals"][0]["execution_authorized"] = True
            with self.assertRaises(InputError):
                validate_v02_report(forged_exec)

            canary = copy.deepcopy(report)
            canary["limitations"].append("AKIAIOSFODNN7EXAMPLE")
            with self.assertRaises(InputError):
                validate_v02_report(canary)

            md = render_markdown(report, imported=True)
            self.assertIn("unverified_import", md)
            self.assertIn("execution_authorized: false", md)


if __name__ == "__main__":
    unittest.main()
