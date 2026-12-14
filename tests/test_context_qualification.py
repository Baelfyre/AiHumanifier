# @codebase_provenance_JEO

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from aihumanifier.analyzer import analyze_inventory
from aihumanifier.authorization import build_audit_scope
from aihumanifier.context_qualification import qualify_context
from aihumanifier.errors import InputError, ScopeError
from aihumanifier.inventory import inventory_git
from tests.helpers import make_repository

REPO_ROOT = Path(__file__).resolve().parents[1]


class ContextQualificationTests(unittest.TestCase):
    def test_scoped_metrics_and_rejections(self) -> None:
        temp, root, commit = make_repository(
            {
                "src/a.js": "function helper(x) { return x + 1; }\nfunction target(x) { return helper(x); }\n",
                "outside.js": "const ignored = 3;",
            }
        )
        self.addCleanup(temp.cleanup)
        scope = build_audit_scope(root, commit, include_paths=["src"])
        start_byte = len(b"function helper(x) { return x + 1; }\n")

        inv = inventory_git(root, commit, include_paths=["src"], allowed_roots=[root])
        metrics = qualify_context(inv, path="src/a.js", start_byte=start_byte, byte_budget=4096, scope=scope)
        self.assertEqual(metrics["selected_blocks"], 2)
        self.assertEqual(metrics["count_kind"], "estimated")
        self.assertFalse(metrics["model_delivery"])
        self.assertEqual(metrics, qualify_context(inv, path="src/a.js", start_byte=start_byte, byte_budget=4096, scope=scope))

        other_scope = build_audit_scope(root, commit, include_paths=["."])
        with self.assertRaises(ScopeError):
            qualify_context(inv, path="src/a.js", start_byte=start_byte, byte_budget=4096, scope=other_scope)
        with self.assertRaises(InputError):
            qualify_context(inv, path="src/a.js", start_byte=start_byte, byte_budget=1, scope=scope)
        with self.assertRaises(ScopeError):
            qualify_context(inv, path="outside.js", start_byte=0, byte_budget=4096, scope=scope)

    def test_cli_asbe_sanitized_no_source_leakage(self) -> None:
        temp, root, commit = make_repository(
            {"src/a.js": "function helper(x) { return x + 1; }\nfunction target(x) { return helper(x); }\n"}
        )
        self.addCleanup(temp.cleanup)
        out_json = root.parent / "run" / "asbe-report.json"
        env = dict(os.environ)
        env["PYTHONPATH"] = os.fspath(REPO_ROOT / "src")
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "aihumanifier",
                "audit",
                "--root",
                os.fspath(root),
                "--commit",
                commit,
                "--allowed-root",
                os.fspath(root),
                "--asbe",
                "--output",
                os.fspath(out_json),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        output = out_json.read_text(encoding="utf-8")
        self.assertNotIn("function target", output)
        self.assertNotIn("return helper", output)
        parsed = json.loads(output)
        self.assertTrue(parsed["asbe"]["enabled"])
        self.assertTrue(parsed["asbe"]["coverage_verified_all"])
        self.assertGreaterEqual(parsed["asbe"]["total_blocks"], 2)


if __name__ == "__main__":
    unittest.main()
