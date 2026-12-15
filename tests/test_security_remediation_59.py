# @codebase_provenance_JEO
"""Regression tests for strict JSON decoding and active native docs alignment."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aihumanifier.analyzer import analyze_inventory
from aihumanifier.errors import InputError
from aihumanifier.reporting import load_json_file, parse_strict_json_object, render_markdown, to_json_bytes
from tests.helpers import authorized_inventory, make_repository

REPO_ROOT = Path(__file__).resolve().parents[1]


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


class SecurityRemediation59Tests(unittest.TestCase):
    def _sample_report_dict(self) -> dict:
        temporary, root, commit = make_repository({
            "src/sample.js": "function nested(a) { return a ? (a > 1 ? 1 : 2) : 0; }\n",
        })
        self.addCleanup(temporary.cleanup)
        inv = authorized_inventory(root, commit)
        return analyze_inventory(inv, include_asbe=True).to_dict()

    def test_rejects_conflicting_and_identical_duplicate_keys(self) -> None:
        rep = self._sample_report_dict()
        base = json.dumps(rep)

        dup_first_invalid = '{"schema_version": "invalid-first", ' + base[1:]
        dup_last_invalid = base[:-1] + ', "schema_version": "invalid-last"}'
        dup_identical = '{"schema_version": "0.1", ' + base[1:]

        for raw in (dup_first_invalid, dup_last_invalid, dup_identical):
            with self.assertRaisesRegex(InputError, "duplicate object keys"):
                parse_strict_json_object(raw)

        with tempfile.TemporaryDirectory(prefix="aihumanifier-dup-59-") as tmp:
            bad_path = Path(tmp) / "dup.json"
            bad_path.write_text(dup_first_invalid, encoding="utf-8")
            with self.assertRaisesRegex(InputError, "duplicate object keys"):
                load_json_file(bad_path)
            for fmt in ("json", "markdown"):
                proc = _run_cli("report", os.fspath(bad_path), "--format", fmt)
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(proc.stdout, "")

    def test_rejects_nested_and_unicode_escaped_duplicate_keys(self) -> None:
        rep = self._sample_report_dict()
        base = json.dumps(rep)

        dup_unicode_top = '{"\\u0073chema_version": "invalid-first", ' + base[1:]
        with self.assertRaisesRegex(InputError, "duplicate object keys"):
            parse_strict_json_object(dup_unicode_top)

        nested_samples = (
            '{"a": {"k": 1, "k": 2}}',
            '{"a": {"k": 1, "k": 1}}',
            '{"a": {"\\u006b": 1, "k": 2}}',
            '{"items": [{"renderable": false, "\\u0072enderable": true}]}',
            '{"source": {"commit": "a", "commit": "b"}}',
        )
        for raw in nested_samples:
            with self.assertRaisesRegex(InputError, "duplicate object keys"):
                parse_strict_json_object(raw)

        temporary, root, commit = make_repository({"src/a.js": "export const a = 1;\n"})
        self.addCleanup(temporary.cleanup)
        with tempfile.TemporaryDirectory(prefix="aihumanifier-req-59-") as tmp:
            val_raw = '{"schema_version": "0.1", ' + json.dumps({
                "schema_version": "0.1",
                "candidate_commit": commit,
                "results": [],
            })[1:]
            val_path = Path(tmp) / "val.json"
            val_path.write_text(val_raw, encoding="utf-8")
            proc_val = _run_cli("validate", os.fspath(val_path), "--commit", commit)
            self.assertNotEqual(proc_val.returncode, 0)
            self.assertEqual(proc_val.stdout, "")

    def test_malformed_json_non_objects_and_valid_report_compatibility(self) -> None:
        for bad in ("{not json", "[]", '"hello"', "123", '{"a": NaN}', '{"a": Infinity}'):
            with self.assertRaises(InputError):
                parse_strict_json_object(bad)

        rep = self._sample_report_dict()
        with tempfile.TemporaryDirectory(prefix="aihumanifier-valid-59-") as tmp:
            ok_path = Path(tmp) / "ok.json"
            ok_path.write_bytes(to_json_bytes(rep))
            loaded = load_json_file(ok_path)
            self.assertEqual(loaded["schema_version"], "0.1")
            self.assertIn("# AiHumanifier analysis report", render_markdown(loaded))

    def test_cli_json_inputs_use_strict_loader_statically(self) -> None:
        cli_src = (REPO_ROOT / "src" / "aihumanifier" / "cli.py").read_text(encoding="utf-8")
        self.assertIn("load_json_file", cli_src)
        self.assertNotIn("json.loads(", cli_src)

    def test_active_docs_aligned_with_native_windows_execution(self) -> None:
        for doc_path in (
            REPO_ROOT / "README.md",
            REPO_ROOT / "SKILL.md",
            REPO_ROOT / "skills" / "aihumanifier" / "SKILL.md",
            REPO_ROOT / "docs" / "validation.md",
        ):
            text = doc_path.read_text(encoding="utf-8")
            self.assertNotIn("aihumanifier-mcp", text)
            self.assertNotIn("native Windows audit execution is unsupported", text)
            self.assertNotIn("--request /run/request.json", text)


if __name__ == "__main__":
    unittest.main()
