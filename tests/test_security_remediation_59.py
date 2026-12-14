# @codebase_provenance_JEO
"""Regression tests for AIHUMANIFIER-SECURITY-REMEDIATION-59 (SEC-58-001, SEC-58-002)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aihumanifier.analyzer import analyze_inventory
from aihumanifier.errors import InputError
from aihumanifier.reporting import load_json_file, parse_strict_json_object, render_markdown, to_json_bytes
from tests.helpers import authorized_inventory, make_repository, make_request

REPO_ROOT = Path(__file__).resolve().parents[1]


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.fspath(REPO_ROOT / "src") + os.pathsep + os.fspath(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-m", "aihumanifier", *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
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

        # 1. Conflicting top-level duplicate: first invalid, last valid
        dup_first_invalid = '{"schema_version": "invalid-first", ' + base[1:]
        # 2. Conflicting top-level duplicate: first valid, last invalid
        dup_last_invalid = base[:-1] + ', "schema_version": "invalid-last"}'
        # 3. Identical duplicate key/value pair
        dup_identical = '{"schema_version": "0.1", ' + base[1:]

        for raw in (dup_first_invalid, dup_last_invalid, dup_identical):
            with self.assertRaisesRegex(InputError, "duplicate object keys"):
                parse_strict_json_object(raw)

        # Verify load_json_file and CLI report both fail closed with zero stdout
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

        # Top-level Unicode-escaped equivalent ("schema_version" == "\u0073chema_version")
        dup_unicode_top = '{"\\u0073chema_version": "invalid-first", ' + base[1:]
        with self.assertRaisesRegex(InputError, "duplicate object keys"):
            parse_strict_json_object(dup_unicode_top)

        # Nested duplicate inside object and inside array-of-objects (ASBE segment)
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

        # Duplicate keys in authorization request JSON and validation manifest JSON
        temporary, root, commit = make_repository({"src/a.js": "export const a = 1;\n"})
        self.addCleanup(temporary.cleanup)
        with tempfile.TemporaryDirectory(prefix="aihumanifier-req-59-") as tmp:
            req = make_request(root, commit, report=Path(tmp) / "out.json")
            req_raw = '{"schema_version": "0.0", ' + json.dumps(req)[1:]
            req_path = Path(tmp) / "req.json"
            req_path.write_text(req_raw, encoding="utf-8")
            proc = _run_cli(
                "audit",
                "--request", os.fspath(req_path),
                "--root", os.fspath(root),
                "--commit", commit,
                "--allowed-root", os.fspath(root),
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, "")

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

    def test_mcp_server_uses_strict_json_parser_statically(self) -> None:
        mcp_src = (REPO_ROOT / "src" / "aihumanifier" / "mcp_server.py").read_text(encoding="utf-8")
        self.assertIn("parse_strict_json_object", mcp_src)
        self.assertNotIn("json.loads(", mcp_src)

    def test_runtime_docs_include_noexec_in_all_tmpfs_examples(self) -> None:
        doc_paths = (
            REPO_ROOT / "docs" / "validation.md",
            REPO_ROOT / "docs" / "security-and-privacy.md",
            REPO_ROOT / "README.md",
            REPO_ROOT / "SKILL.md",
            REPO_ROOT / "skills" / "aihumanifier" / "SKILL.md",
        )
        found_refs = 0
        for doc_path in doc_paths:
            text = doc_path.read_text(encoding="utf-8")
            matches = re.findall(r"/tmp:[^\s`'\"]+", text)
            self.assertTrue(matches, f"expected /tmp: tmpfs reference in {doc_path}")
            for match in matches:
                found_refs += 1
                self.assertEqual(match, "/tmp:rw,nosuid,nodev,noexec,size=128m", f"in {doc_path}: {match}")
        self.assertGreaterEqual(found_refs, 6)


if __name__ == "__main__":
    unittest.main()
