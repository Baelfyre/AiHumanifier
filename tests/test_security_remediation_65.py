# @codebase_provenance_JEO
"""Regression tests for AIHUMANIFIER-SECURITY-REMEDIATION-65 (SEC-64-001)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aihumanifier.analyzer import analyze_inventory
from aihumanifier.errors import InputError, ScopeError
from aihumanifier.mcp_server import MAX_MCP_INPUT_BYTES, _json_size
from aihumanifier.reporting import (
    load_json_file,
    parse_strict_json_object,
    render_markdown,
    sanitize_report_data,
    to_json_bytes,
)
from tests.helpers import authorized_inventory, make_repository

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


class SecurityRemediation65Tests(unittest.TestCase):
    def test_python_int_max_str_digits_limit_preserved_and_translated(self) -> None:
        max_digits = sys.get_int_max_str_digits()
        self.assertGreaterEqual(max_digits, 4300)

        # Positive and negative 4300-digit integers accepted by parser and sanitizer
        for sign in ("", "-"):
            ok_raw = f'{{"n": {sign}{"9" * max_digits}}}'
            parsed = parse_strict_json_object(ok_raw)
            sanitized = sanitize_report_data(parsed)
            self.assertEqual(sanitized["n"], parsed["n"])

        # 4301 and 5000-digit positive/negative integers rejected with controlled InputError
        for digits in (max_digits + 1, 5000):
            for sign in ("", "-"):
                bad_raw = f'{{"n": {sign}{"9" * digits}}}'
                with self.assertRaises(InputError):
                    parse_strict_json_object(bad_raw)

                # Nested object and array placements
                for nested in (
                    f'{{"outer": {{"inner": {sign}{"9" * digits}}}}}',
                    f'{{"items": [1, {sign}{"9" * digits}]}}',
                ):
                    with self.assertRaises(InputError):
                        parse_strict_json_object(nested)

    def test_direct_api_serialization_of_oversized_integers_rejected(self) -> None:
        for big in (10**5000, -(10**5000)):
            with self.assertRaisesRegex(ScopeError, "oversized integer"):
                sanitize_report_data({"n": big})
            with self.assertRaisesRegex(ScopeError, "oversized integer"):
                to_json_bytes({"n": big})
            with self.assertRaisesRegex(ScopeError, "oversized integer"):
                render_markdown({"n": big})
            with self.assertRaisesRegex(ScopeError, "invalid value"):
                _json_size({"n": big})

    def test_cli_report_oversized_integers_controlled_no_traceback_or_output(self) -> None:
        max_digits = sys.get_int_max_str_digits()
        for digits in (max_digits + 1, 5000):
            for sign in ("", "-"):
                raw = f'{{"n": {sign}{"9" * digits}}}'
                with tempfile.TemporaryDirectory(prefix="aihumanifier-int-65-") as tmp:
                    in_path = Path(tmp) / f"int_{digits}.json"
                    in_path.write_text(raw, encoding="utf-8")

                    with self.assertRaises(InputError):
                        load_json_file(in_path)

                    for fmt in ("json", "markdown"):
                        out_path = Path(tmp) / f"out_{digits}.{fmt}"
                        proc = _run_cli(
                            "report",
                            os.fspath(in_path),
                            "--format",
                            fmt,
                            "--output",
                            os.fspath(out_path),
                        )
                        self.assertEqual(proc.returncode, 2)
                        self.assertEqual(proc.stdout, "")
                        self.assertNotIn("Traceback", proc.stderr)
                        self.assertNotIn("ValueError", proc.stderr)
                        self.assertFalse(out_path.exists())

    def test_shared_mcp_path_and_explicit_errors_preserved(self) -> None:
        max_digits = sys.get_int_max_str_digits()
        with self.assertRaises(InputError):
            parse_strict_json_object(f'{{"n": {"9" * (max_digits + 1)}}}', max_bytes=MAX_MCP_INPUT_BYTES)

        # Explicit application errors from hooks remain preserved
        with self.assertRaisesRegex(InputError, "duplicate object keys"):
            parse_strict_json_object('{"a": 1, "a": 2}', max_bytes=MAX_MCP_INPUT_BYTES)
        with self.assertRaisesRegex(InputError, "unsupported constant"):
            parse_strict_json_object('{"a": NaN}', max_bytes=MAX_MCP_INPUT_BYTES)
        with self.assertRaisesRegex(InputError, "surrogate"):
            parse_strict_json_object('{"a": "\\uD800"}', max_bytes=MAX_MCP_INPUT_BYTES)

    def test_valid_integers_and_existing_reports_compatible(self) -> None:
        temporary, root, commit = make_repository({
            "src/sample.js": "function nested(a) { return a ? (a > 1 ? 1 : 2) : 0; }\n",
        })
        self.addCleanup(temporary.cleanup)
        inv = authorized_inventory(root, commit)
        rep_dict = analyze_inventory(inv, include_asbe=True).to_dict()
        raw_bytes = to_json_bytes(rep_dict)
        with tempfile.TemporaryDirectory(prefix="aihumanifier-ok-65-") as tmp:
            p = Path(tmp) / "ok.json"
            p.write_bytes(raw_bytes)
            loaded = load_json_file(p)
            self.assertEqual(loaded["schema_version"], "0.1")
            self.assertIn("# AiHumanifier analysis report", render_markdown(loaded))
            self.assertGreater(_json_size(loaded), 0)


if __name__ == "__main__":
    unittest.main()
