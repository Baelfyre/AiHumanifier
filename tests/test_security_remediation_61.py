# @codebase_provenance_JEO
"""Regression tests for AIHUMANIFIER-SECURITY-REMEDIATION-61 (SEC-60-001)."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aihumanifier.analyzer import analyze_inventory
from aihumanifier.errors import InputError, ScopeError
from aihumanifier.mcp_server import _utf8_byte_len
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


class SecurityRemediation61Tests(unittest.TestCase):
    def _sample_report_dict(self) -> dict:
        temporary, root, commit = make_repository({
            "src/sample.js": "function nested(a) { return a ? (a > 1 ? 1 : 2) : 0; }\n",
        })
        self.addCleanup(temporary.cleanup)
        inv = authorized_inventory(root, commit)
        return analyze_inventory(inv, include_asbe=True).to_dict()

    def test_rejects_lone_surrogates_in_keys_and_values(self) -> None:
        rep = self._sample_report_dict()
        base = json.dumps(rep)

        # Escaped lone high/low surrogates and reversed surrogate pair in JSON text
        escaped_cases = (
            '{"bad\\uD800key": 1}',
            '{"bad\\uDBFFkey": 1}',
            '{"bad\\uDC00key": 1}',
            '{"bad\\uDFFFkey": 1}',
            '{"nested": {"inner\\uD800": "ok"}}',
            '{"nested": {"k": "val\\uD800"}}',
            '{"nested": ["ok", {"arr\\uDFFF": "v"}]}',
            '{"nested": {"reversed": "\\uDC00\\uD800"}}',
            base.replace('"src/sample.js"', '"src/\\uD800.js"'),
            base.replace('"src/sample.js"', '"src/\\uDFFF.js"'),
        )
        for raw in escaped_cases:
            with self.assertRaisesRegex(InputError, "surrogate"):
                parse_strict_json_object(raw)

        # Direct in-memory Python lone surrogates at sanitization/serialization/render boundaries
        for bad_str in ("src/\ud800.js", "src/\udfff.js", "\udc00\ud800"):
            with self.assertRaisesRegex(ScopeError, "surrogate"):
                sanitize_report_data({"path": bad_str})
            with self.assertRaisesRegex(ScopeError, "surrogate"):
                sanitize_report_data({bad_str: "value"})

            bad_rep = copy.deepcopy(rep)
            bad_rep["files"][0]["path"] = bad_str
            with self.assertRaisesRegex(ScopeError, "surrogate"):
                to_json_bytes(bad_rep)
            with self.assertRaisesRegex(ScopeError, "surrogate"):
                render_markdown(bad_rep)

    def test_cli_report_rejects_lone_surrogates_without_traceback_or_partial_output(self) -> None:
        rep = self._sample_report_dict()
        for esc in ("\\uD800", "\\uDFFF"):
            raw = json.dumps(rep).replace('"src/sample.js"', f'"src/{esc}.js"')
            with tempfile.TemporaryDirectory(prefix="aihumanifier-surr-61-") as tmp:
                in_path = Path(tmp) / "surrogate.json"
                in_path.write_text(raw, encoding="utf-8")

                with self.assertRaisesRegex(InputError, "surrogate"):
                    load_json_file(in_path)

                for fmt in ("json", "markdown"):
                    out_path = Path(tmp) / f"out.{fmt}"
                    proc = _run_cli(
                        "report",
                        os.fspath(in_path),
                        "--format",
                        fmt,
                        "--output",
                        os.fspath(out_path),
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertEqual(proc.stdout, "")
                    self.assertNotIn("Traceback", proc.stderr)
                    self.assertNotIn("UnicodeEncodeError", proc.stderr)
                    self.assertFalse(out_path.exists())

    def test_preserves_valid_surrogate_pairs_and_multilingual_unicode(self) -> None:
        # Valid JSON surrogate pairs (\uD83D\uDE00 -> 😀, \uD834\uDD1E -> 𝄞)
        parsed = parse_strict_json_object('{"emoji": "\\uD83D\\uDE00", "clef": "\\uD834\\uDD1E", "jp": "日本語"}')
        self.assertEqual(parsed["emoji"], "😀")
        self.assertEqual(parsed["clef"], "𝄞")
        self.assertEqual(parsed["jp"], "日本語")

        # End-to-end synthetic repo with valid multilingual BMP + supplementary-plane path
        unicode_rel = "src/café_日本語_🚀.js"
        temporary, root, commit = make_repository({
            unicode_rel: "function nested(a) { return a ? (a > 1 ? 1 : 2) : 0; }\n",
        })
        self.addCleanup(temporary.cleanup)
        inv = authorized_inventory(root, commit)
        rep = analyze_inventory(inv, include_asbe=True).to_dict()

        json_bytes = to_json_bytes(rep)
        with tempfile.TemporaryDirectory(prefix="aihumanifier-uni-61-") as tmp:
            p = Path(tmp) / "valid_unicode.json"
            p.write_bytes(json_bytes)
            loaded = load_json_file(p)
            self.assertEqual(loaded["files"][0]["path"], unicode_rel)
            md = render_markdown(loaded)
            self.assertIn("café", md)
            self.assertIn("日本語", md)
            self.assertIn("🚀", md)

    def test_adjacent_unicode_mcp_and_malformed_json_boundaries(self) -> None:
        # MCP UTF-8 byte length helper rejects lone surrogates cleanly with InputError
        with self.assertRaises(InputError):
            _utf8_byte_len('{"a": "\ud800"}')
        self.assertEqual(_utf8_byte_len('{"a": "🚀"}'), 13)

        # Duplicate keys, non-finite constants, malformed JSON, and deep nesting still fail cleanly
        for bad in (
            '{"a": 1, "a": 2}',
            '{"a": NaN}',
            '{"a": Infinity}',
            "{bad",
            "[" * 1200 + "1" + "]" * 1200,
        ):
            with self.assertRaises(InputError):
                parse_strict_json_object(bad)


if __name__ == "__main__":
    unittest.main()
