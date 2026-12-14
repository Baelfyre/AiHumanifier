# @codebase_provenance_JEO
"""Systematic bounded adversarial tests for AIHUMANIFIER-SECURITY-REMEDIATION-63 (SEC-62-001)."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aihumanifier.analyzer import analyze_inventory, refinement_plan
from aihumanifier.comparison import compare_prediction_reports
from aihumanifier.context_qualification import qualify_context
from aihumanifier.errors import InputError, ScopeError
from aihumanifier.inventory import inventory_git
from aihumanifier.mcp_server import MAX_MCP_INPUT_BYTES, _utf8_byte_len
from aihumanifier.reporting import (
    MAX_JSON_NESTING_DEPTH,
    MAX_JSON_NODE_COUNT,
    MAX_REPORT_BYTES,
    load_json_file,
    parse_strict_json_object,
    render_markdown,
    sanitize_report_data,
    to_json_bytes,
    validate_report_document,
)
from aihumanifier.validation import summarize_validation_manifest
from tests.helpers import make_repository, make_request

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


def _nested_array_json(depth: int) -> str:
    # depth=1 -> {"a": 1}; depth=2 -> {"a": [1]}; depth=k -> {"a": [ ... 1 ... ]} (k-1 brackets)
    if depth <= 1:
        return '{"a": 1}'
    brackets = depth - 1
    return '{"a":' + ("[" * brackets) + "1" + ("]" * brackets) + "}"


def _nested_object_json(depth: int) -> str:
    if depth <= 1:
        return '{"a": 1}'
    inner = "1"
    for idx in range(depth):
        inner = f'{{"k{idx}": {inner}}}'
    return inner


def _nested_mixed_json(depth: int) -> str:
    if depth <= 1:
        return '{"a": 1}'
    inner = "1"
    for idx in range(depth - 1):
        if idx % 2 == 0:
            inner = f"[{inner}]"
        else:
            inner = f'{{"m{idx}": {inner}}}'
    return f'{{"root": {inner}}}' if depth > 2 else f"[{inner}]"


class SecurityRemediation63Tests(unittest.TestCase):
    def test_nesting_below_at_and_above_limit_arrays_objects_mixed(self) -> None:
        # Below and at MAX_JSON_NESTING_DEPTH pass parse_strict_json_object & sanitize_report_data
        for depth in (MAX_JSON_NESTING_DEPTH - 1, MAX_JSON_NESTING_DEPTH):
            for builder in (_nested_array_json, _nested_object_json):
                raw = builder(depth)
                parsed = parse_strict_json_object(raw)
                sanitized = sanitize_report_data(parsed)
                self.assertIsInstance(sanitized, dict)

        # Above MAX_JSON_NESTING_DEPTH (and 1000 / 1200) fail cleanly with InputError / ScopeError
        for bad_depth in (MAX_JSON_NESTING_DEPTH + 1, 1000, 1200):
            for builder in (_nested_array_json, _nested_object_json):
                raw = builder(bad_depth)
                with self.assertRaises(InputError):
                    parse_strict_json_object(raw)

        # Mixed nested structure at depth 33 fails in parser and in direct Python API sanitizer
        mixed_over = _nested_mixed_json(MAX_JSON_NESTING_DEPTH + 1)
        self.assertTrue(mixed_over.startswith("{"))
        with self.assertRaises(InputError):
            parse_strict_json_object(mixed_over)
        deep_py = json.loads(mixed_over)
        with self.assertRaises(ScopeError):
            sanitize_report_data(deep_py)

    def test_cli_report_depth_1000_controlled_no_traceback_or_output(self) -> None:
        for depth in (MAX_JSON_NESTING_DEPTH + 1, 1000):
            raw = _nested_array_json(depth)
            with tempfile.TemporaryDirectory(prefix="aihumanifier-deep-63-") as tmp:
                in_path = Path(tmp) / f"deep_{depth}.json"
                in_path.write_text(raw, encoding="utf-8")
                with self.assertRaises(InputError):
                    load_json_file(in_path)
                for fmt in ("json", "markdown"):
                    out_path = Path(tmp) / f"out_{depth}.{fmt}"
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
                    self.assertNotIn("RecursionError", proc.stderr)
                    self.assertFalse(out_path.exists())

    def test_wide_objects_and_arrays_enforce_node_budget(self) -> None:
        # Explicit bounded node count check for wide object and wide array
        wide_obj_raw = "{" + ", ".join(f'"k{i}": {i}' for i in range(100)) + "}"
        wide_arr_raw = '{"items": [' + ", ".join(str(i) for i in range(100)) + "]}"
        self.assertIsInstance(parse_strict_json_object(wide_obj_raw, max_nodes=200), dict)
        with self.assertRaisesRegex(InputError, "node count"):
            parse_strict_json_object(wide_obj_raw, max_nodes=50)
        with self.assertRaisesRegex(InputError, "node count"):
            parse_strict_json_object(wide_arr_raw, max_nodes=50)

        wide_py = {"items": list(range(100))}
        with self.assertRaisesRegex(ScopeError, "oversized structure"):
            sanitize_report_data(wide_py, max_nodes=50)

    def test_circular_direct_api_inputs_rejected(self) -> None:
        circ_dict: dict = {}
        circ_dict["self"] = circ_dict
        with self.assertRaisesRegex(ScopeError, "circular"):
            sanitize_report_data(circ_dict)
        with self.assertRaisesRegex(ScopeError, "circular"):
            to_json_bytes(circ_dict)
        with self.assertRaisesRegex(ScopeError, "circular"):
            render_markdown(circ_dict)

        circ_list: list = []
        circ_list.append(circ_list)
        with self.assertRaisesRegex(ScopeError, "circular"):
            sanitize_report_data({"a": circ_list})

        # Shared non-circular DAG reference is allowed (not circular)
        shared = {"k": "v"}
        dag = {"left": shared, "right": shared}
        self.assertEqual(sanitize_report_data(dag), dag)

    def test_oversized_duplicate_surrogate_numeric_and_malformed_matrix(self) -> None:
        # Oversized input for report and MCP budgets
        oversized_report = '{"a": "' + ("x" * MAX_REPORT_BYTES) + '"}'
        with self.assertRaises(ScopeError):
            parse_strict_json_object(oversized_report)
        oversized_mcp = '{"a": "' + ("x" * MAX_MCP_INPUT_BYTES) + '"}'
        with self.assertRaises(ScopeError):
            parse_strict_json_object(oversized_mcp, max_bytes=MAX_MCP_INPUT_BYTES)

        # Oversized output
        with self.assertRaises(ScopeError):
            to_json_bytes({"items": "x" * (MAX_REPORT_BYTES + 10)})

        # Duplicate keys (top-level, nested, Unicode-escaped)
        for dup in (
            '{"a": 1, "a": 2}',
            '{"a": {"b": 1, "b": 1}}',
            '{"a": [{"\\u0062": 1, "b": 2}]}',
        ):
            with self.assertRaisesRegex(InputError, "duplicate"):
                parse_strict_json_object(dup)

        # Lone Unicode surrogates
        for surr in ('{"a\\uD800": 1}', '{"a": "x\\uDFFF"}', '{"a": {"b": "\\uDC00\\uD800"}}'):
            with self.assertRaisesRegex(InputError, "surrogate"):
                parse_strict_json_object(surr)

        # Non-finite and overflowed numeric literals (1e500 -> inf)
        for num_bad in ('{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}', '{"a": 1e500}', '{"a": -1e500}'):
            with self.assertRaises(InputError):
                parse_strict_json_object(num_bad)

        # Malformed and truncated JSON
        for malformed in ('{"a": [1, 2', "{bad", "", "[]", '"str"'):
            with self.assertRaises(InputError):
                parse_strict_json_object(malformed)

        # Controlled MCP UTF-8 helper check
        with self.assertRaises(InputError):
            _utf8_byte_len('{"a": "\ud800"}')

    def test_valid_unicode_and_all_producer_reports_compatible(self) -> None:
        # Valid multilingual & supplementary Unicode
        parsed_uni = parse_strict_json_object('{"msg": "café 日本語 🚀 \\uD83D\\uDE00"}')
        self.assertEqual(parsed_uni["msg"], "café 日本語 🚀 😀")

        # Full producer pipeline compatibility
        temporary, root, commit = make_repository({
            "src/café_日本語_🚀.js": "function nested(a) { return a ? (a > 1 ? 1 : 2) : 0; }\n",
        })
        self.addCleanup(temporary.cleanup)
        req = make_request(root, commit)
        req["synthetic_render_qualification"] = {
            "mode": "in_memory_metrics_only",
            "path": "src/café_日本語_🚀.js",
            "start_byte": 0,
            "byte_budget": 4096,
        }
        inv = inventory_git(root, commit, authorization=req, allowed_roots=[root])
        report = analyze_inventory(inv, include_asbe=True)
        rep_dict = report.to_dict()
        rep_dict["asbe"]["context_qualification"] = qualify_context(inv, req, root, commit)
        plan_dict = refinement_plan(report)
        val_dict = summarize_validation_manifest({
            "schema_version": "0.1",
            "candidate_commit": commit,
            "results": [{"id": "unit", "command": "python3 -m unittest", "status": "passed", "exit_code": 0}],
        })
        comp_dict = compare_prediction_reports(
            {"schema_version": "0.1", "source_commit": commit, "detectors": [{"id": "d1", "predictions": []}]},
            {"schema_version": "0.1", "source_commit": commit, "detectors": [{"id": "d2", "predictions": []}]},
        )

        for doc in (rep_dict, plan_dict, val_dict, comp_dict):
            raw_bytes = to_json_bytes(doc)
            parsed = parse_strict_json_object(raw_bytes.decode("utf-8"))
            self.assertIsInstance(validate_report_document(parsed), dict)

        md = render_markdown(rep_dict)
        self.assertIn("café", md)
        self.assertIn("日本語", md)
        self.assertIn("🚀", md)
        self.assertEqual(MAX_JSON_NODE_COUNT, 250_000)


if __name__ == "__main__":
    unittest.main()
