# @codebase_provenance_JEO

from __future__ import annotations

import hashlib
import json
import unittest
from importlib.util import find_spec
from unittest.mock import patch

from aihumanifier.analyzer import analyze_inventory, refinement_plan
from aihumanifier.contracts import InventoryEntry, InventoryResult, SourceUnit
from aihumanifier.tree_sitter_adapter import MAX_PARSE_BYTES, analyze_javascript_ast


def unit(source: bytes, path: str = "src/sample.js") -> SourceUnit:
    return SourceUnit(
        path=path,
        content=source,
        sha256=hashlib.sha256(source).hexdigest(),
        byte_count=len(source),
        whitespace_tokens=len(source.decode("utf-8", errors="replace").split()),
    )


def inventory(source: bytes) -> InventoryResult:
    item = unit(source)
    entry = InventoryEntry(item.path, item.sha256, item.byte_count, item.whitespace_tokens)
    commit = "a" * 40
    tree = "b" * 40
    return InventoryResult(
        repository_name="synthetic",
        source_commit=commit,
        source_tree=tree,
        mode="full",
        eligible_files=1,
        selected_files=1,
        total_bytes=item.byte_count,
        whitespace_tokens=item.whitespace_tokens,
        skipped={},
        budget_limited=False,
        entries=(entry,),
        working_tree_clean_before=True,
        working_tree_clean_after=True,
        working_tree_fingerprint_before="c" * 64,
        working_tree_fingerprint_after="c" * 64,
        units=(item,),
    )


class AnalyzerTests(unittest.TestCase):
    @unittest.skipUnless(find_spec("tree_sitter") and find_spec("tree_sitter_javascript"), "syntax extra not installed")
    def test_ast_nested_ternary_and_crlf_unicode_offsets(self) -> None:
        source = 'const label = "世界";\r\nconst value = foo ? foo : bar ? baz : qux;\r\n'.encode("utf-8")
        summary, findings = analyze_javascript_ast(unit(source))
        self.assertEqual(summary.status, "ok")
        nested = [finding for finding in findings if finding.rule_id == "JS-COMPLEXITY-001"]
        self.assertEqual(len(nested), 1)
        self.assertEqual(nested[0].start_line, 2)
        self.assertIn(b"?", source[nested[0].start_byte : nested[0].end_byte])
        self.assertEqual(nested[0].evidence_kind, "ast")

    @unittest.skipUnless(find_spec("tree_sitter") and find_spec("tree_sitter_javascript"), "syntax extra not installed")
    def test_exact_repeated_statement_and_context_exception(self) -> None:
        source = (
            b"function run() {\r\n"
            b"  log('same');\r\n"
            b"  log('same');\r\n"
            b"}\r\n"
            b"if (ready) {\r\n  log('branch');\r\n} else {\r\n  log('branch');\r\n}\r\n"
        )
        summary, findings = analyze_javascript_ast(unit(source))
        self.assertEqual(summary.status, "ok")
        duplicates = [finding for finding in findings if finding.rule_id == "JS-REDUNDANCY-001"]
        self.assertEqual(len(duplicates), 1)
        self.assertEqual(duplicates[0].start_line, 3)
        self.assertIn("security checks", duplicates[0].exceptions)

    @unittest.skipUnless(find_spec("tree_sitter") and find_spec("tree_sitter_javascript"), "syntax extra not installed")
    def test_parse_error_is_explicit_and_suppresses_ast_findings(self) -> None:
        summary, findings = analyze_javascript_ast(unit(b"const value = ;\n"))
        self.assertEqual(summary.status, "partial_parse")
        self.assertEqual(findings, ())
        self.assertTrue(summary.has_parse_errors)

    def test_missing_parser_and_size_limit_are_explicit_lexical_fallbacks(self) -> None:
        with patch("aihumanifier.tree_sitter_adapter._load_parser", side_effect=ImportError("missing")):
            summary, findings = analyze_javascript_ast(unit(b"const x = 1;\n"))
        self.assertEqual(summary.status, "lexical_fallback")
        self.assertEqual(findings, ())
        oversized = unit(b"x" * (MAX_PARSE_BYTES + 1))
        summary, _ = analyze_javascript_ast(oversized)
        self.assertEqual(summary.status, "lexical_fallback")

    @unittest.skipUnless(find_spec("tree_sitter") and find_spec("tree_sitter_javascript"), "syntax extra not installed")
    def test_tree_depth_limit_is_explicit(self) -> None:
        source = b"(" * 250 + b"1" + b")" * 250
        summary, findings = analyze_javascript_ast(unit(source))
        self.assertEqual(summary.status, "depth_limit")
        self.assertEqual(findings, ())

    def test_report_and_plan_never_contain_source_or_detector_feedback(self) -> None:
        source = b"function uniqueSourceMarker() { return 1 ? 2 : 3; }\n"
        report = analyze_inventory(inventory(source))
        serialized = json.dumps(report.to_dict())
        plan = json.dumps(refinement_plan(report))
        self.assertNotIn("uniqueSourceMarker", serialized)
        self.assertNotIn("uniqueSourceMarker", plan)
        self.assertIn('"detector_feedback_used": false', plan)
        self.assertNotIn("scores", plan)
        self.assertEqual(report.source_commit, "a" * 40)


if __name__ == "__main__":
    unittest.main()

