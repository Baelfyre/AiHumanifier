"""Focused regression tests for A15-REMEDIATION-001 lexical fallback reason codes."""

from __future__ import annotations

import copy
import hashlib
import unittest

from aihumanifier.contracts import InventoryResult, SourceUnit
from aihumanifier.errors import InputError
from aihumanifier.js_rules import load_catalog
from aihumanifier.reporting_v02 import validate_v02_report
from aihumanifier.unified import _LEGACY_FALLBACK_REASON_CODES, run_unified_audit


def _inv_for_code(code: bytes, path: str = "src/fallback.js") -> InventoryResult:
    unit = SourceUnit(
        path=path,
        content=code,
        sha256=hashlib.sha256(code).hexdigest(),
        byte_count=len(code),
        whitespace_tokens=len(code.split()),
    )
    return InventoryResult(
        repository_name="synth-a15-rem-001",
        source_commit="1" * 40,
        source_tree="2" * 40,
        mode="full",
        eligible_files=1,
        selected_files=1,
        total_bytes=len(code),
        whitespace_tokens=len(code.split()),
        skipped={},
        budget_limited=False,
        entries=(),
        working_tree_clean_before=True,
        working_tree_clean_after=True,
        working_tree_fingerprint_before="4" * 64,
        working_tree_fingerprint_after="4" * 64,
        units=(unit,),
        source_read_bytes=len(code),
        authorization_scope_id="3" * 64,
    )


class A15LexicalFallbackRemediationTests(unittest.TestCase):
    def test_lexical_fallback_rules_map_to_catalog_reason_codes_and_validate(self) -> None:
        catalog = load_catalog()
        valid_reasons = set(catalog["reason_codes"])
        self.assertEqual(
            _LEGACY_FALLBACK_REASON_CODES,
            {
                "JS-FILE-SIZE-001": "LARGE_FILE_SIZE_SIGNAL",
                "JS-NESTING-001": "DEEP_BRACE_NESTING",
            },
        )
        for reason_code in _LEGACY_FALLBACK_REASON_CODES.values():
            self.assertIn(reason_code, valid_reasons)
        self.assertIn("LEXICAL_FALLBACK_OBSERVED", set(catalog["fact_codes"]))

        # Syntax error forces partial_parse -> lexical fallback; triggers both rules
        code = (
            "function broken(x {\n"
            + "if (x) {\n" * 7
            + "return 1;\n"
            + "}\n" * 7
            + "}\n"
            + ("const a = 1;\n" * 510)
        ).encode("utf-8")
        rep = run_unified_audit(_inv_for_code(code))
        self.assertEqual(rep["inventory"]["files"][0]["parse_status"], "partial_parse")

        by_rule = {obs["rule_id"]: obs["reason_code"] for obs in rep["observations"]}
        self.assertEqual(by_rule.get("JS-FILE-SIZE-001"), "LARGE_FILE_SIZE_SIGNAL")
        self.assertEqual(by_rule.get("JS-NESTING-001"), "DEEP_BRACE_NESTING")
        for obs in rep["observations"]:
            self.assertEqual(obs["scope_identity"], "module:src/fallback.js")
            self.assertEqual(obs["facts"], [{"fact_code": "LEXICAL_FALLBACK_OBSERVED", "value": True}])

        validated = validate_v02_report(rep)
        self.assertEqual(validated["schema_version"], "0.2")

    def test_unknown_and_legacy_unregistered_reason_codes_remain_rejected(self) -> None:
        code = ("function broken(x {\n" + ("const a = 1;\n" * 510)).encode("utf-8")
        rep = run_unified_audit(_inv_for_code(code))
        self.assertGreaterEqual(len(rep["observations"]), 1)

        for bad_code in ("STRUCTURAL_ADVISORY", "UNREGISTERED_FAKE_CODE"):
            tampered = copy.deepcopy(rep)
            tampered["observations"][0]["reason_code"] = bad_code
            with self.assertRaisesRegex(InputError, "unknown reason_code"):
                validate_v02_report(tampered)
            with self.assertRaisesRegex(InputError, "unknown reason_code"):
                validate_v02_report(tampered, imported=True)

    def test_unknown_fact_code_and_invalid_scope_identity_remain_rejected(self) -> None:
        code = ("function broken(x {\n" + ("const a = 1;\n" * 510)).encode("utf-8")
        rep = run_unified_audit(_inv_for_code(code))
        self.assertGreaterEqual(len(rep["observations"]), 1)

        bad_fact = copy.deepcopy(rep)
        bad_fact["observations"][0]["facts"] = [{"fact_code": "UNREGISTERED_FACT", "value": True}]
        with self.assertRaisesRegex(InputError, "unknown fact_code"):
            validate_v02_report(bad_fact)
        with self.assertRaisesRegex(InputError, "unknown fact_code"):
            validate_v02_report(bad_fact, imported=True)

        bad_scope = copy.deepcopy(rep)
        bad_scope["observations"][0]["scope_identity"] = "file:src/fallback.js"
        with self.assertRaisesRegex(InputError, "scope_identity"):
            validate_v02_report(bad_scope)
        with self.assertRaisesRegex(InputError, "scope_identity"):
            validate_v02_report(bad_scope, imported=True)
