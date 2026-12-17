"""Contract tests for A15.1 JS-SEC-002 catalog alignment and HTML sink detection."""

from __future__ import annotations

import hashlib
import unittest

from aihumanifier.contracts import InventoryResult, SourceUnit
from aihumanifier.js_rules import load_catalog
from aihumanifier.reporting_v02 import validate_v02_report
from aihumanifier.unified import run_unified_audit


def _inv_for_code(code: bytes, path: str = "src/sample.js") -> InventoryResult:
    unit = SourceUnit(
        path=path,
        content=code,
        sha256=hashlib.sha256(code).hexdigest(),
        byte_count=len(code),
        whitespace_tokens=len(code.split()),
    )
    return InventoryResult(
        repository_name="synth-a15-sec-002",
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


def _sec002_observations(code: bytes) -> list[dict]:
    rep = run_unified_audit(_inv_for_code(code))
    validate_v02_report(rep)
    return [o for o in rep["observations"] if o["rule_id"] == "JS-SEC-002"]


class A15JsSec002ContractTests(unittest.TestCase):
    def test_catalog_entry_documents_all_five_sinks_and_machine_contract(self) -> None:
        load_catalog.cache_clear()
        catalog = load_catalog()
        rule = catalog["_rules_by_id"]["JS-SEC-002"]
        self.assertEqual(rule["status"], "active")
        self.assertEqual(rule["default_disposition"], "advisory")
        self.assertEqual(rule["default_severity"], "informational")

        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "document.writeln"):
            self.assertIn(sink, rule["explanation"])
            self.assertIn(sink, rule["applicability"])
        self.assertIn("member_expression", rule["applicability"])
        self.assertIn("subscript_expression", rule["applicability"])

        contract = rule["applicability_contract"]
        self.assertEqual(contract["syntax_form"], "direct_dot_member_expression")
        self.assertEqual(contract["excluded_syntax_forms"], ["computed_subscript_expression"])
        self.assertEqual(
            contract["assignment_sinks"],
            {
                "properties": ["innerHTML", "outerHTML"],
                "receiver": "any_member_expression",
                "excluded_rhs_ast_types": ["string", "number"],
            },
        )
        self.assertEqual(
            contract["call_sinks"],
            [
                {
                    "property": "insertAdjacentHTML",
                    "receiver": "any_member_expression",
                    "excluded_arg_ast_types": [],
                    "min_arguments": 0,
                },
                {
                    "properties": ["write", "writeln"],
                    "receiver": "document",
                    "excluded_arg_ast_types": [],
                    "min_arguments": 0,
                },
            ],
        )

    def test_all_five_html_sinks_detected_with_advisory_disposition(self) -> None:
        positives = [
            b"function f(el, html) { el.innerHTML = html; }",
            b"function f(el, v) { el.innerHTML = `<b>${v}</b>`; }",
            b"function f(el, html) { el.outerHTML = html; }",
            b"function f(html) { document.write(html); }",
            b"function f(html) { document.writeln(html); }",
            b"function f(el, s) { el.insertAdjacentHTML('beforeend', s); }",
            b"class V { m(s) { this.root.insertAdjacentHTML('afterbegin', s); } }",
        ]
        for code in positives:
            with self.subTest(code=code.decode("utf-8")):
                obs = _sec002_observations(code)
                self.assertEqual(len(obs), 1)
                self.assertEqual(obs[0]["reason_code"], "HTML_SINK_OBSERVED")
                self.assertEqual(obs[0]["disposition"], "advisory")
                self.assertEqual(obs[0]["severity"], "informational")

    def test_nonmatching_cases_not_flagged(self) -> None:
        negatives = [
            b"function f(el, txt) { el.textContent = txt; }",
            b"function f(el, txt) { el.innerText = txt; }",
            b"function f(el, v) { el.setAttribute('data-v', v); }",
            b"function f(doc, v) { doc.write(v); }",
            b"function f(doc, v) { doc.writeln(v); }",
            b"function f(v) { window.document.write(v); }",
            b"function f(doc, v) { doc.writeLiteral(v); }",
        ]
        for code in negatives:
            with self.subTest(code=code.decode("utf-8")):
                self.assertEqual(_sec002_observations(code), [])

    def test_intentional_exceptions_and_advisory_sanitized_flow(self) -> None:
        excluded_literals = [
            b"function f(el) { el.innerHTML = ''; }",
            b"function f(el) { el.innerHTML = '<span>static</span>'; }",
            b"function f(el) { el.outerHTML = '<div>static</div>'; }",
            b"function f(el) { el.innerHTML = 0; }",
        ]
        for code in excluded_literals:
            with self.subTest(code=code.decode("utf-8")):
                self.assertEqual(_sec002_observations(code), [])

        # Sanitized dynamic call remains an advisory observation (not suppressed)
        sanitized = b"function f(el, s) { el.innerHTML = DOMPurify.sanitize(s); }"
        obs = _sec002_observations(sanitized)
        self.assertEqual(len(obs), 1)
        self.assertEqual(obs[0]["disposition"], "advisory")

    def test_computed_and_bracket_property_accesses_excluded_across_all_five_sinks(self) -> None:
        computed_negatives = [
            b"function f(el, html) { el['innerHTML'] = html; }",
            b"function f(el, html) { el['outerHTML'] = html; }",
            b"function f(el, k, html) { el[k] = html; }",
            b"function f(el, s) { el['insertAdjacentHTML']('beforeend', s); }",
            b"function f(html) { document['write'](html); }",
            b"function f(html) { document['writeln'](html); }",
            b"function f(html) { window['document'].write(html); }",
        ]
        for code in computed_negatives:
            with self.subTest(code=code.decode("utf-8")):
                self.assertEqual(_sec002_observations(code), [])

    def test_call_sinks_static_payloads_zero_args_and_template_literal_boundary(self) -> None:
        boundary_positives = [
            b"function f(el) { el.insertAdjacentHTML('beforeend', '<span>static</span>'); }",
            b"function f() { document.write('<span>static</span>'); }",
            b"function f() { document.writeln('<span>static</span>'); }",
            b"function f(el) { el.insertAdjacentHTML(); }",
            b"function f() { document.write(); }",
            b"function f() { document.writeln(); }",
            b"function f(el) { el.innerHTML = `<span>static</span>`; }",
        ]
        for code in boundary_positives:
            with self.subTest(code=code.decode("utf-8")):
                obs = _sec002_observations(code)
                self.assertEqual(len(obs), 1)
                self.assertEqual(obs[0]["reason_code"], "HTML_SINK_OBSERVED")
                self.assertEqual(obs[0]["disposition"], "advisory")
                self.assertEqual(obs[0]["severity"], "informational")
