# @codebase_provenance_JEO
"""P14 empirical calibration corpus test suite (A15) with exact confusion matrices and Wilson intervals."""

from __future__ import annotations

import math
import unittest

from aihumanifier.contracts import SourceUnit
from aihumanifier.tree_sitter_adapter import analyze_javascript_ast_unified


def _wilson_95(successes: int, total: int) -> tuple[float, float] | None:
    if total <= 0:
        return None
    z = 1.959963984540054
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4))


def _eval_snippet(code: bytes) -> set[str]:
    unit = SourceUnit(
        path="fixture.js",
        content=code,
        sha256="0" * 64,
        byte_count=len(code),
        whitespace_tokens=len(code.split()),
    )
    summary, _legacy, p14_obs, _opps = analyze_javascript_ast_unified(unit)
    assert summary.status == "ok", f"fixture parse failed: {summary.status}"
    return {str(o["rule_id"]) for o in p14_obs}


CORPUS: dict[str, dict[str, list[bytes]]] = {
    "JS-COR-001": {
        "positive": [
            b"function f() { return 1; const x = 2; }",
            b"function f() { throw new Error('x'); doWork(); }",
            b"function f(a) { if (a) { return 1; log(); } }",
            b"function f() { for (let i=0;i<5;i++) { break; step(); } }",
            b"function f() { for (let i=0;i<5;i++) { continue; step(); } }",
        ],
        "negative": [
            b"function f() { return 1; }",
            b"function f(a) { if (a) { return 1; } return 2; }",
            b"function f() { return helper(); function helper() { return 1; } }",
            b"function f() { for (let i=0;i<5;i++) { if (i===2) break; } return 0; }",
            b"function f() { try { return 1; } finally { cleanup(); } }",
        ],
    },
    "JS-ERR-001": {
        "positive": [
            b"function f() { try { work(); } catch (e) {} }",
            b"function f() { try { work(); } catch {} }",
            b"async function f() { try { await run(); } catch (err) {   } }",
            b"function f() { try { a(); } catch (e) {\n\n} }",
            b"function f(x) { try { JSON.parse(x); } catch (e) {} }",
        ],
        "negative": [
            b"function f() { try { work(); } catch (e) { console.error(e); } }",
            b"function f() { try { work(); } catch (e) { throw e; } }",
            b"function f() { try { work(); } catch (e) { /* intentional no-op */ } }",
            b"function f() { try { work(); } catch (e) { return null; } }",
            b"function f() { try { work(); } catch (e) { // documented fallback\n } }",
        ],
    },
    "JS-SEC-001": {
        "positive": [
            b"function f(s) { return eval(s); }",
            b"function f(s) { return new Function('x', s); }",
            b"function f() { setTimeout('run()', 100); }",
            b"function f() { setInterval('tick()', 100); }",
            b"function f(s) { return Function(s); }",
        ],
        "negative": [
            b"function f(s) { return JSON.parse(s); }",
            b"function f(fn) { setTimeout(() => fn(), 100); }",
            b"function f(fn) { setInterval(fn, 100); }",
            b"function f(x) { return Number(x) + 1; }",
            b"function f(obj) { return obj.evalSafe(); }",
        ],
    },
    "JS-SEC-002": {
        "positive": [
            b"function f(el, html) { el.innerHTML = html; }",
            b"function f(el, html) { el.outerHTML = html; }",
            b"function f(html) { document.write(html); }",
            b"function f(el, s) { el.insertAdjacentHTML('beforeend', s); }",
            b"function f(el, v) { el.innerHTML = '<div>' + v + '</div>'; }",
        ],
        "negative": [
            b"function f(el, txt) { el.textContent = txt; }",
            b"function f(el, txt) { el.innerText = txt; }",
            b"function f(el) { el.innerHTML = ''; }",
            b"function f(el, v) { el.setAttribute('data-v', v); }",
            b"function f(el) { const n = document.createTextNode('ok'); el.appendChild(n); }",
        ],
    },
    "JS-EFF-001": {
        "positive": [
            b"async function f(xs) { for (const x of xs) { await fetch(x); } }",
            b"async function f(n) { for (let i=0; i<n; i++) { await save(i); } }",
            b"async function f(xs) { while (xs.length) { await send(xs.pop()); } }",
            b"async function f(obj) { for (const k in obj) { await update(k); } }",
            b"async function f(xs) { do { await tick(); } while (xs.length > 0); }",
        ],
        "negative": [
            b"async function f(xs) { return Promise.all(xs.map(x => fetch(x))); }",
            b"async function f(x) { const a = await fetch(x); return a; }",
            b"function f(xs) { for (const x of xs) { processSync(x); } }",
            b"async function f(xs) { const p = xs.map(x => save(x)); return await Promise.all(p); }",
            b"function f(n) { let s = 0; for (let i=0;i<n;i++) s += i; return s; }",
        ],
    },
    "JS-IDI-001": {
        "positive": [
            b"async function f() { return 1; }",
            b"const f = async (x) => x + 1;",
            b"async function f(x) { if (x) { return true; } return false; }",
            b"const obj = { async run() { return 'ok'; } };",
            b"export async function load() { return fetchData(); }",
        ],
        "negative": [
            b"async function f() { return await g(); }",
            b"function f() { return Promise.resolve(1); }",
            b"const f = async (x) => await work(x);",
            b"function f(x) { return x + 1; }",
            b"async function f(x) { const v = await work(x); return v; }",
        ],
    },
}


class P14CalibrationCorpusTests(unittest.TestCase):
    def test_a15_labeled_corpus_precision_recall_and_zero_critical_fp(self) -> None:
        summary: dict[str, dict[str, object]] = {}
        for rule_id, buckets in CORPUS.items():
            tp = fp = fn = tn = 0
            for code in buckets["positive"]:
                hit = rule_id in _eval_snippet(code)
                if hit:
                    tp += 1
                else:
                    fn += 1
            for code in buckets["negative"]:
                hit = rule_id in _eval_snippet(code)
                if hit:
                    fp += 1
                else:
                    tn += 1
            precision = tp / (tp + fp) if (tp + fp) > 0 else None
            recall = tp / (tp + fn) if (tp + fn) > 0 else None
            summary[rule_id] = {
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "tn": tn,
                "precision": precision,
                "recall": recall,
                "precision_wilson95": _wilson_95(tp, tp + fp),
                "recall_wilson95": _wilson_95(tp, tp + fn),
            }
            with self.subTest(rule_id=rule_id):
                self.assertIsNotNone(precision)
                self.assertIsNotNone(recall)
                self.assertGreaterEqual(precision, 0.90, f"{rule_id} precision below 0.90: {summary[rule_id]}")
                self.assertGreaterEqual(recall, 0.70, f"{rule_id} recall below 0.70: {summary[rule_id]}")
                if rule_id == "JS-SEC-001":
                    self.assertEqual(fp, 0, "Security rule JS-SEC-001 must have 0 false positives")

        first = _eval_snippet(CORPUS["JS-SEC-001"]["positive"][0])
        second = _eval_snippet(CORPUS["JS-SEC-001"]["positive"][0])
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
