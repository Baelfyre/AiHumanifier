# @codebase_provenance_JEO
"""P14 calibration corpus (A15 / SEC-P14-007) with provenance-bound dev/held-out/ambiguous splits.

IMPORTANT: Fixtures in this module are author-curated engineering acceptance checks
(`SELF_AUTHORED_PENDING_INDEPENDENT_ADJUDICATION`). They must NEVER be treated as
independent empirical calibration proof, and unqualified rules stay advisory.
"""

from __future__ import annotations

import hashlib
import json
import math
import unittest

from aihumanifier.contracts import InventoryResult, SourceUnit
from aihumanifier.tree_sitter_adapter import analyze_javascript_ast_unified
from aihumanifier.unified import run_unified_audit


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
        sha256=hashlib.sha256(code).hexdigest(),
        byte_count=len(code),
        whitespace_tokens=len(code.split()),
    )
    summary, _legacy, p14_obs, _opps = analyze_javascript_ast_unified(unit)
    assert summary.status == "ok", f"fixture parse failed: {summary.status}"
    return {str(o["rule_id"]) for o in p14_obs}


# Development split (>= 5 positive, >= 5 negative, >= 3 intentional-exception/ambiguous per rule)
DEVELOPMENT_CORPUS: dict[str, dict[str, list[bytes]]] = {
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
        "exception_or_ambiguous": [
            b"function f() { return helper(); var hoistedDecl; function helper() { return 1; } }",
            b"function f() { if (false) { return 0; } return 1; }",
            b"function f() { return 1; ; /* empty stmt + comment */ }",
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
        "exception_or_ambiguous": [
            b"function cleanup(r) { try { r.close(); } catch (e) { /* best-effort close */ } }",
            b"function parseOpt(s) { try { return JSON.parse(s); } catch (e) { return undefined; } }",
            b"function f() { try { probe(); } catch (_) { /* probe may fail cleanly */ } }",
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
        "exception_or_ambiguous": [
            b"function f(eval) { return eval('1'); }",
            b"function f() { const Function = (s) => s; return Function('x'); }",
            b"function f(fn) { return setTimeout(fn, 0); }",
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
        "exception_or_ambiguous": [
            b"function f(el, s) { el.innerHTML = DOMPurify.sanitize(s); }",
            b"function f(el) { el.innerHTML = '<span>static</span>'; }",
            b"function f(doc, v) { doc.writeLiteral(v); }",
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
        "exception_or_ambiguous": [
            b"async function seq(items) { for (const x of items) { await rateLimitedCall(x); } }",
            b"async function chain(items) { let cur = 0; for (const x of items) { cur = await nextStep(cur, x); } return cur; }",
            b"async function f(items) { items.forEach(async (x) => { await work(x); }); }",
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
        "exception_or_ambiguous": [
            b"async function interfaceMethod() { throw new Error('not implemented'); }",
            b"async function mustReturnPromise(x) { return validateSync(x); }",
            b"const noop = async () => undefined;",
        ],
    },
    "JS-ABS-001": {
        "positive": [
            b"function f(a) { const unused = 1; return a; }",
            b"function f(a) { let temp = 'abc'; return a + 1; }",
            b"function f(a) { const fn = () => 1; return a; }",
            b"const f = (x) => { const deadFlag = true; return x * 2; };",
            b"function f(x) { const c = null; if (x > 0) { return x; } return 0; }",
        ],
        "negative": [
            b"function f(a) { const used = 1; return a + used; }",
            b"function f(a) { const _ignored = 1; return a; }",
            b"function f(a) { const obj = compute(a); return 1; }",
            b"function f(a) { const cb = () => a + 1; return [1].map(cb); }",
            b"function f(a) { with (a) { const scoped = 1; return 2; } }",
        ],
        "exception_or_ambiguous": [
            b"function f(a) { const val = 1; return () => eval('val'); }",
            b"function f() { return 1; const inUnreachable = 2; }",
            b"function f(a) { let x = 0; return a; }",
        ],
    },
}

# Held-out split (>= 10 positive, >= 10 negative distinct structural patterns per rule)
HELD_OUT_CORPUS: dict[str, dict[str, list[bytes]]] = {
    "JS-COR-001": {
        "positive": [
            b"const h = () => { return 0; let z = 1; };",
            b"async function h() { throw new TypeError('bad'); await cleanup(); }",
            b"function h(xs) { for (const x of xs) { return x; x.touch(); } }",
            b"function h(k) { switch (k) { case 1: return 'a'; fallback(); default: return 'b'; } }",
            b"function h(b) { try { return 10; unreachableInTry(); } finally { done(); } }",
            b"class C { m() { return this.v; this.v = 0; } }",
            b"function h(Base) { return null; class Derived extends Base {} }",
            b"function h() { return 1; var initLater = compute(); }",
            b"function h(arr) { while (arr.length) { throw new RangeError(); arr.pop(); } }",
            b"export default function h(ok) { if (!ok) { throw 'err'; notify(); } return true; }",
        ],
        "negative": [
            b"function h(ok) { if (ok) { return 1; } else { return 2; } }",
            b"function h(k) { switch (k) { case 1: return 10; case 2: return 20; default: return 30; } }",
            b"function h() { if (cond()) { return; } runAfterIf(); }",
            b"function h(xs) { for (const x of xs) { if (x < 0) continue; process(x); } }",
            b"function h() { return make(); var plainVar; function make() { return {}; } }",
            b"const h = (v) => v ? v + 1 : 0;",
            b"async function h() { try { await act(); return true; } catch (e) { return false; } }",
            b"class C { m(x) { if (!x) throw new Error(); return x; } }",
            b"function h(n) { do { n--; if (n === 0) break; } while (n > 0); return n; }",
            b"function outer() { function inner() { return 1; } return inner(); }",
        ],
    },
    "JS-ERR-001": {
        "positive": [
            b"export const parse = (s) => { try { return JSON.parse(s); } catch (err) {} };",
            b"class Store { load() { try { return read(); } catch {} } }",
            b"function g() { if (ready) { try { send(); } catch (ex) {} } }",
            b"function g(a) { try { stepA(a); } catch (e) {\t\n} }",
            b"async function g() { try { await ping(); } catch { } }",
            b"const mod = { run() { try { exec(); } catch (err) {} } };",
            b"function g() { for (let i=0;i<2;i++) { try { op(i); } catch (e) {} } }",
            b"function g(fn) { try { return fn(); } catch (err) {} finally { reset(); } }",
            b"function g() { try { inner(); } catch (e) {} return 0; }",
            b"const k = async () => { try { return await fetch('/a'); } catch {} };",
        ],
        "negative": [
            b"function g() { try { return ok(); } catch (e) { report(e); } }",
            b"function g() { try { return ok(); } catch (e) { // keep empty intentionally\n } }",
            b"function g() { try { return ok(); } catch { return null; } }",
            b"async function g() { try { await s(); } catch (err) { throw new Error('wrap', { cause: err }); } }",
            b"function g() { if (a) return 1; return 2; }",
            b"function g(log) { try { flush(); } catch (e) { log.warn(e); } }",
            b"class R { close() { try { closeFd(); } catch (e) { /* safe ignore */ } } }",
            b"function g() { try { p(); } catch (e) { status = 'failed'; } }",
            b"function g() { return Promise.resolve().catch(err => console.log(err)); }",
            b"function g(x) { try { return decode(x); } catch (e) { return ''; } }",
        ],
    },
    "JS-SEC-001": {
        "positive": [
            b"const run = (expr) => eval(expr);",
            b"class Compiler { build(src) { return new Function('ctx', src); } }",
            b"export function schedule() { setTimeout('cleanup()', 500); }",
            b"export function poll() { setInterval(`check(${x})`, 1000); }",
            b"function factory(body) { const fn = Function('a', 'b', body); return fn; }",
            b"async function dyn(code) { if (flag) { return eval(code); } }",
            b"const handlers = [() => new Function('return 1')];",
            b"function delayed(cmd) { return setTimeout(`${cmd}`, 10); }",
            b"function indirectTarget(s) { return (eval)(s); }",
            b"function loopEval(items) { for (const it of items) { eval(it); } }",
        ],
        "negative": [
            b"function safeParse(raw) { return JSON.parse(raw); }",
            b"function safeTimeout(cb) { return setTimeout(() => cb(), 50); }",
            b"function safeInterval(fn) { return setInterval(fn.bind(null), 250); }",
            b"function shadowed(eval) { return eval('expr'); }",
            b"function shadowedDecl(s) { const Function = makeFn(); return Function(s); }",
            b"function methodCall(vm, s) { return vm.eval(s); }",
            b"function fnProp(schema) { return new schema.Function('id'); }",
            b"function timeoutFuncRef() { return setTimeout(onTick, 1000); }",
            b"function parseNum(v) { return parseInt(v, 10); }",
            b"class Safe { evaluate(x) { return x * 2; } }",
        ],
    },
    "JS-SEC-002": {
        "positive": [
            b"const mount = (node, body) => { node.innerHTML = body; };",
            b"function swap(node, markup) { node.outerHTML = markup; }",
            b"function legacyWrite(payload) { document.write(payload); }",
            b"function legacyWriteln(payload) { document.writeln(payload); }",
            b"function appendFrag(el, frag) { el.insertAdjacentHTML('afterbegin', frag); }",
            b"class View { render(v) { this.root.innerHTML = `<b>${v}</b>`; } }",
            b"function updateRow(cell, data) { cell.innerHTML = format(data); }",
            b"function replaceAll(box, html) { box.outerHTML = buildWrapper(html); }",
            b"function inject(target, fn) { target.insertAdjacentHTML('beforeend', fn()); }",
            b"export function showErr(div, err) { div.innerHTML = err.message; }",
        ],
        "negative": [
            b"function safeText(node, msg) { node.textContent = msg; }",
            b"function safeAttr(node, title) { node.setAttribute('title', title); }",
            b"function clearNode(node) { node.innerHTML = ''; }",
            b"function setVal(input, v) { input.value = v; }",
            b"function appendChildText(node, s) { node.appendChild(document.createTextNode(s)); }",
            b"function countWrite(node) { node.textContent = String(42); }",
            b"class Safe { write(x) { return x; } } function u(s) { return s.write('a'); }",
            b"function resetNum(node) { node.innerHTML = 0; }",
            b"function datasetSet(node, k, v) { node.dataset[k] = v; }",
            b"function styleSet(node, c) { node.style.color = c; }",
        ],
    },
    "JS-EFF-001": {
        "positive": [
            b"const loadAll = async (urls) => { for (const u of urls) { await httpGet(u); } };",
            b"class Syncer { async push(xs) { for (let i=0;i<xs.length;i++) await send(xs[i]); } }",
            b"async function drain(q) { while (!q.empty()) { const v = await q.pop(); handle(v); } }",
            b"async function walk(map) { for (const k in map) { await persist(k, map[k]); } }",
            b"async function retry(fn) { do { await attempt(fn); } while (more()); }",
            b"export async function batch(rows) { for (const r of rows) { await db.insert(r); } }",
            b"async function check(list) { for (let i=0;i<3;i++) { const ok = await verify(i); } }",
            b"async function nestedCtrl(rows) { for (const r of rows) { if (r.active) await save(r); } }",
            b"const obj = { async proc(arr) { while (arr.length) await emit(arr.shift()); } };",
            b"async function mixed(xs) { for (const x of xs) { await Promise.resolve(x); } }",
        ],
        "negative": [
            b"async function parallel(urls) { return Promise.all(urls.map(u => httpGet(u))); }",
            b"async function single(u) { return await httpGet(u); }",
            b"async function preBuilt(xs) { const jobs = xs.map(x => send(x)); return await Promise.all(jobs); }",
            b"function syncLoop(xs) { for (const x of xs) { computeSync(x); } }",
            b"async function innerFn(xs) { const helpers = xs.map(async (x) => await send(x)); return helpers; }",
            b"async function afterLoop(xs) { for (const x of xs) { prep(x); } return await flush(); }",
            b"async function beforeLoop(xs) { const cfg = await loadCfg(); for (const x of xs) apply(cfg, x); }",
            b"function sum(xs) { return xs.reduce((a, b) => a + b, 0); }",
            b"async function settled(xs) { return await Promise.allSettled(xs.map(fetchItem)); }",
            b"function plainWhile(n) { while (n > 0) n--; }",
        ],
    },
    "JS-IDI-001": {
        "positive": [
            b"export async function ping() { return 'pong'; }",
            b"const mk = async () => ({ ok: true });",
            b"class Api { async health() { return 200; } }",
            b"async function guard(v) { if (!v) throw new Error(); return v; }",
            b"const pair = { async first(a) { return a; }, async second(b) { return b; } };",
            b"export default async function init(cfg) { setup(cfg); }",
            b"async function wrapPromise(x) { return Promise.resolve(x); }",
            b"const fn = async function(a, b) { return a + b; };",
            b"async function branch(f) { return f ? 1 : 2; }",
            b"async function nestedAwaitSkipped() { const inner = async () => await g(); return inner; }",
        ],
        "negative": [
            b"async function ping() { return await remotePing(); }",
            b"function syncFn() { return 'pong'; }",
            b"const mk = async (x) => { const y = await load(x); return y; };",
            b"class Api { async health() { return await checkDb(); } }",
            b"function syncPromise(x) { return Promise.resolve(x); }",
            b"async function tryAwait() { try { return await run(); } catch (e) { return null; } }",
            b"async function ifAwait(f) { if (f) { await log(); } return 1; }",
            b"const obj = { run() { return 42; }, async fetch() { return await net(); } };",
            b"export default function main(a) { return a + 1; }",
            b"async function ternaryAwait(c) { return c ? await fast() : await slow(); }",
        ],
    },
    "JS-ABS-001": {
        "positive": [
            b"const g = (n) => { const pad = 10; return n + 1; };",
            b"class Svc { handle(x) { const shadowLabel = 'v1'; return x; } }",
            b"export function calc(a, b) { let unusedFlag = false; return a * b; }",
            b"async function load() { const defaultLimit = 50; return await query(); }",
            b"function g(xs) { const regexDummy = /abc/; return xs.length; }",
            b"function g() { const cbDummy = function() { return 1; }; return 42; }",
            b"function g(a) { let emptyVal = undefined; return a ? 1 : 0; }",
            b"const obj = { run(k) { const unusedNum = 99; return k; } };",
            b"function g(x) { if (x > 0) { const deadConst = 'x'; return x; } return 0; }",
            b"function g(a, b) { const unusedZero = 0; return a + b; }",
        ],
        "negative": [
            b"function g(n) { const pad = 10; return n + pad; }",
            b"function g(n) { const _unusedMarker = 10; return n; }",
            b"function g(n) { const res = buildResult(n); return n; }",
            b"class Svc { handle(x) { const tag = 'v1'; return `${tag}:${x}`; } }",
            b"function g(xs) { const rx = /abc/; return xs.filter(s => rx.test(s)); }",
            b"function g(a) { const fn = () => a + 1; return callIt(fn); }",
            b"function g(a) { const k = 1; return eval('a + k'); }",
            b"function g(scope, a) { with (scope) { const m = 1; return a; } }",
            b"export const topExported = 123;",
            b"function g() { return 1; const unreachableHandledByCor = 2; }",
        ],
    },
}


def compute_calibration_report() -> dict[str, object]:
    """Compute development and held-out confusion matrices + Wilson 95% CIs without self-certifying."""
    def _score_split(split_name: str, data: dict[str, dict[str, list[bytes]]]) -> dict[str, object]:
        per_rule: dict[str, dict[str, object]] = {}
        tot_tp = tot_fp = tot_fn = tot_tn = 0
        prec_list: list[float] = []
        rec_list: list[float] = []
        critical_fp = 0
        for rule_id, buckets in sorted(data.items()):
            tp = fp = fn = tn = 0
            for code in buckets["positive"]:
                if rule_id in _eval_snippet(code):
                    tp += 1
                else:
                    fn += 1
            for code in buckets["negative"]:
                if rule_id in _eval_snippet(code):
                    fp += 1
                    if rule_id == "JS-SEC-001":
                        critical_fp += 1
                else:
                    tn += 1
            tot_tp += tp
            tot_fp += fp
            tot_fn += fn
            tot_tn += tn
            precision = tp / (tp + fp) if (tp + fp) > 0 else None
            recall = tp / (tp + fn) if (tp + fn) > 0 else None
            f1 = (2 * precision * recall / (precision + recall)) if (precision and recall and (precision + recall) > 0) else None
            fpr = fp / (fp + tn) if (fp + tn) > 0 else None
            if precision is not None:
                prec_list.append(precision)
            if recall is not None:
                rec_list.append(recall)
            per_rule[rule_id] = {
                "positive_n": len(buckets["positive"]),
                "negative_n": len(buckets["negative"]),
                "exception_or_ambiguous_n": len(buckets.get("exception_or_ambiguous", [])),
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "tn": tn,
                "precision": round(precision, 6) if precision is not None else None,
                "recall": round(recall, 6) if recall is not None else None,
                "f1": round(f1, 6) if f1 is not None else None,
                "fpr": round(fpr, 6) if fpr is not None else None,
                "precision_wilson95": _wilson_95(tp, tp + fp),
                "recall_wilson95": _wilson_95(tp, tp + fn),
            }
        micro_p = tot_tp / (tot_tp + tot_fp) if (tot_tp + tot_fp) > 0 else None
        micro_r = tot_tp / (tot_tp + tot_fn) if (tot_tp + tot_fn) > 0 else None
        return {
            "split": split_name,
            "rules": per_rule,
            "macro_precision": round(sum(prec_list) / len(prec_list), 6) if prec_list else None,
            "macro_recall": round(sum(rec_list) / len(rec_list), 6) if rec_list else None,
            "micro_precision": round(micro_p, 6) if micro_p is not None else None,
            "micro_recall": round(micro_r, 6) if micro_r is not None else None,
            "micro_totals": {"tp": tot_tp, "fp": tot_fp, "fn": tot_fn, "tn": tot_tn},
            "critical_fp": critical_fp,
        }

    corpus_digest = hashlib.sha256(
        json.dumps(
            {
                "development": {k: {bk: [x.decode("utf-8") for x in bv] for bk, bv in v.items()} for k, v in DEVELOPMENT_CORPUS.items()},
                "held_out": {k: {bk: [x.decode("utf-8") for x in bv] for bk, bv in v.items()} for k, v in HELD_OUT_CORPUS.items()},
            },
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest().upper()

    return {
        "corpus_sha256": corpus_digest,
        "adjudication_status": "SELF_AUTHORED_PENDING_INDEPENDENT_ADJUDICATION",
        "promotion_status": "ADVISORY_ONLY_UNQUALIFIED",
        "unresolved_promotion_gates": [
            "Fixtures were authored within the implementation suite and lack independent human labeling and adjudication.",
            "Small sample size (10 positive / 10 negative held-out patterns per rule) cannot establish production accuracy; unqualified rules remain advisory.",
        ],
        "development": _score_split("development", DEVELOPMENT_CORPUS),
        "held_out": _score_split("held_out", HELD_OUT_CORPUS),
    }


class P14CalibrationCorpusTests(unittest.TestCase):
    def test_a15_dev_held_out_splits_include_js_abs_001_and_keep_rules_advisory(self) -> None:
        self.assertEqual(set(DEVELOPMENT_CORPUS), set(HELD_OUT_CORPUS))
        self.assertIn("JS-ABS-001", HELD_OUT_CORPUS)

        for rule_id in DEVELOPMENT_CORPUS:
            dev = DEVELOPMENT_CORPUS[rule_id]
            ho = HELD_OUT_CORPUS[rule_id]
            self.assertGreaterEqual(len(dev["positive"]), 5, rule_id)
            self.assertGreaterEqual(len(dev["negative"]), 5, rule_id)
            self.assertGreaterEqual(len(dev["exception_or_ambiguous"]), 3, rule_id)
            self.assertGreaterEqual(len(ho["positive"]), 10, rule_id)
            self.assertGreaterEqual(len(ho["negative"]), 10, rule_id)
            # Disjoint dev vs held-out fixtures (never reuse dev cases in held-out)
            dev_all = set(dev["positive"] + dev["negative"] + dev["exception_or_ambiguous"])
            ho_all = set(ho["positive"] + ho["negative"])
            self.assertEqual(dev_all & ho_all, set(), f"Overlap between dev and held_out for {rule_id}")

        report = compute_calibration_report()
        self.assertEqual(report["adjudication_status"], "SELF_AUTHORED_PENDING_INDEPENDENT_ADJUDICATION")
        self.assertEqual(report["promotion_status"], "ADVISORY_ONLY_UNQUALIFIED")

        ho_rules = report["held_out"]["rules"]  # type: ignore[index]
        for rule_id, stats in ho_rules.items():
            with self.subTest(rule_id=rule_id):
                self.assertIsNotNone(stats["precision"])
                self.assertIsNotNone(stats["recall"])
                self.assertGreaterEqual(stats["precision"], 0.90, f"{rule_id} held-out precision < 0.90: {stats}")
                self.assertGreaterEqual(stats["recall"], 0.70, f"{rule_id} held-out recall < 0.70: {stats}")
                if rule_id == "JS-SEC-001":
                    self.assertEqual(stats["fp"], 0)

        # Deterministic repeatability & zero duplicate penalties on overlap/unreachable fixture
        code = b"function f(input) { try { const u = 1; return eval(input); const dead = 2; } catch (e) {} }\n"
        self.assertEqual(_eval_snippet(code), _eval_snippet(code))
        unit = SourceUnit(path="overlap.js", content=code, sha256=hashlib.sha256(code).hexdigest(), byte_count=len(code), whitespace_tokens=len(code.split()))
        inv = InventoryResult("r", "1" * 40, "2" * 40, "full", 1, 1, len(code), len(code), {}, False, (), True, True, "4" * 64, "4" * 64, (unit,), len(code), "3" * 64)
        rep = run_unified_audit(inv)
        self.assertEqual([g for g in rep["groups"] if g["disposition"] == "confirmed"], [])
        self.assertEqual(sum(g["scored_units"] for g in rep["groups"]), 0)


if __name__ == "__main__":
    unittest.main()
