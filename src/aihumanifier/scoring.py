# @codebase_provenance_JEO
"""Pure exact-rational UCQI scoring, exposure counting, and coverage math."""

from __future__ import annotations

import hashlib
import json
import math
import unicodedata
from decimal import Decimal, ROUND_HALF_EVEN, localcontext
from fractions import Fraction
from functools import lru_cache
from pathlib import Path
from typing import Any

from .errors import InputError

_RUBRIC_PATH = Path(__file__).with_name("rubric.json")
MIN_EXPOSURE_KLOC = Fraction(1, 2)
_ROUND_QUANT = Decimal("0.000001")
_REGEX_PREV_KEYWORDS = frozenset(
    {"return", "throw", "case", "typeof", "void", "delete", "in", "instanceof", "of", "yield", "await", "new", "else", "do"}
)
_REGEX_PREV_CHARS = frozenset("([{:;,=!?&|+-*%^~<>")


@lru_cache(maxsize=1)
def load_rubric() -> dict[str, Any]:
    """Load, validate, and cache the packaged UCQI rubric registry."""
    raw = _RUBRIC_PATH.read_bytes()
    data = json.loads(raw.decode("utf-8"))
    validate_rubric(data)
    data = dict(data)
    data["_sha256"] = hashlib.sha256(raw).hexdigest()
    return data


def rubric_sha256() -> str:
    return str(load_rubric()["_sha256"])


def validate_rubric(rubric: dict[str, Any]) -> None:
    """Validate that the rubric defines an exhaustive 14-to-8 mapping summing to 100."""
    dims = rubric.get("dimensions")
    if not isinstance(dims, list) or len(dims) != 8:
        raise InputError("rubric must define exactly 8 dimensions")
    total_weight = 0
    seen_dims: set[str] = set()
    seen_fams: set[str] = set()
    dim_by_fam: dict[str, str] = {}
    for d in dims:
        did = d.get("id")
        w = d.get("weight")
        m = d.get("midpoint_units_per_kloc")
        fams = d.get("ucqt_families")
        if not isinstance(did, str) or did in seen_dims:
            raise InputError("duplicate or invalid dimension id in rubric")
        if type(w) is not int or w <= 0 or type(m) is not int or m <= 0:
            raise InputError("invalid dimension weight or midpoint in rubric")
        if not isinstance(fams, list) or not fams:
            raise InputError("dimension must list at least one UCQT family")
        seen_dims.add(did)
        total_weight += w
        for fam in fams:
            if not isinstance(fam, str) or fam in seen_fams:
                raise InputError(f"duplicate or invalid UCQT family {fam!r}")
            seen_fams.add(fam)
            dim_by_fam[fam] = did
    if total_weight != 100:
        raise InputError(f"rubric dimension weights must sum to 100, got {total_weight}")
    if len(seen_fams) != 14:
        raise InputError(f"rubric must define exactly 14 UCQT families, got {len(seen_fams)}")
    primary = rubric.get("primary_dimension_by_family")
    if primary != dim_by_fam:
        raise InputError("rubric primary_dimension_by_family does not match dimensions")


def format_decimal_6(value: Fraction) -> str:
    """Serialize an exact Fraction to a 6-decimal string using ROUND_HALF_EVEN."""
    with localcontext() as ctx:
        ctx.prec = 60
        dec = Decimal(value.numerator) / Decimal(value.denominator)
        return str(dec.quantize(_ROUND_QUANT, rounding=ROUND_HALF_EVEN))


def exposure_kloc(eligible_sloc: int) -> tuple[Fraction, bool]:
    """Compute E = max(N / 1000, 0.5) as an exact Fraction and report whether floor is active."""
    if type(eligible_sloc) is not int or eligible_sloc < 0:
        raise InputError("eligible_sloc must be a non-negative integer")
    raw = Fraction(eligible_sloc, 1000)
    if raw < MIN_EXPOSURE_KLOC:
        return MIN_EXPOSURE_KLOC, True
    return raw, False


def dimension_penalty_exact(weight: int, units: int, exposure: Fraction, midpoint: int = 10) -> Fraction:
    """Exact rational penalty P_d = W * U / (U + M * E)."""
    if type(units) is not int or units < 0:
        raise InputError("confirmed severity units must be a non-negative integer")
    if units == 0:
        return Fraction(0)
    u = Fraction(units)
    return Fraction(weight) * u / (u + Fraction(midpoint) * exposure)


def evaluate_band(exact_total: Fraction, rubric: dict[str, Any] | None = None) -> str:
    """Evaluate classification band on the exact Fraction before 6-decimal display rounding."""
    r = load_rubric() if rubric is None else rubric
    for band in r["bands"]:
        lo = Fraction(band["min_inclusive"])
        hi = Fraction(band["max_exclusive"])
        if lo <= exact_total < hi:
            return str(band["label"])
    raise InputError("exact score outside valid [0, 100) band range")


def score_from_units(
    eligible_sloc: int | None,
    confirmed_units_by_dimension: dict[str, int],
    *,
    critical_override: bool = False,
    fully_assessed: bool = True,
    has_disputes: bool = False,
    empty_scope: bool = False,
    incomplete_dimensions: set[str] | None = None,
    rubric: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute exact UCQI assessment payload from integer severity units and eligible SLOC."""
    r = load_rubric() if rubric is None else rubric
    dims = r["dimensions"]
    valid_dim_ids = {d["id"] for d in dims}
    unknown = set(confirmed_units_by_dimension) - valid_dim_ids
    if unknown:
        raise InputError(f"unknown dimension id(s): {sorted(unknown)}")

    normalized_units: dict[str, int] = {}
    for d in dims:
        u = confirmed_units_by_dimension.get(d["id"], 0)
        if type(u) is not int or u < 0:
            raise InputError(f"invalid severity units for {d['id']}")
        normalized_units[d["id"]] = u

    if empty_scope:
        return {
            "status": "NOT_ASSESSABLE",
            "eligible_sloc": 0,
            "exposure_kloc": None,
            "floor_active": False,
            "total_penalty": None,
            "total_penalty_exact": None,
            "classification": None,
            "critical_override": bool(critical_override),
            "dimensions": {
                d["id"]: {
                    "weight": d["weight"],
                    "midpoint_units_per_kloc": d["midpoint_units_per_kloc"],
                    "confirmed_severity_units": normalized_units[d["id"]],
                    "density_per_kloc": None,
                    "penalty": None,
                }
                for d in dims
            },
            "conditional_ceiling": None,
        }

    if eligible_sloc is None:
        return {
            "status": "PROVISIONAL",
            "eligible_sloc": None,
            "exposure_kloc": None,
            "floor_active": False,
            "total_penalty": None,
            "total_penalty_exact": None,
            "classification": None,
            "critical_override": bool(critical_override),
            "dimensions": {
                d["id"]: {
                    "weight": d["weight"],
                    "midpoint_units_per_kloc": d["midpoint_units_per_kloc"],
                    "confirmed_severity_units": normalized_units[d["id"]],
                    "density_per_kloc": None,
                    "penalty": None,
                }
                for d in dims
            },
            "conditional_ceiling": None,
        }

    exp, floor_active = exposure_kloc(eligible_sloc)
    dim_out: dict[str, Any] = {}
    total_exact = Fraction(0)
    incomp = incomplete_dimensions or set()
    ceiling_exact = Fraction(0)

    for d in dims:
        did = d["id"]
        w = d["weight"]
        m = d["midpoint_units_per_kloc"]
        u = normalized_units[did]
        p_exact = dimension_penalty_exact(w, u, exp, m)
        density_exact = Fraction(u) / exp
        total_exact += p_exact
        ceiling_exact += Fraction(w) if did in incomp else p_exact
        dim_out[did] = {
            "weight": w,
            "midpoint_units_per_kloc": m,
            "confirmed_severity_units": u,
            "density_per_kloc": format_decimal_6(density_exact),
            "penalty": format_decimal_6(p_exact),
        }

    if fully_assessed and not has_disputes and not incomp:
        status = "ASSESSED_WITHIN_PROFILE"
        band = None if critical_override else evaluate_band(total_exact, r)
        conditional_ceiling = None
    else:
        status = "PROVISIONAL"
        band = None
        conditional_ceiling = format_decimal_6(ceiling_exact) if incomp else None

    return {
        "status": status,
        "eligible_sloc": eligible_sloc,
        "exposure_kloc": format_decimal_6(exp),
        "exposure_rational": f"{exp.numerator}/{exp.denominator}",
        "floor_active": floor_active,
        "total_penalty": format_decimal_6(total_exact),
        "total_penalty_exact": f"{total_exact.numerator}/{total_exact.denominator}",
        "classification": band,
        "critical_override": bool(critical_override),
        "dimensions": dim_out,
        "conditional_ceiling": conditional_ceiling,
    }


def paired_score_delta(
    baseline_sloc: int,
    baseline_units: dict[str, int],
    candidate_units: dict[str, int],
    *,
    rubric: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute paired scores and exact rational delta under fixed baseline exposure."""
    r = load_rubric() if rubric is None else rubric
    exp, floor_active = exposure_kloc(baseline_sloc)
    b_total = Fraction(0)
    c_total = Fraction(0)
    raw_delta: dict[str, int] = {}
    for d in r["dimensions"]:
        did = d["id"]
        w = d["weight"]
        m = d["midpoint_units_per_kloc"]
        bu = baseline_units.get(did, 0)
        cu = candidate_units.get(did, 0)
        b_total += dimension_penalty_exact(w, bu, exp, m)
        c_total += dimension_penalty_exact(w, cu, exp, m)
        raw_delta[did] = cu - bu
    diff = c_total - b_total
    return {
        "baseline_matched_eligible_sloc": baseline_sloc,
        "paired_exposure_kloc": format_decimal_6(exp),
        "floor_active": floor_active,
        "baseline_paired": format_decimal_6(b_total),
        "candidate_paired": format_decimal_6(c_total),
        "paired_delta": format_decimal_6(diff),
        "paired_delta_exact": f"{diff.numerator}/{diff.denominator}",
        "raw_unit_delta_by_dimension": raw_delta,
        "raw_unit_delta_total": sum(raw_delta.values()),
    }


def nearest_rank_percentile(sorted_values: list[Fraction], percentile: int) -> Fraction:
    """Nearest-rank percentile over a non-empty ascending list of Fractions."""
    idx = max(0, math.ceil((percentile / 100) * len(sorted_values)) - 1)
    return sorted_values[idx]


def file_score_distribution(file_scores: list[tuple[str, Fraction, bool]], excluded_count: int = 0) -> dict[str, Any]:
    """Compute nearest-rank p50/p90/max over comparable scored files plus floor-active count."""
    if not file_scores:
        return {
            "scored_files": 0,
            "excluded_files": excluded_count,
            "floor_active_files": 0,
            "p50": None,
            "p90": None,
            "max": None,
        }
    vals = sorted(score for _, score, _ in file_scores)
    floor_count = sum(1 for _, _, fa in file_scores if fa)
    return {
        "scored_files": len(vals),
        "excluded_files": excluded_count,
        "floor_active_files": floor_count,
        "p50": format_decimal_6(nearest_rank_percentile(vals, 50)),
        "p90": format_decimal_6(nearest_rank_percentile(vals, 90)),
        "max": format_decimal_6(vals[-1]),
    }


_ECMA_LINE_TERMINATORS = frozenset({"\n", "\r", "\u2028", "\u2029"})
_ECMA_WHITESPACE_EXACT = frozenset({"\t", "\v", "\f", " ", "\u00a0", "\ufeff"})


def _is_ecma_whitespace(ch: str) -> bool:
    return ch in _ECMA_WHITESPACE_EXACT or unicodedata.category(ch) == "Zs"


def compute_eligible_sloc(source: bytes) -> int:
    """Count physical lines containing at least one non-trivia JS token under ECMAScript whitespace/line-terminator rules."""
    text = source.decode("utf-8", errors="replace")
    n = len(text)
    i = 0
    line = 1
    token_lines: set[int] = set()
    state = "code"
    quote = ""
    template_brace_depths: list[int] = []
    brace_depth = 0
    in_regex_class = False
    last_sig_char = ""
    last_ident = ""

    def _advance_lt(pos: int) -> int:
        if text[pos] == "\r" and pos + 1 < n and text[pos + 1] == "\n":
            return pos + 2
        return pos + 1

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if state == "line_comment":
            if ch in _ECMA_LINE_TERMINATORS:
                line += 1
                state = "code"
                i = _advance_lt(i)
            else:
                i += 1
            continue

        if state == "block_comment":
            if ch in _ECMA_LINE_TERMINATORS:
                line += 1
                i = _advance_lt(i)
            elif ch == "*" and nxt == "/":
                state = "code"
                i += 2
            else:
                i += 1
            continue

        if state == "string":
            token_lines.add(line)
            if ch == "\\":
                if nxt in _ECMA_LINE_TERMINATORS:
                    line += 1
                    i = _advance_lt(i + 1)
                else:
                    i += 2
            elif ch in _ECMA_LINE_TERMINATORS:
                line += 1
                state = "code"
                i = _advance_lt(i)
            elif ch == quote:
                state = "code"
                last_sig_char = '"'
                last_ident = ""
                i += 1
            else:
                i += 1
            continue

        if state == "regex":
            token_lines.add(line)
            if ch == "\\":
                i += 2
            elif ch == "[":
                in_regex_class = True
                i += 1
            elif ch == "]":
                in_regex_class = False
                i += 1
            elif ch == "/" and not in_regex_class:
                state = "code"
                last_sig_char = "/"
                last_ident = ""
                i += 1
            elif ch in _ECMA_LINE_TERMINATORS:
                line += 1
                state = "code"
                i = _advance_lt(i)
            else:
                i += 1
            continue

        if state == "template":
            token_lines.add(line)
            if ch == "\\":
                if nxt in _ECMA_LINE_TERMINATORS:
                    line += 1
                    i = _advance_lt(i + 1)
                else:
                    i += 2
            elif ch in _ECMA_LINE_TERMINATORS:
                line += 1
                i = _advance_lt(i)
            elif ch == "`":
                state = "code"
                last_sig_char = "`"
                last_ident = ""
                i += 1
            elif ch == "$" and nxt == "{":
                template_brace_depths.append(brace_depth)
                brace_depth += 1
                state = "code"
                last_sig_char = "{"
                last_ident = ""
                i += 2
            else:
                i += 1
            continue

        # state == "code"
        if ch in _ECMA_LINE_TERMINATORS:
            line += 1
            i = _advance_lt(i)
            continue
        if _is_ecma_whitespace(ch):
            i += 1
            continue
        if ch == "/" and nxt == "/":
            state = "line_comment"
            i += 2
            continue
        if ch == "/" and nxt == "*":
            state = "block_comment"
            i += 2
            continue
        if ch == "#" and nxt == "!" and i == 0:  # shebang
            state = "line_comment"
            i += 2
            continue

        token_lines.add(line)
        if ch in ("'", '"'):
            state = "string"
            quote = ch
            i += 1
            continue
        if ch == "`":
            state = "template"
            i += 1
            continue
        if ch == "/":  # regex literal vs division
            if not last_sig_char or last_sig_char in _REGEX_PREV_CHARS or last_ident in _REGEX_PREV_KEYWORDS:
                state = "regex"
                in_regex_class = False
                i += 1
                continue
            last_sig_char = "/"
            last_ident = ""
            i += 1
            continue
        if ch == "{":
            brace_depth += 1
            last_sig_char = "{"
            last_ident = ""
            i += 1
            continue
        if ch == "}":
            brace_depth = max(0, brace_depth - 1)
            if template_brace_depths and brace_depth == template_brace_depths[-1]:
                template_brace_depths.pop()
                state = "template"
            last_sig_char = "}"
            last_ident = ""
            i += 1
            continue
        if ch.isalpha() or ch in ("_", "$"):
            start = i
            i += 1
            while i < n and (text[i].isalnum() or text[i] in ("_", "$")):
                i += 1
            last_ident = text[start:i]
            last_sig_char = "a"
            continue
        last_sig_char = ch if ord(ch) < 128 else "a"
        last_ident = ""
        i += 1

    return len(token_lines)
