# @codebase_provenance_JEO
"""P14 acceptance tests for UCQI rubric, exact rational scoring vectors (S01-S11), and paired deltas (P01-P02)."""

from __future__ import annotations

import copy
import unittest
from fractions import Fraction

from aihumanifier.errors import InputError
from aihumanifier.scoring import (
    compute_eligible_sloc,
    dimension_penalty_exact,
    evaluate_band,
    file_score_distribution,
    format_decimal_6,
    load_rubric,
    paired_score_delta,
    score_from_units,
    validate_rubric,
)


class P14ScoringAndRubricTests(unittest.TestCase):
    def test_a02_rubric_taxonomy_exhaustive_disjoint_and_weights_sum_100(self) -> None:
        rubric = load_rubric()
        validate_rubric(rubric)
        self.assertEqual(len(rubric["dimensions"]), 8)
        self.assertEqual(sum(d["weight"] for d in rubric["dimensions"]), 100)
        self.assertEqual(len(rubric["primary_dimension_by_family"]), 14)

        bad = copy.deepcopy(rubric)
        bad["dimensions"][0]["weight"] = 25
        with self.assertRaises(InputError):
            validate_rubric(bad)

        bad_fam = copy.deepcopy(rubric)
        bad_fam["primary_dimension_by_family"]["UNKNOWN"] = "simplicity"
        with self.assertRaises(InputError):
            validate_rubric(bad_fam)

    def test_a03_exact_rational_vectors_s01_to_s11(self) -> None:
        vectors = [
            ("S01", 1000, {}, "0.000000"),
            ("S02", 1000, {"simplicity": 60}, "12.857143"),
            ("S03", 1000, {"simplicity": 12}, "8.181818"),
            ("S04", 100, {"simplicity": 6}, "8.181818"),
            ("S05", 1000, {"simplicity": 6}, "5.625000"),
            ("S06", 1000, {"simplicity": 6, "redundancy_and_maintainability": 3, "readability_and_consistency": 1}, "8.841783"),
            ("S07", 10000, {"security_and_integrity": 10}, "1.818182"),
            ("S08", 2000, {"simplicity": 6}, "3.461538"),
            ("S09", 500, {"simplicity": 1}, "2.500000"),
            ("S10", 500, {"simplicity": 3}, "5.625000"),
            ("S11", 1000, {"simplicity": 60000}, "14.997500"),
        ]
        for vec_id, sloc, units, expected in vectors:
            with self.subTest(vector=vec_id):
                res = score_from_units(
                    sloc,
                    units,
                    critical_override=(vec_id == "S07"),
                    fully_assessed=True,
                )
                self.assertEqual(res["total_penalty"], expected)
                if vec_id == "S07":
                    self.assertTrue(res["critical_override"])
                if vec_id == "S04":
                    self.assertTrue(res["floor_active"])

    def test_a03_monotonicity_no_hard_saturation_and_band_before_rounding(self) -> None:
        prev = Fraction(0)
        for u in (1, 3, 6, 12, 60, 600, 6000, 60000):
            val = dimension_penalty_exact(15, u, Fraction(1))
            self.assertGreater(val, prev)
            self.assertLess(val, Fraction(15))
            prev = val

        just_below_10 = Fraction(10) - Fraction(1, 10_000_000)
        self.assertEqual(format_decimal_6(just_below_10), "10.000000")
        self.assertEqual(evaluate_band(just_below_10), "low_measured_technical_debt")
        self.assertEqual(evaluate_band(Fraction(10)), "minor_improvement_needed")

        just_below_100 = Fraction(100) - Fraction(1, 10_000_000)
        self.assertEqual(format_decimal_6(just_below_100), "100.000000")
        self.assertEqual(evaluate_band(just_below_100), "severe_technical_debt")

    def test_a03_rounding_sum_difference_and_unknown_exposure(self) -> None:
        res = score_from_units(
            1000,
            {"simplicity": 6, "redundancy_and_maintainability": 3, "readability_and_consistency": 1},
            fully_assessed=True,
        )
        self.assertEqual(res["total_penalty"], "8.841783")
        self.assertEqual(res["dimensions"]["simplicity"]["confirmed_severity_units"], 6)

        unknown = score_from_units(None, {"simplicity": 6})
        self.assertIsNone(unknown["total_penalty"])
        self.assertIsNone(unknown["classification"])

        empty = score_from_units(0, {}, empty_scope=True)
        self.assertIsNone(empty["total_penalty"])

    def test_p01_p02_paired_fixed_exposure_delta(self) -> None:
        p01 = paired_score_delta(1000, {"simplicity": 6}, {"simplicity": 6})
        self.assertEqual(p01["baseline_paired"], "5.625000")
        self.assertEqual(p01["candidate_paired"], "5.625000")
        self.assertEqual(p01["paired_delta"], "0.000000")

        p02 = paired_score_delta(1000, {"simplicity": 60}, {"simplicity": 12})
        self.assertEqual(p02["baseline_paired"], "12.857143")
        self.assertEqual(p02["candidate_paired"], "8.181818")
        self.assertEqual(p02["paired_delta"], "-4.675325")

    def test_eligible_sloc_and_file_distribution(self) -> None:
        src = b"// comment only\n/* block\ncomment */\n\nconst x = 1;\nconst y = 2; // inline\n"
        self.assertEqual(compute_eligible_sloc(src), 2)

        dist = file_score_distribution(
            [("a.js", Fraction(5), True), ("b.js", Fraction(12), False), ("c.js", Fraction(0), True)],
            excluded_count=1,
        )
        self.assertEqual(dist["scored_files"], 3)
        self.assertEqual(dist["excluded_files"], 1)
        self.assertEqual(dist["floor_active_files"], 2)


if __name__ == "__main__":
    unittest.main()
