# @codebase_provenance_JEO
"""Compare raw detector labels without treating agreement as correctness."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from itertools import combinations
from typing import Any

from .errors import InputError
from .security import validate_commit_id

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ALLOWED_PREDICTION_FIELDS = {"region_sha256", "status", "raw_label", "scores"}


def _validate_prediction_report(report: dict[str, Any]) -> tuple[str, dict[str, dict[str, Any]]]:
    if report.get("schema_version") != "0.1" or not isinstance(report.get("source_commit"), str):
        raise InputError("prediction report schema or source commit is invalid")
    commit = validate_commit_id(report["source_commit"])
    detectors = report.get("detectors")
    if not isinstance(detectors, list):
        raise InputError("prediction report must contain a detectors list")
    regions_by_detector: dict[str, dict[str, Any]] = {}
    for detector in detectors:
        if not isinstance(detector, dict) or not isinstance(detector.get("id"), str):
            raise InputError("detector entries require an id")
        detector_id = detector["id"]
        if detector_id in regions_by_detector:
            raise InputError("detector IDs must be unique")
        predictions = detector.get("predictions", [])
        if not isinstance(predictions, list):
            raise InputError("detector predictions must be a list")
        indexed: dict[str, Any] = {}
        for prediction in predictions:
            if not isinstance(prediction, dict) or set(prediction) - _ALLOWED_PREDICTION_FIELDS:
                raise InputError("prediction contains unsupported fields; source text is not accepted")
            region = prediction.get("region_sha256")
            status = prediction.get("status")
            if not isinstance(region, str) or not _SHA256_RE.fullmatch(region):
                raise InputError("region_sha256 must be a full SHA-256 digest")
            if status not in {"available", "unavailable", "error", "abstained"}:
                raise InputError("prediction status is invalid")
            if region in indexed:
                raise InputError("region_sha256 values must be unique per detector")
            if status == "available":
                label = prediction.get("raw_label")
                scores = prediction.get("scores")
                if not isinstance(label, str) or not isinstance(scores, list) or not scores:
                    raise InputError("available predictions require raw_label and a non-empty score vector")
                if any(
                    isinstance(score, bool)
                    or not isinstance(score, (int, float))
                    or not math.isfinite(score)
                    for score in scores
                ):
                    raise InputError("score vector must contain finite numbers")
            indexed[region] = prediction
        regions_by_detector[detector_id] = indexed
    return commit, regions_by_detector


def compare_prediction_reports(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    left_commit, left_detectors = _validate_prediction_report(left)
    right_commit, right_detectors = _validate_prediction_report(right)
    if left_commit != right_commit:
        raise InputError("reports must reference the same source commit")

    output_pairs = []
    detector_items = sorted(
        [(f"left:{name}", values) for name, values in left_detectors.items()]
        + [(f"right:{name}", values) for name, values in right_detectors.items()]
    )
    for (left_name, a), (right_name, b) in combinations(detector_items, 2):
        matched = sorted(set(a) & set(b))
        available = [
            region
            for region in matched
            if a[region].get("status") == "available" and b[region].get("status") == "available"
        ]
        agreement = sum(a[region]["raw_label"] == b[region]["raw_label"] for region in available)
        output_pairs.append(
            {
                "left": left_name,
                "right": right_name,
                "matched_regions": len(matched),
                "available_on_both": len(available),
                "same_raw_label": agreement,
                "raw_label_agreement_fraction": agreement / len(available) if available else None,
            }
        )

    digest = hashlib.sha256(f"{left_commit}\0{len(output_pairs)}".encode()).hexdigest()
    return {
        "schema_version": "0.1",
        "comparison_id": digest,
        "source_commit": left_commit,
        "pairs": output_pairs,
        "ground_truth_status": "not_supplied",
        "accuracy_metrics": None,
        "interpretation": "Raw-label agreement only; agreement is not accuracy, authorship evidence, or calibration.",
        "threshold_sensitivity": "not_computed; detector-specific threshold semantics must be explicitly qualified.",
    }

