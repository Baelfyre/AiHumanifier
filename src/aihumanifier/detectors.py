# @codebase_provenance_JEO
"""Explicit detector availability registry; no checkpoint is loaded here."""

from __future__ import annotations

from typing import Any

DETECTOR_STATUS = (
    {
        "id": "droiddetect",
        "source": "https://huggingface.co/project-droid/DroidDetect-Base",
        "revision": "88c3fcef361f7d3d814771bca3c7ca80625ce735",
        "expected_checkpoint_sha256": "a3ad7fc7400a426395e1fc9845c93f11ff8adc4a909d3d46252af5b36a8f4e69",
        "status": "unavailable",
        "reason": "checkpoint, official inference contract, label mapping, pooling, and runtime are not qualified in this candidate",
    },
    {
        "id": "pancode",
        "source": "https://huggingface.co/tiagozip/pancode",
        "revision": "3b06c7ce975918017676d9cd76ccdaf45d31c19f",
        "expected_checkpoint_sha256": "57069b35557c40c4da765fd981f4d066998766566df5bbd8e55ad66e4976f35d",
        "status": "unavailable",
        "reason": "checkpoint and official inference semantics have not been reverified or loaded",
    },
    {
        "id": "codect",
        "source": "https://github.com/BennettSchwartz/Codect",
        "revision": "7d75f7c560539e75fec4569ecc0f4725bd65077a",
        "status": "unavailable",
        "reason": "archived GPL-3.0 comparator; separate installation and licensing review are pending",
    },
)


def detector_status() -> list[dict[str, Any]]:
    """Return declared status only; never substitute or fabricate a prediction."""
    return [dict(item) for item in DETECTOR_STATUS]

