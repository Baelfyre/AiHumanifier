# @codebase_provenance_JEO
"""Report validation evidence that was already executed by an approved host."""

from __future__ import annotations

from typing import Any

from .errors import InputError
from .security import validate_commit_id

_RESULT_STATUSES = {"passed", "failed", "skipped", "not_run"}


def summarize_validation_manifest(manifest: dict[str, Any], expected_commit: str | None = None) -> dict[str, Any]:
    if manifest.get("schema_version") != "0.1":
        raise InputError("validation manifest schema_version must be 0.1")
    commit = validate_commit_id(str(manifest.get("candidate_commit", "")))
    if expected_commit is not None and commit != validate_commit_id(expected_commit):
        raise InputError("validation evidence does not match the expected candidate commit")
    results = manifest.get("results")
    if not isinstance(results, list):
        raise InputError("validation manifest results must be a list")
    normalized = []
    seen = set()
    for item in results:
        if not isinstance(item, dict):
            raise InputError("validation result entries must be objects")
        command_id = item.get("id")
        status = item.get("status")
        exit_code = item.get("exit_code")
        if not isinstance(command_id, str) or not command_id or command_id in seen:
            raise InputError("validation result IDs must be non-empty and unique")
        seen.add(command_id)
        if status not in _RESULT_STATUSES:
            raise InputError("validation result status is invalid")
        if status == "passed" and exit_code != 0:
            raise InputError("a passed check must have exit_code 0")
        if status == "failed" and (not isinstance(exit_code, int) or exit_code == 0):
            raise InputError("a failed check must have a non-zero integer exit_code")
        if status in {"skipped", "not_run"} and exit_code is not None:
            raise InputError("skipped and not_run checks must not claim an exit code")
        normalized.append(
            {
                "id": command_id,
                "command": str(item.get("command", "")),
                "status": status,
                "exit_code": exit_code,
                "environment": item.get("environment"),
                "stdout_sha256": item.get("stdout_sha256"),
                "stderr_sha256": item.get("stderr_sha256"),
            }
        )
    failed = sum(item["status"] == "failed" for item in normalized)
    skipped = sum(item["status"] in {"skipped", "not_run"} for item in normalized)
    passed = sum(item["status"] == "passed" for item in normalized)
    return {
        "schema_version": "0.1",
        "candidate_commit": commit,
        "checks": normalized,
        "counts": {"passed": passed, "failed": failed, "skipped_or_not_run": skipped},
        "status": "PASS" if normalized and failed == 0 and skipped == 0 else "INCOMPLETE_OR_FAILED",
        "commands_executed_by_aihumanifier": False,
        "claim_limit": "This reports supplied evidence; it does not execute commands or independently prove behavior preservation.",
    }

