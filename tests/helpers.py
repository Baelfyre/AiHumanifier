# @codebase_provenance_JEO
"""Synthetic, temporary Git fixtures used by the offline test suite."""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path


def make_repository(files: dict[str, bytes | str]) -> tuple[tempfile.TemporaryDirectory[str], Path, str]:
    temporary = tempfile.TemporaryDirectory(prefix="aihumanifier-test-")
    root = Path(temporary.name) / "repo"
    root.mkdir()
    (root.parent / "run").mkdir(mode=0o700)
    subprocess.run(["git", "init", "--initial-branch=main"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "AiHumanifier Test"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=root, check=True)
    for relative, data in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
    subprocess.run(["git", "add", "--all"], cwd=root, check=True)
    subprocess.run(["git", "commit", "-m", "synthetic fixture"], cwd=root, check=True, capture_output=True)
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, check=True, capture_output=True, text=True
    ).stdout.strip()
    return temporary, root, commit


def git_status(root: Path) -> bytes:
    return subprocess.run(
        ["git", "status", "--porcelain=v1", "--untracked-files=all"],
        cwd=root,
        check=True,
        capture_output=True,
    ).stdout



def make_request(root: Path, commit: str, *, report: Path | None = None, include: list[str] | None = None, exclude: list[str] | None = None) -> dict:
    from datetime import date, timedelta
    from aihumanifier.authorization import ATTESTATIONS
    workspace = (report.parent if report is not None else root.parent / "run")
    return {
        "schema_version": "1.2", "purpose": "code_quality_audit", "operation": "audit_only",
        "target": {"repository_path": str(root), "commit_id": commit, "include_paths": include if include is not None else ["."], "exclude_paths": exclude or []},
        "execution": {"workspace_root": str(workspace), "scratch_root": str(workspace / "scratch"), "report_path": str(report or workspace / "report.json"), "mode": "local_report_only", "runtime_profile": "qualified-offline-linux-512m"},
        "authorization": {"category": "owned", "rights_basis": "test-created synthetic fixture", "can_access": True, "can_review": True, "can_modify": True, **ATTESTATIONS, "confidentiality_constraints": "synthetic only", "accepted_terms_version": "1.2", "data_classification": "synthetic"},
        "data_handling": {"external_disclosure": "denied", "persistent_output": "sanitized_report_only", "cleanup": "required_on_all_exit_paths", "report_purpose": "synthetic regression", "report_access_owner": "fixture custodian", "report_recipients": ["fixture custodian"], "report_retention": {"mode": "user_managed", "review_or_delete_by": (date.today() + timedelta(days=1)).isoformat(), "deletion_responsibility": "fixture custodian", "automatic_deletion": False}, "host_mode": "local_cli_core", "incident_contact": "fixture custodian"},
    }


def authorized_inventory(root: Path, commit: str, **kwargs):
    from aihumanifier.inventory import inventory_git
    return inventory_git(root, commit, authorization=make_request(root, commit), allowed_roots=[root], **kwargs)
