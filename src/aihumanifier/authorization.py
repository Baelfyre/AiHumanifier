# @codebase_provenance_JEO
"""Synthetic-only v1.2 authorization. Declarations do not prove ownership."""
from __future__ import annotations
import hashlib
import json
import os
import stat
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, Mapping
from .errors import ScopeError
from .security import safe_repo_path, validate_commit_id

TERMS_VERSION = "1.2"
ATTESTATIONS = {
    "attestation": "I authorize this exact audit request",
    "access_attestation": "I affirm access rights for this exact request",
    "review_attestation": "I affirm review rights for this exact request",
    "modify_attestation": "I affirm modification eligibility for this exact request",
}
CATEGORIES = frozenset({"owned", "co_owned", "open_source", "public_authorized", "school_authorized", "other_explicit_permission"})


@dataclass(frozen=True, slots=True)
class AuditScope:
    repository: Path
    commit_id: str
    include_paths: tuple[str, ...]
    exclude_paths: tuple[str, ...]
    workspace: Path
    scratch: Path
    report_path: Path
    scope_id: str
    retention_date: str

    def permits(self, path: str) -> bool:
        def within(prefix: str) -> bool:
            return prefix == "." or path == prefix or path.startswith(prefix + "/")
        return any(within(p) for p in self.include_paths) and not any(within(p) for p in self.exclude_paths)


def _mapping(obj: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = obj.get(key)
    if not isinstance(value, dict):
        raise ScopeError("missing or invalid audit request section")
    return value


def _text(obj: Mapping[str, Any], key: str) -> str:
    value = obj.get(key)
    if not isinstance(value, str) or not value.strip() or value != value.strip() or len(value) > 2048 or any(ord(c) < 32 for c in value):
        raise ScopeError("missing or invalid audit request field")
    if "<" in value or ">" in value or value.lower() in {"unknown", "tbd", "placeholder", "n/a"}:
        raise ScopeError("audit request contains a placeholder")
    return value


def _paths(obj: Mapping[str, Any], key: str, *, allow_all: bool, required: bool) -> tuple[str, ...]:
    values = obj.get(key)
    if not isinstance(values, list) or (required and not values) or len(values) > 20000:
        raise ScopeError("invalid explicit path scope")
    for value in values:
        if not isinstance(value, str):
            raise ScopeError("invalid explicit path scope")
        if allow_all and value == ".":
            continue
        if not safe_repo_path(value) or any(x in {"", ".", ".."} for x in value.split("/")) or any(c in value for c in "*?[]"):
            raise ScopeError("invalid explicit path scope")
    return tuple(sorted(set(values)))


def _absolute(text: str) -> Path:
    path = Path(text)
    if not path.is_absolute() or ".." in path.parts or any(x.lower() == ".git" for x in path.parts):
        raise ScopeError("audit paths must be exact absolute paths outside Git metadata")
    return path


def _existing_dir(path: Path) -> Path:
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise ScopeError("authorized directory unavailable") from exc
    if resolved != path or not resolved.is_dir() or path.is_symlink():
        raise ScopeError("linked or non-directory audit path")
    return resolved


def validate_request(
    request: Mapping[str, Any] | None,
    repository: str | Path,
    commit_id: str,
    *,
    allow_existing_scratch: bool = False,
) -> AuditScope:
    """Validate rights declarations before inspecting repository metadata."""
    if not isinstance(request, dict):
        raise ScopeError("explicit v1.2 audit authorization request required")
    if request.get("schema_version") != TERMS_VERSION or request.get("purpose") != "code_quality_audit" or request.get("operation") != "audit_only":
        raise ScopeError("unsupported audit request version, purpose or operation")
    auth = _mapping(request, "authorization")
    if not isinstance(auth.get("category"), str) or auth.get("category") not in CATEGORIES or auth.get("accepted_terms_version") != TERMS_VERSION:
        raise ScopeError("unsupported rights category or terms version")
    if auth.get("data_classification") != "synthetic":
        raise ScopeError("only synthetic qualification is authorized; other classifications remain held")
    for field in ("can_access", "can_review", "can_modify"):
        if auth.get(field) is not True:
            raise ScopeError("all three separate rights must be affirmed")
    for field, affirmation in ATTESTATIONS.items():
        if auth.get(field) != affirmation:
            raise ScopeError("explicit scoped rights attestation required")
    _text(auth, "rights_basis")
    _text(auth, "confidentiality_constraints")
    target = _mapping(request, "target")
    raw_root = _absolute(_text(target, "repository_path"))
    if raw_root != _absolute(str(repository)) or validate_commit_id(_text(target, "commit_id")) != validate_commit_id(commit_id):
        raise ScopeError("request target or commit does not match invocation")
    includes = _paths(target, "include_paths", allow_all=True, required=True)
    excludes = _paths(target, "exclude_paths", allow_all=False, required=False)
    execution = _mapping(request, "execution")
    if execution.get("mode") != "local_report_only" or execution.get("runtime_profile") != "qualified-offline-linux-512m":
        raise ScopeError("unqualified execution mode or runtime profile")
    raw_workspace = _absolute(_text(execution, "workspace_root"))
    raw_scratch = _absolute(_text(execution, "scratch_root"))
    raw_report = _absolute(_text(execution, "report_path"))
    data = _mapping(request, "data_handling")
    if any(data.get(k) != v for k, v in {
        "external_disclosure": "denied", "persistent_output": "sanitized_report_only",
        "cleanup": "required_on_all_exit_paths", "host_mode": "local_cli_core",
    }.items()):
        raise ScopeError("unsupported data handling or host mode")
    owner = _text(data, "report_access_owner")
    _text(data, "report_purpose")
    _text(data, "incident_contact")
    if data.get("report_recipients") != [owner]:
        raise ScopeError("initial synthetic reports must be restricted to the declared custodian")
    retention = _mapping(data, "report_retention")
    if retention.get("mode") != "user_managed" or retention.get("automatic_deletion") is not False or retention.get("deletion_responsibility") != owner:
        raise ScopeError("explicit custodian-managed retention required")
    expiry = _text(retention, "review_or_delete_by")
    try:
        expiry_date = date.fromisoformat(expiry)
    except ValueError as exc:
        raise ScopeError("finite ISO retention date required") from exc
    if expiry_date.isoformat() != expiry or expiry_date <= date.today():
        raise ScopeError("report retention date must be in the future")
    root = _existing_dir(raw_root)
    workspace = _existing_dir(raw_workspace)
    ws = workspace.stat()
    if not hasattr(os, "geteuid") or ws.st_uid != os.geteuid() or stat.S_IMODE(ws.st_mode) & 0o077:
        raise ScopeError("run workspace must be private and owned by the current user")
    if root == workspace or root in workspace.parents or workspace in root.parents:
        raise ScopeError("target and dedicated run workspace must be disjoint")
    if raw_scratch == workspace or workspace not in raw_scratch.parents or raw_scratch.is_symlink() or (not allow_existing_scratch and raw_scratch.exists()):
        raise ScopeError("scratch must be an unused run-owned path inside the workspace")
    if workspace not in raw_report.parents or raw_scratch == raw_report or raw_scratch in raw_report.parents or raw_report.is_symlink():
        raise ScopeError("report must be outside target and scratch, inside authorized workspace")
    _existing_dir(raw_scratch.parent)
    report_parent = _existing_dir(raw_report.parent)
    parent_stat = report_parent.stat()
    if parent_stat.st_uid != os.geteuid() or stat.S_IMODE(parent_stat.st_mode) & 0o077:
        raise ScopeError("report parent must be private and owned by the current user")
    try:
        normalized = json.dumps(request, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ScopeError("invalid request serialization") from exc
    identity = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    return AuditScope(root, validate_commit_id(commit_id), includes, excludes, workspace, raw_scratch, raw_report, identity, expiry)
