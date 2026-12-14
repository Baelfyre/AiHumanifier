# @codebase_provenance_JEO
"""Native target scope normalization. Operator access is not proof of license or disclosure rights."""
from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .errors import ScopeError
from .security import safe_repo_path, validate_authorized_root, validate_commit_id

MAX_SCOPE_PATHS = 64


@dataclass(frozen=True, slots=True)
class AuditScope:
    """Explicit read-only target scope bound to a canonical repository and full commit ID."""

    repository: Path
    commit_id: str
    include_paths: tuple[str, ...]
    exclude_paths: tuple[str, ...]
    scope_id: str

    def permits(self, path: str) -> bool:
        def within(prefix: str) -> bool:
            return prefix == "." or path == prefix or path.startswith(prefix + "/")

        return any(within(p) for p in self.include_paths) and not any(within(p) for p in self.exclude_paths)


def normalize_scope_prefixes(
    values: Iterable[str] | None,
    *,
    allow_all: bool,
    default_all: bool = False,
) -> tuple[str, ...]:
    """Validate and canonicalize repository-relative include/exclude path prefixes."""
    if values is None:
        return (".",) if default_all else ()
    raw_list = list(values)
    if not raw_list:
        return (".",) if default_all else ()
    if len(raw_list) > MAX_SCOPE_PATHS:
        raise ScopeError(f"path scope cannot exceed {MAX_SCOPE_PATHS} prefixes")
    cleaned: list[str] = []
    for raw in raw_list:
        if not isinstance(raw, str):
            raise ScopeError("invalid explicit path scope")
        stripped = raw.strip().strip("/") if raw != "." else "."
        if not stripped:
            raise ScopeError("invalid explicit path scope")
        if allow_all and stripped == ".":
            cleaned.append(".")
            continue
        if (
            not safe_repo_path(stripped)
            or any(part in {"", ".", ".."} for part in stripped.split("/"))
            or any(ch in stripped for ch in "*?[]")
        ):
            raise ScopeError("invalid explicit path scope")
        cleaned.append(stripped)
    return tuple(sorted(set(cleaned)))


def build_audit_scope(
    repository: str | os.PathLike[str],
    commit_id: str,
    *,
    include_paths: Iterable[str] | None = None,
    exclude_paths: Iterable[str] | None = None,
) -> AuditScope:
    """Build a canonical, deterministic read-only AuditScope without mandatory ceremony files."""
    root = validate_authorized_root(repository, require_allowlist=False)
    commit = validate_commit_id(commit_id)
    includes = normalize_scope_prefixes(include_paths, allow_all=True, default_all=True)
    excludes = normalize_scope_prefixes(exclude_paths, allow_all=False, default_all=False)
    payload = json.dumps(
        {
            "commit_id": commit,
            "exclude_paths": list(excludes),
            "include_paths": list(includes),
            "repository": os.fspath(root),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    scope_id = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return AuditScope(
        repository=root,
        commit_id=commit,
        include_paths=includes,
        exclude_paths=excludes,
        scope_id=scope_id,
    )
