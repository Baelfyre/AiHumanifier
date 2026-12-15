# @codebase_provenance_JEO
"""Conservative path, ref, authorization, ownership, and resource helpers."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import re
import signal
import stat
import threading
import time
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import Any

from .errors import InputError, ScopeError

AUDIT_TIMEOUT_SECONDS = 300.0
CLEANUP_TIMEOUT_SECONDS = 30.0
CORE_MEMORY_LIMIT_BYTES = 536_870_912

_COMMIT_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_RECOVERY_RUN_ID_RE = re.compile(r"^[0-9a-f]{16,64}$")
_SECRET_PATTERNS = (
    re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(rb"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(rb"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(rb"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
)


def validate_commit_id(value: str) -> str:
    """Accept only full object IDs, never branch names, options, or expressions."""
    if not _COMMIT_RE.fullmatch(value):
        raise InputError("ref must be a full 40- or 64-character commit ID")
    return value.lower()


def safe_repo_path(value: str) -> bool:
    """Reject paths that are unsafe, traverse .git, or are ambiguous in Windows tooling."""
    if not value or value.startswith("/") or "\\" in value or ":" in value or _CONTROL_RE.search(value):
        return False
    path = PurePosixPath(value)
    return not path.is_absolute() and all(
        part not in ("", ".", "..") and part.lower() != ".git" for part in path.parts
    )


def has_secret_indicator(content: bytes) -> bool:
    """Return only a boolean; matched secret values are never returned or logged."""
    return any(pattern.search(content) is not None for pattern in _SECRET_PATTERNS)


def is_reparse_or_symlink(path: Path) -> bool:
    """Return True if path is a symlink or Windows junction/reparse point."""
    try:
        if path.is_symlink():
            return True
        st = path.lstat()
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)


def _any_reparse_component(path: Path, *, stop_at: Path | None = None) -> bool:
    """Return True if path or any ancestor down to stop_at is a symlink or reparse point."""
    cur = path
    while True:
        if is_reparse_or_symlink(cur):
            return True
        if stop_at is not None and cur == stop_at:
            return False
        parent = cur.parent
        if parent == cur:
            return False
        cur = parent


def parse_allowed_roots(
    raw_roots: Iterable[str | os.PathLike[str]] | None = None,
    *,
    env_var: str = "AIHUMANIFIER_ALLOWED_ROOTS",
) -> tuple[Path, ...]:
    """Canonicalize configured allowed roots; reject missing, linked, or non-directory entries."""
    candidates: list[str | os.PathLike[str]] = []
    if raw_roots is not None:
        for item in raw_roots:
            text = os.fspath(item)
            if text.strip():
                candidates.append(item)
    env_value = os.environ.get(env_var, "")
    for entry in env_value.split(os.pathsep):
        if entry.strip():
            candidates.append(entry)

    resolved: list[Path] = []
    seen: set[Path] = set()
    for item in candidates:
        raw = Path(item).expanduser()
        if is_reparse_or_symlink(raw):
            raise ScopeError("configured allowed root cannot be a symlink or reparse point")
        try:
            root = raw.resolve(strict=True)
        except OSError as exc:
            raise ScopeError("configured allowed root does not exist or is inaccessible") from exc
        if not root.is_dir():
            raise ScopeError("configured allowed root must be a directory")
        if any(part.lower() == ".git" for part in root.parts):
            raise ScopeError("configured allowed root cannot point inside .git")
        if root not in seen:
            seen.add(root)
            resolved.append(root)
    return tuple(resolved)


def validate_authorized_root(
    raw_path: str | os.PathLike[str],
    *,
    allowed_roots: Iterable[str | os.PathLike[str]] | None = None,
    require_allowlist: bool = False,
) -> Path:
    """Resolve a repository root and verify it falls within configured scope."""
    raw = Path(raw_path).expanduser()
    if is_reparse_or_symlink(raw):
        raise ScopeError("repository root cannot be a symlink or reparse point")
    try:
        candidate = raw.resolve(strict=True)
    except OSError as exc:
        raise InputError("repository root must be an existing directory") from exc
    if not candidate.is_dir():
        raise InputError("repository root must be an existing directory")
    if candidate.name.lower() == ".git" or any(parent.name.lower() == ".git" for parent in candidate.parents):
        raise ScopeError("repository root cannot point inside .git metadata")

    effective = parse_allowed_roots(allowed_roots)
    if require_allowlist and not effective:
        raise ScopeError("no allowed roots configured; failing closed")
    if effective and not any(candidate == root or root in candidate.parents for root in effective):
        raise ScopeError("repository root is outside authorized allowed roots")
    return candidate


def validate_repository_ownership(root: Path, *, expected_uid: int | None = None) -> None:
    """Verify repository and .git integrity/ownership and block external Git alternates."""
    if is_reparse_or_symlink(root):
        raise ScopeError("symlinked or reparse-point repository roots are not permitted")
    git_dir = root / ".git"
    if is_reparse_or_symlink(git_dir):
        raise ScopeError("symlinked or reparse-point .git directories are not permitted")
    if not git_dir.is_dir():
        raise ScopeError("repository must contain a standard .git directory")

    alternates = git_dir / "objects" / "info" / "alternates"
    if alternates.exists() or is_reparse_or_symlink(alternates):
        raise ScopeError("Git object alternates are not permitted")

    try:
        root_stat = root.lstat()
        git_stat = git_dir.lstat()
    except OSError as exc:
        raise ScopeError("repository ownership could not be verified") from exc
    if git_stat.st_dev != root_stat.st_dev:
        raise ScopeError("redirected cross-device .git directory is not permitted")

    if hasattr(os, "geteuid"):
        target_uid = os.geteuid() if expected_uid is None else expected_uid
        if root_stat.st_uid != target_uid or git_stat.st_uid != target_uid:
            raise ScopeError("repository root ownership does not match authorized user")


def check_deadline(deadline: float | None, *, label: str = "audit") -> None:
    """Fail closed if an operation exceeds its monotonic time budget."""
    if deadline is not None and time.monotonic() > deadline:
        raise ScopeError(f"{label} exceeded its time limit")


def _windows_working_set_bytes() -> int | None:
    """Return current process WorkingSetSize in bytes on Windows using stdlib ctypes."""
    if os.name != "nt":
        return None
    try:
        class _ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = _ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        k32.K32GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_ProcessMemoryCounters),
            wintypes.DWORD,
        ]
        k32.K32GetProcessMemoryInfo.restype = wintypes.BOOL
        if k32.K32GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
            return int(counters.WorkingSetSize)
    except (AttributeError, OSError):
        return None
    return None


def current_rss_bytes() -> int | None:
    """Return process resident memory in bytes (best-effort across Windows and POSIX)."""
    if os.name == "nt":
        return _windows_working_set_bytes()
    try:
        import resource
    except ImportError:
        return None
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if usage <= 0:
        return None
    # Linux reports KiB, macOS reports bytes.
    if os.uname().sysname.lower() == "darwin":
        return int(usage)
    return int(usage) * 1024


def check_memory_budget(
    limit_bytes: int | None = CORE_MEMORY_LIMIT_BYTES,
    *,
    current_bytes: int | None = None,
) -> None:
    """Enforce the core process memory budget when RSS telemetry is available."""
    if limit_bytes is None:
        return
    if limit_bytes <= 0:
        raise ScopeError("memory limit must be positive")
    used = current_rss_bytes() if current_bytes is None else current_bytes
    if used is not None and used > limit_bytes:
        raise ScopeError(f"process memory usage exceeded the {limit_bytes}-byte limit")


@contextmanager
def audit_wall_guard(timeout_seconds: float = AUDIT_TIMEOUT_SECONDS) -> Iterator[float]:
    """Portable wall-budget guard: uses ITIMER_REAL on POSIX main thread and cooperative deadline everywhere."""
    if not 0 < timeout_seconds <= AUDIT_TIMEOUT_SECONDS:
        raise ScopeError("audit timeout must be positive and within the maximum budget")
    deadline = time.monotonic() + timeout_seconds
    use_itimer = (
        hasattr(signal, "setitimer")
        and hasattr(signal, "SIGALRM")
        and threading.current_thread() is threading.main_thread()
    )
    if use_itimer:
        if signal.getitimer(signal.ITIMER_REAL) != (0.0, 0.0):
            raise ScopeError("existing wall timer conflicts with audit guard")

        def expire(signum, frame):
            raise ScopeError("audit exceeded its time limit")

        previous = signal.signal(signal.SIGALRM, expire)
        try:
            signal.setitimer(signal.ITIMER_REAL, timeout_seconds)
            yield deadline
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)
        return

    body_failed = False
    try:
        yield deadline
    except Exception:
        body_failed = True
        raise
    finally:
        if not body_failed:
            check_deadline(deadline, label="audit")


def recover_run_orphans(
    workspace: Path,
    *,
    report_parent: Path,
    run_id: str,
    scratch_path: Path | None = None,
    expected_uid: int | None = None,
    timeout_seconds: float = CLEANUP_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Return explicit manual cleanup instructions without deleting, renaming, or enumerating files."""
    del expected_uid
    if not isinstance(run_id, str) or not _RECOVERY_RUN_ID_RE.fullmatch(run_id):
        raise InputError("recovery requires a valid run_id")
    if timeout_seconds <= 0:
        raise ScopeError("cleanup timeout must be positive")

    ws_abs = Path(os.path.abspath(os.fspath(workspace)))
    parent_abs = Path(os.path.abspath(os.fspath(report_parent)))

    if any(part.lower() == ".git" for part in ws_abs.parts) or any(part.lower() == ".git" for part in parent_abs.parts):
        raise ScopeError("MANUAL_CLEANUP_REQUIRED: recovery cannot target .git metadata")
    if _any_reparse_component(ws_abs) or _any_reparse_component(parent_abs):
        raise ScopeError("MANUAL_CLEANUP_REQUIRED: recovery path cannot contain symlinks or reparse points")
    if parent_abs != ws_abs and ws_abs not in parent_abs.parents:
        raise ScopeError("MANUAL_CLEANUP_REQUIRED: report directory is outside workspace")
    if not ws_abs.is_dir() or not parent_abs.is_dir():
        raise ScopeError("MANUAL_CLEANUP_REQUIRED: recovery workspace or report directory does not exist")

    scratch_abs: Path | None = None
    if scratch_path is not None:
        scratch_abs = Path(os.path.abspath(os.fspath(scratch_path)))
        if any(part.lower() == ".git" for part in scratch_abs.parts):
            raise ScopeError("MANUAL_CLEANUP_REQUIRED: scratch path cannot be inside .git metadata")
        if _any_reparse_component(scratch_abs):
            raise ScopeError("MANUAL_CLEANUP_REQUIRED: scratch path cannot contain symlinks or reparse points")
        if scratch_abs == ws_abs or ws_abs not in scratch_abs.parents:
            raise ScopeError("MANUAL_CLEANUP_REQUIRED: scratch path is outside workspace")

    pattern = f".aihumanifier-{run_id}-*.tmp"
    return {
        "status": "MANUAL_CLEANUP_REQUIRED",
        "automatic_deletion_performed": False,
        "directory_enumerated": False,
        "run_id": run_id,
        "workspace": os.fspath(ws_abs),
        "report_parent": os.fspath(parent_abs),
        "scratch_path": os.fspath(scratch_abs) if scratch_abs is not None else None,
        "orphan_filename_pattern": pattern,
        "instructions": [
            "AiHumanifier does not automatically delete abandoned temporary files or scratch directories.",
            "Inspect the target directory manually and verify no unexpected symlinks, junctions, or hard links are present.",
            f"Manually remove only verified leftover files matching '{pattern}' and any empty run-owned scratch directory.",
        ],
    }
