# @codebase_provenance_JEO
"""Conservative path, ref, authorization, ownership, and resource helpers."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import re
import shutil
import signal
import stat
import tempfile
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
def bounded_scratch_dir(
    *,
    prefix: str = "aihumanifier-scratch-",
    timeout_seconds: float = CLEANUP_TIMEOUT_SECONDS,
    parent: str | os.PathLike[str] | None = None,
) -> Iterator[Path]:
    """Create a private scratch directory and remove it within a bounded cleanup timeout."""
    if timeout_seconds <= 0:
        raise ScopeError("cleanup timeout must be positive")
    scratch_raw = tempfile.mkdtemp(prefix=prefix, dir=os.fspath(parent) if parent is not None else None)
    scratch = Path(scratch_raw).resolve(strict=True)
    if os.name == "posix":
        os.chmod(scratch, 0o700)
    try:
        yield scratch
    finally:
        cleanup_deadline = time.monotonic() + timeout_seconds
        for dirpath, dirnames, filenames in os.walk(scratch, topdown=False, followlinks=False):
            current_dir = Path(dirpath)
            if current_dir != scratch and scratch not in current_dir.parents:
                raise ScopeError("scratch cleanup encountered a path outside scratch root")
            for name in filenames:
                check_deadline(cleanup_deadline, label="scratch cleanup")
                target = current_dir / name
                if target.is_symlink() or target.exists():
                    target.unlink(missing_ok=True)
            for name in dirnames:
                check_deadline(cleanup_deadline, label="scratch cleanup")
                target = current_dir / name
                if target.is_symlink():
                    target.unlink(missing_ok=True)
                elif target.exists():
                    shutil.rmtree(target, ignore_errors=False)
        check_deadline(cleanup_deadline, label="scratch cleanup")
        if scratch.exists():
            scratch.rmdir()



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


@contextmanager
def empty_run_scratch(path: Path) -> Iterator[None]:
    """Own only an exact empty directory. Never recursively delete unexpected data."""
    if is_reparse_or_symlink(path) or is_reparse_or_symlink(path.parent):
        raise ScopeError("CLEANUP_INCOMPLETE: scratch path cannot be a symlink or reparse point")
    path.mkdir(mode=0o700, exist_ok=False)
    initial = path.lstat()
    try:
        yield
    finally:
        end = time.monotonic() + CLEANUP_TIMEOUT_SECONDS
        try:
            if is_reparse_or_symlink(path):
                raise ScopeError("CLEANUP_INCOMPLETE: run-owned scratch became a symlink or reparse point")
            current = path.lstat()
            if not stat.S_ISDIR(current.st_mode) or (current.st_dev, current.st_ino, current.st_uid) != (
                initial.st_dev,
                initial.st_ino,
                initial.st_uid,
            ):
                raise ScopeError("CLEANUP_INCOMPLETE: run-owned scratch identity changed")
            check_deadline(end, label="scratch cleanup")
            if any(path.iterdir()):
                raise ScopeError("CLEANUP_INCOMPLETE: run-owned scratch is not empty")
            path.rmdir()
            check_deadline(end, label="scratch cleanup")
        except OSError as exc:
            raise ScopeError("CLEANUP_INCOMPLETE: run-owned scratch was not removed") from exc


_RECOVERY_RUN_ID_RE = re.compile(r"^[0-9a-f]{16,64}$")


def _open_dir_chain_fd(
    workspace: Path,
    target_dir: Path,
    *,
    target_uid: int,
) -> tuple[int, os.stat_result, os.stat_result]:
    """Open workspace and walk component-by-component to target_dir using O_NOFOLLOW + dir_fd."""
    if workspace.is_symlink() or not workspace.is_dir():
        raise ScopeError("CLEANUP_INCOMPLETE: invalid recovery workspace")
    if any(part.lower() == ".git" for part in workspace.parts):
        raise ScopeError("CLEANUP_INCOMPLETE: recovery workspace cannot be inside .git")
    if target_dir != workspace and workspace not in target_dir.parents:
        raise ScopeError("CLEANUP_INCOMPLETE: recovery target is outside recovery workspace")

    open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        cur_fd = os.open(workspace, open_flags)
    except OSError as exc:
        raise ScopeError("CLEANUP_INCOMPLETE: recovery workspace could not be opened safely") from exc

    try:
        ws_stat = os.fstat(cur_fd)
        if (
            not stat.S_ISDIR(ws_stat.st_mode)
            or ws_stat.st_uid != target_uid
            or (stat.S_IMODE(ws_stat.st_mode) & 0o077) != 0
        ):
            raise ScopeError("CLEANUP_INCOMPLETE: workspace ownership or permissions are unsafe")
        cur_stat = ws_stat
        rel = target_dir.relative_to(workspace)
        for part in rel.parts:
            if part.lower() == ".git":
                raise ScopeError("CLEANUP_INCOMPLETE: recovery cannot enter .git metadata")
            try:
                next_fd = os.open(part, open_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise ScopeError("CLEANUP_INCOMPLETE: symlink or unsafe component in recovery path") from exc
            os.close(cur_fd)
            cur_fd = next_fd
            cur_stat = os.fstat(cur_fd)
            if (
                not stat.S_ISDIR(cur_stat.st_mode)
                or cur_stat.st_uid != target_uid
                or (stat.S_IMODE(cur_stat.st_mode) & 0o077) != 0
                or cur_stat.st_dev != ws_stat.st_dev
            ):
                raise ScopeError("CLEANUP_INCOMPLETE: recovery directory ownership, mode, or device is unsafe")
        return cur_fd, cur_stat, ws_stat
    except Exception:
        os.close(cur_fd)
        raise


def _verify_dir_pathname_identity(
    path: Path,
    expected_stat: os.stat_result,
    target_uid: int,
    label: str,
) -> None:
    try:
        current = path.lstat()
    except OSError as exc:
        raise ScopeError(f"CLEANUP_INCOMPLETE: {label} identity changed") from exc
    if (
        not stat.S_ISDIR(current.st_mode)
        or (current.st_dev, current.st_ino, current.st_uid)
        != (expected_stat.st_dev, expected_stat.st_ino, target_uid)
    ):
        raise ScopeError(f"CLEANUP_INCOMPLETE: {label} identity changed")


def _recover_run_orphans_portable(
    workspace: Path,
    *,
    report_parent: Path,
    run_id: str,
    scratch_path: Path | None,
    orphan_pattern: re.Pattern[str],
    deadline: float,
) -> dict[str, Any]:
    """Windows/portable bounded orphan recovery with reparse-point, hardlink, and directory-identity checks."""
    if is_reparse_or_symlink(workspace) or not workspace.is_dir():
        raise ScopeError("CLEANUP_INCOMPLETE: invalid recovery workspace")
    if any(part.lower() == ".git" for part in workspace.parts):
        raise ScopeError("CLEANUP_INCOMPLETE: recovery workspace cannot be inside .git")
    ws_resolved = workspace.resolve(strict=True)
    if is_reparse_or_symlink(report_parent) or not report_parent.is_dir():
        raise ScopeError("CLEANUP_INCOMPLETE: invalid or linked report directory")
    if any(part.lower() == ".git" for part in report_parent.parts):
        raise ScopeError("CLEANUP_INCOMPLETE: recovery cannot enter .git metadata")
    parent_resolved = report_parent.resolve(strict=True)
    if parent_resolved != ws_resolved and ws_resolved not in parent_resolved.parents:
        raise ScopeError("CLEANUP_INCOMPLETE: recovery target is outside recovery workspace")
    if report_parent != workspace and _any_reparse_component(report_parent, stop_at=workspace):
        raise ScopeError("CLEANUP_INCOMPLETE: symlink or reparse component in recovery path")

    ws_stat = workspace.lstat()
    parent_stat = os.stat(report_parent, follow_symlinks=False)
    if not stat.S_ISDIR(parent_stat.st_mode) or parent_stat.st_dev != ws_stat.st_dev:
        raise ScopeError("CLEANUP_INCOMPLETE: recovery directory device or type is unsafe")

    removed_orphans: list[str] = []
    rejected_entries: list[str] = []
    preserved_non_matching_count = 0

    for name in os.listdir(report_parent):
        check_deadline(deadline, label="orphan recovery")
        if not orphan_pattern.fullmatch(name):
            preserved_non_matching_count += 1
            continue
        candidate = report_parent / name
        try:
            st = os.stat(candidate, follow_symlinks=False)
        except OSError:
            rejected_entries.append(name)
            continue
        is_reparse = bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
        if (
            is_reparse
            or stat.S_ISLNK(st.st_mode)
            or not stat.S_ISREG(st.st_mode)
            or st.st_nlink != 1
            or st.st_dev != parent_stat.st_dev
        ):
            rejected_entries.append(name)
            continue
        cur_parent = os.stat(report_parent, follow_symlinks=False)
        if (
            bool(getattr(cur_parent, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
            or not stat.S_ISDIR(cur_parent.st_mode)
            or (cur_parent.st_dev, cur_parent.st_ino) != (parent_stat.st_dev, parent_stat.st_ino)
        ):
            raise ScopeError("CLEANUP_INCOMPLETE: report parent identity changed")
        try:
            os.unlink(candidate)
            removed_orphans.append(name)
        except OSError:
            rejected_entries.append(name)

    cur_parent = os.stat(report_parent, follow_symlinks=False)
    if (cur_parent.st_dev, cur_parent.st_ino) != (parent_stat.st_dev, parent_stat.st_ino):
        raise ScopeError("CLEANUP_INCOMPLETE: report parent identity changed")

    scratch_removed = False
    if scratch_path is not None:
        check_deadline(deadline, label="orphan recovery")
        if any(part.lower() == ".git" for part in scratch_path.parts):
            raise ScopeError("CLEANUP_INCOMPLETE: scratch path cannot be inside .git")
        try:
            sp_parent_resolved = scratch_path.parent.resolve(strict=True)
        except OSError:
            sp_parent_resolved = None
        if (
            sp_parent_resolved is None
            or (sp_parent_resolved != ws_resolved and ws_resolved not in sp_parent_resolved.parents)
            or scratch_path.resolve(strict=False) == ws_resolved
            or _any_reparse_component(scratch_path.parent, stop_at=workspace)
        ):
            raise ScopeError("CLEANUP_INCOMPLETE: scratch path is outside recovery workspace")
        try:
            st = os.stat(scratch_path, follow_symlinks=False)
        except FileNotFoundError:
            st = None
        except OSError:
            rejected_entries.append(scratch_path.name)
            st = None
        if st is not None:
            is_reparse = bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
            if is_reparse or stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_dev != ws_stat.st_dev:
                rejected_entries.append(scratch_path.name)
            elif any(os.scandir(scratch_path)):
                rejected_entries.append(scratch_path.name)
            else:
                try:
                    os.rmdir(scratch_path)
                    scratch_removed = True
                except OSError:
                    rejected_entries.append(scratch_path.name)

    if rejected_entries:
        raise ScopeError(
            f"CLEANUP_INCOMPLETE: retained unexpected or unverified entries: {', '.join(sorted(rejected_entries))}"
        )
    return {
        "status": "CLEAN",
        "run_id": run_id,
        "removed_orphans": sorted(removed_orphans),
        "scratch_removed": scratch_removed,
        "preserved_non_matching_count": preserved_non_matching_count,
    }


def recover_run_orphans(
    workspace: Path,
    *,
    report_parent: Path,
    run_id: str,
    scratch_path: Path | None = None,
    expected_uid: int | None = None,
    timeout_seconds: float = CLEANUP_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Bounded external recovery for run-owned orphan temps and empty scratch; never deletes unexpected content."""
    if not isinstance(run_id, str) or not _RECOVERY_RUN_ID_RE.fullmatch(run_id):
        raise InputError("recovery requires a valid run_id")
    if timeout_seconds <= 0:
        raise ScopeError("cleanup timeout must be positive")
    orphan_pattern = re.compile(rf"^\.aihumanifier-{re.escape(run_id)}-[A-Za-z0-9_-]+\.tmp$")
    deadline = time.monotonic() + timeout_seconds
    if not hasattr(os, "geteuid") or os.unlink not in os.supports_dir_fd:
        return _recover_run_orphans_portable(
            workspace,
            report_parent=report_parent,
            run_id=run_id,
            scratch_path=scratch_path,
            orphan_pattern=orphan_pattern,
            deadline=deadline,
        )
    target_uid = os.geteuid() if expected_uid is None else expected_uid

    removed_orphans: list[str] = []
    rejected_entries: list[str] = []
    preserved_non_matching_count = 0

    parent_fd, fd_stat, ws_stat = _open_dir_chain_fd(workspace, report_parent, target_uid=target_uid)
    try:
        for name in os.listdir(parent_fd):
            check_deadline(deadline, label="orphan recovery")
            if not orphan_pattern.fullmatch(name):
                preserved_non_matching_count += 1
                continue
            try:
                st = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            except OSError:
                rejected_entries.append(name)
                continue
            if (
                stat.S_ISLNK(st.st_mode)
                or not stat.S_ISREG(st.st_mode)
                or st.st_nlink != 1
                or st.st_dev != fd_stat.st_dev
                or st.st_uid != target_uid
                or (stat.S_IMODE(st.st_mode) & 0o077) != 0
            ):
                rejected_entries.append(name)
                continue
            _verify_dir_pathname_identity(report_parent, fd_stat, target_uid, "report parent")
            try:
                os.unlink(name, dir_fd=parent_fd)
                removed_orphans.append(name)
            except OSError:
                rejected_entries.append(name)
        _verify_dir_pathname_identity(report_parent, fd_stat, target_uid, "report parent")
    finally:
        os.close(parent_fd)

    scratch_removed = False
    if scratch_path is not None:
        check_deadline(deadline, label="orphan recovery")
        if scratch_path == workspace or workspace not in scratch_path.parents:
            raise ScopeError("CLEANUP_INCOMPLETE: scratch path is outside recovery workspace")
        open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        scratch_parent_fd, sp_stat, _ = _open_dir_chain_fd(workspace, scratch_path.parent, target_uid=target_uid)
        try:
            try:
                st = os.stat(scratch_path.name, dir_fd=scratch_parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                st = None
            except OSError:
                rejected_entries.append(scratch_path.name)
                st = None
            if st is not None:
                if (
                    stat.S_ISLNK(st.st_mode)
                    or not stat.S_ISDIR(st.st_mode)
                    or st.st_dev != ws_stat.st_dev
                    or st.st_uid != target_uid
                    or (stat.S_IMODE(st.st_mode) & 0o077) != 0
                ):
                    rejected_entries.append(scratch_path.name)
                else:
                    try:
                        scratch_fd = os.open(scratch_path.name, open_flags, dir_fd=scratch_parent_fd)
                    except OSError:
                        rejected_entries.append(scratch_path.name)
                    else:
                        is_empty = False
                        try:
                            sfd_stat = os.fstat(scratch_fd)
                            if (sfd_stat.st_dev, sfd_stat.st_ino, sfd_stat.st_uid) != (
                                st.st_dev,
                                st.st_ino,
                                target_uid,
                            ):
                                raise ScopeError("CLEANUP_INCOMPLETE: scratch identity changed")
                            is_empty = len(os.listdir(scratch_fd)) == 0
                        finally:
                            os.close(scratch_fd)
                        if not is_empty:
                            rejected_entries.append(scratch_path.name)
                        else:
                            _verify_dir_pathname_identity(
                                scratch_path.parent, sp_stat, target_uid, "scratch parent"
                            )
                            try:
                                os.rmdir(scratch_path.name, dir_fd=scratch_parent_fd)
                                scratch_removed = True
                            except OSError:
                                rejected_entries.append(scratch_path.name)
        finally:
            os.close(scratch_parent_fd)

    if rejected_entries:
        raise ScopeError(
            f"CLEANUP_INCOMPLETE: retained unexpected or unverified entries: {', '.join(sorted(rejected_entries))}"
        )
    return {
        "status": "CLEAN",
        "run_id": run_id,
        "removed_orphans": sorted(removed_orphans),
        "scratch_removed": scratch_removed,
        "preserved_non_matching_count": preserved_non_matching_count,
    }
