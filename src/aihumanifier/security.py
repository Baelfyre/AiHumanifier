# @codebase_provenance_JEO
"""Conservative path, ref, authorization, ownership, and resource helpers."""

from __future__ import annotations

import os
import re
import shutil
import signal
import stat
import tempfile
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


def parse_allowed_roots(
    raw_roots: Iterable[str | os.PathLike[str]] | None = None,
    *,
    env_var: str = "AIHUMANIFIER_ALLOWED_ROOTS",
) -> tuple[Path, ...]:
    """Canonicalize configured allowed roots; reject missing or non-directory entries."""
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
        try:
            root = Path(item).expanduser().resolve(strict=True)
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
    try:
        candidate = Path(raw_path).expanduser().resolve(strict=True)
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
    """Verify repository and .git ownership and block external Git object alternates."""
    git_dir = root / ".git"
    if git_dir.is_symlink():
        raise ScopeError("symlinked .git directories are not permitted")
    if not git_dir.is_dir():
        raise ScopeError("repository must contain a standard .git directory")

    alternates = git_dir / "objects" / "info" / "alternates"
    if alternates.exists() or alternates.is_symlink():
        raise ScopeError("Git object alternates are not permitted")

    if hasattr(os, "geteuid"):
        target_uid = os.geteuid() if expected_uid is None else expected_uid
        try:
            root_stat = root.stat()
            git_stat = git_dir.stat()
        except OSError as exc:
            raise ScopeError("repository ownership could not be verified") from exc
        if root_stat.st_uid != target_uid or git_stat.st_uid != target_uid:
            raise ScopeError("repository root ownership does not match authorized user")


def check_deadline(deadline: float | None, *, label: str = "audit") -> None:
    """Fail closed if an operation exceeds its monotonic time budget."""
    if deadline is not None and time.monotonic() > deadline:
        raise ScopeError(f"{label} exceeded its time limit")


def current_rss_bytes() -> int | None:
    """Return peak resident set size in bytes when supported by the host OS."""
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



def require_qualified_memory_boundary() -> None:
    """Initial supported mode requires a Linux cgroup v2 hard memory/swap limit."""
    try:
        memory = int(Path("/sys/fs/cgroup/memory.max").read_text(encoding="ascii").strip())
        swap = int(Path("/sys/fs/cgroup/memory.swap.max").read_text(encoding="ascii").strip())
    except (OSError, ValueError) as exc:
        raise ScopeError("qualified process-tree memory boundary is unavailable") from exc
    if not 0 < memory <= CORE_MEMORY_LIMIT_BYTES or swap != 0:
        raise ScopeError("qualified process-tree memory/swap boundary is unavailable")


@contextmanager
def audit_wall_guard(timeout_seconds: float = AUDIT_TIMEOUT_SECONDS) -> Iterator[None]:
    """Hard wall guard for the supported main-thread Linux CLI."""
    if not 0 < timeout_seconds <= AUDIT_TIMEOUT_SECONDS or not hasattr(signal, "setitimer"):
        raise ScopeError("qualified audit wall guard unavailable")
    if signal.getitimer(signal.ITIMER_REAL) != (0.0, 0.0):
        raise ScopeError("existing wall timer conflicts with audit guard")
    def expire(signum, frame):
        raise ScopeError("audit exceeded its time limit")
    previous = signal.signal(signal.SIGALRM, expire)
    try:
        signal.setitimer(signal.ITIMER_REAL, timeout_seconds)
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


@contextmanager
def empty_run_scratch(path: Path) -> Iterator[None]:
    """Own only an exact empty directory. Never recursively delete unexpected data."""
    path.mkdir(mode=0o700, exist_ok=False)
    initial = path.lstat()
    try:
        yield
    finally:
        end = time.monotonic() + CLEANUP_TIMEOUT_SECONDS
        try:
            current = path.lstat()
            if not stat.S_ISDIR(current.st_mode) or (current.st_dev, current.st_ino, current.st_uid) != (initial.st_dev, initial.st_ino, initial.st_uid):
                raise ScopeError("CLEANUP_INCOMPLETE: run-owned scratch identity changed")
            check_deadline(end, label="scratch cleanup")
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
    if not hasattr(os, "geteuid"):
        raise ScopeError("bounded POSIX recovery requires UID verification")
    target_uid = os.geteuid() if expected_uid is None else expected_uid

    orphan_pattern = re.compile(rf"^\.aihumanifier-{re.escape(run_id)}-[A-Za-z0-9_-]+\.tmp$")
    deadline = time.monotonic() + timeout_seconds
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
