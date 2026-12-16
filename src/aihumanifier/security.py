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


def _strip_win32_extended_prefix(path_str: str) -> str:
    if path_str.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path_str[8:]
    if path_str.startswith("\\\\?\\"):
        return path_str[4:]
    return path_str


def _read_regular_file_windows_no_follow(
    abs_path: Path,
    expected_resolved: Path,
    *,
    max_bytes: int,
    label: str,
) -> bytes:
    """Open a regular file on Windows without following reparse points and verify opened-handle identity."""
    import msvcrt

    GENERIC_READ = 0x80000000
    FILE_SHARE_READ = 0x00000001
    OPEN_EXISTING = 3
    FILE_ATTRIBUTE_DIRECTORY = 0x00000010
    FILE_ATTRIBUTE_NORMAL = 0x00000080
    FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
    FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    FILE_TYPE_DISK = 0x0001
    VOLUME_NAME_DOS = 0x0
    FILE_NAME_NORMALIZED = 0x0
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class _FileTime(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    class _ByHandleFileInformation(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", _FileTime),
            ("ftLastAccessTime", _FileTime),
            ("ftLastWriteTime", _FileTime),
            ("dwVolumeSerialNumber", wintypes.DWORD),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("nNumberOfLinks", wintypes.DWORD),
            ("nFileIndexHigh", wintypes.DWORD),
            ("nFileIndexLow", wintypes.DWORD),
        ]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.GetFileType.argtypes = [wintypes.HANDLE]
    k32.GetFileType.restype = wintypes.DWORD
    k32.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ByHandleFileInformation)]
    k32.GetFileInformationByHandle.restype = wintypes.BOOL
    k32.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    k32.GetFinalPathNameByHandleW.restype = wintypes.DWORD

    handle = k32.CreateFileW(
        os.fspath(abs_path),
        GENERIC_READ,
        FILE_SHARE_READ,
        None,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if not handle or handle == INVALID_HANDLE_VALUE:
        raise InputError(f"{label} could not be opened safely")

    transferred = False
    try:
        if k32.GetFileType(handle) != FILE_TYPE_DISK:
            raise InputError(f"{label} must be a regular file")
        info = _ByHandleFileInformation()
        if not k32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise InputError(f"{label} handle identity could not be verified")
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
            raise InputError(f"{label} cannot be or traverse a symbolic link or reparse point")
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY:
            raise InputError(f"{label} must be a regular file")
        file_size = (int(info.nFileSizeHigh) << 32) | int(info.nFileSizeLow)
        if file_size > max_bytes:
            raise ScopeError(f"{label} exceeds the {max_bytes}-byte limit")

        needed = k32.GetFinalPathNameByHandleW(handle, None, 0, VOLUME_NAME_DOS | FILE_NAME_NORMALIZED)
        if needed == 0:
            raise InputError(f"{label} final handle path could not be verified")
        buf = ctypes.create_unicode_buffer(needed + 1)
        written = k32.GetFinalPathNameByHandleW(handle, buf, needed + 1, VOLUME_NAME_DOS | FILE_NAME_NORMALIZED)
        if written == 0 or written > needed:
            raise InputError(f"{label} final handle path could not be verified")
        final_path = _strip_win32_extended_prefix(buf.value)
        if os.path.normcase(os.path.normpath(final_path)) != os.path.normcase(os.path.normpath(os.fspath(expected_resolved))):
            raise InputError(f"{label} path changed during open (reparse or race detected)")
        if _any_reparse_component(Path(final_path)):
            raise InputError(f"{label} cannot be or traverse a symbolic link or reparse point")

        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY)
        transferred = True
    finally:
        if not transferred:
            k32.CloseHandle(handle)

    with os.fdopen(fd, "rb") as stream:
        raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ScopeError(f"{label} exceeds the {max_bytes}-byte limit")
    return raw


def _read_regular_file_posix_no_follow(
    abs_path: Path,
    *,
    max_bytes: int,
    label: str,
) -> bytes:
    """Open a regular file read-only on POSIX by walking components with O_NOFOLLOW via openat and verifying fstat."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    if o_nofollow == 0:
        raise InputError(f"{label} cannot be opened safely without O_NOFOLLOW support")

    parts = abs_path.parts
    if not parts or parts[0] != os.sep:
        raise InputError(f"{label} path must be absolute")

    libc = ctypes.CDLL(None, use_errno=True)
    libc.open.argtypes = [ctypes.c_char_p, ctypes.c_int]
    libc.open.restype = ctypes.c_int
    libc.openat.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
    libc.openat.restype = ctypes.c_int

    dir_fd = int(libc.open(os.fsencode(os.sep), os.O_RDONLY | o_dir | o_cloexec))
    if dir_fd < 0:
        raise InputError(f"{label} root directory could not be opened safely")
    file_fd: int | None = None
    try:
        for component in parts[1:-1]:
            if component in ("", ".", ".."):
                raise InputError(f"{label} contains unsafe path component")
            next_fd = int(libc.openat(dir_fd, os.fsencode(component), os.O_RDONLY | o_dir | o_nofollow | o_cloexec))
            if next_fd < 0:
                raise InputError(f"{label} cannot be or traverse a symbolic link or reparse point")
            os.close(dir_fd)
            dir_fd = next_fd
        leaf = parts[-1]
        if leaf in ("", ".", ".."):
            raise InputError(f"{label} must be a regular file")
        opened = int(libc.openat(dir_fd, os.fsencode(leaf), os.O_RDONLY | o_nofollow | o_cloexec))
        if opened < 0:
            raise InputError(f"{label} cannot be or traverse a symbolic link or reparse point")
        file_fd = opened
    finally:
        os.close(dir_fd)

    try:
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise InputError(f"{label} must be a regular file")
        if st.st_size > max_bytes:
            raise ScopeError(f"{label} exceeds the {max_bytes}-byte limit")
    except Exception:
        os.close(file_fd)
        raise

    with os.fdopen(file_fd, "rb") as stream:
        raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ScopeError(f"{label} exceeds the {max_bytes}-byte limit")
    return raw


def read_regular_file_bounded_no_follow(
    source: str | os.PathLike[str],
    *,
    max_bytes: int,
    label: str = "input",
) -> bytes:
    """Safely open and read at most max_bytes from a regular file without symlink/reparse TOCTOU races."""
    if max_bytes <= 0:
        raise ScopeError(f"{label} max_bytes must be positive")
    raw_path = Path(source).expanduser()
    abs_path = Path(os.path.abspath(os.fspath(raw_path)))
    if is_reparse_or_symlink(raw_path) or _any_reparse_component(abs_path):
        raise InputError(f"{label} cannot be or traverse a symbolic link or reparse point")
    try:
        expected_resolved = abs_path.resolve(strict=True)
    except OSError as exc:
        raise InputError(f"{label} does not exist or is inaccessible") from exc
    if _any_reparse_component(expected_resolved):
        raise InputError(f"{label} cannot be or traverse a symbolic link or reparse point")
    if os.name == "nt":
        return _read_regular_file_windows_no_follow(
            abs_path,
            expected_resolved,
            max_bytes=max_bytes,
            label=label,
        )
    return _read_regular_file_posix_no_follow(
        expected_resolved,
        max_bytes=max_bytes,
        label=label,
    )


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
