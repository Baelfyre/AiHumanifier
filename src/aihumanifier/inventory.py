# @codebase_provenance_JEO
"""Read-only, deterministic inventory from an explicit Git commit."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import signal
import stat
import subprocess
import threading
import time
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from .authorization import build_audit_scope
from .contracts import InventoryEntry, InventoryResult, SourceUnit
from .errors import InputError, ScopeError
from .security import (
    AUDIT_TIMEOUT_SECONDS,
    CORE_MEMORY_LIMIT_BYTES,
    check_deadline,
    check_memory_budget,
    has_secret_indicator,
    is_reparse_or_symlink,
    safe_repo_path,
    validate_authorized_root,
    validate_commit_id,
    validate_repository_ownership,
)

MAX_FILE_BYTES = 1_048_576
MAX_TOTAL_BYTES = 20 * 1_048_576
MAX_ELIGIBLE_FILES = 20_000
MAX_SAMPLE_FILES = 10_000
SOURCE_SUFFIXES = {".js", ".cjs", ".mjs"}
_EXCLUDED_DIRS = {
    "bower_components",
    "build",
    "coverage",
    "dist",
    "generated",
    "node_modules",
    "third_party",
    "vendor",
}
_PASSTHROUGH_ENV_VARS = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "HOMEDRIVE",
    "HOMEPATH",
    "PATHEXT",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
)


def _sanitized_git_env() -> dict[str, str]:
    env = {key: os.environ[key] for key in _PASSTHROUGH_ENV_VARS if key in os.environ}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    env["GIT_NO_LAZY_FETCH"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ALLOW_PROTOCOL"] = ""
    return env


def _resolve_git_executable() -> str:
    git_exe = shutil.which("git")
    if not git_exe:
        raise InputError("local Git executable was not found on PATH")
    resolved = Path(git_exe)
    if not resolved.is_absolute() or is_reparse_or_symlink(resolved):
        raise InputError("local Git executable path is not valid")
    return os.fspath(resolved)


MAX_GIT_METADATA_BYTES = 4 * 1_048_576
MAX_GIT_METADATA_ENTRIES = 50_000
MAX_GIT_CONFIG_BYTES = 65_536


def _terminate_child(child: subprocess.Popen[bytes]) -> None:
    if child.poll() is not None:
        return
    if os.name != "nt" and hasattr(os, "killpg"):
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    else:
        try:
            child.kill()
        except OSError:
            pass
    try:
        child.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        try:
            child.kill()
        except OSError:
            pass
        child.wait()


def _bounded_git(root: Path, argv: list[str], *, timeout: float, limit: int, deadline: float | None) -> bytes:
    """Drain bounded stdout across Windows and POSIX; do not collect untrusted stderr; reap child on every exit."""
    end = time.monotonic() + timeout
    if deadline is not None:
        end = min(end, deadline)
    check_deadline(end)
    output = bytearray()
    exceeded = False
    popen_kwargs: dict[str, object] = {
        "cwd": root,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.DEVNULL,
        "env": _sanitized_git_env(),
    }
    if os.name == "nt":
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if creationflags:
            popen_kwargs["creationflags"] = creationflags
    else:
        popen_kwargs["start_new_session"] = True

    try:
        with subprocess.Popen(argv, **popen_kwargs) as child:  # type: ignore[arg-type]
            assert child.stdout is not None

            def _drain() -> None:
                nonlocal exceeded
                try:
                    while True:
                        to_read = min(65_536, limit + 1 - len(output))
                        if to_read <= 0:
                            exceeded = True
                            break
                        chunk = child.stdout.read(to_read)
                        if not chunk:
                            break
                        output.extend(chunk)
                        if len(output) > limit:
                            exceeded = True
                            break
                except OSError:
                    pass

            reader = threading.Thread(target=_drain, daemon=True)
            reader.start()
            try:
                while reader.is_alive():
                    remaining = end - time.monotonic()
                    if remaining <= 0:
                        _terminate_child(child)
                        raise ScopeError("Git operation exceeded its time budget")
                    reader.join(timeout=min(remaining, 0.05))
                    if exceeded:
                        _terminate_child(child)
                        raise ScopeError("Git operation exceeded its bounded output limit")
                if exceeded:
                    _terminate_child(child)
                    raise ScopeError("Git operation exceeded its bounded output limit")
                remaining = end - time.monotonic()
                if remaining <= 0:
                    _terminate_child(child)
                    raise ScopeError("Git operation exceeded its time budget")
                rc = child.wait(timeout=remaining)
                if rc != 0:
                    raise InputError("local Git operation failed or exceeded its time budget")
            finally:
                try:
                    child.stdout.close()
                except OSError:
                    pass
                _terminate_child(child)
                reader.join(timeout=0.5)
    except subprocess.TimeoutExpired as exc:
        raise ScopeError("Git operation exceeded its time budget") from exc
    except OSError as exc:
        raise InputError("local Git operation failed") from exc
    check_deadline(end)
    return bytes(output)


def _git(root: Path, *args: str, timeout: float = 10.0, deadline: float | None = None) -> bytes:
    limit = MAX_FILE_BYTES if args[:2] == ("cat-file", "blob") else MAX_GIT_METADATA_BYTES
    git_exe = _resolve_git_executable()
    return _bounded_git(
        root,
        [
            git_exe,
            "--no-replace-objects",
            "--literal-pathspecs",
            "-c",
            "core.fsmonitor=false",
            "-c",
            f"core.hooksPath={os.devnull}",
            "-c",
            "core.autocrlf=false",
            "-c",
            "core.quotePath=false",
            "--git-dir=" + os.fspath(root / ".git"),
            "--work-tree=" + os.fspath(root),
            *args,
        ],
        timeout=timeout,
        limit=limit,
        deadline=deadline,
    )


_SINGLETON_CONFIG_VALUES = {
    "core.repositoryformatversion": {"0", "1"},
    "core.filemode": {"true", "false"},
    "core.bare": {"false"},
    "core.logallrefupdates": {"true", "false"},
    "core.autocrlf": {"true", "false", "input"},
    "core.ignorecase": {"true", "false"},
    "core.symlinks": {"true", "false"},
    "core.fscache": {"true", "false"},
    "core.longpaths": {"true", "false"},
    "core.protectntfs": {"true", "false"},
    "core.precomposeunicode": {"true", "false"},
    "extensions.objectformat": {"sha1", "sha256"},
    "lfs.repositoryformatversion": {"0"},
}
_SAFE_USER_CONFIG_KEYS = frozenset({"user.name", "user.email", "init.defaultbranch"})
_FORBIDDEN_CONFIG_EXACT = frozenset(
    {
        "core.hookspath",
        "core.fsmonitor",
        "core.sshcommand",
        "core.askpass",
        "core.pager",
        "core.editor",
        "core.attributesfile",
        "core.excludesfile",
    }
)
_FORBIDDEN_CONFIG_PREFIXES = (
    "include.",
    "includeif.",
    "credential.",
    "filter.",
    "alias.",
    "protocol.",
    "uploadpack.",
)


def _validate_git_config_entry(name: str, item: str, seen_singletons: set[str]) -> None:
    if name in _FORBIDDEN_CONFIG_EXACT or name.startswith(_FORBIDDEN_CONFIG_PREFIXES):
        raise ScopeError("unsupported local Git configuration")
    if name.startswith(("diff.", "merge.")) and name.endswith((".command", ".textconv", ".driver")):
        raise ScopeError("unsupported local Git configuration")
    if name.startswith("remote.") and name.endswith((".uploadpack", ".receivepack", ".proxyauthmethod")):
        raise ScopeError("unsupported local Git configuration")
    if name in _SINGLETON_CONFIG_VALUES:
        if name in seen_singletons or item.lower() not in _SINGLETON_CONFIG_VALUES[name]:
            raise ScopeError("unsupported local Git configuration")
        seen_singletons.add(name)
        return
    if name in _SAFE_USER_CONFIG_KEYS:
        seen_singletons.add(name)
        return
    if name.startswith(("remote.", "branch.")):
        return
    raise ScopeError("unsupported local Git configuration")


def _validate_git_metadata(root: Path, deadline: float) -> None:
    """Reject linked, redirected, partial, or dangerous Git metadata/config before opening objects."""
    git_dir = root / ".git"
    if is_reparse_or_symlink(git_dir):
        raise ScopeError("redirected, partial or unsupported Git metadata")
    device = git_dir.lstat().st_dev
    check_uid = hasattr(os, "geteuid")
    uid = os.geteuid() if check_uid else None
    pending = [git_dir]
    count = 0
    while pending:
        directory = pending.pop()
        with os.scandir(directory) as children:
            for entry in children:
                check_deadline(deadline)
                count += 1
                if count > MAX_GIT_METADATA_ENTRIES:
                    raise ScopeError("Git metadata entry limit exceeded")
                path = Path(entry.path)
                if is_reparse_or_symlink(path):
                    raise ScopeError("redirected, partial or unsupported Git metadata")
                info = path.lstat()
                rel = path.relative_to(git_dir).as_posix()
                if info.st_dev != device:
                    raise ScopeError("Git metadata ownership or mode is outside the qualified profile")
                if check_uid and (info.st_uid != uid or info.st_mode & 0o022):
                    raise ScopeError("Git metadata ownership or mode is outside the qualified profile")
                if (
                    rel
                    in {
                        "commondir",
                        "gitdir",
                        "config.worktree",
                        "worktrees",
                        "modules",
                        "shallow",
                        "objects/info/alternates",
                        "objects/info/http-alternates",
                        "info/grafts",
                        "refs/replace",
                    }
                    or rel.endswith(".promisor")
                ):
                    raise ScopeError("redirected, partial or unsupported Git metadata")
                if stat.S_ISDIR(info.st_mode):
                    pending.append(path)
                elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ScopeError("linked or non-regular Git metadata")
    config = git_dir / "config"
    if is_reparse_or_symlink(config) or not config.is_file() or config.stat().st_size > MAX_GIT_CONFIG_BYTES:
        raise ScopeError("Git config missing or oversized")
    git_exe = _resolve_git_executable()
    # Parse only this explicit config, never process include directives or repository defaults.
    values = _bounded_git(
        root,
        [git_exe, "config", "--no-includes", "--file", str(config), "--null", "--list"],
        timeout=10.0,
        limit=MAX_GIT_CONFIG_BYTES,
        deadline=deadline,
    )
    seen_singletons: set[str] = set()
    for record in values.split(b"\0"):
        if not record:
            continue
        key, sep, value = record.partition(b"\n")
        try:
            name = key.decode("ascii").lower()
            item = value.decode("utf-8")
        except UnicodeError as exc:
            raise ScopeError("invalid Git config") from exc
        if not sep:
            raise ScopeError("unsupported local Git configuration")
        _validate_git_config_entry(name, item, seen_singletons)


def resolve_head_commit(
    repository: str | os.PathLike[str],
    *,
    allowed_roots: Iterable[str | os.PathLike[str]] | None = None,
    require_allowlist: bool = False,
    deadline: float | None = None,
) -> str:
    """Resolve and validate the exact full HEAD commit ID after root/ownership/.git checks."""
    local_deadline = time.monotonic() + AUDIT_TIMEOUT_SECONDS if deadline is None else deadline
    check_deadline(local_deadline)
    root = validate_authorized_root(repository, allowed_roots=allowed_roots, require_allowlist=require_allowlist)
    validate_repository_ownership(root)
    _validate_git_metadata(root, local_deadline)
    resolved = os.fsdecode(_git(root, "rev-parse", "--verify", "--end-of-options", "HEAD^{commit}", deadline=local_deadline)).strip()
    return validate_commit_id(resolved)



def _exclude_reason(path: str) -> str | None:
    parts = [part.lower() for part in path.split("/")]
    suffix = Path(parts[-1]).suffix
    if suffix not in SOURCE_SUFFIXES:
        return "not_javascript_source"
    if any(part in _EXCLUDED_DIRS for part in parts[:-1]):
        return "vendor_or_build_output"
    if "fixtures" in parts and "invalid" in parts:
        return "intentionally_invalid_fixture"
    name = parts[-1]
    if name.endswith((".min.js", ".bundle.js", ".generated.js")):
        return "minified_or_generated"
    return None


def _sample_key(commit: str, path: str) -> bytes:
    return hashlib.sha256(f"{commit}\0{path}".encode("utf-8")).digest()


_LFS_VERSION_LINE = "version https://git-lfs.github.com/spec/v1"
_LFS_OID_RE = re.compile(r"^oid sha256:[0-9a-f]{64}$")
_LFS_SIZE_RE = re.compile(r"^size (0|[1-9][0-9]*)$")
_LFS_EXT_RE = re.compile(r"^ext-[0-9]+-[A-Za-z0-9._-]+ [^\x00-\x1f]+$")
_MAX_LFS_POINTER_BYTES = 1024


def classify_lfs_pointer(blob: bytes) -> str | None:
    """Classify a bounded Git LFS v1 pointer or malformed pointer-like blob.

    Returns 'lfs_pointer', 'malformed_lfs_pointer', or None for normal source.
    """
    prefix = _LFS_VERSION_LINE.encode("ascii")
    if not (blob == prefix or blob.startswith(prefix + b"\n") or blob.startswith(prefix + b"\r\n")):
        return None
    if len(blob) > _MAX_LFS_POINTER_BYTES:
        return "malformed_lfs_pointer"
    try:
        decoded = blob.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return "malformed_lfs_pointer"
    lines = [line.rstrip("\r") for line in decoded.split("\n")]
    while lines and lines[-1] == "":
        lines.pop()
    if not lines or lines[0] != _LFS_VERSION_LINE:
        return "malformed_lfs_pointer"
    saw_oid = False
    saw_size = False
    for line in lines[1:]:
        if _LFS_OID_RE.match(line):
            if saw_oid:
                return "malformed_lfs_pointer"
            saw_oid = True
        elif _LFS_SIZE_RE.match(line):
            if saw_size:
                return "malformed_lfs_pointer"
            saw_size = True
        elif _LFS_EXT_RE.match(line):
            continue
        else:
            return "malformed_lfs_pointer"
    if saw_oid and saw_size:
        return "lfs_pointer"
    return "malformed_lfs_pointer"


def inventory_git(
    repository: str | os.PathLike[str],
    commit_id: str,
    *,
    mode: str = "full",
    sample_count: int = 100,
    include_paths: Iterable[str] | None = None,
    exclude_paths: Iterable[str] | None = None,
    allowed_roots: Iterable[str | os.PathLike[str]] | None = None,
    require_allowlist: bool = False,
    deadline: float | None = None,
    verify_ownership: bool = True,
    timeout_seconds: float = AUDIT_TIMEOUT_SECONDS,
    memory_limit_bytes: int | None = CORE_MEMORY_LIMIT_BYTES,
) -> InventoryResult:
    """Inventory committed JS/CJS/MJS blobs without checking files out or writing."""
    commit = validate_commit_id(commit_id)
    if mode not in {"full", "sampled"}:
        raise InputError("mode must be 'full' or 'sampled'")
    if mode == "sampled" and not 1 <= sample_count <= MAX_SAMPLE_FILES:
        raise InputError(f"sample_count must be between 1 and {MAX_SAMPLE_FILES}")
    if timeout_seconds <= 0:
        raise ScopeError("audit timeout must be positive")
    if not verify_ownership:
        raise ScopeError("ownership and metadata checks cannot be disabled")

    local_deadline = time.monotonic() + min(timeout_seconds, AUDIT_TIMEOUT_SECONDS)
    deadline = local_deadline if deadline is None else min(deadline, local_deadline)
    check_deadline(deadline)
    check_memory_budget(memory_limit_bytes)

    root = validate_authorized_root(
        repository,
        allowed_roots=allowed_roots,
        require_allowlist=require_allowlist,
    )
    scope = build_audit_scope(
        root,
        commit,
        include_paths=include_paths,
        exclude_paths=exclude_paths,
    )
    validate_repository_ownership(root)
    _validate_git_metadata(root, deadline)

    top_level = Path(os.fsdecode(_git(root, "rev-parse", "--show-toplevel", deadline=deadline)).strip()).resolve(
        strict=True
    )
    if top_level != root:
        raise InputError("repository path must be the Git worktree root")
    is_bare = os.fsdecode(_git(root, "rev-parse", "--is-bare-repository", deadline=deadline)).strip().lower()
    if is_bare != "false":
        raise ScopeError("bare repositories are not supported for worktree-bound audits")
    git_dir_raw = os.fsdecode(_git(root, "rev-parse", "--git-dir", deadline=deadline)).strip()
    git_dir_path = Path(git_dir_raw)
    if not git_dir_path.is_absolute():
        git_dir_path = root / git_dir_path
    if git_dir_path.resolve(strict=True) != (root / ".git").resolve(strict=True):
        raise ScopeError("external or redirected .git directories are not permitted")

    resolved = os.fsdecode(
        _git(root, "rev-parse", "--verify", "--end-of-options", f"{commit}^{{commit}}", deadline=deadline)
    ).strip().lower()
    if resolved != commit:
        raise InputError("requested commit ID does not resolve to the same commit")
    tree = os.fsdecode(_git(root, "rev-parse", "--verify", f"{commit}^{{tree}}", deadline=deadline)).strip().lower()

    # Committed-only: never inspect unstaged worktree contents or invoke Git status/filters.
    clean_before = fingerprint_before = None
    pathspec = () if "." in scope.include_paths else ("--", *scope.include_paths)
    listing = _git(root, "ls-tree", "-rz", "--full-tree", commit, *pathspec, timeout=20.0, deadline=deadline)
    records = [record for record in listing.split(b"\0") if record]
    skipped: Counter[str] = Counter()
    candidates: list[tuple[str, str, int]] = []

    for record in records:
        check_deadline(deadline)
        check_memory_budget(memory_limit_bytes)
        try:
            header, raw_path = record.split(b"\t", 1)
            mode_text, object_type, object_id = header.decode("ascii").split(" ", 2)
            path = raw_path.decode("utf-8", errors="strict")
        except (ValueError, UnicodeDecodeError):
            skipped["invalid_path_encoding"] += 1
            continue
        if not safe_repo_path(path):
            skipped["unsafe_path"] += 1
            continue
        if not scope.permits(path):
            skipped["outside_authorized_path_scope"] += 1
            continue
        reason = _exclude_reason(path)
        if reason:
            skipped[reason] += 1
            continue
        if object_type != "blob" or mode_text not in {"100644", "100755"}:
            skipped["symlink_submodule_or_non_regular"] += 1
            continue
        size_raw = _git(root, "cat-file", "-s", object_id, deadline=deadline)
        try:
            byte_count = int(size_raw.strip())
        except ValueError as exc:
            raise InputError("Git returned an invalid blob size") from exc
        if byte_count < 0:
            raise InputError("Git returned a negative blob size")
        if byte_count > MAX_FILE_BYTES:
            skipped["oversized"] += 1
            continue
        candidates.append((path, object_id, byte_count))
        if len(candidates) > MAX_ELIGIBLE_FILES:
            raise ScopeError(f"eligible file count exceeds the limit of {MAX_ELIGIBLE_FILES}")

    if len(candidates) > MAX_ELIGIBLE_FILES:
        raise ScopeError(f"eligible file count exceeds the limit of {MAX_ELIGIBLE_FILES}")
    eligible_count = len(candidates)
    if mode == "sampled" and eligible_count > sample_count:
        candidates = sorted(candidates, key=lambda item: _sample_key(commit, item[0]))[:sample_count]
    candidates.sort(key=lambda item: item[0])

    units: list[SourceUnit] = []
    total_bytes = 0
    source_read_bytes = 0
    for path, object_id, expected_size in candidates:
        check_deadline(deadline)
        check_memory_budget(memory_limit_bytes)
        if source_read_bytes + expected_size > MAX_TOTAL_BYTES:
            skipped["total_size_budget"] += 1
            continue
        # Reserve every attempted byte, even if the blob is later excluded.
        source_read_bytes += expected_size
        blob = _git(root, "cat-file", "blob", object_id, timeout=10.0, deadline=deadline)
        if len(blob) != expected_size:
            raise InputError("Git blob size changed during inventory")
        if b"\x00" in blob:
            skipped["binary"] += 1
            continue
        try:
            text = blob.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            skipped["invalid_encoding"] += 1
            continue
        if has_secret_indicator(blob):
            skipped["secret_indicator"] += 1
            continue
        lfs_kind = classify_lfs_pointer(blob)
        if lfs_kind is not None:
            skipped[lfs_kind] += 1
            continue
        if len(blob) > 10_000 and b"\n" not in blob and b"\r" not in blob:
            skipped["minified_or_generated"] += 1
            continue
        unit = SourceUnit(
            path=path,
            content=blob,
            sha256=hashlib.sha256(blob).hexdigest(),
            byte_count=len(blob),
            whitespace_tokens=len(text.split()),
        )
        units.append(unit)
        total_bytes += len(blob)

    clean_after = fingerprint_after = None
    check_deadline(deadline)

    entries = tuple(
        InventoryEntry(unit.path, unit.sha256, unit.byte_count, unit.whitespace_tokens)
        for unit in units
    )
    return InventoryResult(
        repository_name=root.name,
        source_commit=commit,
        source_tree=tree,
        mode=mode,
        eligible_files=eligible_count,
        selected_files=len(units),
        total_bytes=total_bytes,
        whitespace_tokens=sum(unit.whitespace_tokens for unit in units),
        skipped=dict(sorted(skipped.items())),
        budget_limited=skipped["total_size_budget"] > 0,
        entries=entries,
        working_tree_clean_before=clean_before,
        working_tree_clean_after=clean_after,
        working_tree_fingerprint_before=fingerprint_before,
        working_tree_fingerprint_after=fingerprint_after,
        units=tuple(units),
        source_read_bytes=source_read_bytes,
        authorization_scope_id=scope.scope_id,
    )

