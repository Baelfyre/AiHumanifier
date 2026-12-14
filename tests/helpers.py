# @codebase_provenance_JEO
"""Synthetic, temporary Git fixtures used by the offline test suite."""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path


def _isolated_git_env() -> dict[str, str]:
    """Isolate test-local Git invocations from host-injected GIT_CONFIG_* environment overrides."""
    env = {
        key: value
        for key, value in os.environ.items()
        if key != "GIT_CONFIG_COUNT"
        and key != "GIT_CONFIG_PARAMETERS"
        and not key.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))
    }
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_ALLOW_PROTOCOL"] = ""
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def make_repository(files: dict[str, bytes | str]) -> tuple[tempfile.TemporaryDirectory[str], Path, str]:
    temporary = tempfile.TemporaryDirectory(prefix="aihumanifier-test-")
    root = Path(temporary.name) / "repo"
    root.mkdir()
    (root.parent / "run").mkdir(mode=0o700)
    git_env = _isolated_git_env()
    subprocess.run(["git", "init", "--initial-branch=main"], cwd=root, env=git_env, check=True, capture_output=True)
    subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=root, env=git_env, check=True)
    subprocess.run(["git", "config", "user.name", "AiHumanifier Test"], cwd=root, env=git_env, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=root, env=git_env, check=True)
    for relative, data in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
    subprocess.run(["git", "add", "--all"], cwd=root, env=git_env, check=True)
    subprocess.run(["git", "commit", "-m", "synthetic fixture"], cwd=root, env=git_env, check=True, capture_output=True)
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, env=git_env, check=True, capture_output=True, text=True
    ).stdout.strip()
    return temporary, root, commit


def git_status(root: Path) -> bytes:
    return subprocess.run(
        ["git", "status", "--porcelain=v1", "--untracked-files=all"],
        cwd=root,
        env=_isolated_git_env(),
        check=True,
        capture_output=True,
    ).stdout


def make_dir_junction_or_symlink(link_path: Path, target_dir: Path) -> None:
    """Create a directory junction on Windows or directory symlink on POSIX without admin."""
    if os.name == "nt":
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", os.fspath(link_path), os.fspath(target_dir)],
            check=True,
            capture_output=True,
            text=True,
        )
    else:
        link_path.symlink_to(target_dir, target_is_directory=True)


def remove_dir_junction_or_symlink(link_path: Path) -> None:
    """Safely remove a directory link without removing target contents."""
    if not link_path.exists() and not link_path.is_symlink():
        return
    if os.name == "nt":
        try:
            os.rmdir(link_path)
        except OSError:
            link_path.unlink(missing_ok=True)
    else:
        link_path.unlink(missing_ok=True)


def authorized_inventory(root: Path, commit: str, **kwargs):
    from aihumanifier.inventory import inventory_git

    return inventory_git(root, commit, allowed_roots=[root], **kwargs)
