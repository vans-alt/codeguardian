"""Shallow, sandboxed repository checkout shared by repo-mcp and analysis-mcp.

The code is only ever READ. It is never executed: no installs, no hooks.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

from .config import get_settings

_locks: dict[str, threading.Lock] = {}
_locks_guard = threading.Lock()
_MAX_AGE_SECONDS = 6 * 3600


def workspace_root() -> Path:
    root = Path(get_settings().work_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def repo_id_for(repo_url: str, ref: str) -> str:
    return hashlib.sha1(f"{repo_url}@{ref}".encode()).hexdigest()[:16]


def _authed(url: str) -> str:
    token = get_settings().git_token
    if token and url.startswith("https://github.com/"):
        return url.replace("https://", f"https://x-access-token:{token}@", 1)
    return url


def _git(args: list[str], cwd: Path | None = None) -> None:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    res = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=300)
    if res.returncode != 0:
        token = get_settings().git_token
        err = res.stderr.replace(token, "***") if token else res.stderr
        raise RuntimeError(f"git {args[0]} failed: {err.strip()[:400]}")


def _cleanup_old(root: Path) -> None:
    now = time.time()
    for child in root.iterdir():
        try:
            if child.is_dir() and now - child.stat().st_mtime > _MAX_AGE_SECONDS:
                shutil.rmtree(child, ignore_errors=True)
        except OSError:
            pass


def clone_repository(repo_url: str, ref: str = "main") -> Path:
    """Check out repo_url at ref (branch, tag or commit sha) into the workspace."""
    root = workspace_root()
    rid = repo_id_for(repo_url, ref)
    dest = root / rid
    with _locks_guard:
        lock = _locks.setdefault(rid, threading.Lock())
    with lock:
        if (dest / ".cg-ready").exists():
            return dest
        _cleanup_old(root)
        shutil.rmtree(dest, ignore_errors=True)
        local = Path(repo_url)
        if get_settings().allow_local_repos and local.is_dir():
            # Local development only: copy a folder instead of cloning.
            shutil.copytree(local, dest, ignore=shutil.ignore_patterns(".git", "__pycache__", ".venv", "node_modules"))
        else:
            if not repo_url.startswith(("https://", "git@")):
                raise ValueError("Only https:// or git@ repository URLs are accepted")
            dest.mkdir(parents=True)
            _git(["init", "-q"], cwd=dest)
            _git(["remote", "add", "origin", _authed(repo_url)], cwd=dest)
            _git(["fetch", "-q", "--depth", "1", "origin", ref], cwd=dest)
            _git(["checkout", "-q", "FETCH_HEAD"], cwd=dest)
            shutil.rmtree(dest / ".git", ignore_errors=True)  # drop credentials and history
        (dest / ".cg-ready").write_text(f"{repo_url}@{ref}")
        return dest
