"""repo-mcp: read-only repository tools (section 4.7).

Tools: clone_repo, list_files, read_file, search_code, get_file_hash,
file_info, check_snippet. Every path is checked against the sandboxed
workspace, so path traversal is rejected.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import re

from mcp.server.fastmcp import FastMCP

from common.gitutil import clone_repository, workspace_root
from common.security import safe_join

from common.telemetry import serve_mcp, setup  # noqa: E402  JSON logs with trace ids (ELK)

setup("repo-mcp")
mcp = FastMCP("repo-mcp", host="0.0.0.0", port=int(os.getenv("PORT", "8000")), stateless_http=True, json_response=True)

MAX_FILE_BYTES = 512_000
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}


def _repo_dir(repo_id: str):
    if not re.fullmatch(r"[a-f0-9]{16}", repo_id or ""):
        raise ValueError("invalid repo_id")
    d = safe_join(workspace_root(), repo_id)
    if not d.is_dir():
        raise ValueError("repository not cloned; call clone_repo first")
    return d


def _lines(repo_id: str, path: str) -> list[str]:
    p = safe_join(_repo_dir(repo_id), path)
    if not p.is_file():
        raise FileNotFoundError(path)
    return p.read_text(encoding="utf-8", errors="ignore").splitlines()


def _norm(s: str) -> str:
    return re.sub(r"\s+", "", s or "")


@mcp.tool()
async def clone_repo(repo_url: str, ref: str = "main") -> dict:
    """Check out a repository (branch, tag or commit) into the sandbox. Returns repo_id."""
    path = await asyncio.to_thread(clone_repository, repo_url, ref)
    return {"repo_id": path.name, "ref": ref}


@mcp.tool()
def list_files(repo_id: str, pattern: str = "**/*") -> dict:
    """List files in a cloned repo matching a glob pattern (skips vendored and large files)."""
    base = _repo_dir(repo_id)
    out = []
    for f in base.glob(pattern):
        rel = f.relative_to(base)
        if f.is_file() and not SKIP_DIRS.intersection(rel.parts) and f.name != ".cg-ready" \
                and f.stat().st_size <= MAX_FILE_BYTES:
            out.append(rel.as_posix())
    return {"files": sorted(out)}


@mcp.tool()
def read_file(repo_id: str, path: str, start: int = 1, end: int = 200) -> dict:
    """Read a line range from a file, with line numbers."""
    lines = _lines(repo_id, path)
    start = max(1, start)
    end = min(len(lines), max(start, end))
    text = "\n".join(f"{i}: {line}" for i, line in enumerate(lines[start - 1:end], start))
    return {"path": path, "start": start, "end": end, "total_lines": len(lines), "text": text}


@mcp.tool()
def file_info(repo_id: str, path: str) -> dict:
    """Does the file exist, how many lines does it have, and its sha256."""
    try:
        p = safe_join(_repo_dir(repo_id), path)
    except ValueError:
        return {"path": path, "exists": False, "total_lines": 0}
    if not p.is_file():
        return {"path": path, "exists": False, "total_lines": 0}
    data = p.read_bytes()
    return {"path": path, "exists": True, "total_lines": len(data.decode("utf-8", "ignore").splitlines()),
            "sha256": hashlib.sha256(data).hexdigest()}


@mcp.tool()
def get_file_hash(repo_id: str, path: str) -> dict:
    """sha256 of a file, used to cache results by file content."""
    p = safe_join(_repo_dir(repo_id), path)
    return {"path": path, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}


@mcp.tool()
def search_code(repo_id: str, query: str, pattern: str = "**/*.py", regex: bool = False, max_results: int = 200) -> dict:
    """Search file contents; returns matching lines."""
    base = _repo_dir(repo_id)
    rx = re.compile(query if regex else re.escape(query), re.IGNORECASE)
    matches = []
    for f in base.glob(pattern):
        rel = f.relative_to(base)
        if not f.is_file() or SKIP_DIRS.intersection(rel.parts) or f.stat().st_size > MAX_FILE_BYTES:
            continue
        for n, line in enumerate(f.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if rx.search(line):
                matches.append({"path": rel.as_posix(), "line": n, "text": line.strip()[:300]})
                if len(matches) >= max_results:
                    return {"matches": matches, "truncated": True}
    return {"matches": matches, "truncated": False}


@mcp.tool()
def check_snippet(repo_id: str, path: str, start_line: int, end_line: int, snippet: str, tolerance: int = 3) -> dict:
    """Is `snippet` really in the file at (about) the reported lines? Whitespace-insensitive."""
    try:
        lines = _lines(repo_id, path)
    except (FileNotFoundError, ValueError):
        return {"found": False, "reason": "file not found"}
    lo = max(1, start_line - tolerance)
    hi = min(len(lines), end_line + tolerance)
    window = _norm("".join(lines[lo - 1:hi]))
    needle = _norm(snippet)
    if not needle:
        return {"found": False, "reason": "empty snippet"}
    # accept the snippet if every one of its non-empty lines is in the window
    parts = [_norm(x) for x in snippet.splitlines() if _norm(x)]
    found = needle in window or all(p in window for p in parts)
    return {"found": found, "reason": "" if found else "snippet not at reported lines",
            "actual": "\n".join(lines[max(0, start_line - 1):min(len(lines), end_line)])}


try:  # health endpoint for probes
    from starlette.responses import JSONResponse

    @mcp.custom_route("/health", methods=["GET"])
    async def health(_request):
        return JSONResponse({"status": "ok", "server": "repo-mcp"})
except Exception:  # pragma: no cover
    pass


if __name__ == "__main__":
    serve_mcp(mcp)  # streamable HTTP; traced when OTEL_EXPORTER_OTLP_ENDPOINT is set
