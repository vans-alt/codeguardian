"""github-mcp: pull request and checks tools (section 4.7).

Auth: a GitHub App (recommended: needed for check runs and for approving
reviews) or a personal access token (falls back to commit statuses).
"""
from __future__ import annotations

import os
import time

import httpx
from mcp.server.fastmcp import FastMCP

from common.config import get_settings

from common.telemetry import serve_mcp, setup  # noqa: E402  JSON logs with trace ids (ELK)

setup("github-mcp")
mcp = FastMCP("github-mcp", host="0.0.0.0", port=int(os.getenv("PORT", "8000")), stateless_http=True, json_response=True)

API = os.getenv("GITHUB_API_URL", "https://api.github.com")
CHECK_NAME = "CodeGuardian AI"
_token_cache: dict[str, tuple[str, float]] = {}


def _uses_app() -> bool:
    s = get_settings()
    return bool(s.github_app_id and s.github_private_key)


async def _token(owner: str, repo: str) -> str:
    s = get_settings()
    if not _uses_app():
        if not s.github_token:
            raise RuntimeError("Set GITHUB_APP_ID + GITHUB_PRIVATE_KEY or GITHUB_TOKEN")
        return s.github_token
    key = f"{owner}/{repo}"
    cached = _token_cache.get(key)
    if cached and cached[1] > time.time() + 60:
        return cached[0]
    import jwt

    now = int(time.time())
    app_jwt = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": s.github_app_id}, s.github_private_key, algorithm="RS256")
    headers = {"Authorization": f"Bearer {app_jwt}", "Accept": "application/vnd.github+json"}
    async with httpx.AsyncClient(base_url=API, headers=headers, timeout=30) as c:
        r = await c.get(f"/repos/{owner}/{repo}/installation")
        r.raise_for_status()
        r = await c.post(f"/app/installations/{r.json()['id']}/access_tokens")
        r.raise_for_status()
    tok = r.json()["token"]
    _token_cache[key] = (tok, now + 3300)
    return tok


async def _client(owner: str, repo: str, accept: str = "application/vnd.github+json") -> httpx.AsyncClient:
    tok = await _token(owner, repo)
    return httpx.AsyncClient(base_url=API, timeout=60, headers={
        "Authorization": f"Bearer {tok}", "Accept": accept, "X-GitHub-Api-Version": "2022-11-28"})


@mcp.tool()
async def get_pr_files(owner: str, repo: str, number: int) -> dict:
    """List the files changed in a pull request."""
    files, page = [], 1
    async with await _client(owner, repo) as c:
        while page <= 30:
            r = await c.get(f"/repos/{owner}/{repo}/pulls/{number}/files", params={"per_page": 100, "page": page})
            r.raise_for_status()
            batch = r.json()
            files += [{"filename": f["filename"], "status": f["status"], "patch": (f.get("patch") or "")[:20000]} for f in batch]
            if len(batch) < 100:
                break
            page += 1
    return {"files": files}


@mcp.tool()
async def get_pr_diff(owner: str, repo: str, number: int) -> dict:
    """Unified diff of a pull request."""
    async with await _client(owner, repo, "application/vnd.github.v3.diff") as c:
        r = await c.get(f"/repos/{owner}/{repo}/pulls/{number}")
        r.raise_for_status()
    return {"diff": r.text[:500000]}


async def _status(owner, repo, sha, state, description, target_url="") -> dict:
    body = {"state": state, "context": CHECK_NAME, "description": description[:140]}
    if target_url:
        body["target_url"] = target_url
    async with await _client(owner, repo) as c:
        r = await c.post(f"/repos/{owner}/{repo}/statuses/{sha}", json=body)
        r.raise_for_status()
    return {"id": None, "mode": "status"}


@mcp.tool()
async def create_check_run(owner: str, repo: str, head_sha: str, status: str = "in_progress") -> dict:
    """Create the 'CodeGuardian AI' check run (commit status when using a PAT)."""
    if not _uses_app():
        return await _status(owner, repo, head_sha, "pending", "CodeGuardian AI scan in progress")
    async with await _client(owner, repo) as c:
        r = await c.post(f"/repos/{owner}/{repo}/check-runs",
                         json={"name": CHECK_NAME, "head_sha": head_sha, "status": status})
        r.raise_for_status()
    return {"id": r.json()["id"], "mode": "check_run"}


@mcp.tool()
async def update_check_run(owner: str, repo: str, head_sha: str, conclusion: str, title: str, summary: str,
                           check_run_id: int | None = None, annotations: list[dict] | None = None,
                           details_url: str = "") -> dict:
    """Complete the check: conclusion success|failure|neutral, with up to 50 line annotations."""
    if not _uses_app() or not check_run_id:
        state = {"success": "success", "neutral": "success"}.get(conclusion, "failure")
        return await _status(owner, repo, head_sha, state, title, details_url)
    body = {"status": "completed", "conclusion": conclusion,
            "output": {"title": title[:250], "summary": summary[:60000], "annotations": (annotations or [])[:50]}}
    if details_url:
        body["details_url"] = details_url
    async with await _client(owner, repo) as c:
        r = await c.patch(f"/repos/{owner}/{repo}/check-runs/{check_run_id}", json=body)
        r.raise_for_status()
    return {"id": check_run_id, "mode": "check_run", "conclusion": conclusion}


@mcp.tool()
async def submit_review(owner: str, repo: str, number: int, event: str, body: str) -> dict:
    """Submit a PR review: event APPROVE, REQUEST_CHANGES or COMMENT."""
    async with await _client(owner, repo) as c:
        r = await c.post(f"/repos/{owner}/{repo}/pulls/{number}/reviews", json={"event": event, "body": body[:60000]})
    if r.status_code == 422:  # e.g. a token cannot approve its own PR
        return {"ok": False, "error": r.json().get("errors") or r.json().get("message")}
    r.raise_for_status()
    return {"ok": True, "id": r.json()["id"], "event": event}


@mcp.tool()
async def post_comment(owner: str, repo: str, number: int, body: str) -> dict:
    """Post a comment on the pull request conversation."""
    async with await _client(owner, repo) as c:
        r = await c.post(f"/repos/{owner}/{repo}/issues/{number}/comments", json={"body": body[:60000]})
        r.raise_for_status()
    return {"ok": True, "id": r.json()["id"]}


try:
    from starlette.responses import JSONResponse

    @mcp.custom_route("/health", methods=["GET"])
    async def health(_request):
        return JSONResponse({"status": "ok", "server": "github-mcp", "auth": "app" if _uses_app() else "token"})
except Exception:  # pragma: no cover
    pass


if __name__ == "__main__":
    serve_mcp(mcp)  # streamable HTTP; traced when OTEL_EXPORTER_OTLP_ENDPOINT is set
