"""Orchestrator API (the only service with external ingress).

POST /scans                 start a full repository scan        (X-API-Key)
GET  /scans/{scan_id}       run status, decision and report links (X-API-Key)
GET  /reports/{id}/{file}   report.html | report.pdf | report.json (the scan id is the capability)
POST /webhooks/github       signed GitHub pull_request webhook
POST /feedback              mark a finding false positive / accepted risk / fixed (X-API-Key)
POST /overrides             reviewer override of a blocked PR, reason required (X-API-Key)
GET  /health
"""
from __future__ import annotations

import asyncio
import uuid

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel, Field

from common.config import get_settings
from common.memory import MemoryStore
from common.metrics import instrument
from common.storage import read_report_file
from common.telemetry import current_trace_id, event, setup
from common.tools import call_tool

from .graph import repo_key, resume_or_override, run_scan
from .webhook import DeliveryDeduper, parse_pull_request, verify_signature

log = setup("orchestrator")
app = FastAPI(title="CodeGuardian AI Orchestrator", version="1.0.0")
instrument(app)  # Prometheus: GET /metrics
_dedupe = DeliveryDeduper()
_tasks: set[asyncio.Task] = set()
CONTENT = {"report.html": "text/html; charset=utf-8", "report.pdf": "application/pdf", "report.json": "application/json"}


def require_api_key(x_api_key: str = Header(default="")) -> None:
    key = get_settings().api_key
    if key and x_api_key != key:
        raise HTTPException(status_code=401, detail="invalid API key")


def _spawn(coro) -> None:
    t = asyncio.create_task(coro)
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)


class ScanRequest(BaseModel):
    repo_url: str
    ref: str = "main"


class FeedbackRequest(BaseModel):
    repo: str = Field(description="owner/name")
    fingerprint: str
    decision: str = Field(description="false_positive | accepted_risk | fixed")
    user: str
    reason: str = ""


class OverrideRequest(BaseModel):
    scan_id: str
    user: str
    reason: str = Field(min_length=5)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "orchestrator", "running_scans": len(_tasks)}


@app.post("/scans", status_code=202, dependencies=[Depends(require_api_key)])
async def start_scan(req: ScanRequest) -> dict:
    scan_id = str(uuid.uuid4())
    _spawn(run_scan({"scan_id": scan_id, "mode": "full", "repo_url": req.repo_url, "ref": req.ref,
                     "repo": repo_key(req.repo_url)}))
    event("scan_requested", scan_id=scan_id, repo=req.repo_url)
    # trace_id: search it in Kibana (trace_id : "...") or open it in Jaeger to see every agent call
    return {"scan_id": scan_id, "status_url": f"/scans/{scan_id}", "trace_id": current_trace_id()}


@app.get("/scans/{scan_id}", dependencies=[Depends(require_api_key)])
async def get_scan(scan_id: str) -> dict:
    run = await asyncio.to_thread(MemoryStore().get_run, scan_id)
    if not run:
        raise HTTPException(status_code=404, detail="unknown scan")
    return run


@app.get("/reports/{scan_id}/{name}")
async def get_report(scan_id: str, name: str) -> Response:
    try:
        uuid.UUID(scan_id)
    except ValueError:
        raise HTTPException(status_code=404) from None
    if name not in CONTENT:
        raise HTTPException(status_code=404)
    data = await asyncio.to_thread(read_report_file, scan_id, name)
    if data is None:
        raise HTTPException(status_code=404, detail="report not ready")
    return Response(content=data, media_type=CONTENT[name])


@app.post("/webhooks/github", status_code=202)
async def github_webhook(request: Request) -> dict:
    body = await request.body()
    if not verify_signature(get_settings().webhook_secret, body, request.headers.get("X-Hub-Signature-256", "")):
        raise HTTPException(status_code=401, detail="bad signature")
    if request.headers.get("X-GitHub-Event") != "pull_request":
        return {"status": "ignored", "reason": "not a pull_request event"}
    if not _dedupe.first_time(request.headers.get("X-GitHub-Delivery", "")):
        return {"status": "ignored", "reason": "duplicate delivery"}
    pr = parse_pull_request(await request.json())
    if pr is None:
        return {"status": "ignored", "reason": "action not scanned"}
    scan_id = str(uuid.uuid4())
    check = await call_tool("github", "create_check_run", {"owner": pr["owner"], "repo": pr["repo"], "head_sha": pr["head_sha"]})
    pr["check_run_id"] = check.get("id")
    _spawn(run_scan({"scan_id": scan_id, "mode": "pr", "repo_url": pr["clone_url"], "ref": pr["head_sha"],
                     "repo": pr["full_name"], "pr": pr}))
    event("pr_scan_requested", scan_id=scan_id, repo=pr["full_name"], pr=pr["number"])
    return {"status": "accepted", "scan_id": scan_id, "trace_id": current_trace_id()}


@app.post("/feedback", dependencies=[Depends(require_api_key)])
async def feedback(req: FeedbackRequest) -> dict:
    try:
        return await asyncio.to_thread(MemoryStore().add_feedback, req.repo, req.fingerprint, req.decision, req.user, req.reason)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/overrides", dependencies=[Depends(require_api_key)])
async def override(req: OverrideRequest) -> dict:
    run = await asyncio.to_thread(MemoryStore().get_run, req.scan_id)
    if not run or run.get("mode") != "pr":
        raise HTTPException(status_code=404, detail="unknown PR scan")
    if (run.get("decision") or {}).get("decision") != "BLOCK":
        raise HTTPException(status_code=400, detail="only blocked PRs can be overridden")
    try:
        result = await resume_or_override(req.scan_id, req.user, req.reason)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"status": result, "scan_id": req.scan_id}
