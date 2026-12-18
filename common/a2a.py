"""A2A (Agent2Agent) for CodeGuardian.

Each agent service publishes an agent card at /.well-known/agent-card.json and
accepts JSON-RPC 2.0 `message/send` requests whose message carries one data part:
{"skill": "<skill id>", "input": {...}}. The reply is a completed (or failed)
A2A Task whose artifact holds a data part with the skill output.

This is a small, dependency-free implementation of the subset of the A2A
specification the project needs. It can be swapped for the official a2a-sdk
without changing the agents, since they only expose async skill functions.
"""
from __future__ import annotations

import asyncio
import importlib
import logging
import uuid
from typing import Awaitable, Callable

import httpx
from fastapi import FastAPI, HTTPException, Request

from .config import get_settings
from .metrics import instrument

log = logging.getLogger("codeguardian.a2a")
Skill = Callable[[dict], Awaitable[dict]]

AGENTS = {  # agent name -> (settings attribute with URL, in-process module)
    "scanner": ("scanner_a2a_url", "services.scanner_agent.agent"),
    "validator": ("validator_a2a_url", "services.validator_agent.agent"),
    "report": ("report_a2a_url", "services.report_agent.agent"),
    "report_validator": ("report_validator_a2a_url", "services.report_validator_agent.agent"),
    "pr_gate": ("prgate_a2a_url", "services.pr_gate_agent.agent"),
}


def build_agent_card(name: str, description: str, url: str, skills: dict[str, tuple[Skill, str]]) -> dict:
    card = {
        "protocolVersion": "0.3.0",
        "name": name,
        "description": description,
        "url": url,
        "preferredTransport": "JSONRPC",
        "version": "1.0.0",
        "capabilities": {"streaming": False, "pushNotifications": False},
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "skills": [{"id": sid, "name": sid, "description": desc, "tags": ["codeguardian"]}
                   for sid, (_, desc) in skills.items()],
    }
    if get_settings().a2a_shared_token:
        card["securitySchemes"] = {"bearer": {"type": "http", "scheme": "bearer"}}
        card["security"] = [{"bearer": []}]
    return card


def _task(task_id: str, context_id: str, state: str, data: dict | None = None, error: str = "") -> dict:
    task = {"kind": "task", "id": task_id, "contextId": context_id, "status": {"state": state}}
    if data is not None:
        task["artifacts"] = [{"artifactId": str(uuid.uuid4()), "parts": [{"kind": "data", "data": data}]}]
    if error:
        task["status"]["message"] = {"kind": "message", "role": "agent", "messageId": str(uuid.uuid4()),
                                     "parts": [{"kind": "text", "text": error}]}
    return task


def create_a2a_app(name: str, description: str, skills: dict[str, tuple[Skill, str]]) -> FastAPI:
    app = FastAPI(title=name, description=description)
    instrument(app)  # Prometheus: GET /metrics

    def card(request: Request) -> dict:
        return build_agent_card(name, description, str(request.base_url).rstrip("/"), skills)

    app.get("/.well-known/agent-card.json")(card)
    app.get("/.well-known/agent.json")(card)

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "agent": name}

    @app.post("/")
    async def rpc(request: Request) -> dict:
        token = get_settings().a2a_shared_token
        if token and request.headers.get("authorization") != f"Bearer {token}":
            raise HTTPException(status_code=401, detail="invalid A2A token")
        body = await request.json()
        rid = body.get("id")
        if body.get("method") != "message/send":
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "Method not found"}}
        message = (body.get("params") or {}).get("message") or {}
        data = next((p.get("data") for p in message.get("parts", []) if p.get("kind") == "data"), None) or {}
        skill_id = data.get("skill")
        context_id = message.get("contextId") or str(uuid.uuid4())
        task_id = str(uuid.uuid4())
        if skill_id not in skills:
            return {"jsonrpc": "2.0", "id": rid, "result": _task(task_id, context_id, "failed", error=f"unknown skill {skill_id}")}
        log.info("a2a task %s skill=%s correlation=%s", task_id, skill_id, context_id)
        try:
            out = await skills[skill_id][0](data.get("input") or {})
            return {"jsonrpc": "2.0", "id": rid, "result": _task(task_id, context_id, "completed", out)}
        except Exception as exc:
            log.exception("skill %s failed", skill_id)
            return {"jsonrpc": "2.0", "id": rid, "result": _task(task_id, context_id, "failed", error=str(exc)[:2000])}

    return app


class A2AError(RuntimeError):
    pass


_card_cache: dict[str, dict] = {}


async def call_agent(agent: str, skill: str, payload: dict, correlation_id: str = "") -> dict:
    """Send a task to another agent and return its output data."""
    s = get_settings()
    url_attr, module = AGENTS[agent]
    if s.local_inprocess:
        skills = importlib.import_module(module).SKILLS
        return await skills[skill][0](payload)

    base = getattr(s, url_attr).rstrip("/")
    headers = {"Authorization": f"Bearer {s.a2a_shared_token}"} if s.a2a_shared_token else {}
    timeout = httpx.Timeout(s.a2a_timeout_seconds, connect=15)
    last: Exception | None = None
    for attempt in range(2):  # retry once, then fail closed upstream
        try:
            async with httpx.AsyncClient(timeout=timeout, headers=headers) as client:
                if base not in _card_cache:  # discovery
                    r = await client.get(f"{base}/.well-known/agent-card.json")
                    r.raise_for_status()
                    _card_cache[base] = r.json()
                if skill not in {sk["id"] for sk in _card_cache[base].get("skills", [])}:
                    raise A2AError(f"agent {agent} does not advertise skill {skill}")
                req = {
                    "jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": "message/send",
                    "params": {"message": {"kind": "message", "role": "user", "messageId": str(uuid.uuid4()),
                                           "contextId": correlation_id or str(uuid.uuid4()),
                                           "parts": [{"kind": "data", "data": {"skill": skill, "input": payload}}]}},
                }
                r = await client.post(f"{base}/", json=req)
                r.raise_for_status()
                body = r.json()
            if "error" in body:
                raise A2AError(body["error"].get("message", "A2A error"))
            task = body["result"]
            if task["status"]["state"] != "completed":
                msg = task["status"].get("message", {}).get("parts", [{}])[0].get("text", "task failed")
                raise A2AError(f"{agent}.{skill}: {msg}")
            return task["artifacts"][0]["parts"][0]["data"]
        except A2AError:
            raise
        except Exception as exc:
            last = exc
            log.warning("A2A call %s.%s attempt %d failed: %s", agent, skill, attempt + 1, exc)
            await asyncio.sleep(3)
    raise A2AError(f"{agent}.{skill} unreachable: {last}")
