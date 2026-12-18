"""Orchestrator workflow in LangGraph (sections 4.8 and Phase 8).

prepare_repo -> scan (fan-out per file group, merged by a reducer)
  -> validate_findings -> build_report -> validate_report
  -> [approved] publish (full) | decide_pr -> publish (PR)
  -> [defects, retries left] build_report
  -> [otherwise] fail (fail closed)
publish -> human_review (interrupt) when a PR is blocked and overrides are enabled.
Every agent call goes over A2A; every tool call over MCP.
"""
from __future__ import annotations

import asyncio
import logging
import operator
import re
from collections import defaultdict
from typing import Annotated, TypedDict

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, Send, interrupt

from common.a2a import call_agent
from common.config import get_settings
from common.gate_policy import BLOCK, decide
from common.memory import MemoryStore, now_iso
from common.storage import read_report_file, report_links
from common.telemetry import event
from common.tools import call_tool

log = logging.getLogger("codeguardian.orchestrator")

SCAN_EXT = (".py", ".js", ".jsx", ".ts", ".tsx")
MAX_GROUPS = 4


class ScanState(TypedDict, total=False):
    scan_id: str
    mode: str  # full | pr
    repo_url: str
    ref: str
    repo: str  # owner/name, the memory partition key
    pr: dict
    file_groups: list
    candidate_findings: Annotated[list, operator.add]
    scan_meta: Annotated[list, operator.add]
    validated_findings: list
    rejected: list
    suppressed: list
    previous_fingerprints: list
    report: dict
    report_status: str
    defects: list
    validation: dict
    retry_count: int
    decision: dict
    override: dict


def repo_key(repo_url: str) -> str:
    m = re.search(r"github\.com[/:]([^/]+)/([^/.]+)", repo_url)
    return f"{m.group(1)}/{m.group(2)}" if m else repo_url.rstrip("/").split("/")[-1]


def _is_scannable(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return path.endswith(SCAN_EXT) or (name.startswith("requirements") and name.endswith(".txt"))


def group_files(files: list[str]) -> list[list[str]]:
    """Group by top-level directory, then merge into at most MAX_GROUPS balanced groups."""
    by_dir: dict[str, list[str]] = defaultdict(list)
    for f in files:
        by_dir[f.split("/", 1)[0] if "/" in f else "."].append(f)
    groups: list[list[str]] = [[] for _ in range(min(MAX_GROUPS, max(1, len(by_dir))))]
    for _, fs in sorted(by_dir.items(), key=lambda kv: -len(kv[1])):
        min(groups, key=len).extend(fs)
    return [g for g in groups if g] or [[]]


# ---- nodes ------------------------------------------------------------------
async def prepare_repo(state: ScanState) -> dict:
    if state["mode"] == "pr":
        pr = state["pr"]
        res = await call_tool("github", "get_pr_files", {"owner": pr["owner"], "repo": pr["repo"], "number": pr["number"]})
        files = [f["filename"] for f in res["files"] if f["status"] != "removed" and _is_scannable(f["filename"])]
    else:
        clone = await call_tool("repo", "clone_repo", {"repo_url": state["repo_url"], "ref": state["ref"]})
        inv = await call_tool("repo", "list_files", {"repo_id": clone["repo_id"]})
        files = [f for f in inv["files"] if _is_scannable(f)]
    prev = await asyncio.to_thread(MemoryStore().open_fingerprints, state["repo"])
    event("prepare_repo", scan_id=state["scan_id"], files=len(files))
    return {"file_groups": group_files(files), "previous_fingerprints": prev, "retry_count": 0}


def fan_out(state: ScanState) -> list[Send]:
    return [Send("scan", {"scan_id": state["scan_id"], "repo_url": state["repo_url"], "ref": state["ref"], "group": g})
            for g in state["file_groups"]]


async def scan(payload: dict) -> dict:
    out = await call_agent("scanner", "scan_files", {"repo_url": payload["repo_url"], "ref": payload["ref"],
                                                     "files": payload["group"], "scan_id": payload["scan_id"]},
                           correlation_id=payload["scan_id"])
    meta = {k: out.get(k) for k in ("files_scanned", "files_skipped", "inventory", "tools", "llm_used")}
    return {"candidate_findings": out["candidate_findings"], "scan_meta": [meta]}


async def validate_findings(state: ScanState) -> dict:
    out = await call_agent("validator", "validate_findings", {
        "repo_url": state["repo_url"], "ref": state["ref"], "repo": state["repo"],
        "findings": state.get("candidate_findings", [])}, correlation_id=state["scan_id"])
    return {"validated_findings": out["validated_findings"], "rejected": out["rejected"], "suppressed": out["suppressed"]}


def _merge_meta(metas: list[dict]) -> dict:
    tools: dict[str, dict] = {}
    for m in metas:
        for name, t in (m.get("tools") or {}).items():
            cur = tools.setdefault(name, {"ok": True, "count": 0, "error": ""})
            cur["count"] += t.get("count", 0)
            cur["ok"] = cur["ok"] and t.get("ok", True)
            cur["error"] = cur["error"] or t.get("error", "")
    return {"files_scanned": sum(m.get("files_scanned") or 0 for m in metas),
            "files_skipped": sum(m.get("files_skipped") or 0 for m in metas),
            "inventory": max([m.get("inventory") or 0 for m in metas] or [0]),
            "llm_used": any(m.get("llm_used") for m in metas), "tools": tools}


async def build_report(state: ScanState) -> dict:
    meta = {**_merge_meta(state.get("scan_meta", [])), "scan_id": state["scan_id"], "mode": state["mode"],
            "repo": state["repo"], "repo_url": state["repo_url"], "ref": state["ref"]}
    current = {f["fingerprint"] for f in state.get("validated_findings", [])}
    fixed = [] if state["mode"] == "pr" else [fp for fp in state.get("previous_fingerprints", []) if fp not in current]
    out = await call_agent("report", "build_report", {
        "scan": meta, "findings": state.get("validated_findings", []), "suppressed": state.get("suppressed", []),
        "previous_fingerprints": state.get("previous_fingerprints", []), "fixed": fixed,
        "defects": state.get("defects", [])}, correlation_id=state["scan_id"])
    retry = state.get("retry_count", 0) + (1 if state.get("defects") else 0)
    return {"report": out["report"], "retry_count": retry}


async def validate_report(state: ScanState) -> dict:
    out = await call_agent("report_validator", "validate_report", {
        "report": state["report"], "repo_url": state["repo_url"], "ref": state["ref"]}, correlation_id=state["scan_id"])
    event("report_validation", scan_id=state["scan_id"], status=out["status"], defects=len(out["defects"]))
    return {"report_status": out["status"], "defects": out["defects"], "validation": out}


def route_after_report_check(state: ScanState) -> str:
    if state["report_status"] == "approved":
        return "decide_pr" if state["mode"] == "pr" else "publish"
    return "build_report" if state.get("retry_count", 0) < get_settings().max_report_retries else "fail"


async def decide_pr(state: ScanState) -> dict:
    d = await call_agent("pr_gate", "decide_pr", {"findings": state["report"]["findings"], "scan_id": state["scan_id"]},
                         correlation_id=state["scan_id"])
    return {"decision": d}


async def publish(state: ScanState) -> dict:
    gate = state.get("decision")
    fin = await call_agent("report", "finalize_report", {"report": state["report"], "validation": state.get("validation"),
                                                         "gate": gate}, correlation_id=state["scan_id"])
    report = fin["report"]
    mem = MemoryStore()
    if state["mode"] == "full":
        await asyncio.to_thread(mem.record_full_scan, state["repo"], state["scan_id"], report["findings"])
    links = report_links(state["scan_id"])
    if state["mode"] == "pr":
        await call_agent("pr_gate", "publish_result", {"pr": state["pr"], "decision": gate, "findings": report["findings"],
                                                       "report_url": links["html"]}, correlation_id=state["scan_id"])
    awaiting = state["mode"] == "pr" and gate and gate["decision"] == BLOCK and get_settings().human_review_enabled
    await asyncio.to_thread(mem.save_run, {
        "scan_id": state["scan_id"], "repo": state["repo"], "mode": state["mode"], "repo_url": state["repo_url"],
        "ref": state["ref"], "pr": state.get("pr"), "status": "awaiting_review" if awaiting else "completed",
        "decision": gate, "summary": report["summary"], "links": links, "finished_at": now_iso()})
    event("scan_published", scan_id=state["scan_id"], mode=state["mode"], repo=state["repo"],
          total=report["summary"]["total"], decision=(gate or {}).get("decision"))
    return {"report": report}


def route_after_publish(state: ScanState) -> str:
    gate = state.get("decision") or {}
    if state["mode"] == "pr" and gate.get("decision") == BLOCK and get_settings().human_review_enabled:
        return "human_review"
    return END


async def human_review(state: ScanState) -> dict:
    answer = interrupt({"scan_id": state["scan_id"], "question": "Approve this blocked PR? A reason is required."})
    if answer and answer.get("approve"):
        await apply_override(state["scan_id"], answer["user"], answer["reason"])
        return {"override": answer}
    return {}


async def fail(state: ScanState) -> dict:
    defects = "; ".join(d["detail"] for d in state.get("defects", [])[:5])
    return {"decision": await fail_closed(state, f"report validation failed after retries: {defects}")}


# ---- fail closed and overrides ----------------------------------------------
async def fail_closed(state: dict, reason: str) -> dict:
    d = decide([], scan_ok=False, error=reason)
    log.error("scan %s failed closed: %s", state.get("scan_id"), reason)
    if state.get("mode") == "pr" and state.get("pr"):
        try:
            await call_agent("pr_gate", "publish_result", {"pr": state["pr"], "decision": d, "findings": [],
                                                           "report_url": ""}, correlation_id=state["scan_id"])
        except Exception as exc:
            log.error("could not publish failure to GitHub: %s", exc)
    await asyncio.to_thread(MemoryStore().save_run, {
        "scan_id": state["scan_id"], "repo": state.get("repo"), "mode": state.get("mode"),
        "repo_url": state.get("repo_url"), "ref": state.get("ref"), "pr": state.get("pr"),
        "status": "failed", "decision": d, "error": reason[:2000], "finished_at": now_iso()})
    event("scan_failed", scan_id=state.get("scan_id"), mode=state.get("mode"), repo=state.get("repo"),
          reason=reason[:300])
    return d


async def apply_override(scan_id: str, user: str, reason: str) -> dict:
    mem = MemoryStore()
    run = await asyncio.to_thread(mem.get_run, scan_id)
    if not run or run.get("mode") != "pr":
        raise ValueError("override applies only to a PR scan")
    raw = await asyncio.to_thread(read_report_file, scan_id, "report.json")
    import json

    findings = json.loads(raw)["findings"] if raw else []
    override = {"user": user, "reason": reason, "at": now_iso()}
    await asyncio.to_thread(mem.save_override, run["repo"], scan_id, user, reason)
    await call_agent("pr_gate", "publish_result", {"pr": run["pr"], "decision": run["decision"], "findings": findings,
                                                   "report_url": run.get("links", {}).get("html", ""), "override": override},
                     correlation_id=scan_id)
    run.update(status="overridden", override=override)
    await asyncio.to_thread(mem.save_run, run)
    event("gate_override", scan_id=scan_id, user=user)
    return run


# ---- graph -------------------------------------------------------------------
def build_graph():
    g = StateGraph(ScanState)
    for name, fn in [("prepare_repo", prepare_repo), ("scan", scan), ("validate_findings", validate_findings),
                     ("build_report", build_report), ("validate_report", validate_report), ("decide_pr", decide_pr),
                     ("publish", publish), ("human_review", human_review), ("fail", fail)]:
        g.add_node(name, fn)
    g.add_edge(START, "prepare_repo")
    g.add_conditional_edges("prepare_repo", fan_out, ["scan"])
    g.add_edge("scan", "validate_findings")
    g.add_edge("validate_findings", "build_report")
    g.add_edge("build_report", "validate_report")
    g.add_conditional_edges("validate_report", route_after_report_check,
                            {"decide_pr": "decide_pr", "publish": "publish", "build_report": "build_report", "fail": "fail"})
    g.add_edge("decide_pr", "publish")
    g.add_conditional_edges("publish", route_after_publish, {"human_review": "human_review", END: END})
    g.add_edge("human_review", END)
    g.add_edge("fail", END)
    # MemorySaver keeps checkpoints in the orchestrator process (run it with 1 replica).
    # For durable checkpoints swap in langgraph-checkpoint-postgres or -sqlite.
    return g.compile(checkpointer=MemorySaver())


GRAPH = build_graph()


async def run_scan(initial: dict) -> None:
    s = get_settings()
    await asyncio.to_thread(MemoryStore().save_run, {**{k: initial.get(k) for k in ("scan_id", "repo", "mode", "repo_url", "ref", "pr")},
                                                    "status": "running", "started_at": now_iso()})
    config = {"configurable": {"thread_id": initial["scan_id"]}}
    try:
        await asyncio.wait_for(GRAPH.ainvoke(initial, config), timeout=s.scan_timeout_seconds)
    except asyncio.TimeoutError:
        await fail_closed(initial, f"scan timed out after {s.scan_timeout_seconds}s")
    except Exception as exc:
        log.exception("scan %s crashed", initial["scan_id"])
        await fail_closed(initial, f"{type(exc).__name__}: {exc}")


async def resume_or_override(scan_id: str, user: str, reason: str) -> str:
    config = {"configurable": {"thread_id": scan_id}}
    try:
        snap = await GRAPH.aget_state(config)
        if snap and "human_review" in (snap.next or ()):
            await GRAPH.ainvoke(Command(resume={"approve": True, "user": user, "reason": reason}), config)
            return "resumed paused workflow"
    except Exception as exc:
        log.warning("could not resume graph for %s: %s", scan_id, exc)
    await apply_override(scan_id, user, reason)  # e.g. after a restart: apply directly
    return "override applied"
