"""PR Gate Agent: applies the deterministic gate policy (section 4.4) and posts
the check run, line annotations and review to GitHub through github-mcp."""
from __future__ import annotations

from common.gate_policy import APPROVE, APPROVE_WITH_WARNINGS, BLOCK, decide
from common.telemetry import event
from common.tools import call_tool


async def decide_pr(inp: dict) -> dict:
    """Input: findings, scan_ok, report_ok, error. Output: the decision dict."""
    d = decide(inp.get("findings", []), inp.get("scan_ok", True), inp.get("report_ok", True), inp.get("error", ""))
    event("gate_decision", scan_id=inp.get("scan_id", ""), decision=d["decision"], blocking=len(d["blocking"]))
    return d


def _annotations(findings: list[dict], decision: dict) -> list[dict]:
    blocking = set(decision.get("blocking", []))
    ordered = sorted(findings, key=lambda f: f["id"] not in blocking)
    return [{
        "path": f["file_path"], "start_line": f["start_line"], "end_line": f["end_line"],
        "annotation_level": "failure" if f["id"] in blocking else "warning",
        "title": f"{f['id']} {f['severity'].upper()}: {f['title']}"[:255],
        "message": f"{f.get('explanation', '')}\n\nFix: {f.get('suggested_fix', '')}"[:60000],
    } for f in ordered[:50]]


def _summary(decision: dict, findings: list[dict], report_url: str, override: dict | None) -> str:
    c = decision["counts"]
    lines = [f"**CodeGuardian AI: {decision['decision']}**", "", decision["reason"], "",
             "| Critical | Major | Minor | Info |", "|---|---|---|---|",
             f"| {c['critical']} | {c['major']} | {c['minor']} | {c['info']} |", ""]
    by_id = {f["id"]: f for f in findings}
    if decision.get("blocking"):
        lines.append("**Blocking findings**")
        for i in decision["blocking"][:20]:
            f = by_id.get(i)
            if f:
                lines.append(f"- `{i}` {f['severity']} {f['title']} ({f['file_path']}:{f['start_line']})")
        lines.append("")
    if override:
        lines.append(f"**Override** by {override.get('user')}: {override.get('reason')}")
    if report_url:
        lines.append(f"[Full report]({report_url})")
    return "\n".join(lines)


async def publish_result(inp: dict) -> dict:
    """Input: pr {owner, repo, number, head_sha, check_run_id}, decision, findings, report_url, override."""
    pr, decision, findings = inp["pr"], inp["decision"], inp.get("findings", [])
    override = inp.get("override")
    final = APPROVE if override else decision["decision"]
    summary = _summary(decision, findings, inp.get("report_url", ""), override)
    conclusion = "failure" if final == BLOCK else "success"
    title = {BLOCK: "Blocked: fix the blocking findings", APPROVE: "Approved: no blocking findings",
             APPROVE_WITH_WARNINGS: "Approved with warnings"}[final]
    if override:
        title = "Approved by reviewer override"
    check = await call_tool("github", "update_check_run", {
        "owner": pr["owner"], "repo": pr["repo"], "head_sha": pr["head_sha"], "check_run_id": pr.get("check_run_id"),
        "conclusion": conclusion, "title": title, "summary": summary,
        "annotations": _annotations(findings, decision), "details_url": inp.get("report_url", "")})
    review = await call_tool("github", "submit_review", {
        "owner": pr["owner"], "repo": pr["repo"], "number": pr["number"],
        "event": "REQUEST_CHANGES" if final == BLOCK else "APPROVE", "body": summary})
    if not review.get("ok"):  # e.g. PAT cannot review its own PR: leave a comment instead
        await call_tool("github", "post_comment", {"owner": pr["owner"], "repo": pr["repo"], "number": pr["number"],
                                                   "body": summary})
    return {"conclusion": conclusion, "final": final, "check": check, "review": review}


SKILLS = {
    "decide_pr": (decide_pr, "Apply the gate policy to validated PR findings"),
    "publish_result": (publish_result, "Post the check run, annotations and review to GitHub"),
}
