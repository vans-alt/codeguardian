"""Report Generator Agent: groups, deduplicates and explains findings, then
builds the HTML, PDF and JSON report (section 7). Counts are computed in code,
never by the LLM; the LLM only writes the executive summary paragraph."""
from __future__ import annotations

import asyncio
import io
import json
import logging
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from common.config import get_settings
from common.llm import get_chat_model
from common.models import SEVERITY_RANK, Finding, Severity
from common.remediation import fix_for
from common.security import mask_secret
from common.storage import report_links, save_report_files

log = logging.getLogger("codeguardian.report")
TEMPLATES = Path(__file__).resolve().parent / "templates"
_env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html", "j2"]))
SEVERITIES = ["critical", "major", "minor", "info"]
CATEGORIES = ["vulnerability", "bug", "error", "code_smell"]
DROP_CHECKS = {"path_missing", "line_out_of_range", "duplicate"}
SECRET_CWES = {"CWE-798", "CWE-259", "CWE-321"}


def _risk(counts: dict) -> str:
    if counts.get("critical"):
        return "Critical"
    if counts.get("major"):
        return "High"
    if counts.get("minor"):
        return "Medium"
    return "Low"


def _prepare(findings: list[dict], previous: set[str], defects: list[dict]) -> list[dict]:
    drop = {d.get("fingerprint") for d in defects if d.get("check") in DROP_CHECKS and d.get("fingerprint")}
    out, seen = [], set()
    for d in findings:
        f = Finding(**{k: v for k, v in d.items() if k in Finding.model_fields})
        fp = d.get("fingerprint") or f.fingerprint()
        if fp in drop or fp in seen:
            continue
        seen.add(fp)
        if not f.explanation:
            f.explanation = f.title
        if not f.suggested_fix:
            f.suggested_fix = fix_for(f.cwe, f.category.value)
        if f.cwe in SECRET_CWES:  # mask secrets everywhere they could appear
            f.evidence, f.title, f.explanation = mask_secret(f.evidence), mask_secret(f.title), mask_secret(f.explanation)
        f.status = "existing" if fp in previous else "new"
        row = f.model_dump(mode="json")
        row["fingerprint"] = fp
        out.append(row)
    out.sort(key=lambda r: (SEVERITY_RANK[Severity(r["severity"])], r["file_path"], r["start_line"]))
    for i, r in enumerate(out, 1):
        r["id"] = f"CG-{i:04d}"
    return out


async def _summary_text(report: dict) -> str:
    c = report["summary"]["counts_by_severity"]
    default = (f"CodeGuardian AI found {report['summary']['total']} issue(s) in {report['repository']} "
               f"({c['critical']} critical, {c['major']} major, {c['minor']} minor, {c['info']} info). "
               f"Overall risk: {report['summary']['overall_risk']}.")
    llm = get_chat_model()
    if llm is None or not report["findings"]:
        return default
    top = "\n".join(f"- {f['id']} {f['severity']} {f['title']} ({f['file_path']})" for f in report["findings"][:12])
    try:
        msg = await llm.ainvoke([
            ("system", "Write a 3-4 sentence executive summary of a code security review for developers. "
                       "Use only the facts given. Do not invent numbers."),
            ("human", f"{default}\nTop findings:\n{top}"),
        ])
        return f"{default} {msg.content.strip()}"
    except Exception as exc:
        log.warning("summary LLM failed: %s", exc)
        return default


def _assemble(inp: dict, findings: list[dict]) -> dict:
    s = get_settings()
    meta = inp.get("scan", {})
    sev = Counter(f["severity"] for f in findings)
    cat = Counter(f["category"] for f in findings)
    files = Counter(f["file_path"] for f in findings)
    counts = {k: sev.get(k, 0) for k in SEVERITIES}
    return {
        "report_version": "1.0",
        "scan_id": meta.get("scan_id"),
        "mode": meta.get("mode", "full"),
        "repository": meta.get("repo", meta.get("repo_url")),
        "repo_url": meta.get("repo_url"),
        "ref": meta.get("ref"),
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "model": s.chat_deployment if s.aoai_endpoint else "none (tools only)",
        "tools": meta.get("tools", {}),
        "summary": {
            "overall_risk": _risk(counts),
            "total": len(findings),
            "counts_by_severity": counts,
            "counts_by_category": {k: cat.get(k, 0) for k in CATEGORIES},
            "new": sum(f["status"] == "new" for f in findings),
            "existing": sum(f["status"] == "existing" for f in findings),
            "fixed": len(inp.get("fixed", [])),
            "gate": None,
            "text": "",
        },
        "scope": {
            "files_scanned": meta.get("files_scanned", 0), "files_skipped": meta.get("files_skipped", 0),
            "inventory": meta.get("inventory", 0), "llm_used": meta.get("llm_used", False),
            "knowledge_sources": ["OWASP Top 10", "CWE", "Python secure coding", "Organisation coding standards"],
            "limits": {"MAX_FILES": s.max_files, "MAX_LLM_FILES": s.max_llm_files,
                       "MAX_TOKENS_PER_FILE": s.max_tokens_per_file, "SCAN_TIMEOUT_SECONDS": s.scan_timeout_seconds},
        },
        "top_files": [{"file": f, "count": n} for f, n in files.most_common(5)],
        "findings": findings,
        "suppressed": inp.get("suppressed", []),
        "fixed": inp.get("fixed", []),
        "dependency_findings": [f["id"] for f in findings if f.get("source") == "pip-audit"],
        "secret_findings": [f["id"] for f in findings if f.get("cwe") in SECRET_CWES],
        "recommendations": {
            "fix_first": [f["id"] for f in findings if f["severity"] == "critical"],
            "fix_next": [f["id"] for f in findings if f["severity"] == "major"],
            "backlog": [f["id"] for f in findings if f["severity"] in ("minor", "info")],
        },
        "validation": None,
        "links": report_links(meta.get("scan_id", "unknown")),
    }


def _render(report: dict) -> dict[str, bytes]:
    by_id = {f["id"]: f for f in report["findings"]}
    html = _env.get_template("report.html.j2").render(r=report, by_id=by_id, pdf=False)
    pdf_html = _env.get_template("report.html.j2").render(r=report, by_id=by_id, pdf=True)
    files = {"report.html": html.encode(), "report.json": json.dumps(report, indent=2).encode()}
    try:
        from xhtml2pdf import pisa

        buf = io.BytesIO()
        pisa.CreatePDF(pdf_html, dest=buf, encoding="utf-8")
        files["report.pdf"] = buf.getvalue()
    except Exception as exc:  # PDF is best effort; HTML and JSON are the source of truth
        log.warning("PDF rendering failed: %s", exc)
    return files


async def build_report(inp: dict) -> dict:
    """Input: scan (metadata), findings, suppressed, previous_fingerprints, fixed, defects."""
    findings = _prepare(inp.get("findings", []), set(inp.get("previous_fingerprints", [])), inp.get("defects", []))
    report = _assemble(inp, findings)
    report["summary"]["text"] = await _summary_text(report)
    files = await asyncio.to_thread(_render, report)
    await asyncio.to_thread(save_report_files, report["scan_id"], files)
    return {"report": report, "files": sorted(files)}


async def finalize_report(inp: dict) -> dict:
    """Add the validation record and gate result, then re-render and save."""
    report = inp["report"]
    report["validation"] = inp.get("validation")
    report["summary"]["gate"] = (inp.get("gate") or {}).get("decision")
    report["gate"] = inp.get("gate")
    files = await asyncio.to_thread(_render, report)
    await asyncio.to_thread(save_report_files, report["scan_id"], files)
    return {"report": report, "files": sorted(files)}


SKILLS = {
    "build_report": (build_report, "Build the HTML, PDF and JSON report from validated findings"),
    "finalize_report": (finalize_report, "Add validation record and gate result to a report"),
}
