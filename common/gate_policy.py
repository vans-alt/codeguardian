"""PR gate decision policy (section 4.4).

Deterministic and auditable: the LLM supplies findings, this code decides.
"""
from __future__ import annotations

from collections import Counter

BLOCKING_CATEGORIES = {"vulnerability", "bug", "error"}
BLOCKING_SEVERITIES = {"critical", "major"}

APPROVE = "APPROVE"
APPROVE_WITH_WARNINGS = "APPROVE_WITH_WARNINGS"
BLOCK = "BLOCK"


def _get(f, key):
    v = f.get(key) if isinstance(f, dict) else getattr(f, key)
    return getattr(v, "value", v)


def decide(findings: list, scan_ok: bool = True, report_ok: bool = True, error: str = "") -> dict:
    counts = Counter(_get(f, "severity") for f in findings)
    base = {
        "counts": {s: counts.get(s, 0) for s in ("critical", "major", "minor", "info")},
        "blocking": [],
        "warnings": [],
    }
    if not scan_ok or not report_ok:
        reason = error or ("scan failed or timed out" if not scan_ok else "report validation failed")
        return {**base, "decision": BLOCK, "fail_closed": True, "reason": f"Fail closed: {reason}"}

    blocking = [
        _get(f, "id")
        for f in findings
        if _get(f, "category") in BLOCKING_CATEGORIES and _get(f, "severity") in BLOCKING_SEVERITIES
    ]
    warnings = [_get(f, "id") for f in findings if _get(f, "id") not in blocking]
    base["blocking"], base["warnings"] = blocking, warnings
    if blocking:
        return {**base, "decision": BLOCK, "fail_closed": False,
                "reason": f"{len(blocking)} blocking finding(s) (critical/major vulnerability, bug or error)"}
    if warnings:
        return {**base, "decision": APPROVE_WITH_WARNINGS, "fail_closed": False,
                "reason": f"Only minor findings or code smells ({len(warnings)})"}
    return {**base, "decision": APPROVE, "fail_closed": False, "reason": "No findings"}
