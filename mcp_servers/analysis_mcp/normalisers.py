"""Turn each static-analysis tool's JSON into Finding objects. No LLM involved."""
from __future__ import annotations

import re
from pathlib import Path

from common.models import Category, Finding, Severity
from common.remediation import fix_for, owasp_for
from common.security import mask_secret


def rel_path(path: str, root: Path) -> str:
    p = Path(path)
    if p.is_absolute():
        try:
            p = p.resolve().relative_to(root.resolve())
        except ValueError:
            pass
    s = p.as_posix()
    return s[2:] if s.startswith("./") else s


def read_lines(root: Path, rel: str, start: int, end: int) -> str:
    try:
        lines = (root / rel).read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return ""
    start = max(1, start)
    end = max(start, min(end, start + 9, len(lines)))  # cap evidence at 10 lines
    return "\n".join(lines[start - 1:end])


def _make(**kw) -> dict:
    cwe = kw.get("cwe")
    kw.setdefault("owasp", owasp_for(cwe))
    if not kw.get("suggested_fix"):
        kw["suggested_fix"] = fix_for(cwe, kw["category"].value)
    return Finding(**kw).model_dump(mode="json")


# ---- Bandit -----------------------------------------------------------------
BANDIT_SKIP = {f"B{n}" for n in range(401, 416)} | {"B101"}  # import-only blacklist, asserts
BANDIT_CRITICAL = {"B102", "B105", "B106", "B107", "B301", "B307", "B506", "B602", "B604", "B605", "B608", "B609", "B701"}


def bandit(data: dict, root: Path) -> list[dict]:
    out = []
    for r in data.get("results", []):
        test_id = r.get("test_id", "")
        if test_id in BANDIT_SKIP:
            continue
        sev = r.get("issue_severity", "LOW").upper()
        if test_id in BANDIT_CRITICAL:
            severity = Severity.CRITICAL
        elif sev in ("HIGH", "MEDIUM"):
            severity = Severity.MAJOR
        else:
            severity = Severity.MINOR
        path = rel_path(r["filename"], root)
        lr = r.get("line_range") or [r["line_number"]]
        start, end = r["line_number"], max(lr)
        cwe_id = (r.get("issue_cwe") or {}).get("id")
        cwe = f"CWE-{cwe_id}" if cwe_id else None
        evidence = read_lines(root, path, start, end)
        text = r.get("issue_text", "")
        if test_id in {"B105", "B106", "B107"}:  # never repeat the secret itself
            evidence, text = mask_secret(evidence), mask_secret(text)
        out.append(_make(category=Category.VULNERABILITY, severity=severity,
                         title=f"{r.get('test_name', test_id)}: {text}"[:200],
                         file_path=path, start_line=start, end_line=end, evidence=evidence,
                         explanation=text, rule_id=f"bandit:{test_id}", cwe=cwe,
                         confidence={"HIGH": 0.8, "MEDIUM": 0.6, "LOW": 0.4}.get(r.get("issue_confidence", "LOW"), 0.5),
                         source="bandit"))
    return out


# ---- Semgrep ----------------------------------------------------------------
def semgrep(data: dict, root: Path) -> list[dict]:
    out = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        sev = (extra.get("severity") or "WARNING").upper()
        cwes = meta.get("cwe") or []
        cwes = [cwes] if isinstance(cwes, str) else cwes
        m = re.search(r"CWE-\d+", " ".join(cwes))
        cwe = m.group(0) if m else None
        owasp = meta.get("owasp")
        owasp = owasp[0] if isinstance(owasp, list) and owasp else (owasp or None)
        category = Category(meta.get("category_cg", "vulnerability")) if meta.get("category_cg") else Category.VULNERABILITY
        severity = Severity(meta["severity_cg"]) if meta.get("severity_cg") else \
            {"ERROR": Severity.MAJOR, "WARNING": Severity.MINOR}.get(sev, Severity.INFO)
        path = rel_path(r["path"], root)
        start, end = r["start"]["line"], r["end"]["line"]
        out.append(_make(category=category, severity=severity,
                         title=(extra.get("message") or r.get("check_id", "semgrep finding")).split("\n")[0][:200],
                         file_path=path, start_line=start, end_line=end, evidence=read_lines(root, path, start, end),
                         explanation=extra.get("message", ""), rule_id=f"semgrep:{r.get('check_id', '').split('.')[-1]}",
                         cwe=cwe, owasp=owasp, confidence=0.7, source="semgrep"))
    return out


# ---- Ruff (bugs, errors, smells) ---------------------------------------------
def _ruff_class(code: str) -> tuple[Category, Severity]:
    if code in ("F821", "F822", "F823", "E999") or code.startswith("E9"):
        return Category.ERROR, Severity.MAJOR
    if code in ("F401", "F841", "F811") or code.startswith(("C90", "SIM", "PLR")):
        return Category.CODE_SMELL, Severity.INFO
    if code.startswith(("B", "E722")) or code.startswith("F"):
        return Category.BUG, Severity.MINOR
    return Category.CODE_SMELL, Severity.INFO


RUFF_BUG_CWE = {"SIM115": "CWE-772", "B006": None, "E722": "CWE-703"}


def ruff(data: list, root: Path) -> list[dict]:
    out = []
    for r in data:
        code = r.get("code") or "E999"
        category, severity = _ruff_class(code)
        if code == "SIM115":  # file opened without a context manager: a resource leak
            category, severity = Category.BUG, Severity.MINOR
        path = rel_path(r["filename"], root)
        start = r["location"]["row"]
        end = (r.get("end_location") or {}).get("row", start)
        out.append(_make(category=category, severity=severity, title=f"{code}: {r.get('message', '')}"[:200],
                         file_path=path, start_line=start, end_line=min(end, start + 9),
                         evidence=read_lines(root, path, start, start if category == Category.CODE_SMELL else end),
                         explanation=r.get("message", ""), rule_id=f"ruff:{code}", cwe=RUFF_BUG_CWE.get(code),
                         confidence=0.9, source="ruff"))
    return out


# ---- pip-audit ----------------------------------------------------------------
def pip_audit(data: dict, root: Path, req_file: str) -> list[dict]:
    out = []
    lines = (root / req_file).read_text(encoding="utf-8", errors="ignore").splitlines()
    for dep in data.get("dependencies", []):
        vulns = dep.get("vulns") or []
        if not vulns:
            continue
        name = dep["name"]
        line_no = next((i for i, line in enumerate(lines, 1)
                        if re.match(rf"\s*{re.escape(name)}\s*([=<>~!\[;]|$)", line, re.IGNORECASE)), 1)
        ids = ", ".join(v["id"] for v in vulns[:5])
        fixes = sorted({fv for v in vulns for fv in v.get("fix_versions", [])})
        fix = f"Upgrade {name} to {fixes[-1]} or later and pin it." if fixes else f"Replace or upgrade {name}."
        out.append(_make(category=Category.VULNERABILITY, severity=Severity.MAJOR if fixes else Severity.MINOR,
                         title=f"Vulnerable dependency {name}=={dep.get('version')} ({ids})",
                         file_path=req_file, start_line=line_no, end_line=line_no,
                         evidence=lines[line_no - 1] if lines else f"{name}=={dep.get('version')}",
                         explanation=(vulns[0].get("description") or "")[:600] or f"{name} has known vulnerabilities: {ids}.",
                         rule_id=f"pip-audit:{vulns[0]['id']}", cwe="CWE-1104", suggested_fix=fix,
                         confidence=0.95, source="pip-audit"))
    return out


# ---- Gitleaks -----------------------------------------------------------------
def gitleaks(data: list, root: Path) -> list[dict]:
    out = []
    for r in data or []:
        path = rel_path(r.get("File", ""), root)
        start = r.get("StartLine", 1)
        end = r.get("EndLine", start)
        line = read_lines(root, path, start, end)
        out.append(_make(category=Category.VULNERABILITY, severity=Severity.CRITICAL,
                         title=f"Hard-coded secret: {r.get('Description') or r.get('RuleID')}"[:200],
                         file_path=path, start_line=start, end_line=end,
                         evidence=mask_secret(line, r.get("Secret")),
                         explanation="A credential is committed to source control. Anyone with read access can use it.",
                         rule_id=f"gitleaks:{r.get('RuleID')}", cwe="CWE-798", confidence=0.9, source="gitleaks"))
    return out
