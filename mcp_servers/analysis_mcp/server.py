"""analysis-mcp: deterministic static analysis (section 4.7).

Tools: run_semgrep, run_bandit, run_dependency_audit, run_secret_scan,
run_linter and run_all. Every tool returns normalised Finding JSON.
Repository code is analysed, never executed.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from common.gitutil import clone_repository
from common.security import safe_join

from . import normalisers as norm

from common.telemetry import serve_mcp, setup  # noqa: E402  JSON logs with trace ids (ELK)

setup("analysis-mcp")
mcp = FastMCP("analysis-mcp", host="0.0.0.0", port=int(os.getenv("PORT", "8000")), stateless_http=True, json_response=True)

RULES_DIR = Path(__file__).resolve().parent / "rules"
PY_EXT = (".py",)
SEMGREP_EXT = (".py", ".js", ".jsx", ".ts", ".tsx")
TOOL_TIMEOUT = int(os.getenv("TOOL_TIMEOUT_SECONDS", "600"))
RUFF_SELECT = os.getenv("RUFF_SELECT", "E9,E722,F,B,C90,SIM,PLR0912,PLR0913,PLR0915")


def _run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
    if shutil.which(cmd[0]) is None:
        raise FileNotFoundError(f"{cmd[0]} is not installed in this container")
    env = {**os.environ, "SEMGREP_SEND_METRICS": "off"}
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=TOOL_TIMEOUT, env=env)


def _targets(root: Path, files: list[str] | None, exts: tuple[str, ...]) -> list[str]:
    if files is None:
        return ["."]
    keep = []
    for f in files:
        if f.endswith(exts):
            p = safe_join(root, f)
            if p.is_file():
                keep.append(f)
    return keep


def _filter(findings: list[dict], files: list[str] | None) -> list[dict]:
    if files is None:
        return findings
    allowed = set(files)
    return [f for f in findings if f["file_path"] in allowed]


def _result(tool: str, findings: list[dict], error: str = "") -> dict:
    return {"tool": tool, "ok": not error, "error": error, "count": len(findings), "findings": findings}


def _semgrep(root: Path, files: list[str] | None) -> dict:
    targets = _targets(root, files, SEMGREP_EXT)
    if not targets:
        return _result("semgrep", [])
    cmd = ["semgrep", "scan", "--json", "--metrics=off", "--quiet", "--disable-version-check",
           "--config", str(RULES_DIR)]
    for extra in filter(None, os.getenv("SEMGREP_CONFIGS", "p/python").split(",")):
        cmd += ["--config", extra.strip()]
    res = _run(cmd + targets, root)
    if res.returncode not in (0, 1) or not res.stdout.strip():
        # registry rules need internet; retry with the bundled rules only
        res = _run(["semgrep", "scan", "--json", "--metrics=off", "--quiet", "--disable-version-check",
                    "--config", str(RULES_DIR), *targets], root)
    return _result("semgrep", _filter(norm.semgrep(json.loads(res.stdout or "{}"), root), files))


def _bandit(root: Path, files: list[str] | None) -> dict:
    targets = _targets(root, files, PY_EXT)
    if not targets:
        return _result("bandit", [])
    res = _run(["bandit", "-f", "json", "-q", "-r", *targets], root)
    return _result("bandit", _filter(norm.bandit(json.loads(res.stdout or "{}"), root), files))


def _ruff(root: Path, files: list[str] | None) -> dict:
    targets = _targets(root, files, PY_EXT)
    if not targets:
        return _result("ruff", [])
    res = _run(["ruff", "check", "--output-format", "json", "--exit-zero", "--no-cache", "--isolated",
                "--select", RUFF_SELECT, "--config", "lint.mccabe.max-complexity = 10", *targets], root)
    return _result("ruff", _filter(norm.ruff(json.loads(res.stdout or "[]"), root), files))


def _pip_audit(root: Path, files: list[str] | None) -> dict:
    reqs = [p.relative_to(root).as_posix() for p in root.rglob("requirements*.txt")
            if "node_modules" not in p.parts and ".venv" not in p.parts]
    if files is not None:
        reqs = [r for r in reqs if r in set(files)]
    findings, errors = [], []
    for req in reqs:
        # --no-deps --disable-pip: audit pinned requirements without installing anything
        res = _run(["pip-audit", "-r", req, "--no-deps", "--disable-pip", "-f", "json", "--progress-spinner", "off"], root)
        try:
            findings += norm.pip_audit(json.loads(res.stdout), root, req)
        except json.JSONDecodeError:
            errors.append(f"{req}: {res.stderr.strip()[:300]}")
    return _result("pip-audit", findings, "; ".join(errors))


def _gitleaks(root: Path, files: list[str] | None) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "gitleaks.json"
        res = _run(["gitleaks", "dir", ".", "--report-format", "json", "--report-path", str(report),
                    "--no-banner", "--exit-code", "0"], root)
        if res.returncode != 0 and not report.exists():  # older gitleaks versions
            _run(["gitleaks", "detect", "--no-git", "--source", ".", "--report-format", "json",
                  "--report-path", str(report), "--no-banner", "--exit-code", "0"], root)
        data = json.loads(report.read_text() or "[]") if report.exists() else []
    return _result("gitleaks", _filter(norm.gitleaks(data, root), files))


TOOLS = {"semgrep": _semgrep, "bandit": _bandit, "ruff": _ruff, "pip-audit": _pip_audit, "gitleaks": _gitleaks}


async def _run_tool(name: str, repo_url: str, ref: str, files: list[str] | None) -> dict:
    root = await asyncio.to_thread(clone_repository, repo_url, ref)
    try:
        return await asyncio.to_thread(TOOLS[name], root, files)
    except Exception as exc:  # a missing or failing tool is reported, not fatal
        return _result(name, [], f"{type(exc).__name__}: {exc}"[:500])


@mcp.tool()
async def run_semgrep(repo_url: str, ref: str = "main", files: list[str] | None = None) -> dict:
    """Semgrep with bundled CodeGuardian rules (+ registry rules when online)."""
    return await _run_tool("semgrep", repo_url, ref, files)


@mcp.tool()
async def run_bandit(repo_url: str, ref: str = "main", files: list[str] | None = None) -> dict:
    """Bandit security linter for Python."""
    return await _run_tool("bandit", repo_url, ref, files)


@mcp.tool()
async def run_dependency_audit(repo_url: str, ref: str = "main", files: list[str] | None = None) -> dict:
    """pip-audit on pinned requirements files (no install, no code execution)."""
    return await _run_tool("pip-audit", repo_url, ref, files)


@mcp.tool()
async def run_secret_scan(repo_url: str, ref: str = "main", files: list[str] | None = None) -> dict:
    """Gitleaks secret scan; secrets are masked in the evidence."""
    return await _run_tool("gitleaks", repo_url, ref, files)


@mcp.tool()
async def run_linter(repo_url: str, ref: str = "main", files: list[str] | None = None) -> dict:
    """Ruff: bugs, errors and code smells."""
    return await _run_tool("ruff", repo_url, ref, files)


@mcp.tool()
async def run_all(repo_url: str, ref: str = "main", files: list[str] | None = None) -> dict:
    """Run every analyser concurrently. `files` limits results to those paths (PR mode)."""
    results = await asyncio.gather(*[_run_tool(n, repo_url, ref, files) for n in TOOLS])
    findings = [f for r in results for f in r["findings"]]
    return {"findings": findings,
            "tools": {r["tool"]: {"ok": r["ok"], "count": r["count"], "error": r["error"]} for r in results}}


try:
    from starlette.responses import JSONResponse

    @mcp.custom_route("/health", methods=["GET"])
    async def health(_request):
        return JSONResponse({"status": "ok", "server": "analysis-mcp",
                             "tools": {t: bool(shutil.which(t)) for t in ("semgrep", "bandit", "ruff", "pip-audit", "gitleaks")}})
except Exception:  # pragma: no cover
    pass


if __name__ == "__main__":
    serve_mcp(mcp)  # streamable HTTP; traced when OTEL_EXPORTER_OTLP_ENDPOINT is set
