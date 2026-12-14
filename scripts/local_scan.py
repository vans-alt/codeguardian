"""Run the whole LangGraph workflow on your machine, in one process.

Agents and MCP tools are called in-process (LOCAL_INPROCESS=true), so no
containers are needed. Reports go to ./data/reports/<scan_id>/.

    python scripts/local_scan.py evaluation/seeded_repo
    python scripts/local_scan.py https://github.com/<you>/<repo> --ref main

Without AOAI_ENDPOINT it runs in 'tools only' mode (static analysis, no LLM).
With AOAI_ENDPOINT (and `az login` or AOAI_API_KEY) the LLM agents are used.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)
os.environ["LOCAL_INPROCESS"] = "true"
os.environ["ALLOW_LOCAL_REPOS"] = "true"
os.environ.setdefault("WORK_DIR", str(ROOT / "work"))
os.environ.setdefault("LOCAL_DATA_DIR", str(ROOT / "data"))
os.environ.setdefault("HUMAN_REVIEW_ENABLED", "false")


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("repo", help="local folder or https:// git URL")
    ap.add_argument("--ref", default="main")
    a = ap.parse_args()

    from common.memory import MemoryStore
    from common.telemetry import setup
    from services.orchestrator.graph import repo_key, run_scan

    setup("local-scan")
    repo = str(Path(a.repo).resolve()) if Path(a.repo).is_dir() else a.repo
    scan_id = str(uuid.uuid4())
    await run_scan({"scan_id": scan_id, "mode": "full", "repo_url": repo, "ref": a.ref, "repo": repo_key(repo)})
    run = MemoryStore().get_run(scan_id)
    print(json.dumps({k: run.get(k) for k in ("scan_id", "status", "summary", "error")}, indent=2, default=str))
    out = ROOT / "data" / "reports" / scan_id
    print(f"\nReports: {out}")
    print(f"Evaluate: python -m evaluation.evaluate {out / 'report.json'}")


if __name__ == "__main__":
    asyncio.run(main())
