"""Agent, tool and workflow tests that run fully offline (no LLM, no Azure)."""
import asyncio
import copy

import pytest

from conftest import SEEDED
from services.report_agent.agent import build_report
from services.report_validator_agent.agent import validate_report
from services.validator_agent.agent import validate_findings


def run(coro):
    return asyncio.run(coro)


def finding(**kw):
    base = {"category": "vulnerability", "severity": "critical", "title": "SQL injection", "file_path": "app/db/users.py",
            "start_line": 12, "end_line": 12, "evidence": "query = \"SELECT * FROM users WHERE name = '%s'\" % name",
            "explanation": "x", "suggested_fix": "y", "cwe": "CWE-89", "source": "bandit", "rule_id": "bandit:B608"}
    base.update(kw)
    return base


def test_validator_rejects_snippet_that_does_not_exist():
    out = run(validate_findings({"repo_url": SEEDED, "ref": "main", "repo": "seeded",
                                 "findings": [finding(), finding(evidence="os.system(user_input)", source="llm", rule_id=None),
                                              finding(file_path="app/missing.py")]}))
    assert len(out["validated_findings"]) == 1
    reasons = " ".join(r["reason"] for r in out["rejected"])
    assert "evidence" in reasons and "does not exist" in reasons


def _report():
    return run(build_report({"scan": {"scan_id": "00000000-0000-0000-0000-000000000001", "repo": "seeded",
                                      "repo_url": SEEDED, "ref": "main"},
                             "findings": [finding(), finding(start_line=19, end_line=19,
                                                             evidence='conn.execute("DELETE FROM users WHERE id = " + str(user_id))')]}))["report"]


def test_report_counts_are_consistent_and_validation_approves():
    report = _report()
    assert report["summary"]["counts_by_severity"]["critical"] == 2
    out = run(validate_report({"report": report, "repo_url": SEEDED, "ref": "main"}))
    assert out["status"] == "approved", out["defects"]


def test_report_validator_catches_corrupted_report():
    report = copy.deepcopy(_report())
    report["findings"][0]["file_path"] = "app/fake_file.py"      # hallucinated path
    report["summary"]["counts_by_severity"]["critical"] = 5       # wrong count
    report["findings"][1]["cwe"] = "CWE89"                        # malformed id
    out = run(validate_report({"report": report, "repo_url": SEEDED, "ref": "main"}))
    checks = {d["check"] for d in out["defects"]}
    assert out["status"] == "defects"
    assert {"path_missing", "count_mismatch", "bad_cwe"} <= checks


@pytest.mark.slow
def test_full_workflow_tools_only():
    """Graph end to end on the seeded repo: needs bandit, ruff and gitleaks installed."""
    import shutil
    import uuid

    if not (shutil.which("bandit") and shutil.which("ruff")):
        pytest.skip("static analysers not installed")
    from common.memory import MemoryStore
    from services.orchestrator.graph import run_scan

    sid = str(uuid.uuid4())
    run(run_scan({"scan_id": sid, "mode": "full", "repo_url": SEEDED, "ref": "main", "repo": "seeded-test"}))
    r = MemoryStore().get_run(sid)
    assert r["status"] == "completed", r
    assert r["summary"]["counts_by_severity"]["critical"] >= 6
    from common.storage import read_report_file

    for name in ("report.json", "report.html"):
        text = read_report_file(sid, name).decode()
        for secret in ("Pr0d-Admin-P4ssw0rd-2024", "a8Kq2Zr7Lm4Xv9Tn3Wb6Yc1Hd5Jf0GsQ", "c2VjcmV0LXNpZ25pbmcta2V5"):
            assert secret not in text, f"secret leaked into {name}"
