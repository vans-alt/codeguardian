from common.gate_policy import APPROVE, APPROVE_WITH_WARNINGS, BLOCK, decide


def f(i, cat, sev):
    return {"id": i, "category": cat, "severity": sev}


def test_one_critical_vulnerability_blocks():
    assert decide([f("CG-1", "vulnerability", "critical")])["decision"] == BLOCK


def test_major_bug_blocks():
    assert decide([f("CG-1", "bug", "major")])["decision"] == BLOCK


def test_major_error_blocks():
    assert decide([f("CG-1", "error", "major")])["decision"] == BLOCK


def test_minor_and_smells_approve_with_warnings():
    d = decide([f("CG-1", "bug", "minor"), f("CG-2", "code_smell", "info")])
    assert d["decision"] == APPROVE_WITH_WARNINGS
    assert d["warnings"] == ["CG-1", "CG-2"]


def test_major_code_smell_does_not_block():
    assert decide([f("CG-1", "code_smell", "major")])["decision"] == APPROVE_WITH_WARNINGS


def test_no_findings_approve():
    assert decide([])["decision"] == APPROVE


def test_scan_failure_fails_closed():
    d = decide([], scan_ok=False, error="timeout")
    assert d["decision"] == BLOCK and d["fail_closed"]


def test_report_validation_failure_fails_closed():
    assert decide([], report_ok=False)["decision"] == BLOCK
