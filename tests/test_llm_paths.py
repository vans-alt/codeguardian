"""LLM code paths with a fake model: no Azure needed."""
import asyncio

from conftest import SEEDED
from common.models import Enrichment, FileReview, LLMFinding, Verdict
from services.scanner_agent import agent as scanner
from services.validator_agent import agent as validator


class FakeLLM:
    def __init__(self, reply):
        self.reply = reply
        self.prompts = []

    async def ainvoke(self, messages):
        self.prompts.append(messages)
        return self.reply(messages) if callable(self.reply) else self.reply


def test_scanner_merges_llm_findings_and_rejects_bad_lines(monkeypatch):
    def reply(messages):
        human = messages[1][1]
        if "app/services/orders.py" not in human:
            return FileReview()
        refs = [line.split("ref=")[1].split()[0] for line in human.splitlines() if "ref=" in line]
        return FileReview(
            enrichments=[Enrichment(ref=refs[0], explanation="LLM explanation", suggested_fix="LLM fix", sources=["python-secure-coding"])],
            new_findings=[
                LLMFinding(category="bug", severity="major", title="Off-by-one in last_n", start_line=7, end_line=7,
                           evidence="for i in range(len(items) - n, len(items) + 1):", explanation="IndexError",
                           cwe="CWE-193", suggested_fix="return items[-n:]", sources=["cwe-selected"]),
                LLMFinding(category="bug", severity="minor", title="Hallucinated", start_line=900, end_line=901,
                           evidence="nope", explanation="x", suggested_fix="y"),
            ])

    fake = FakeLLM(reply)
    monkeypatch.setattr(scanner, "structured", lambda cls: fake)
    out = asyncio.run(scanner.scan_files({"repo_url": SEEDED, "ref": "main", "files": ["app/services/orders.py"]}))
    titles = [f["title"] for f in out["candidate_findings"]]
    assert "Off-by-one in last_n" in titles
    assert "Hallucinated" not in titles
    assert any(f["explanation"] == "LLM explanation" for f in out["candidate_findings"])
    assert "DATA" in fake.prompts[0][0][1]  # prompt-injection guard is in the system prompt


def test_validator_uses_verdicts(monkeypatch):
    def reply(messages):
        human = messages[1][1]
        if "pickle" in human:
            return Verdict(is_real=False, reachable=False, mitigated=True, severity="info", confidence=0.9, justification="test only")
        return Verdict(is_real=True, reachable=True, mitigated=False, severity="major", confidence=0.85, justification="user input")

    monkeypatch.setattr(validator, "structured", lambda cls: FakeLLM(reply))
    base = {"category": "vulnerability", "severity": "critical", "explanation": "x", "suggested_fix": "y", "source": "bandit"}
    findings = [
        {**base, "title": "SQL", "file_path": "app/db/users.py", "start_line": 12, "end_line": 12, "cwe": "CWE-89",
         "evidence": "query = \"SELECT * FROM users WHERE name = '%s'\" % name", "rule_id": "bandit:B608"},
        {**base, "title": "pickle", "file_path": "app/utils/serialization.py", "start_line": 8, "end_line": 8, "cwe": "CWE-502",
         "evidence": "return pickle.loads(blob)", "rule_id": "bandit:B301"},
    ]
    out = asyncio.run(validator.validate_findings({"repo_url": SEEDED, "ref": "main", "repo": "seeded", "findings": findings}))
    assert len(out["validated_findings"]) == 1
    v = out["validated_findings"][0]
    assert v["severity"] == "major" and v["confidence"] == 0.85 and v["validated"]
    assert "judged not real" in out["rejected"][0]["reason"]
