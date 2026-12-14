"""The typed finding schema that every agent exchanges (section 4.2)."""
from __future__ import annotations

import hashlib
import re
from enum import Enum

from pydantic import BaseModel, Field


class Category(str, Enum):
    VULNERABILITY = "vulnerability"
    BUG = "bug"
    CODE_SMELL = "code_smell"
    ERROR = "error"


class Severity(str, Enum):
    CRITICAL = "critical"
    MAJOR = "major"
    MINOR = "minor"
    INFO = "info"


SEVERITY_RANK = {Severity.CRITICAL: 0, Severity.MAJOR: 1, Severity.MINOR: 2, Severity.INFO: 3}


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


class Finding(BaseModel):
    id: str = ""
    category: Category
    severity: Severity
    title: str
    file_path: str
    start_line: int
    end_line: int
    evidence: str = Field(description="Exact code snippet from the repo")
    explanation: str = ""
    rule_id: str | None = None  # e.g. Semgrep or Bandit rule
    cwe: str | None = None  # e.g. CWE-89
    owasp: str | None = None  # e.g. A03:2021 Injection
    suggested_fix: str = ""
    confidence: float = 0.0  # set by Code Validation Agent
    validated: bool = False
    # Extra fields used by the pipeline
    source: str = "llm"  # bandit | semgrep | ruff | pip-audit | gitleaks | llm
    citations: list[str] = Field(default_factory=list)
    status: str = "new"  # new | existing (relative to the previous scan)
    validation_note: str = ""

    def fingerprint(self) -> str:
        """Stable identity: rule (or category+CWE), file path and normalised snippet."""
        rule = self.rule_id or f"{self.category.value}:{self.cwe or ''}"
        raw = f"{rule}|{self.file_path}|{_norm(self.evidence)}"
        return hashlib.sha256(raw.encode()).hexdigest()[:24]


# ---- Structures the LLM fills through structured output --------------------


class LLMFinding(BaseModel):
    """A finding proposed by the model. Paths are never chosen by the model."""

    category: Category
    severity: Severity
    title: str
    start_line: int
    end_line: int
    evidence: str = Field(description="Exact code copied from the numbered listing, without line numbers")
    explanation: str
    cwe: str | None = Field(default=None, description="Like CWE-89")
    owasp: str | None = Field(default=None, description="Like A03:2021 Injection")
    suggested_fix: str
    sources: list[str] = Field(default_factory=list, description="Knowledge sources used, by their [source] name")


class Enrichment(BaseModel):
    ref: str = Field(description="The id of the tool finding being explained")
    explanation: str
    suggested_fix: str
    cwe: str | None = None
    owasp: str | None = None
    sources: list[str] = Field(default_factory=list)


class FileReview(BaseModel):
    enrichments: list[Enrichment] = Field(default_factory=list)
    new_findings: list[LLMFinding] = Field(default_factory=list)


class Verdict(BaseModel):
    is_real: bool
    reachable: bool
    mitigated: bool
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    justification: str


class ReportJudgement(BaseModel):
    issues: list[str] = Field(default_factory=list, description="Problems with explanations or fixes, each naming the finding id")
