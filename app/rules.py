"""Finding and rule definitions shared by all analyzers."""
from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import List

SEVERITIES = ("critical", "high", "medium", "low")

CATEGORIES = ("security", "bug", "style", "performance", "maintainability")

# Score penalties per severity. The review score starts at 100 and each
# finding subtracts its severity weight (floored at 0).
SEVERITY_WEIGHTS = {"critical": 20, "high": 10, "medium": 5, "low": 2}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: str
    line: int
    message: str
    suggestion: str
    code: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def grade_for_score(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def score_for_findings(findings: List[Finding]) -> int:
    score = 100
    for f in findings:
        score -= SEVERITY_WEIGHTS.get(f.severity, 0)
    return max(0, score)
