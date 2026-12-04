import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.engine import analyze_code, detect_language  # noqa: E402
from app.rules import Finding, grade_for_score, score_for_findings  # noqa: E402


def test_detect_language_from_filename():
    assert detect_language("anything", "server.py") == "python"
    assert detect_language("anything", "widget.tsx") == "javascript"


def test_detect_language_from_content():
    assert detect_language("x = 1\nprint(x)\n") == "python"
    assert detect_language("const f = (a) => a + 1;\n") == "javascript"


def test_analyze_code_scores_and_grades():
    report = analyze_code("value = eval(x)\n", language="python")
    assert report["score"] == 80  # one critical finding: -20
    assert report["grade"] == "B"
    assert report["by_severity"]["critical"] == 1
    assert report["by_category"]["security"] == 1


def test_score_floors_at_zero():
    findings = [
        Finding("R", "security", "critical", 1, "m", "s") for _ in range(7)
    ]
    assert score_for_findings(findings) == 0
    assert grade_for_score(0) == "F"


def test_grade_boundaries():
    assert grade_for_score(90) == "A"
    assert grade_for_score(89) == "B"
    assert grade_for_score(80) == "B"
    assert grade_for_score(70) == "C"
    assert grade_for_score(60) == "D"
    assert grade_for_score(59) == "F"


def test_secrets_run_for_every_language():
    report = analyze_code("key = 'AKIAIOSFODNN7EXAMPLE'\n", language="javascript")
    assert any(f["rule_id"] == "SEC001" for f in report["findings"])


def test_findings_sorted_by_line():
    code = "x = 1\neval(a)\neval(b)\n"
    report = analyze_code(code, language="python")
    lines = [f["line"] for f in report["findings"]]
    assert lines == sorted(lines)
