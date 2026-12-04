"""Review engine: language dispatch, scoring and report assembly."""
from __future__ import annotations

import re
from typing import List, Optional

from .analyzers.javascript import analyze_javascript
from .analyzers.python_ast import analyze_python
from .analyzers.secrets_scan import analyze_secrets
from .rules import Finding, grade_for_score, score_for_findings

_EXTENSION_MAP = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
}

_JS_HINT = re.compile(r"\b(function|const|let|var|=>|module\.exports|require\()\b")


def detect_language(code: str, filename: Optional[str] = None) -> str:
    """Pick python or javascript from the filename, then from content."""
    if filename and "." in filename:
        ext = "." + filename.rsplit(".", 1)[1].lower()
        if ext in _EXTENSION_MAP:
            return _EXTENSION_MAP[ext]
    try:
        import ast

        ast.parse(code)
        return "python"
    except SyntaxError:
        pass
    if _JS_HINT.search(code):
        return "javascript"
    return "python"


def analyze_code(code: str, language: Optional[str] = None,
                 filename: Optional[str] = None) -> dict:
    """Analyze one source unit and return a full report dict."""
    if language not in ("python", "javascript"):
        language = detect_language(code, filename)

    findings: List[Finding] = []
    if language == "python":
        findings.extend(analyze_python(code))
    else:
        findings.extend(analyze_javascript(code))
    findings.extend(analyze_secrets(code))

    findings.sort(key=lambda f: (f.line, f.rule_id))
    seen = set()
    unique: List[Finding] = []
    for f in findings:
        key = (f.rule_id, f.line, f.message)
        if key not in seen:
            seen.add(key)
            unique.append(f)

    score = score_for_findings(unique)
    by_severity = {s: 0 for s in ("critical", "high", "medium", "low")}
    by_category = {}
    for f in unique:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        by_category[f.category] = by_category.get(f.category, 0) + 1

    return {
        "language": language,
        "score": score,
        "grade": grade_for_score(score),
        "lines": len(code.splitlines()),
        "finding_count": len(unique),
        "by_severity": by_severity,
        "by_category": by_category,
        "findings": [f.to_dict() for f in unique],
    }
