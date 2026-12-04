"""Pattern-based static analysis for JavaScript / TypeScript source.

Line-oriented rules over the raw text (the service has no JS runtime, so a
full parser is out of scope; each pattern is deliberately conservative).
"""
from __future__ import annotations

import re
from typing import List

from ..rules import Finding

_RULES = [
    ("JS001", "security", "high", re.compile(r"\beval\s*\("),
     "eval() executes arbitrary strings as code.",
     "Use JSON.parse for data or an explicit dispatch table for behavior."),
    ("JS002", "security", "high", re.compile(r"\.innerHTML\s*=[^=]"),
     "Assigning to innerHTML with dynamic data enables DOM XSS.",
     "Use textContent, or sanitize with a vetted library before injecting HTML."),
    ("JS003", "security", "high", re.compile(r"\bdocument\.write\s*\("),
     "document.write() can inject unsanitized markup and blocks parsing.",
     "Use DOM APIs (createElement/appendChild) instead."),
    ("JS004", "bug", "medium", re.compile(r"(?<![=!<>])==(?![=])"),
     "Loose equality (==) applies surprising type coercions.",
     "Use strict equality (===) and convert types explicitly."),
    ("JS005", "bug", "medium", re.compile(r"!=(?!=)"),
     "Loose inequality (!=) applies surprising type coercions.",
     "Use strict inequality (!==)."),
    ("JS006", "style", "low", re.compile(r"\bconsole\.log\s*\("),
     "console.log left in committed code leaks internals and noise.",
     "Remove debug logging or route it through a leveled logger."),
    ("JS007", "style", "medium", re.compile(r"^\s*var\s+"),
     "'var' is function-scoped and hoisted, a frequent source of bugs.",
     "Use 'const' by default and 'let' when reassignment is needed."),
    ("JS008", "security", "high", re.compile(r"\blocalStorage\.(setItem\s*\(|getItem\s*\()['\"]?(token|jwt|secret|password)", re.IGNORECASE),
     "Storing credentials in localStorage exposes them to any XSS payload.",
     "Keep session tokens in httpOnly cookies set by the server."),
    ("JS009", "bug", "medium", re.compile(r"\bsetTimeout\s*\(\s*['\"]"),
     "setTimeout with a string argument is an implicit eval().",
     "Pass a function reference or an arrow function instead."),
    ("JS010", "maintainability", "low", re.compile(r"//\s*(TODO|FIXME)\b"),
     "Unresolved TODO/FIXME marker.",
     "Resolve the marker or track it in the issue tracker with an owner."),
]


def analyze_javascript(code: str) -> List[Finding]:
    findings: List[Finding] = []
    for lineno, line in enumerate(code.splitlines(), start=1):
        for rule_id, category, severity, pattern, message, suggestion in _RULES:
            if pattern.search(line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        category=category,
                        severity=severity,
                        line=lineno,
                        message=message,
                        suggestion=suggestion,
                        code=line.strip()[:120],
                    )
                )
    return findings
