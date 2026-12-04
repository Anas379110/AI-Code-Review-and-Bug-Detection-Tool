"""Secret detection over any text, language-independent.

Runs on every submitted file regardless of language. Patterns target real
credential formats; each match is reported without quoting the secret value.
"""
from __future__ import annotations

import re
from typing import List

from ..rules import Finding

_PATTERNS = [
    ("SEC001", "critical", re.compile(r"AKIA[0-9A-Z]{16}"),
     "AWS access key ID committed in source.",
     "Revoke the key immediately, move it to a secret manager, and scrub git history."),
    ("SEC002", "critical", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
     "Private key material committed in source.",
     "Revoke/rotate the key, remove it from history, and load it from a secret store."),
    ("SEC003", "high", re.compile(r"(ghp_[A-Za-z0-9]{30,}|gho_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})"),
     "GitHub personal access token committed in source.",
     "Revoke the token on GitHub and replace it with an environment variable."),
    ("SEC004", "high", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
     "Slack token committed in source.",
     "Revoke the token in the Slack app settings and rotate it."),
    ("SEC005", "high", re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----"),
     "SSH private key committed in source.",
     "Remove the key, rotate the keypair, and never store private keys in a repository."),
    ("SEC006", "high", re.compile(
        r"(?i)(api[_-]?key|api[_-]?secret|client[_-]?secret|auth[_-]?token)\s*[:=]\s*['\"][A-Za-z0-9/_+\-.]{16,}['\"]"),
     "Long credential-looking value assigned to a secret-named key.",
     "Move the value to an environment variable or secret manager and rotate it."),
]


def analyze_secrets(code: str) -> List[Finding]:
    findings: List[Finding] = []
    for lineno, line in enumerate(code.splitlines(), start=1):
        for rule_id, severity, pattern, message, suggestion in _PATTERNS:
            if pattern.search(line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        category="security",
                        severity=severity,
                        line=lineno,
                        message=message,
                        suggestion=suggestion,
                        code=line.strip()[:80] + (" …" if len(line.strip()) > 80 else ""),
                    )
                )
    return findings
