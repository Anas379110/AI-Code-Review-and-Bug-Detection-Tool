"""AST-based static analysis for Python source code.

Every check walks the parsed syntax tree (never executes the code) and emits
Findings with the exact line, why it is a problem, and how to fix it.
"""
from __future__ import annotations

import ast
import re
from typing import List

from ..rules import Finding

_SECRET_NAME = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)",
    re.IGNORECASE,
)

_COMPLEXITY_NODES = (ast.If, ast.For, ast.While, ast.ExceptHandler, ast.IfExp)
MAX_COMPLEXITY = 10


def _snippet(lines: List[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()[:120]
    return ""


def _is_true(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_false(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


class _Visitor(ast.NodeVisitor):
    def __init__(self, lines: List[str]):
        self.findings: List[Finding] = []
        self.lines = lines
        self._imported: dict[str, int] = {}
        self._used_names: set[str] = set()

    def add(self, rule_id, category, severity, line, message, suggestion):
        self.findings.append(
            Finding(
                rule_id=rule_id,
                category=category,
                severity=severity,
                line=line,
                message=message,
                suggestion=suggestion,
                code=_snippet(self.lines, line),
            )
        )

    # -- imports ---------------------------------------------------------
    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            self._imported[(alias.asname or alias.name).split(".")[0]] = node.lineno
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        for alias in node.names:
            if alias.name != "*":
                self._imported[alias.asname or alias.name] = node.lineno
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name):
        self._used_names.add(node.id)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute):
        # counts "requests" in requests.get as a use of the root name
        value = node
        while isinstance(value, ast.Attribute):
            value = value.value
        if isinstance(value, ast.Name):
            self._used_names.add(value.id)
        self.generic_visit(node)

    # -- calls -----------------------------------------------------------
    def visit_Call(self, node: ast.Call):
        func = node.func
        name = func.id if isinstance(func, ast.Name) else (
            func.attr if isinstance(func, ast.Attribute) else ""
        )

        if name in ("eval", "exec"):
            self.add(
                "PY001", "security", "critical", node.lineno,
                f"Use of {name}() executes arbitrary code at runtime.",
                "Replace dynamic evaluation with explicit parsing (ast.literal_eval, json.loads) or a dispatch table.",
            )
        if name in ("run", "call", "Popen", "check_output", "check_call"):
            for kw in node.keywords:
                if kw.arg == "shell" and _is_true(kw.value):
                    self.add(
                        "PY002", "security", "high", node.lineno,
                        "subprocess called with shell=True is vulnerable to shell injection.",
                        "Pass an argument list with shell=False and never interpolate user input into the command.",
                    )
        if name in ("load", "loads"):
            root = func.value if isinstance(func, ast.Attribute) else None
            root_id = root.id if isinstance(root, ast.Name) else ""
            if root_id == "pickle":
                self.add(
                    "PY003", "security", "high", node.lineno,
                    "pickle.load on untrusted data can execute arbitrary code.",
                    "Use a safe format such as JSON, or verify the data source cryptographically before unpickling.",
                )
            if root_id == "yaml" and not any(kw.arg == "Loader" for kw in node.keywords):
                self.add(
                    "PY004", "security", "high", node.lineno,
                    "yaml.load() without a SafeLoader allows arbitrary object construction.",
                    "Use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
                )
        for kw in node.keywords:
            if kw.arg == "verify" and _is_false(kw.value):
                self.add(
                    "PY005", "security", "high", node.lineno,
                    "TLS certificate verification is disabled (verify=False).",
                    "Remove verify=False; if a internal CA is needed, pass its bundle path instead.",
                )
        if name in ("md5", "sha1"):
            self.add(
                "PY006", "security", "medium", node.lineno,
                f"hashlib.{name}() is cryptographically broken.",
                "Use hashlib.sha256() or, for passwords, a dedicated KDF such as bcrypt/argon2.",
            )
        if name == "mktemp":
            self.add(
                "PY007", "security", "medium", node.lineno,
                "tempfile.mktemp() is racy and insecure.",
                "Use tempfile.NamedTemporaryFile() or tempfile.mkstemp() which create the file atomically.",
            )
        if name == "execute" and node.args:
            first = node.args[0]
            if isinstance(first, ast.JoinedStr) or (
                isinstance(first, ast.BinOp) and isinstance(first.op, (ast.Add, ast.Mod))
            ):
                self.add(
                    "PY008", "security", "high", node.lineno,
                    "SQL query built with string interpolation is vulnerable to SQL injection.",
                    "Use parameterized queries: cursor.execute(sql, params).",
                )
        self.generic_visit(node)

    # -- statements ------------------------------------------------------
    def visit_Assign(self, node: ast.Assign):
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            value = node.value.value
            for target in node.targets:
                if (
                    isinstance(target, ast.Name)
                    and _SECRET_NAME.search(target.id)
                    and len(value) >= 4
                ):
                    self.add(
                        "PY009", "security", "medium", node.lineno,
                        f"Possible hardcoded secret assigned to '{target.id}'.",
                        "Load secrets from environment variables or a secret manager, never from source code.",
                    )
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare):
        for op, comp in zip(node.ops, node.comparators):
            if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(comp, ast.Constant) and comp.value is None:
                self.add(
                    "PY010", "bug", "medium", node.lineno,
                    "Comparison to None with == or != is unreliable.",
                    "Use 'is None' / 'is not None'.",
                )
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler):
        if node.type is None:
            self.add(
                "PY011", "bug", "medium", node.lineno,
                "Bare 'except:' catches SystemExit and KeyboardInterrupt.",
                "Catch a specific exception type (at least 'except Exception:').",
            )
        elif (
            isinstance(node.type, ast.Name)
            and node.type.id == "Exception"
            and len(node.body) == 1
            and isinstance(node.body[0], ast.Pass)
        ):
            self.add(
                "PY012", "bug", "high", node.lineno,
                "'except Exception: pass' silently swallows every error.",
                "Handle the expected exceptions explicitly or log the error before continuing.",
            )
        self.generic_visit(node)

    def visit_Try(self, node: ast.Try):
        for stmt in node.finalbody:
            if isinstance(stmt, ast.Return):
                self.add(
                    "PY013", "bug", "high", node.lineno,
                    "'return' inside 'finally' swallows exceptions raised in the try block.",
                    "Move the return out of the finally block.",
                )
        self.generic_visit(node)

    def visit_Assert(self, node: ast.Assert):
        self.add(
            "PY014", "maintainability", "low", node.lineno,
            "'assert' is stripped when Python runs with -O, so it must not guard runtime logic.",
            "Raise an explicit exception for runtime validation.",
        )
        self.generic_visit(node)

    # -- functions -------------------------------------------------------
    def _check_function(self, node):
        for default in list(node.args.defaults) + list(node.args.kw_defaults):
            if default is not None and isinstance(default, (ast.List, ast.Dict, ast.Set, ast.Call)):
                self.add(
                    "PY015", "bug", "high", node.lineno,
                    f"Mutable default argument in '{node.name}()' is shared between calls.",
                    "Use None as the default and create the object inside the function body.",
                )
        complexity = 1
        for child in ast.walk(node):
            if isinstance(child, _COMPLEXITY_NODES):
                complexity += 1
            elif isinstance(child, ast.BoolOp):
                complexity += len(child.values) - 1
        if complexity > MAX_COMPLEXITY:
            self.add(
                "PY016", "maintainability", "medium", node.lineno,
                f"Function '{node.name}()' has cyclomatic complexity {complexity} (limit {MAX_COMPLEXITY}).",
                "Split the function into smaller units with a single responsibility each.",
            )

    def visit_FunctionDef(self, node: ast.FunctionDef):
        self._check_function(node)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self._check_function(node)
        self.generic_visit(node)


def analyze_python(code: str) -> List[Finding]:
    """Run every Python check. Returns findings sorted by line number."""
    findings: List[Finding] = []
    lines = code.splitlines()

    # TODO/FIXME markers (comment scan, works even when parsing fails)
    for i, line in enumerate(lines, start=1):
        if re.search(r"#\s*(TODO|FIXME)\b", line):
            findings.append(
                Finding(
                    rule_id="PY017",
                    category="maintainability",
                    severity="low",
                    line=i,
                    message="Unresolved TODO/FIXME marker.",
                    suggestion="Resolve the marker or track it in the issue tracker with an owner.",
                    code=line.strip()[:120],
                )
            )

    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        findings.append(
            Finding(
                rule_id="PY000",
                category="bug",
                severity="critical",
                line=exc.lineno or 1,
                message=f"Python syntax error: {exc.msg}.",
                suggestion="Fix the syntax error before reviewing further; every other check depends on a parseable file.",
                code=_snippet(lines, exc.lineno or 1),
            )
        )
        return findings

    visitor = _Visitor(lines)
    visitor.visit(tree)

    # unused imports are only known after the full walk
    for name, lineno in visitor._imported.items():
        if name not in visitor._used_names:
            visitor.add(
                "PY018", "style", "low", lineno,
                f"Imported name '{name}' is never used.",
                "Remove the unused import to keep dependencies explicit.",
            )

    findings.extend(visitor.findings)
    # deduplicate identical rule+line hits and sort
    seen = set()
    unique: List[Finding] = []
    for f in sorted(findings, key=lambda x: (x.line, x.rule_id)):
        key = (f.rule_id, f.line, f.message)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique
