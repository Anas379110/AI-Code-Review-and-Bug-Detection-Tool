import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.analyzers.javascript import analyze_javascript  # noqa: E402
from app.analyzers.secrets_scan import analyze_secrets  # noqa: E402


def rule_ids(findings):
    return {f.rule_id for f in findings}


def test_js_eval_innerhtml_document_write():
    code = "eval(input)\nel.innerHTML = html\ndocument.write(x)\n"
    ids = rule_ids(analyze_javascript(code))
    assert {"JS001", "JS002", "JS003"} <= ids


def test_js_loose_equality_and_var_and_console():
    code = "if (a == b) { console.log('x'); }\nvar count = 0;\nif (a != b) {}\n"
    ids = rule_ids(analyze_javascript(code))
    assert {"JS004", "JS005", "JS006", "JS007"} <= ids


def test_js_strict_equality_not_flagged():
    code = "if (a === b && c !== d) {\n  run();\n}\n"
    assert analyze_javascript(code) == []


def test_js_localstorage_token_and_string_settimeout():
    code = "localStorage.setItem('token', jwt);\nsetTimeout('run()', 100);\n"
    ids = rule_ids(analyze_javascript(code))
    assert "JS008" in ids
    assert "JS009" in ids


def test_js_todo_marker():
    assert "JS010" in rule_ids(analyze_javascript("// TODO: fix later\n"))


def test_secret_aws_key_detected():
    code = "const key = 'AKIAIOSFODNN7EXAMPLE';\n"
    findings = analyze_secrets(code)
    assert any(f.rule_id == "SEC001" and f.severity == "critical" for f in findings)


def test_secret_github_token_detected():
    code = "token = \"ghp_" + "a" * 36 + "\"\n"
    assert "SEC003" in rule_ids(analyze_secrets(code))


def test_secret_private_key_block_detected():
    code = "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n"
    assert "SEC002" in rule_ids(analyze_secrets(code))


def test_no_false_positive_on_clean_text():
    assert analyze_secrets("const greeting = 'hello world';\n") == []
