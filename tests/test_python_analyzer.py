import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.analyzers.python_ast import analyze_python  # noqa: E402


def rule_ids(findings):
    return {f.rule_id for f in findings}


def test_eval_and_exec_flagged_critical():
    code = "value = eval(user_input)\nexec(payload)\n"
    findings = analyze_python(code)
    assert "PY001" in rule_ids(findings)
    assert all(f.severity == "critical" for f in findings)


def test_subprocess_shell_true():
    code = "import subprocess\nsubprocess.run(cmd, shell=True)\n"
    assert "PY002" in rule_ids(analyze_python(code))


def test_pickle_and_unsafe_yaml():
    code = "import pickle\ndata = pickle.loads(blob)\nimport yaml\ncfg = yaml.load(text)\n"
    ids = rule_ids(analyze_python(code))
    assert "PY003" in ids
    assert "PY004" in ids


def test_verify_false_and_weak_hash():
    code = "import requests, hashlib\nrequests.get(url, verify=False)\nh = hashlib.md5(data)\n"
    ids = rule_ids(analyze_python(code))
    assert "PY005" in ids
    assert "PY006" in ids


def test_hardcoded_secret_assignment():
    code = "API_KEY = 'abcd1234secret'\n"
    assert "PY009" in rule_ids(analyze_python(code))


def test_sql_injection_execute():
    code = 'cursor.execute(f"SELECT * FROM users WHERE id = {uid}")\n'
    assert "PY008" in rule_ids(analyze_python(code))


def test_none_comparison():
    code = "if value == None:\n    pass\n"
    assert "PY010" in rule_ids(analyze_python(code))


def test_bare_except_and_swallow():
    code = "try:\n    work()\nexcept:\n    pass\n"
    ids = rule_ids(analyze_python(code))
    assert "PY011" in ids


def test_except_exception_pass_is_high():
    code = "try:\n    work()\nexcept Exception:\n    pass\n"
    findings = analyze_python(code)
    hits = [f for f in findings if f.rule_id == "PY012"]
    assert hits and hits[0].severity == "high"


def test_return_in_finally():
    code = "def f():\n    try:\n        return 1\n    finally:\n        return 2\n"
    assert "PY013" in rule_ids(analyze_python(code))


def test_mutable_default_argument():
    code = "def f(items=[]):\n    items.append(1)\n    return items\n"
    assert "PY015" in rule_ids(analyze_python(code))


def test_high_complexity_function():
    body = "\n".join(f"    if x > {i}:\n        x += 1" for i in range(12))
    code = f"def f(x):\n{body}\n    return x\n"
    assert "PY016" in rule_ids(analyze_python(code))


def test_todo_marker_and_unused_import():
    code = "import os  # noqa\n# TODO: handle edge case\nprint('hi')\n"
    ids = rule_ids(analyze_python(code))
    assert "PY017" in ids
    assert "PY018" in ids


def test_syntax_error_reported_not_raised():
    findings = analyze_python("def broken(:\n")
    assert findings[0].rule_id == "PY000"
    assert findings[0].severity == "critical"


def test_clean_code_has_no_findings():
    code = (
        "import json\n\n"
        "def parse(payload: str) -> dict:\n"
        "    data = json.loads(payload)\n"
        "    if data is None:\n"
        "        return {}\n"
        "    return data\n"
    )
    assert analyze_python(code) == []
