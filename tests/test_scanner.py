"""Unit tests for the SAST + Bandit + AST + Scoring + Fix Verification engine."""

from app.scanner.analyzer import run_security_analysis, verify_fix_rescan
from app.security import (
    detect_language,
    hash_password,
    redact_secrets_for_llm,
    validate_github_url,
    validate_uploaded_code,
    verify_password,
)


def test_python_sast_and_bandit_detects_major_vulnerabilities():
    vulnerable_py = """
import hashlib
import sqlite3
import subprocess

API_SECRET = "hardcoded_secret_value_123"

def login(username, password):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    query = "SELECT * FROM users WHERE name='" + username + "'"
    cur.execute(query)
    pwd_hash = hashlib.md5(password.encode()).hexdigest()
    subprocess.run("echo " + username, shell=True)
    return pwd_hash
"""
    res = run_security_analysis(vulnerable_py, "Python", "login.py")
    categories = {v["category"] for v in res["vulnerabilities"]}
    assert "SQL Injection" in categories
    assert "Hardcoded Passwords" in categories
    assert "Command Injection" in categories
    assert any(c in categories for c in ("Weak Password Handling", "Insecure Cryptography"))
    assert res["security_score"] < 50
    assert res["counts"]["Critical"] >= 1


def test_fix_verification_improves_score():
    vulnerable_py = """
import hashlib
def f(u):
    cursor.execute("SELECT * FROM users WHERE name='" + u + "'")
    return hashlib.md5(u.encode()).hexdigest()
"""
    scan = run_security_analysis(vulnerable_py, "Python", "test.py")
    assert scan["total_vulnerabilities"] >= 2

    fixed_py = """
import hashlib
def f(u):
    cursor.execute("SELECT * FROM users WHERE name = ?", (u,))
    return hashlib.sha256(u.encode()).hexdigest()
"""
    verification = verify_fix_rescan(
        original_findings_count=scan["total_vulnerabilities"],
        original_score=scan["security_score"],
        candidate_code=fixed_py,
        language="Python",
        filename="test.py",
    )
    assert verification["verified"] is True
    assert verification["remaining_count"] == 0
    assert verification["new_score"] == 100


def test_multi_language_js_java_c_and_dependencies():
    js_code = "document.getElementById('x').innerHTML = userInput;\neval(payload);"
    js_res = run_security_analysis(js_code, "JavaScript", "ui.js")
    js_cats = {v["category"] for v in js_res["vulnerabilities"]}
    assert "Cross-Site Scripting (XSS)" in js_cats
    assert "Code Injection" in js_cats

    c_code = "void f(char *s){ char b[8]; strcpy(b, s); gets(b); }"
    c_res = run_security_analysis(c_code, "C", "buf.c")
    assert any(v["category"] == "Buffer Overflow" for v in c_res["vulnerabilities"])

    deps = "flask==2.2.0\npyyaml==5.3.1\n"
    dep_res = run_security_analysis(deps, "Dependencies", "requirements.txt")
    assert dep_res["total_vulnerabilities"] == 2
    assert all(v["category"] == "Vulnerable Dependency" for v in dep_res["vulnerabilities"])


def test_security_controls_upload_hashing_redaction_and_ssrf():
    pw_hash = hash_password("StrongPass!234")
    assert verify_password("StrongPass!234", pw_hash) is True
    assert verify_password("WrongPass", pw_hash) is False

    ok, _, _, _ = validate_uploaded_code("malware.exe", b"MZ\x00\x00binary")
    assert ok is False

    ok_big, _, _, _ = validate_uploaded_code("big.py", b"a" * (600 * 1024))
    assert ok_big is False

    redacted = redact_secrets_for_llm('api_key = "sk-1234567890abcdef1234567890"')
    assert "sk-1234567890abcdef" not in redacted

    assert validate_github_url("https://github.com/psf/requests")[0] is True
    assert validate_github_url("http://127.0.0.1:8080/secret")[0] is False


def test_all_languages_auto_detect_and_scan():
    java_code = 'public class Auth { void f(String u){ stmt.executeQuery("SELECT * FROM users WHERE u=\'" + u); } }'
    assert detect_language("app.py", java_code, "Auto-Detect", ignore_filename_ext=True) == "Java"
    java_res = run_security_analysis(java_code, "Java", "Auth.java")
    assert any(v["category"] == "SQL Injection" for v in java_res["vulnerabilities"])

    php_code = "<?php\n$res = mysqli_query($conn, 'SELECT * FROM u WHERE id=' . $_GET['id']);\necho $_GET['name'];\n"
    assert detect_language("", php_code, "Auto-Detect", ignore_filename_ext=True) == "PHP"
    php_res = run_security_analysis(php_code, "PHP", "index.php")
    php_cats = {v["category"] for v in php_res["vulnerabilities"]}
    assert "SQL Injection" in php_cats
    assert "Cross-Site Scripting (XSS)" in php_cats

    go_code = 'package main\nimport "fmt"\nfunc main() { db.Query("SELECT * FROM users WHERE id=" + id) }\n'
    assert detect_language("", go_code, "Auto-Detect", ignore_filename_ext=True) == "Go"
    go_res = run_security_analysis(go_code, "Go", "main.go")
    assert any(v["category"] == "SQL Injection" for v in go_res["vulnerabilities"])

    cs_code = 'using System;\nclass App { void Run(string u) { var c = new SqlCommand("SELECT * FROM T WHERE u=" + u); } }'
    assert detect_language("", cs_code, "Auto-Detect", ignore_filename_ext=True) == "C#"
    cs_res = run_security_analysis(cs_code, "C#", "App.cs")
    assert any(v["category"] == "SQL Injection" for v in cs_res["vulnerabilities"])


def test_redos_pathological_line_is_fast():
    import time
    from app.scanner.multi_lang import analyze_multi_language

    payload = "print(" * 50000
    t0 = time.monotonic()
    analyze_multi_language(payload, "Python", "huge.py")
    elapsed = time.monotonic() - t0
    assert elapsed < 2.0, f"ReDoS regression: scan took {elapsed:.2f}s"


def test_verify_rejects_unparseable_code_and_autofix_compiles():
    import ast
    from app.scanner.analyzer import generate_secure_code_preview

    bad_verify = verify_fix_rescan(
        original_findings_count=1,
        original_score=50,
        candidate_code="def broken(:\n  pass pass",
        language="Python",
        filename="broken.py",
    )
    assert bad_verify["verified"] is False
    assert "syntax error" in bad_verify["error"].lower()

    sample = (
        "from __future__ import annotations\n"
        'API_KEY = "hardcoded_secret_value"\n'
        "def f(x):\n"
        "    return eval(x)\n"
    )
    scan = run_security_analysis(sample, "Python", "sample.py")
    preview = generate_secure_code_preview(sample, "Python", scan["vulnerabilities"])
    ast.parse(preview)  # Must remain syntactically valid Python


def test_ast_aliases_annassign_dict_and_constant_concat():
    alias_code = (
        "from os import system\n"
        "import os as o\n"
        'password: str = "hunter2hunter2"\n'
        'CFG = {"api_key": "supersecretvalue"}\n'
        "def run(x):\n"
        "    system('ls ' + x)\n"
        "    o.system('id')\n"
        '    cur.execute("SELECT " + "1")\n'
    )
    res = run_security_analysis(alias_code, "Python", "alias.py")
    cats = [v["category"] for v in res["vulnerabilities"]]
    assert cats.count("Command Injection") >= 2
    assert cats.count("Hardcoded Passwords") >= 2
    assert "SQL Injection" not in cats


def test_redaction_covers_jwt_private_key_and_conn_string():
    text = (
        'DB = "postgres://admin:pass123@db.internal:5432/prod"\n'
        'JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.signature12345"\n'
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n"
    )
    redacted = redact_secrets_for_llm(text)
    assert "pass123" not in redacted
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
    assert "MIIEowIBAAKCAQEA" not in redacted


def test_autofix_preview_produces_real_removals_and_remediations_across_languages():
    import ast
    import difflib
    from pathlib import Path

    for sample_name, lang in (
        ("vulnerable_app.py", "Python"),
        ("vulnerable_buffer.c", "C"),
        ("vulnerable_frontend.js", "JavaScript"),
        ("VulnerableAuth.java", "Java"),
        ("requirements.txt", "Dependencies"),
    ):
        code = Path("samples", sample_name).read_text(encoding="utf-8")
        res = run_security_analysis(code, lang, sample_name)
        assert res["total_vulnerabilities"] > 0
        diff = list(
            difflib.unified_diff(
                code.splitlines(),
                res["fixed_code"].splitlines(),
                lineterm="",
            )
        )
        removals = [ln for ln in diff if ln.startswith("-") and not ln.startswith("---")]
        additions = [ln for ln in diff if ln.startswith("+") and not ln.startswith("+++")]
        assert len(removals) >= 2, f"{sample_name} missing Removed (-) diff lines: {diff}"
        assert len(additions) >= 2, f"{sample_name} missing Added (+) diff lines: {diff}"
        if lang == "Python":
            ast.parse(res["fixed_code"])
            verify = verify_fix_rescan(
                original_findings_count=res["total_vulnerabilities"],
                original_score=res["security_score"],
                candidate_code=res["fixed_code"],
                language=lang,
                filename=sample_name,
            )
            assert verify["new_score"] > res["security_score"]
