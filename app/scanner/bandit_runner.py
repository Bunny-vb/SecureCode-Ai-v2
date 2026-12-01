"""Safe Bandit runner for Python static security analysis.

Never executes uploaded source code: writes code to an isolated temporary
file and invokes `bandit -f json` via subprocess with strict timeout limits.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from app.config import SCAN_TIMEOUT_SECONDS
from app.scanner.rules import get_vuln_metadata

# Map Bandit test IDs (B1xx-B7xx) to our unified vulnerability categories & OWASP
_BANDIT_CATEGORY_MAP: dict[str, str] = {
    "B101": "Security Misconfiguration", # assert_used
    "B102": "Code Injection",            # exec_used
    "B103": "Security Misconfiguration", # set_bad_file_permissions
    "B104": "Security Misconfiguration", # hardcoded_bind_all_interfaces
    "B105": "Hardcoded Passwords",       # hardcoded_password_string
    "B106": "Hardcoded Passwords",       # hardcoded_password_funcarg
    "B107": "Hardcoded Passwords",       # hardcoded_password_default
    "B108": "Security Misconfiguration", # hardcoded_tmp_directory
    "B110": "Security Misconfiguration", # try_except_pass
    "B113": "Security Misconfiguration", # request_without_timeout
    "B201": "Sensitive Data Exposure",   # flask_debug_true
    "B301": "Insecure Deserialization",  # pickle
    "B302": "Insecure Deserialization",  # marshal
    "B303": "Insecure Cryptography",     # md5 / sha1
    "B304": "Insecure Cryptography",     # ciphers
    "B305": "Insecure Cryptography",     # cipher_modes
    "B306": "Path Traversal",            # mktemp_q
    "B307": "Code Injection",            # eval
    "B310": "Improper Input Validation", # urllib_urlopen
    "B311": "Security Misconfiguration", # random
    "B313": "Insecure Deserialization",  # xml.etree.cElementTree
    "B314": "Insecure Deserialization",  # xml.etree.ElementTree (XXE)
    "B315": "Insecure Deserialization",  # xml.sax
    "B316": "Insecure Deserialization",  # xml.dom.expatbuilder
    "B317": "Insecure Deserialization",  # xml.dom.minidom
    "B318": "Insecure Deserialization",  # xml.dom.pulldom
    "B319": "Insecure Deserialization",  # xml.etree.ElementTree
    "B320": "Insecure Deserialization",  # lxml
    "B324": "Insecure Cryptography",     # hashlib insecure
    "B403": "Insecure Deserialization",  # import pickle
    "B404": "Command Injection",         # import subprocess (informational)
    "B501": "Insecure Cryptography",     # request_with_no_cert_validation
    "B502": "Insecure Cryptography",     # ssl_with_bad_version
    "B503": "Insecure Cryptography",     # ssl_with_bad_defaults
    "B504": "Insecure Cryptography",     # ssl_with_no_version
    "B505": "Insecure Cryptography",     # weak_cryptographic_key
    "B506": "Insecure Deserialization",  # yaml_load
    "B601": "Command Injection",         # paramiko_calls
    "B602": "Command Injection",         # subprocess_popen_with_shell_equals_true
    "B603": "Command Injection",         # subprocess_without_shell_equals_true
    "B604": "Command Injection",         # any_other_function_with_shell_equals_true
    "B605": "Command Injection",         # start_process_with_a_shell
    "B606": "Command Injection",         # start_process_with_no_shell
    "B607": "Command Injection",         # start_process_with_partial_path
    "B608": "SQL Injection",             # hardcoded_sql_expressions
    "B609": "Command Injection",         # linux_commands_wildcard_injection
    "B610": "SQL Injection",             # django_extra_used
    "B611": "SQL Injection",             # django_rawsql_used
    "B612": "Security Misconfiguration", # logging_config_insecure_listen
    "B701": "Cross-Site Scripting (XSS)", # jinja2_autoescape_false
    "B702": "Cross-Site Scripting (XSS)", # use_of_mako_templates
    "B703": "Cross-Site Scripting (XSS)", # django_mark_safe
}

_BANDIT_FIX_HINTS: dict[str, tuple[str, str]] = {
    "B101": (
        "if not condition: raise ValueError('Invalid state')",
        "Avoid relying on `assert` for runtime security checks (`python -O` strips assertions).",
    ),
    "B105": (
        'password = os.environ.get("APP_PASSWORD")',
        "Replace hardcoded credentials with environment variables via `os.environ.get()`.",
    ),
    "B106": (
        'password=os.environ.get("APP_PASSWORD")',
        "Pass credentials from environment variables or a secret store instead of string literals.",
    ),
    "B113": (
        "requests.get(url, verify=True, timeout=10)",
        "Always specify an explicit `timeout=` on HTTP requests to prevent hanging connections and DoS.",
    ),
    "B201": (
        'app.run(debug=os.environ.get("FLASK_DEBUG", "false").lower() == "true")',
        "Disable `debug=True` in production to prevent Werkzeug debugger RCE and stack trace leaks.",
    ),
    "B301": (
        "data = json.loads(raw_payload)",
        "Replace `pickle.loads` with `json.loads` to prevent arbitrary code execution during deserialization.",
    ),
    "B302": (
        "data = json.loads(raw_payload)",
        "Replace `marshal.loads` with `json.loads` for untrusted data.",
    ),
    "B303": (
        "digest = hashlib.sha256(data).hexdigest()",
        "Use `hashlib.sha256` (or `pbkdf2_hmac` for passwords) instead of broken MD5/SHA-1.",
    ),
    "B310": (
        "# Validate URL scheme is https:// and host is allowlisted before opening",
        "Validate URL schemes (`https://`) and block private/loopback IPs before calling `urllib.request.urlopen()`.",
    ),
    "B314": (
        "from defusedxml import ElementTree as ET",
        "Use `defusedxml` instead of stdlib `xml.etree` to prevent XXE and billion-laughs DoS.",
    ),
    "B324": (
        "digest = hashlib.sha256(data).hexdigest()",
        "Upgrade weak `hashlib` algorithm (`md5`/`sha1`) to `sha256` or a password KDF.",
    ),
    "B307": (
        "result = ast.literal_eval(user_expr)",
        "Replace `eval()` with `ast.literal_eval()` or `json.loads()` so arbitrary code cannot execute.",
    ),
    "B102": (
        "# Remove exec(); invoke explicit mapped functions instead",
        "Avoid `exec()` on dynamic strings; use an explicit dictionary dispatch of safe functions.",
    ),
    "B311": (
        "token = secrets.token_urlsafe(32)",
        "Use Python's `secrets` module instead of `random` for security tokens or passwords.",
    ),
    "B501": (
        "requests.get(url, verify=True, timeout=10)",
        "Enable TLS certificate verification (`verify=True`) and set a request timeout.",
    ),
    "B506": (
        "data = yaml.safe_load(raw_yaml)",
        "Use `yaml.safe_load()` instead of `yaml.load()` to block arbitrary Python object instantiation.",
    ),
    "B602": (
        "subprocess.run(['cmd', arg], shell=False, check=True)",
        "Pass an argument list with `shell=False` to prevent shell command injection.",
    ),
    "B604": (
        "subprocess.run(['cmd', arg], shell=False, check=True)",
        "Avoid `shell=True`; pass an argument list to `subprocess.run(..., shell=False)`.",
    ),
    "B605": (
        "subprocess.run(['cmd', arg], shell=False, check=True)",
        "Replace `os.system()` / shell call with `subprocess.run([...], shell=False)`.",
    ),
    "B608": (
        'cursor.execute("SELECT * FROM users WHERE name = ?", (username,))',
        "Use parameterized SQL placeholders (`?` or `%s`) instead of string formatting/concatenation.",
    ),
    "B701": (
        "env = Environment(loader=loader, autoescape=True)",
        "Enable Jinja2 `autoescape=True` to automatically escape HTML output and prevent XSS.",
    ),
}


def _normalize_severity(bandit_sev: str, test_id: str) -> str:
    if test_id in {"B608", "B602", "B605", "B301", "B307", "B102", "B506"}:
        return "Critical" if bandit_sev.upper() == "HIGH" else "High"
    mapping = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}
    return mapping.get(bandit_sev.upper(), "Informational")


def run_bandit_scan_with_status(
    code: str, filename: str = "submitted.py"
) -> tuple[list[dict[str, Any]], str]:
    """Run Bandit statically on Python source in an isolated temporary directory.

    Returns (findings, error_message).
    """
    if not code.strip():
        return [], ""

    findings: list[dict[str, Any]] = []
    safe_name = "submitted_scan.py"

    try:
        with tempfile.TemporaryDirectory(prefix="scr_bandit_") as tmpdir:
            target_file = Path(tmpdir) / safe_name
            target_file.write_text(code, encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "bandit",
                    "-f",
                    "json",
                    "-q",
                    "--exit-zero",
                    str(target_file),
                ],
                capture_output=True,
                text=True,
                timeout=SCAN_TIMEOUT_SECONDS,
                cwd=tmpdir,
            )

            if not proc.stdout.strip():
                stderr_msg = (proc.stderr or "").strip()
                if proc.returncode != 0 and stderr_msg:
                    return [], f"Bandit failed: {stderr_msg[:180]}"
                return [], ""

            payload = json.loads(proc.stdout)
            lines = code.splitlines()

            for item in payload.get("results", []):
                test_id = item.get("test_id", "B000")
                # Skip noisy low-signal import-only notices; dangerous call sites are flagged directly
                if test_id in {"B403", "B404", "B405"}:
                    continue

                line_no = int(item.get("line_number", 1))
                line_range = item.get("line_range") or [line_no]
                end_no = max(line_range) if line_range else line_no

                category = _BANDIT_CATEGORY_MAP.get(test_id, "Improper Input Validation")
                meta = get_vuln_metadata(category)
                severity = _normalize_severity(item.get("issue_severity", "MEDIUM"), test_id)
                if test_id == "B311" and severity == "Low":
                    severity = "Informational"
                confidence = item.get("issue_confidence", "MEDIUM").capitalize()

                cwe_info = item.get("issue_cwe")
                cwe_id = f"CWE-{cwe_info['id']}" if isinstance(cwe_info, dict) and cwe_info.get("id") else meta.cwe_id

                snippet = (
                    lines[line_no - 1].rstrip()
                    if 1 <= line_no <= len(lines)
                    else item.get("code", "").strip()
                )
                fix_code, fix_expl = _BANDIT_FIX_HINTS.get(
                    test_id,
                    (
                        f"# Review and remediate {category} on line {line_no}",
                        meta.prevention,
                    ),
                )

                findings.append(
                    {
                        "rule_id": f"BANDIT-{test_id}",
                        "title": f"{category}: {item.get('issue_text', test_id)}",
                        "category": category,
                        "owasp_category": meta.owasp_category,
                        "cwe_id": cwe_id,
                        "severity": severity,
                        "confidence": confidence,
                        "scanner_source": "Bandit",
                        "line_number": line_no,
                        "end_line": end_no,
                        "code_snippet": snippet,
                        "what_is": meta.what_is,
                        "why_happens": meta.why_happens,
                        "how_exploit": meta.how_exploit,
                        "damage": meta.damage,
                        "prevention": meta.prevention,
                        "beginner_explanation": meta.beginner_explanation,
                        "suggested_fix": fix_code,
                        "fix_explanation": fix_expl,
                    }
                )
    except subprocess.TimeoutExpired:
        return [], "Bandit timed out before completing analysis."
    except (json.JSONDecodeError, OSError, RecursionError) as exc:
        return [], f"Bandit failed: {exc}"

    return findings, ""


def run_bandit_scan(code: str, filename: str = "submitted.py") -> list[dict[str, Any]]:
    """Run Bandit statically on Python source in an isolated temporary directory."""
    findings, _ = run_bandit_scan_with_status(code, filename)
    return findings
