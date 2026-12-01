"""Deep Python AST Static Application Security Testing (SAST) analyzer.

Parses Python source using `ast.parse()` (zero code execution) to detect
tainted SQL queries, shell command injection, eval/exec, insecure YAML/pickle,
hardcoded credentials, weak hashing, disabled SSL verification, and path traversal.
"""

from __future__ import annotations

import ast
import re
from typing import Any

from app.scanner.rules import get_vuln_metadata

_SQL_KEYWORDS_RE = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|UNION)\b",
    re.IGNORECASE,
)
_SECRET_VAR_RE = re.compile(
    r"(password|passwd|pwd|secret|api_key|apikey|token|auth_token|private_key|db_pass)",
    re.IGNORECASE,
)
_PLACEHOLDER_SECRET_RE = re.compile(
    r"^(\s*|changeme|example|placeholder|your[-_ ].*|xxxx+|\*\*\*+|\[REDACTED.*\])$",
    re.IGNORECASE,
)


def _build_import_aliases(tree: ast.AST) -> dict[str, str]:
    """Map imported aliases to their canonical dotted module/symbol names."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name.split(".")[0]
                aliases[local_name] = alias.name if alias.asname else local_name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                if alias.name == "*":
                    continue
                local_name = alias.asname or alias.name
                aliases[local_name] = f"{node.module}.{alias.name}"
    return aliases


def _get_call_name(node: ast.Call, aliases: dict[str, str] | None = None) -> str:
    func = node.func
    parts: list[str] = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
    raw_name = ".".join(reversed(parts))
    if not aliases or not raw_name:
        return raw_name
    head, *rest = raw_name.split(".")
    if head in aliases:
        resolved_head = aliases[head]
        return ".".join([resolved_head, *rest]) if rest else resolved_head
    return raw_name


def _is_constant_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _is_constant_expr(node.left) and _is_constant_expr(node.right)
    return False


def _expr_has_dynamic_concat(node: ast.AST) -> bool:
    """Detect whether an AST expression combines strings with variables (`+`, f-string, `%`, `.format`)."""
    if _is_constant_expr(node):
        return False
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format":
            return True
    return False


def _extract_string_hint(node: ast.AST) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(
            v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)
        )
    if isinstance(node, ast.BinOp):
        return _extract_string_hint(node.left) + " " + _extract_string_hint(node.right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        return _extract_string_hint(node.func.value)
    return ""


def _build_finding(
    *,
    rule_id: str,
    title: str,
    category: str,
    severity: str,
    confidence: str,
    line_no: int,
    end_line: int,
    lines: list[str],
    suggested_fix: str,
    fix_explanation: str,
) -> dict[str, Any]:
    meta = get_vuln_metadata(category)
    snippet = lines[line_no - 1].rstrip() if 1 <= line_no <= len(lines) else ""
    return {
        "rule_id": rule_id,
        "title": title,
        "category": category,
        "owasp_category": meta.owasp_category,
        "cwe_id": meta.cwe_id,
        "severity": severity,
        "confidence": confidence,
        "scanner_source": "Python-AST",
        "line_number": line_no,
        "end_line": end_line,
        "code_snippet": snippet,
        "what_is": meta.what_is,
        "why_happens": meta.why_happens,
        "how_exploit": meta.how_exploit,
        "damage": meta.damage,
        "prevention": meta.prevention,
        "beginner_explanation": meta.beginner_explanation,
        "suggested_fix": suggested_fix,
        "fix_explanation": fix_explanation,
    }


def _check_secret_pair(
    name: str,
    value_node: ast.AST,
    line_no: int,
    end_line: int,
    lines: list[str],
    findings: list[dict[str, Any]],
) -> None:
    if (
        _SECRET_VAR_RE.search(name)
        and isinstance(value_node, ast.Constant)
        and isinstance(value_node.value, str)
        and len(value_node.value) >= 4
        and not _PLACEHOLDER_SECRET_RE.match(value_node.value)
    ):
        findings.append(
            _build_finding(
                rule_id="AST-SECRET-001",
                title=f"Hardcoded secret assigned to '{name}'",
                category="Hardcoded Passwords",
                severity="High",
                confidence="High",
                line_no=line_no,
                end_line=end_line,
                lines=lines,
                suggested_fix=f'{name} = os.environ.get("{name.upper()}")',
                fix_explanation="Load sensitive credentials from environment variables or a secret manager rather than hardcoding literals.",
            )
        )


def analyze_python_ast_with_status(code: str) -> tuple[list[dict[str, Any]], str]:
    """Run deep AST-based vulnerability checks on Python code.

    Returns (findings, error_message).
    """
    if not code.strip():
        return [], ""

    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return [], f"Python syntax error at line {exc.lineno or 1}: {exc.msg}"
    except RecursionError:
        return [], "Python AST nesting depth exceeded recursion limit."

    lines = code.splitlines()
    findings: list[dict[str, Any]] = []
    tainted_sql_vars: set[str] = set()
    aliases = _build_import_aliases(tree)

    # Pass 1: track variables assigned dynamic SQL strings and hardcoded secrets
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name):
                hint = _extract_string_hint(node.value)
                if _SQL_KEYWORDS_RE.search(hint) and _expr_has_dynamic_concat(node.value):
                    tainted_sql_vars.add(target.id)
                    findings.append(
                        _build_finding(
                            rule_id="AST-SQLI-001",
                            title=f"SQL Injection in dynamically constructed query variable '{target.id}'",
                            category="SQL Injection",
                            severity="Critical",
                            confidence="High",
                            line_no=node.lineno,
                            end_line=getattr(node, "end_lineno", node.lineno),
                            lines=lines,
                            suggested_fix='cursor.execute("SELECT * FROM users WHERE name = ?", (username,))',
                            fix_explanation="Use parameterized placeholders (`?` or `%s`) when executing SQL instead of concatenating variables into the query string.",
                        )
                    )
                _check_secret_pair(
                    target.id,
                    node.value,
                    node.lineno,
                    getattr(node, "end_lineno", node.lineno),
                    lines,
                    findings,
                )
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            hint = _extract_string_hint(node.value)
            if node.target.id in tainted_sql_vars or _SQL_KEYWORDS_RE.search(hint):
                tainted_sql_vars.add(node.target.id)
                findings.append(
                    _build_finding(
                        rule_id="AST-SQLI-001",
                        title=f"SQL Injection in augmented query variable '{node.target.id}'",
                        category="SQL Injection",
                        severity="Critical",
                        confidence="High",
                        line_no=node.lineno,
                        end_line=getattr(node, "end_lineno", node.lineno),
                        lines=lines,
                        suggested_fix='cursor.execute("SELECT * FROM users WHERE name = ?", (username,))',
                        fix_explanation="Use parameterized placeholders (`?` or `%s`) instead of building SQL with `+=`.",
                    )
                )
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            _check_secret_pair(
                node.target.id,
                node.value,
                node.lineno,
                getattr(node, "end_lineno", node.lineno),
                lines,
                findings,
            )
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant) and isinstance(k.value, str) and v is not None:
                    _check_secret_pair(
                        k.value,
                        v,
                        getattr(k, "lineno", node.lineno),
                        getattr(v, "end_lineno", node.lineno),
                        lines,
                        findings,
                    )

    # Pass 2: inspect function calls and dangerous patterns
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        call_name = _get_call_name(node, aliases)
        line_no = node.lineno
        end_line = getattr(node, "end_lineno", line_no)

        for kw in node.keywords:
            if kw.arg:
                _check_secret_pair(kw.arg, kw.value, line_no, end_line, lines, findings)

        # 1. SQL execute() with dynamic query or tainted variable
        if call_name.endswith((".execute", ".executemany", ".raw")) and node.args:
            arg0 = node.args[0]
            if _expr_has_dynamic_concat(arg0) or (
                isinstance(arg0, ast.Name) and arg0.id in tainted_sql_vars
            ):
                findings.append(
                    _build_finding(
                        rule_id="AST-SQLI-002",
                        title=f"SQL Injection risk in `{call_name}()`",
                        category="SQL Injection",
                        severity="Critical",
                        confidence="High",
                        line_no=line_no,
                        end_line=end_line,
                        lines=lines,
                        suggested_fix='cursor.execute("SELECT * FROM users WHERE name = ?", (username,))',
                        fix_explanation="Pass user values as a tuple parameter to `execute()` rather than formatting them into the SQL string.",
                    )
                )

        # 2. Command Injection: os.system, os.popen, subprocess(..., shell=True)
        if call_name in {"os.system", "os.popen"}:
            findings.append(
                _build_finding(
                    rule_id="AST-CMDI-001",
                    title=f"OS Command Injection via `{call_name}()`",
                    category="Command Injection",
                    severity="Critical",
                    confidence="High",
                    line_no=line_no,
                    end_line=end_line,
                    lines=lines,
                    suggested_fix="subprocess.run(['echo', user_input], shell=False, check=True)",
                    fix_explanation="Avoid `os.system`/`os.popen`; pass arguments as a list to `subprocess.run(..., shell=False)`.",
                )
            )
        elif call_name.startswith("subprocess.") and any(
            kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in node.keywords
        ):
            findings.append(
                _build_finding(
                    rule_id="AST-CMDI-002",
                    title=f"Command Injection risk: `{call_name}()` called with `shell=True`",
                    category="Command Injection",
                    severity="Critical",
                    confidence="High",
                    line_no=line_no,
                    end_line=end_line,
                    lines=lines,
                    suggested_fix="subprocess.run(['ls', target_path], shell=False, check=True)",
                    fix_explanation="Set `shell=False` and pass command arguments as a Python list.",
                )
            )

        # 3. Code Injection: eval / exec
        if call_name in {"eval", "exec"}:
            findings.append(
                _build_finding(
                    rule_id="AST-EVAL-001",
                    title=f"Arbitrary Code Execution risk via `{call_name}()`",
                    category="Code Injection",
                    severity="Critical",
                    confidence="High",
                    line_no=line_no,
                    end_line=end_line,
                    lines=lines,
                    suggested_fix="result = ast.literal_eval(user_input)",
                    fix_explanation=f"Replace `{call_name}()` with `ast.literal_eval()` or `json.loads()` for safe data parsing.",
                )
            )

        # 4. Insecure Deserialization: pickle.loads / yaml.load without SafeLoader
        if call_name in {"pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads"}:
            findings.append(
                _build_finding(
                    rule_id="AST-DESER-001",
                    title=f"Insecure Deserialization via `{call_name}()`",
                    category="Insecure Deserialization",
                    severity="Critical",
                    confidence="High",
                    line_no=line_no,
                    end_line=end_line,
                    lines=lines,
                    suggested_fix="data = json.loads(raw_data)",
                    fix_explanation="Never deserialize untrusted data with `pickle`; use JSON or a schema-validated format.",
                )
            )
        elif call_name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader" and "Safe" in ast.dump(kw.value)
                for kw in node.keywords
            ) or (len(node.args) >= 2 and "Safe" in ast.dump(node.args[1]))
            if not has_safe_loader:
                findings.append(
                    _build_finding(
                        rule_id="AST-DESER-002",
                        title="Unsafe `yaml.load()` without `SafeLoader`",
                        category="Insecure Deserialization",
                        severity="High",
                        confidence="High",
                        line_no=line_no,
                        end_line=end_line,
                        lines=lines,
                        suggested_fix="data = yaml.safe_load(yaml_text)",
                        fix_explanation="Use `yaml.safe_load()` instead of `yaml.load()` to prevent arbitrary Python object instantiation.",
                    )
                )

        # 5. Weak Hashing / Password Handling
        if call_name in {"hashlib.md5", "hashlib.sha1"}:
            snippet_lower = (lines[line_no - 1] if 1 <= line_no <= len(lines) else "").lower()
            is_pwd = "pass" in snippet_lower or "pwd" in snippet_lower
            findings.append(
                _build_finding(
                    rule_id="AST-CRYPTO-001",
                    title=f"Weak cryptographic hash `{call_name}()` detected",
                    category="Weak Password Handling" if is_pwd else "Insecure Cryptography",
                    severity="High",
                    confidence="High",
                    line_no=line_no,
                    end_line=end_line,
                    lines=lines,
                    suggested_fix=(
                        "hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600000)"
                        if is_pwd
                        else "hashlib.sha256(data).hexdigest()"
                    ),
                    fix_explanation=(
                        "Use salted `pbkdf2_hmac`, `bcrypt`, or `argon2` for passwords instead of MD5/SHA-1."
                        if is_pwd
                        else "Replace broken MD5/SHA-1 with SHA-256 or SHA-3."
                    ),
                )
            )

        # 6. Disabled TLS verification
        if call_name.startswith(("requests.", "httpx.")) and any(
            kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False
            for kw in node.keywords
        ):
            findings.append(
                _build_finding(
                    rule_id="AST-TLS-001",
                    title="TLS/SSL certificate verification disabled (`verify=False`)",
                    category="Insecure Cryptography",
                    severity="High",
                    confidence="High",
                    line_no=line_no,
                    end_line=end_line,
                    lines=lines,
                    suggested_fix="requests.get(url, verify=True, timeout=10)",
                    fix_explanation="Keep `verify=True` (default) so HTTPS connections validate server certificates against MitM attacks.",
                )
            )

        # 6b. Insecure temporary file / XML XXE parsing
        if call_name == "tempfile.mktemp":
            findings.append(
                _build_finding(
                    rule_id="AST-PATH-002",
                    title="Insecure temporary file creation via `tempfile.mktemp()`",
                    category="Path Traversal",
                    severity="Medium",
                    confidence="High",
                    line_no=line_no,
                    end_line=end_line,
                    lines=lines,
                    suggested_fix="with tempfile.NamedTemporaryFile(delete=True) as tmp: ...",
                    fix_explanation="`tempfile.mktemp()` is subject to race conditions; use `NamedTemporaryFile` or `mkstemp`.",
                )
            )
        elif call_name in {
            "xml.etree.ElementTree.fromstring",
            "xml.etree.ElementTree.parse",
            "ET.fromstring",
            "ET.parse",
        }:
            findings.append(
                _build_finding(
                    rule_id="AST-XXE-001",
                    title=f"XML parsing via `{call_name}()` may allow XXE / XML entity expansion",
                    category="Insecure Deserialization",
                    severity="Medium",
                    confidence="Medium",
                    line_no=line_no,
                    end_line=end_line,
                    lines=lines,
                    suggested_fix="from defusedxml import ElementTree as ET",
                    fix_explanation="Replace stdlib XML parsers with `defusedxml` when parsing untrusted XML.",
                )
            )

        # 7. Path Traversal in open() / os.path.join()
        if call_name == "open" and node.args and (
            _expr_has_dynamic_concat(node.args[0])
            or isinstance(node.args[0], (ast.Name, ast.Attribute, ast.Subscript))
        ):
            findings.append(
                _build_finding(
                    rule_id="AST-PATH-001",
                    title="Potential Path Traversal in dynamic `open()` path",
                    category="Path Traversal",
                    severity="High",
                    confidence="Medium",
                    line_no=line_no,
                    end_line=end_line,
                    lines=lines,
                    suggested_fix=(
                        "safe_name = os.path.basename(filename)\n"
                        "target = (BASE_DIR / safe_name).resolve()\n"
                        "assert target.is_relative_to(BASE_DIR.resolve())\n"
                        "with open(target, 'r', encoding='utf-8') as f: ..."
                    ),
                    fix_explanation="Strip directory parts with `os.path.basename()` and verify the resolved path remains inside `BASE_DIR`.",
                )
            )

        # 8. Flask debug=True
        if call_name.endswith(".run") and any(
            kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in node.keywords
        ):
            findings.append(
                _build_finding(
                    rule_id="AST-DEBUG-001",
                    title="Debug mode enabled in server `.run(debug=True)`",
                    category="Sensitive Data Exposure",
                    severity="High",
                    confidence="High",
                    line_no=line_no,
                    end_line=end_line,
                    lines=lines,
                    suggested_fix="app.run(debug=False)",
                    fix_explanation="Never enable `debug=True` in production; it exposes interactive debuggers and stack traces.",
                )
            )

        # 9. Insecure JWT decode without signature verification
        if call_name == "jwt.decode" and any(
            kw.arg == "options" and "verify_signature" in ast.dump(kw.value) and "False" in ast.dump(kw.value)
            for kw in node.keywords
        ):
            findings.append(
                _build_finding(
                    rule_id="AST-AUTH-001",
                    title="JWT decoded with signature verification disabled",
                    category="Insecure Authentication",
                    severity="Critical",
                    confidence="High",
                    line_no=line_no,
                    end_line=end_line,
                    lines=lines,
                    suggested_fix='jwt.decode(token, SECRET_KEY, algorithms=["HS256"])',
                    fix_explanation="Always verify JWT signatures using an explicit `algorithms=[...]` allowlist.",
                )
            )

    return findings, ""


def analyze_python_ast(code: str) -> list[dict[str, Any]]:
    """Run deep AST-based vulnerability checks on Python code."""
    findings, _ = analyze_python_ast_with_status(code)
    return findings
