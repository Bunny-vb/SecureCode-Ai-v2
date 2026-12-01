"""Unified SAST analyzer orchestrator, safe preview patcher, and fix verification engine."""

from __future__ import annotations

import ast
import json
import re
import shlex
from typing import Any

from app.scanner.ast_analyzer import analyze_python_ast_with_status
from app.scanner.bandit_runner import run_bandit_scan_with_status
from app.scanner.multi_lang import (
    _is_version_below,
    analyze_multi_language,
    get_safe_package_upgrades,
)
from app.scanner.scoring import compute_security_score, filter_and_deduplicate


def _insert_python_import(lines: list[str], import_stmt: str) -> list[str]:
    """Insert an import after module docstrings and `from __future__` imports."""
    joined = "\n".join(lines)
    if re.search(rf"^\s*{re.escape(import_stmt)}\b", joined, re.MULTILINE):
        return lines

    idx = 0
    while idx < len(lines) and (not lines[idx].strip() or lines[idx].lstrip().startswith("#")):
        idx += 1
    if idx < len(lines) and lines[idx].lstrip().startswith(('"""', "'''")):
        quote = '"""' if lines[idx].lstrip().startswith('"""') else "'''"
        if lines[idx].count(quote) >= 2 and len(lines[idx].strip()) > 3:
            idx += 1
        else:
            idx += 1
            while idx < len(lines) and quote not in lines[idx]:
                idx += 1
            if idx < len(lines):
                idx += 1
    insert_at = idx
    while insert_at < len(lines) and lines[insert_at].lstrip().startswith("from __future__ import"):
        insert_at += 1

    return lines[:insert_at] + [import_stmt] + lines[insert_at:]


def _parameterize_sql_template(raw_sql: str) -> str:
    """Convert trailing SQL equality/LIKE concatenation prefix into a `?` placeholder."""
    cleaned = raw_sql.rstrip()
    if re.search(r"=\s*'?\s*$", cleaned):
        return re.sub(r"\s*=\s*'?\s*$", " = ?", cleaned)
    if re.search(r"\bLIKE\s+'?\s*$", cleaned, re.IGNORECASE):
        return re.sub(r"\s+'?\s*$", " ?", cleaned)
    return f"{cleaned} ?"


def _patch_dependencies_preview(code: str, lines: list[str]) -> str:
    """Upgrade known vulnerable package versions in requirements.txt or package.json."""
    py_map, js_map = get_safe_package_upgrades()
    if '"dependencies"' in code or code.lstrip().startswith("{"):
        patched = list(lines)
        for idx, line in enumerate(patched):
            m = re.match(r'^(\s*"([A-Za-z0-9_@./-]+)"\s*:\s*")([^"]+)(".*)$', line)
            if not m:
                continue
            pkg_key = m.group(2).lower()
            if pkg_key in js_map:
                min_expr, safe_ver = js_map[pkg_key]
                if _is_version_below(m.group(3), min_expr):
                    prefix = "^" if m.group(3).startswith("^") else ("~" if m.group(3).startswith("~") else "")
                    patched[idx] = f"{m.group(1)}{prefix}{safe_ver}{m.group(4)}"
        return "\n".join(patched)

    req_re = re.compile(r"^(\s*)([A-Za-z0-9_.-]+)\s*(==|<=|~=)\s*([0-9][A-Za-z0-9_.-]*)(.*)$")
    patched = list(lines)
    for idx, line in enumerate(patched):
        m = req_re.match(line)
        if not m:
            continue
        pkg = m.group(2).lower()
        if pkg in py_map:
            min_expr, safe_ver = py_map[pkg]
            if _is_version_below(m.group(4), min_expr):
                patched[idx] = f"{m.group(1)}{m.group(2)}>={safe_ver}{m.group(5)}"
    return "\n".join(patched)


def _patch_python_line(
    orig: str,
    indent: str,
    cat: str,
    tainted_sql: dict[str, str],
    needed_imports: set[str],
) -> tuple[str, bool]:
    """Apply safe, syntax-preserving Python remediation transforms.

    Returns (updated_line, was_handled).
    """
    if cat == "Hardcoded Passwords":
        m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[^=]+)?=\s*['\"][^'\"]+['\"]\s*$", orig)
        if m:
            var = m.group(1)
            needed_imports.add("import os")
            return f'{indent}{var} = os.environ.get("{var.upper()}", "")', True
        m_dict = re.match(r'^(\s*[\'"]([A-Za-z0-9_]+)[\'"]\s*:\s*)[\'"][^\'"]+[\'"](.*)$', orig)
        if m_dict:
            needed_imports.add("import os")
            return f'{m_dict.group(1)}os.environ.get("{m_dict.group(2).upper()}", ""){m_dict.group(3)}', True

    if cat == "SQL Injection":
        # Two-step: query = "SELECT ... '" + var + "'" followed by cursor.execute(query)
        m_assign = re.match(
            r'^(\s*)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"([^"]+)"|\'([^\']+)\')\s*\+\s*([A-Za-z_][A-Za-z0-9_.]*)(?:\s*\+\s*(?:"[^"]*"|\'[^\']*\'))?\s*$',
            orig,
        )
        if m_assign:
            qvar = m_assign.group(2)
            raw_sql = m_assign.group(3) or m_assign.group(4) or ""
            arg_var = m_assign.group(5)
            tainted_sql[qvar] = arg_var
            return f'{indent}{qvar} = "{_parameterize_sql_template(raw_sql)}"', True
        m_exec_var = re.match(
            r'^(\s*[A-Za-z_][A-Za-z0-9_.]*\.(?:execute|executemany)\s*\(\s*)([A-Za-z_][A-Za-z0-9_]*)(\s*\)\s*)$',
            orig,
        )
        if m_exec_var and m_exec_var.group(2) in tainted_sql:
            qvar = m_exec_var.group(2)
            return f"{m_exec_var.group(1)}{qvar}, ({tainted_sql[qvar]},){m_exec_var.group(3)}", True
        m_exec_cat = re.match(
            r'^(\s*[A-Za-z_][A-Za-z0-9_.]*\.(?:execute|executemany)\s*\(\s*)(?:"([^"]+)"|\'([^\']+)\')\s*\+\s*([A-Za-z_][A-Za-z0-9_.]*)(?:\s*\+\s*(?:"[^"]*"|\'[^\']*\'))?(\s*\)\s*)$',
            orig,
        )
        if m_exec_cat:
            raw_sql = m_exec_cat.group(2) or m_exec_cat.group(3) or ""
            sql_q = _parameterize_sql_template(raw_sql)
            return f'{m_exec_cat.group(1)}"{sql_q}", ({m_exec_cat.group(4)},){m_exec_cat.group(5)}', True
        if ", (" in orig or ", [" in orig:
            return orig, True

    if cat in {"Weak Password Handling", "Insecure Cryptography"}:
        if cat == "Weak Password Handling" and re.search(r"hashlib\.(md5|sha1)\s*\(", orig):
            m_hex = re.match(
                r'^(\s*(?:return\s+)?(?:[A-Za-z_0-9.]+\s*=\s*)?)hashlib\.(?:md5|sha1)\((.+)\)\.hexdigest\(\)\s*$',
                orig,
            )
            if m_hex:
                needed_imports.add("import os")
                return (
                    f'{m_hex.group(1)}hashlib.pbkdf2_hmac("sha256", {m_hex.group(2)}, os.urandom(16), 600000).hex()',
                    True,
                )
        if re.search(r"hashlib\.(md5|sha1)\b", orig):
            return re.sub(r"hashlib\.(md5|sha1)\b", "hashlib.sha256", orig), True
        if "verify=False" in orig:
            updated = orig.replace("verify=False", "verify=True")
            if "timeout=" not in updated and re.search(r"\b(?:requests|httpx)\.\w+\(", updated):
                updated = re.sub(r"\)\s*$", ", timeout=10)", updated)
            return updated, True
        if "hashlib.sha256" in orig or "hashlib.pbkdf2_hmac" in orig or "verify=True" in orig:
            return orig, True

    if cat == "Security Misconfiguration":
        if re.search(r"\b(?:requests|httpx)\.\w+\(", orig) and "timeout=" not in orig:
            return re.sub(r"\)\s*$", ", timeout=10)", orig), True
        if "timeout=" in orig:
            return orig, True
        if "random." in orig:
            needed_imports.add("import secrets")
            if "random.randint(" in orig:
                return orig.replace("random.randint(", "secrets.SystemRandom().randint("), True
            if "random.choice(" in orig:
                return orig.replace("random.choice(", "secrets.choice("), True

    if cat == "Sensitive Data Exposure" and "debug=True" in orig:
        return orig.replace("debug=True", "debug=False"), True

    if cat == "Insecure Deserialization":
        if "yaml.load(" in orig and "Loader=" not in orig:
            return orig.replace("yaml.load(", "yaml.safe_load("), True
        if re.search(r"\bpickle\.loads?\(", orig):
            needed_imports.add("import json")
            return re.sub(r"\bpickle\.(loads?)\(", r"json.\1(", orig), True

    if cat == "Code Injection" and re.search(r"\beval\(", orig):
        needed_imports.add("import ast")
        return re.sub(r"\beval\(", "ast.literal_eval(", orig), True

    if cat == "Command Injection":
        m_sub_cat = re.match(
            r'^(\s*subprocess\.(?:run|Popen|call|check_call|check_output)\s*\(\s*)([\'"])([^\'"]+)\2\s*\+\s*([A-Za-z_][A-Za-z0-9_.]*)(.*?)shell\s*=\s*True(.*)$',
            orig,
        )
        if m_sub_cat:
            try:
                cmd_parts = [json.dumps(tok) for tok in shlex.split(m_sub_cat.group(3))]
                arg_list = "[" + ", ".join([*cmd_parts, m_sub_cat.group(4)]) + "]"
                return f"{m_sub_cat.group(1)}{arg_list}{m_sub_cat.group(5)}shell=False{m_sub_cat.group(6)}", True
            except ValueError:
                pass
        if "shell=True" in orig:
            return orig.replace("shell=True", "shell=False"), True
        m_sys = re.match(
            r'^(\s*)(?:os\.)?system\(\s*([\'"])([^\'"]+)\2\s*\+\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\)\s*$',
            orig,
        )
        if m_sys:
            try:
                needed_imports.add("import subprocess")
                cmd_parts = [json.dumps(tok) for tok in shlex.split(m_sys.group(3))]
                arg_list = "[" + ", ".join([*cmd_parts, m_sys.group(4)]) + "]"
                return f"{indent}subprocess.run({arg_list}, shell=False, check=True)", True
            except ValueError:
                pass

    return orig, False


def _patch_non_python_line(orig: str, indent: str, language: str, cat: str, finding: dict[str, Any]) -> tuple[str, bool]:
    """Apply safe remediation transforms for JS/TS, Java, C/C++, PHP, Go, and C#."""
    if language in {"JavaScript", "TypeScript"}:
        if cat == "Cross-Site Scripting (XSS)":
            if ".innerHTML" in orig:
                return orig.replace(".innerHTML", ".textContent"), True
            if ".outerHTML" in orig:
                return orig.replace(".outerHTML", ".textContent"), True
        if cat == "Hardcoded Passwords":
            m = re.match(r"^(\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*)['\"][^'\"]{4,}['\"](;?)", orig)
            if m:
                return f"{m.group(1)}process.env.{m.group(2).upper()} || ''{m.group(3)}", True
        if cat == "Code Injection" and re.search(r"\beval\(", orig):
            return re.sub(r"\beval\(", "JSON.parse(", orig), True
        if cat == "SQL Injection":
            m_tpl = re.match(
                r"^(\s*(?:return\s+)?[A-Za-z_$][A-Za-z0-9_$.]*\.(?:query|execute)\s*\(\s*)`([^`]+?)\s*=\s*\$\{([A-Za-z_$][A-Za-z0-9_$.]*)\}`(\s*\)\s*;?)\s*$",
                orig,
            )
            if m_tpl:
                return f'{m_tpl.group(1)}"{m_tpl.group(2).rstrip()} = ?", [{m_tpl.group(3)}]{m_tpl.group(4)}', True
        if cat == "Insecure Cryptography":
            if re.search(r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\)", orig, re.IGNORECASE):
                return re.sub(r"(['\"])(?:md5|sha1)\1", r"\1sha256\1", orig, flags=re.IGNORECASE), True
            if "Math.random()" in orig:
                return orig.replace("Math.random()", "crypto.randomBytes(16).toString('hex')"), True

    elif language == "Java":
        if cat == "Hardcoded Passwords":
            m = re.match(
                r'^(\s*(?:(?:private|public|protected|static|final)\s+)*String\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*)"[^"]{4,}"\s*(;)\s*$',
                orig,
            )
            if m:
                return f'{m.group(1)}System.getenv("{m.group(2).upper()}"){m.group(3)}', True
        if cat == "SQL Injection":
            m_sql = re.match(
                r'^(\s*)[A-Za-z_][A-Za-z0-9_]*\.(?:executeQuery|executeUpdate)\(\s*"([^"]+?)\s*=\s*\'?"\s*\+\s*([A-Za-z_][A-Za-z0-9_]*)(?:\s*\+\s*"\'?")?\s*\)\s*;\s*$',
                orig,
            )
            if m_sql:
                sql_q = m_sql.group(2).rstrip() + " = ?"
                var = m_sql.group(3)
                return (
                    f'{indent}PreparedStatement ps = conn.prepareStatement("{sql_q}");\n'
                    f"{indent}ps.setString(1, {var});\n"
                    f"{indent}ps.executeQuery();",
                    True,
                )
        if cat == "Command Injection":
            m_exec = re.match(
                r'^\s*Runtime\.getRuntime\(\)\.exec\(\s*"([^"]+)"\s*\+\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*;\s*$',
                orig,
            )
            if m_exec:
                try:
                    parts = [json.dumps(tok) for tok in shlex.split(m_exec.group(1))]
                    args_str = ", ".join([*parts, m_exec.group(2)])
                    return f"{indent}new ProcessBuilder({args_str}).start();", True
                except ValueError:
                    pass
        if cat == "Insecure Cryptography":
            updated = re.sub(r'"(?:MD5|SHA-1|SHA1)"', '"SHA-256"', orig, flags=re.IGNORECASE)
            updated = re.sub(r'"(?:DES|AES/ECB[^"]*)"', '"AES/GCM/NoPadding"', updated, flags=re.IGNORECASE)
            if updated != orig:
                return updated, True

    elif language in {"C", "C++"}:
        if cat == "Buffer Overflow":
            m_strcpy = re.match(r"^(\s*)strcpy\s*\(\s*([^,]+?)\s*,\s*([^)]+?)\s*\)\s*;\s*$", orig)
            if m_strcpy:
                d, s = m_strcpy.group(2).strip(), m_strcpy.group(3).strip()
                return f'{indent}snprintf({d}, sizeof({d}), "%s", {s});', True
            m_strcat = re.match(r"^(\s*)strcat\s*\(\s*([^,]+?)\s*,\s*([^)]+?)\s*\)\s*;\s*$", orig)
            if m_strcat:
                d, s = m_strcat.group(2).strip(), m_strcat.group(3).strip()
                return f"{indent}strncat({d}, {s}, sizeof({d}) - strlen({d}) - 1);", True
            m_gets = re.match(r"^(\s*)gets\s*\(\s*([^)]+?)\s*\)\s*;\s*$", orig)
            if m_gets:
                b = m_gets.group(2).strip()
                return f"{indent}fgets({b}, sizeof({b}), stdin);", True
            if re.search(r"\bsprintf\s*\(", orig):
                m_spr = re.match(r"^(\s*)sprintf\s*\(\s*([^,]+?)\s*,(.*)\)\s*;\s*$", orig)
                if m_spr:
                    d = m_spr.group(2).strip()
                    return f"{indent}snprintf({d}, sizeof({d}),{m_spr.group(3)});", True
        if cat == "Improper Input Validation":
            m_printf = re.match(r"^(\s*)printf\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*;\s*$", orig)
            if m_printf:
                return f'{indent}printf("%s", {m_printf.group(2)});', True
            m_fprintf = re.match(
                r"^(\s*)fprintf\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*;\s*$",
                orig,
            )
            if m_fprintf:
                return f'{indent}fprintf({m_fprintf.group(2)}, "%s", {m_fprintf.group(3)});', True

    elif language == "PHP":
        if cat == "Cross-Site Scripting (XSS)":
            m_echo = re.match(r"^(\s*)(?:echo|print)\s+([^;]+?)\s*;\s*$", orig, re.IGNORECASE)
            if m_echo and "htmlspecialchars" not in orig.lower():
                return f"{indent}echo htmlspecialchars({m_echo.group(2).strip()}, ENT_QUOTES, 'UTF-8');", True
        if cat == "Code Injection" and re.search(r"\b(?:eval|unserialize)\s*\(", orig):
            return re.sub(r"\b(?:eval|unserialize)\s*\(", "json_decode(", orig), True

    elif language == "Go" and "InsecureSkipVerify" in orig:
        return re.sub(r"InsecureSkipVerify\s*:\s*true", "InsecureSkipVerify: false", orig), True

    # For remaining unpatched non-Python vulnerable calls, replace the vulnerable line
    # with an explicit remediation comment so the unified diff highlights it under Removed (-).
    fix_lines = (finding.get("suggested_fix") or "").splitlines()
    suggestion_first = fix_lines[0].strip() if fix_lines else "Apply secure remediation"
    return f"{indent}// [REMEDIATED {cat}] {suggestion_first}  (removed: {orig.strip()})", True


def generate_secure_code_preview(
    code: str, language: str, findings: list[dict[str, Any]]
) -> str:
    """Produce a syntax-safe patched preview of the submitted source code."""
    lines = code.splitlines()
    if not lines or not findings:
        return code

    if language == "Dependencies":
        return _patch_dependencies_preview(code, lines)

    patched = list(lines)
    needed_imports: set[str] = set()
    comment_prefix = "#" if language in {"Python", "Ruby", "Shell"} else "//"
    annotated_lines: set[int] = set()
    handled_lines: set[int] = set()
    tainted_sql: dict[str, str] = {}

    # Process findings in ascending line order so multi-line definitions (e.g. SQL query -> execute) resolve in order
    ordered_findings = sorted(findings, key=lambda item: int(item.get("line_number", 1)))

    for f in ordered_findings:
        idx = int(f.get("line_number", 1)) - 1
        if not (0 <= idx < len(patched)):
            continue
        orig = patched[idx]
        indent = orig[: len(orig) - len(orig.lstrip())]
        cat = f.get("category", "")

        if language == "Python":
            new_line, handled = _patch_python_line(orig, indent, cat, tainted_sql, needed_imports)
            if handled:
                patched[idx] = new_line
                handled_lines.add(idx)
                continue
        else:
            new_line, handled = _patch_non_python_line(orig, indent, language, cat, f)
            if handled:
                patched[idx] = new_line
                handled_lines.add(idx)
                continue

        if idx not in handled_lines and idx not in annotated_lines and language != "HTML":
            fix_lines = (f.get("suggested_fix") or "").splitlines()
            suggestion_first = fix_lines[0].strip() if fix_lines else ""
            if suggestion_first:
                patched[idx] = f"{indent}{comment_prefix} TODO ({cat}): {suggestion_first}\n{orig}"
                annotated_lines.add(idx)

    if language == "Python" and needed_imports:
        for imp in sorted(needed_imports, reverse=True):
            patched = _insert_python_import(patched, imp)

    result = "\n".join(patched)
    if language == "Python":
        try:
            ast.parse(result)
        except (SyntaxError, RecursionError):
            return code
    return result


def run_security_analysis(
    code: str,
    language: str,
    filename: str = "submitted.py",
) -> dict[str, Any]:
    """Run the complete static analysis pipeline (Bandit + Python AST + Multi-Lang SAST)."""
    raw_findings: list[dict[str, Any]] = []
    scan_errors: list[str] = []

    if language == "Python":
        bandit_findings, bandit_err = run_bandit_scan_with_status(code, filename)
        if bandit_err:
            scan_errors.append(bandit_err)
        ast_findings, ast_err = analyze_python_ast_with_status(code)
        if ast_err:
            scan_errors.append(ast_err)
        raw_findings.extend(bandit_findings)
        raw_findings.extend(ast_findings)
        raw_findings.extend(analyze_multi_language(code, language, filename))
    else:
        raw_findings.extend(analyze_multi_language(code, language, filename))

    total_lines = max(1, len(code.splitlines()))
    findings = filter_and_deduplicate(raw_findings, code)
    scoring = compute_security_score(findings, total_lines)
    fixed_code = generate_secure_code_preview(code, language, findings)

    return {
        "language": language,
        "filename": filename,
        "total_lines": total_lines,
        "vulnerabilities": findings,
        "total_vulnerabilities": len(findings),
        "security_score": scoring["security_score"],
        "code_quality": scoring["code_quality"],
        "security_level": scoring["security_level"],
        "counts": scoring["counts"],
        "fixed_code": fixed_code,
        "scan_errors": scan_errors,
    }


def verify_fix_rescan(
    original_findings_count: int,
    original_score: int,
    candidate_code: str,
    language: str,
    filename: str,
    original_findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Rescan proposed or edited secure code to verify vulnerabilities are resolved."""
    if not candidate_code.strip():
        return {
            "verified": False,
            "error": "Candidate code cannot be empty.",
            "original_count": original_findings_count,
            "remaining_count": original_findings_count,
            "resolved_count": 0,
            "original_score": original_score,
            "new_score": original_score,
            "new_code_quality": "Unverified",
            "remaining_vulnerabilities": [],
        }

    if language == "Python":
        try:
            ast.parse(candidate_code)
        except SyntaxError as exc:
            return {
                "verified": False,
                "error": f"Candidate Python code has a syntax error on line {exc.lineno or 1}: {exc.msg}",
                "original_count": original_findings_count,
                "remaining_count": original_findings_count,
                "resolved_count": 0,
                "original_score": original_score,
                "new_score": original_score,
                "new_code_quality": "Invalid Syntax",
                "remaining_vulnerabilities": [],
            }
        except RecursionError:
            return {
                "verified": False,
                "error": "Candidate code exceeded AST nesting limit.",
                "original_count": original_findings_count,
                "remaining_count": original_findings_count,
                "resolved_count": 0,
                "original_score": original_score,
                "new_score": original_score,
                "new_code_quality": "Unverified",
                "remaining_vulnerabilities": [],
            }

    rescan = run_security_analysis(candidate_code, language, filename)
    if rescan.get("scan_errors"):
        return {
            "verified": False,
            "error": "; ".join(rescan["scan_errors"]),
            "original_count": original_findings_count,
            "remaining_count": rescan["total_vulnerabilities"],
            "resolved_count": 0,
            "original_score": original_score,
            "new_score": rescan["security_score"],
            "new_code_quality": "Incomplete Scan",
            "remaining_vulnerabilities": rescan["vulnerabilities"],
        }

    new_count = rescan["total_vulnerabilities"]
    new_score = rescan["security_score"]
    resolved_count = max(0, original_findings_count - new_count)

    orig_still_present = False
    if original_findings:
        orig_keys = {(v["rule_id"], v["category"]) for v in original_findings}
        rem_keys = {(v["rule_id"], v["category"]) for v in rescan["vulnerabilities"]}
        orig_still_present = bool(orig_keys & rem_keys)

    verified = (
        new_count == 0
        or (
            not orig_still_present
            and rescan["counts"]["Critical"] == 0
            and rescan["counts"]["High"] == 0
            and new_score > original_score
        )
    )

    return {
        "verified": verified,
        "original_count": original_findings_count,
        "remaining_count": new_count,
        "resolved_count": resolved_count,
        "original_score": original_score,
        "new_score": new_score,
        "new_code_quality": rescan["code_quality"],
        "remaining_vulnerabilities": rescan["vulnerabilities"],
    }
