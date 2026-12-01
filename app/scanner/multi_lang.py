"""Multi-language Semgrep-style SAST rules (Python, JavaScript, Java, C, C++)
and dependency vulnerability scanner (requirements.txt / package.json).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from app.scanner.rules import get_vuln_metadata


@dataclass(frozen=True)
class PatternRule:
    rule_id: str
    languages: tuple[str, ...]
    category: str
    severity: str
    confidence: str
    title: str
    pattern: re.Pattern[str]
    suggested_fix: str
    fix_explanation: str
    exclude_if_matches: re.Pattern[str] | None = None


_RULES: list[PatternRule] = [
    # --- Python extra web & input validation rules (beyond Bandit/AST) ---
    PatternRule(
        rule_id="SAST-PY-XSS-001",
        languages=("Python",),
        category="Cross-Site Scripting (XSS)",
        severity="High",
        confidence="Medium",
        title="Unescaped HTML returned directly in Python web response",
        pattern=re.compile(r"(?:Markup|render_template_string|HTMLResponse)\s*\([^\n]{0,200}?(?:\+|f['\"]|\.format|%)"),
        suggested_fix="return render_template('page.html', name=user_input)  # Jinja2 autoescapes",
        fix_explanation="Use auto-escaped templates or `markupsafe.escape()` instead of formatting user input into `Markup`/`render_template_string`.",
    ),
    PatternRule(
        rule_id="SAST-PY-UPLOAD-001",
        languages=("Python",),
        category="Insecure File Uploads",
        severity="High",
        confidence="Medium",
        title="Uploaded file saved using raw `.filename` without sanitization or allowlist",
        pattern=re.compile(r"(?:\.save|open)\s*\([^)\n]{0,200}?\.filename"),
        suggested_fix="safe_name = secure_filename(file.filename); # check ALLOWED_EXTENSIONS and size before saving",
        fix_explanation="Sanitize filenames with `secure_filename`/`os.path.basename`, validate extension allowlists, and enforce size limits.",
    ),
    PatternRule(
        rule_id="SAST-PY-CSRF-001",
        languages=("Python",),
        category="Cross-Site Request Forgery (CSRF)",
        severity="Medium",
        confidence="Medium",
        title="Wildcard CORS with credentials enabled (`allow_origins=['*']` / `supports_credentials=True`)",
        pattern=re.compile(r"(allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\][^\n]{0,200}?allow_credentials\s*=\s*True|CSRF_ENABLED\s*=\s*False|@csrf_exempt)"),
        suggested_fix="allow_origins=['https://your-trusted-domain.com'], allow_credentials=True",
        fix_explanation="Restrict CORS origins to trusted domains and enforce CSRF tokens on state-changing endpoints.",
    ),
    PatternRule(
        rule_id="SAST-PY-LOG-001",
        languages=("Python",),
        category="Sensitive Data Exposure",
        severity="Medium",
        confidence="Medium",
        title="Potential secret or password written to console/logs",
        pattern=re.compile(r"(?:print|logger\.\w+|logging\.\w+)\s*\([^)\n]{0,200}?(?:password|secret|api_key|token)", re.IGNORECASE),
        suggested_fix="logger.info('Authentication attempted for user %s', username)",
        fix_explanation="Never log raw passwords, tokens, or API keys; mask or omit sensitive fields.",
    ),
    # --- JavaScript / TypeScript rules ---
    PatternRule(
        rule_id="SAST-JS-XSS-001",
        languages=("JavaScript", "TypeScript"),
        category="Cross-Site Scripting (XSS)",
        severity="High",
        confidence="High",
        title="DOM XSS sink via `innerHTML` / `outerHTML` / `document.write`",
        pattern=re.compile(r"(\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML)"),
        suggested_fix="element.textContent = userInput;",
        fix_explanation="Use `textContent` (or sanitize HTML with DOMPurify) instead of `innerHTML` or `document.write`.",
    ),
    PatternRule(
        rule_id="SAST-JS-SQLI-001",
        languages=("JavaScript", "TypeScript"),
        category="SQL Injection",
        severity="Critical",
        confidence="High",
        title="SQL Injection via template literal or concatenation in `.query()`",
        pattern=re.compile(r"\.(query|execute)\s*\(\s*(`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)"),
        suggested_fix="db.query('SELECT * FROM users WHERE id = ?', [userId]);",
        fix_explanation="Use parameterized placeholders (`?` or `$1`) with bound parameter arrays in SQL queries.",
    ),
    PatternRule(
        rule_id="SAST-JS-CMDI-001",
        languages=("JavaScript", "TypeScript"),
        category="Command Injection",
        severity="Critical",
        confidence="High",
        title="OS Command Injection via `child_process.exec()` / `execSync()`",
        pattern=re.compile(r"\b(child_process\.)?(exec|execSync)\s*\("),
        suggested_fix="execFile('ls', [safeArg], { shell: false }, callback);",
        fix_explanation="Use `execFile` or `spawn` with an argument array and `shell: false` instead of `exec()`.",
    ),
    PatternRule(
        rule_id="SAST-JS-EVAL-001",
        languages=("JavaScript", "TypeScript"),
        category="Code Injection",
        severity="Critical",
        confidence="High",
        title="Dynamic code execution via `eval()` or `new Function()`",
        pattern=re.compile(r"(\beval\s*\(|new\s+Function\s*\()"),
        suggested_fix="const data = JSON.parse(rawInput);",
        fix_explanation="Avoid `eval()` and `new Function()`; use `JSON.parse()` or explicit safe logic.",
    ),
    PatternRule(
        rule_id="SAST-JS-SECRET-001",
        languages=("JavaScript", "TypeScript"),
        category="Hardcoded Passwords",
        severity="High",
        confidence="High",
        title="Hardcoded password, API key, or JWT secret in JS/TS source",
        pattern=re.compile(r"\b(const|let|var)\s+\w*(password|passwd|secret|apiKey|api_key|jwtSecret|token)\w*\s*=\s*['\"][^'\"]{4,}['\"]", re.IGNORECASE),
        suggested_fix="const apiKey = process.env.API_KEY;",
        fix_explanation="Move secrets into environment variables (`process.env.*`) and never commit them to frontend or backend source.",
        exclude_if_matches=re.compile(r"process\.env|REDACTED|example|placeholder", re.IGNORECASE),
    ),
    PatternRule(
        rule_id="SAST-JS-PATH-001",
        languages=("JavaScript", "TypeScript"),
        category="Path Traversal",
        severity="High",
        confidence="Medium",
        title="Potential Path Traversal in `fs` file operation",
        pattern=re.compile(r"\bfs\.(?:readFile|readFileSync|writeFile|createReadStream)\s*\([^)\n]{0,200}?(?:\+|req\.(?:query|params|body)|`\$\{)"),
        suggested_fix="const safePath = path.resolve(BASE_DIR, path.basename(req.query.file));",
        fix_explanation="Use `path.basename()` and verify `safePath.startsWith(BASE_DIR)` before reading files.",
    ),
    PatternRule(
        rule_id="SAST-JS-CRYPTO-001",
        languages=("JavaScript", "TypeScript"),
        category="Insecure Cryptography",
        severity="High",
        confidence="High",
        title="Weak hash algorithm (`md5` / `sha1`) or insecure `Math.random()` token",
        pattern=re.compile(r"(createHash\s*\(\s*['\"](md5|sha1)['\"]\s*\)|Math\.random\s*\(\s*\).*(token|secret|key|pass))", re.IGNORECASE),
        suggested_fix="crypto.randomBytes(32).toString('hex') // or crypto.createHash('sha256')",
        fix_explanation="Use `crypto.randomBytes()` for tokens and `sha256`/Argon2/bcrypt instead of MD5, SHA-1, or `Math.random()`.",
    ),
    # --- Java rules ---
    PatternRule(
        rule_id="SAST-JAVA-SQLI-001",
        languages=("Java",),
        category="SQL Injection",
        severity="Critical",
        confidence="High",
        title="SQL Injection via string concatenation in `Statement.execute*()`",
        pattern=re.compile(r"(?:executeQuery|executeUpdate|createStatement)\s*\([^)\n]{0,200}?\+|String\s+\w*query\w*\s*=\s*\"(?:SELECT|INSERT|UPDATE|DELETE)[^\"\n]{0,200}?\"\s*\+", re.IGNORECASE),
        suggested_fix='PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?"); ps.setString(1, username);',
        fix_explanation="Use `PreparedStatement` with `?` parameter placeholders instead of concatenating strings into `Statement`.",
    ),
    PatternRule(
        rule_id="SAST-JAVA-CMDI-001",
        languages=("Java",),
        category="Command Injection",
        severity="Critical",
        confidence="High",
        title="OS Command Injection via `Runtime.getRuntime().exec()`",
        pattern=re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\("),
        suggested_fix="new ProcessBuilder(\"ls\", safeArg).start();",
        fix_explanation="Use `ProcessBuilder` with separate argument strings and strict input allowlisting.",
    ),
    PatternRule(
        rule_id="SAST-JAVA-DESER-001",
        languages=("Java",),
        category="Insecure Deserialization",
        severity="Critical",
        confidence="High",
        title="Insecure Java deserialization via `ObjectInputStream.readObject()`",
        pattern=re.compile(r"new\s+ObjectInputStream\s*\(|\.readObject\s*\("),
        suggested_fix="// Deserialize untrusted data using Jackson/Gson JSON with strict types",
        fix_explanation="Avoid `ObjectInputStream` on untrusted data; use JSON with strict schema validation or `ObjectInputFilter`.",
    ),
    PatternRule(
        rule_id="SAST-JAVA-SECRET-001",
        languages=("Java",),
        category="Hardcoded Passwords",
        severity="High",
        confidence="High",
        title="Hardcoded password or API secret in Java source",
        pattern=re.compile(r"String\s+\w*(password|passwd|secret|apiKey|token)\w*\s*=\s*\"[^\"]{4,}\"", re.IGNORECASE),
        suggested_fix='String password = System.getenv("APP_PASSWORD");',
        fix_explanation="Read secrets from `System.getenv()` or a secrets manager instead of string literals.",
    ),
    PatternRule(
        rule_id="SAST-JAVA-CRYPTO-001",
        languages=("Java",),
        category="Insecure Cryptography",
        severity="High",
        confidence="High",
        title="Weak Java hash/cipher (`MD5`, `SHA-1`, `DES`, `AES/ECB`)",
        pattern=re.compile(r"(MessageDigest\.getInstance\s*\(\s*\"(MD5|SHA-1|SHA1)\"|Cipher\.getInstance\s*\(\s*\"(DES|AES/ECB))", re.IGNORECASE),
        suggested_fix='Cipher.getInstance("AES/GCM/NoPadding"); // or SHA-256 / PBKDF2WithHmacSHA256',
        fix_explanation="Replace MD5, SHA-1, DES, and ECB mode with SHA-256, PBKDF2/bcrypt, and AES-GCM.",
    ),
    # --- C / C++ rules ---
    PatternRule(
        rule_id="SAST-C-BOF-001",
        languages=("C", "C++"),
        category="Buffer Overflow",
        severity="Critical",
        confidence="High",
        title="Unsafe unbounded C string/input function (`gets`, `strcpy`, `strcat`, `sprintf`, `scanf('%s')`)",
        pattern=re.compile(r"\b(?:gets|strcpy|strcat|sprintf|vsprintf)\s*\(|\b(?:scanf|sscanf|fscanf)\s*\([^)\n]{0,120}?%s"),
        suggested_fix="snprintf(dest, sizeof(dest), \"%s\", src); // or fgets(buf, sizeof(buf), stdin);",
        fix_explanation="Replace unbounded functions (`gets`, `strcpy`, `sprintf`, `%s` in `scanf`) with bounded alternatives (`fgets`, `strncpy`, `snprintf`) or `std::string`.",
    ),
    PatternRule(
        rule_id="SAST-C-FMT-001",
        languages=("C", "C++"),
        category="Improper Input Validation",
        severity="High",
        confidence="High",
        title="Potential Format String vulnerability (`printf(user_input)` / `fprintf(stream, user_input)`)",
        pattern=re.compile(r"\b(?:printf|syslog)\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)|\bfprintf\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*,\s*[A-Za-z_][A-Za-z0-9_]*\s*\)"),
        suggested_fix='printf("%s", user_input);',
        fix_explanation="Always pass an explicit constant format string such as `printf(\"%s\", buf)`.",
    ),
    PatternRule(
        rule_id="SAST-C-CMDI-001",
        languages=("C", "C++"),
        category="Command Injection",
        severity="Critical",
        confidence="High",
        title="OS Command Injection via C `system()` or `popen()`",
        pattern=re.compile(r"\b(system|popen)\s*\("),
        suggested_fix="execve(\"/usr/bin/tool\", argv, envp); // after strict input validation",
        fix_explanation="Avoid `system()`/`popen()`; use `execve` with explicit argument arrays and sanitized input.",
    ),
    # --- Cross-language CSRF / HTTP / Input rules ---
    PatternRule(
        rule_id="SAST-GEN-HTTP-001",
        languages=("Python", "JavaScript", "TypeScript", "Java"),
        category="Sensitive Data Exposure",
        severity="Low",
        confidence="Medium",
        title="Plaintext `http://` URL used instead of encrypted `https://`",
        pattern=re.compile(r"['\"]http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0)[^'\"]+['\"]"),
        suggested_fix='"https://api.example.com/..."',
        fix_explanation="Use HTTPS (`https://`) for external endpoints so data in transit is encrypted.",
    ),
    PatternRule(
        rule_id="SAST-GEN-CSRF-001",
        languages=("Python", "JavaScript", "TypeScript", "Java", "PHP", "C#", "Go", "Ruby"),
        category="Cross-Site Request Forgery (CSRF)",
        severity="Medium",
        confidence="Medium",
        title="Cookie created without `httponly` / `samesite` security attributes",
        pattern=re.compile(r"(?:set_cookie|res\.cookie|setcookie)\s*\([^)\n]{0,200}?\)", re.IGNORECASE),
        suggested_fix="response.set_cookie('session', token, httponly=True, secure=True, samesite='Lax')",
        fix_explanation="Set `httponly=True`, `secure=True`, and `samesite='Lax'` (or `'Strict'`) on sensitive cookies.",
        exclude_if_matches=re.compile(r"samesite", re.IGNORECASE),
    ),
    # --- PHP rules ---
    PatternRule(
        rule_id="SAST-PHP-SQLI-001",
        languages=("PHP",),
        category="SQL Injection",
        severity="Critical",
        confidence="High",
        title="PHP SQL Injection via `$_GET`/`$_POST` interpolated into SQL query",
        pattern=re.compile(r"(?:mysql_query|mysqli_query|->query)\s*\([^)\n]{0,200}?\$_(?:GET|POST|REQUEST|COOKIE)", re.IGNORECASE),
        suggested_fix="$stmt = $pdo->prepare('SELECT * FROM users WHERE name = ?'); $stmt->execute([$username]);",
        fix_explanation="Use PDO or MySQLi prepared statements with `?` placeholders instead of interpolating superglobals.",
    ),
    PatternRule(
        rule_id="SAST-PHP-XSS-001",
        languages=("PHP",),
        category="Cross-Site Scripting (XSS)",
        severity="High",
        confidence="High",
        title="Reflected XSS in PHP via unescaped `echo $_GET` / `$_POST`",
        pattern=re.compile(r"\b(?:echo|print)\s+[^;\n]{0,200}?\$_(?:GET|POST|REQUEST)", re.IGNORECASE),
        suggested_fix="echo htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');",
        fix_explanation="Escape all user-controlled output with `htmlspecialchars(..., ENT_QUOTES, 'UTF-8')`.",
    ),
    PatternRule(
        rule_id="SAST-PHP-CMDI-001",
        languages=("PHP",),
        category="Command Injection",
        severity="Critical",
        confidence="High",
        title="OS Command Injection via PHP `shell_exec` / `exec` / `system` / `passthru`",
        pattern=re.compile(r"\b(shell_exec|exec|system|passthru|proc_open)\s*\("),
        suggested_fix="// Avoid shell execution; if required, validate strictly and wrap args with escapeshellarg()",
        fix_explanation="Avoid executing OS commands with user input; use `escapeshellarg()` and strict allowlists.",
    ),
    PatternRule(
        rule_id="SAST-PHP-LFI-001",
        languages=("PHP",),
        category="Path Traversal",
        severity="Critical",
        confidence="High",
        title="Local/Remote File Inclusion via `include`/`require` with user input",
        pattern=re.compile(r"\b(include|include_once|require|require_once)\s*\(?[^;]*\$_(GET|POST|REQUEST)"),
        suggested_fix="$allowed = ['home' => 'home.php']; include $allowed[$page] ?? 'home.php';",
        fix_explanation="Map page names via an explicit allowlist array instead of passing `$_GET`/`$_POST` to `include`.",
    ),
    PatternRule(
        rule_id="SAST-PHP-EVAL-001",
        languages=("PHP",),
        category="Code Injection",
        severity="Critical",
        confidence="High",
        title="Code Injection / Insecure Deserialization via PHP `eval()` or `unserialize()`",
        pattern=re.compile(r"\b(eval|unserialize)\s*\("),
        suggested_fix="$data = json_decode($input, true);",
        fix_explanation="Replace `eval()` and `unserialize()` on untrusted input with `json_decode()`.",
    ),
    # --- C# (.NET) rules ---
    PatternRule(
        rule_id="SAST-CS-SQLI-001",
        languages=("C#",),
        category="SQL Injection",
        severity="Critical",
        confidence="High",
        title="C# SQL Injection via concatenated `SqlCommand` string",
        pattern=re.compile(r"new\s+SqlCommand\s*\([^)]*(\+|\$\")"),
        suggested_fix='using var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = @name", conn); cmd.Parameters.AddWithValue("@name", username);',
        fix_explanation="Use `SqlParameter` (`@param`) with `SqlCommand` instead of string concatenation.",
    ),
    PatternRule(
        rule_id="SAST-CS-CMDI-001",
        languages=("C#",),
        category="Command Injection",
        severity="Critical",
        confidence="High",
        title="OS Command execution via `Process.Start()`",
        pattern=re.compile(r"Process\.Start\s*\("),
        suggested_fix="// Use ProcessStartInfo with UseShellExecute = false and ArgumentList",
        fix_explanation="Set `UseShellExecute = false` and pass arguments via `ArgumentList` after strict allowlist validation.",
    ),
    PatternRule(
        rule_id="SAST-CS-DESER-001",
        languages=("C#",),
        category="Insecure Deserialization",
        severity="Critical",
        confidence="High",
        title="Insecure .NET `BinaryFormatter.Deserialize()` usage",
        pattern=re.compile(r"\bBinaryFormatter\b|\.Deserialize\s*\("),
        suggested_fix="var obj = JsonSerializer.Deserialize<MyModel>(jsonString);",
        fix_explanation="`BinaryFormatter` is obsolete and vulnerable to RCE; use `System.Text.Json.JsonSerializer`.",
    ),
    # --- Go rules ---
    PatternRule(
        rule_id="SAST-GO-SQLI-001",
        languages=("Go",),
        category="SQL Injection",
        severity="Critical",
        confidence="High",
        title="Go SQL Injection via concatenated `db.Query` / `db.Exec`",
        pattern=re.compile(r"\.(Query|QueryRow|Exec)\s*\([^)]*(\+|fmt\.Sprintf)"),
        suggested_fix='db.Query("SELECT * FROM users WHERE name = $1", username)',
        fix_explanation="Pass query arguments as bound parameters (`$1` or `?`) to `db.Query` / `db.Exec`.",
    ),
    PatternRule(
        rule_id="SAST-GO-CMDI-001",
        languages=("Go",),
        category="Command Injection",
        severity="Critical",
        confidence="High",
        title="Go Command Injection via `exec.Command(\"sh\", \"-c\", ...)`",
        pattern=re.compile(r"exec\.Command\s*\(\s*\"(sh|bash|cmd)\""),
        suggested_fix='exec.Command("ls", safePath)',
        fix_explanation="Invoke the target binary directly without a shell wrapper (`sh -c`).",
    ),
    PatternRule(
        rule_id="SAST-GO-TLS-001",
        languages=("Go",),
        category="Insecure Cryptography",
        severity="High",
        confidence="High",
        title="TLS verification disabled in Go (`InsecureSkipVerify: true`)",
        pattern=re.compile(r"InsecureSkipVerify\s*:\s*true"),
        suggested_fix="InsecureSkipVerify: false",
        fix_explanation="Never set `InsecureSkipVerify: true` in production TLS configs.",
    ),
    # --- Ruby / Rust / Kotlin / HTML / Shell / SQL rules ---
    PatternRule(
        rule_id="SAST-RB-CMDI-001",
        languages=("Ruby",),
        category="Command Injection",
        severity="Critical",
        confidence="High",
        title="Ruby command/code execution (`system`, `eval`, `Marshal.load`)",
        pattern=re.compile(r"\b(eval|Marshal\.load|YAML\.load)\s*\("),
        suggested_fix="JSON.parse(input)",
        fix_explanation="Avoid `eval` and `Marshal.load`; use `JSON.parse` or `YAML.safe_load`.",
    ),
    PatternRule(
        rule_id="SAST-RS-UNSAFE-001",
        languages=("Rust",),
        category="Buffer Overflow",
        severity="High",
        confidence="Medium",
        title="Memory-unsafe `unsafe { ... }` block in Rust",
        pattern=re.compile(r"\bunsafe\s*\{"),
        suggested_fix="// Prefer safe Rust abstractions and bounds-checked slices instead of unsafe blocks",
        fix_explanation="Audit `unsafe` blocks carefully for memory safety invariants or replace with safe Rust APIs.",
    ),
    PatternRule(
        rule_id="SAST-HTML-XSS-001",
        languages=("HTML",),
        category="Cross-Site Scripting (XSS)",
        severity="Medium",
        confidence="Medium",
        title="Inline JavaScript event handler or `javascript:` URI in HTML",
        pattern=re.compile(r"(on(error|load|click|mouseover)\s*=|href\s*=\s*['\"]javascript:)", re.IGNORECASE),
        suggested_fix="<!-- Attach event listeners in external JS with addEventListener() -->",
        fix_explanation="Avoid inline `on*` handlers and `javascript:` URIs; use `addEventListener()` and CSP.",
    ),
    PatternRule(
        rule_id="SAST-SH-CMDI-001",
        languages=("Shell",),
        category="Command Injection",
        severity="High",
        confidence="High",
        title="Unsafe `eval` or remote pipe execution (`curl ... | bash`) in shell script",
        pattern=re.compile(r"(\beval\s+|(curl|wget)[^|]*\|\s*(sh|bash))"),
        suggested_fix="# Download script, verify SHA-256 checksum, then execute explicitly",
        fix_explanation="Never pipe remote downloads directly into `sh`/`bash` or use `eval` on variables.",
    ),
    # --- Universal Cross-Language Rules (applies to EVERY language) ---
    PatternRule(
        rule_id="SAST-UNIV-SECRET-001",
        languages=("*",),
        category="Hardcoded Passwords",
        severity="High",
        confidence="High",
        title="Hardcoded password, API key, or secret literal detected",
        pattern=re.compile(
            r"""\b(password|passwd|pwd|secret|api_key|apikey|token|private_key|db_pass)\w*\s*[:=]\s*['"][^'"]{4,}['"]""",
            re.IGNORECASE,
        ),
        suggested_fix="// Load credential from environment variable or secrets manager",
        fix_explanation="Never hardcode passwords, tokens, or API keys in source code; read them from environment variables.",
        exclude_if_matches=re.compile(r"(os\.environ|getenv|process\.env|System\.getenv|REDACTED|example|placeholder)", re.IGNORECASE),
    ),
    PatternRule(
        rule_id="SAST-UNIV-CRYPTO-001",
        languages=("*",),
        category="Insecure Cryptography",
        severity="High",
        confidence="Medium",
        title="Weak or broken hash algorithm (`MD5` / `SHA1`) referenced",
        pattern=re.compile(r"\b(md5|sha1)\s*\(", re.IGNORECASE),
        suggested_fix="// Use SHA-256 for checksums or bcrypt/Argon2/PBKDF2 for passwords",
        fix_explanation="MD5 and SHA-1 are cryptographically broken; upgrade to SHA-256 or a password KDF.",
    ),
    PatternRule(
        rule_id="SAST-UNIV-SQLI-001",
        languages=("*",),
        category="SQL Injection",
        severity="Critical",
        confidence="Medium",
        title="Potential SQL Injection via string concatenation in SQL query",
        pattern=re.compile(r"""['"]\s*(SELECT|INSERT|UPDATE|DELETE)\b[^'"]*['"]\s*(\+|\.)\s*[A-Za-z_$]""", re.IGNORECASE),
        suggested_fix="// Use parameterized / prepared SQL statements with bound placeholders",
        fix_explanation="Never concatenate variables directly into SQL query strings; use prepared statements.",
    ),
]

# Known vulnerable package advisories (offline CVE dataset for Dependency Vulnerability Detection)
_VULN_PYTHON_PACKAGES: dict[str, tuple[str, str, str]] = {
    "flask": ("<2.3.2", "CVE-2023-30861: Possible disclosure of permanent session cookie due to missing Vary: Cookie header.", "Upgrade to Flask>=2.3.2"),
    "django": ("<4.2.11", "Multiple SQLi, XSS, and DoS CVEs in older Django branches.", "Upgrade to Django>=4.2.11"),
    "requests": ("<2.32.0", "CVE-2024-35195: Session verify=False reuse & Proxy-Authorization leak.", "Upgrade to requests>=2.32.0"),
    "pyyaml": ("<5.4", "CVE-2020-14343: Arbitrary code execution via yaml.load.", "Upgrade to PyYAML>=6.0.1 and use safe_load"),
    "pillow": ("<10.3.0", "CVE-2024-28219: Buffer overflow in _imagingcms.c.", "Upgrade to Pillow>=10.3.0"),
    "urllib3": ("<2.2.2", "CVE-2024-37891: Proxy-Authorization header stripped improperly on redirect.", "Upgrade to urllib3>=2.2.2"),
    "cryptography": ("<42.0.4", "Multiple OpenSSL / PKCS12 DoS & memory corruption CVEs.", "Upgrade to cryptography>=42.0.4"),
    "jinja2": ("<3.1.4", "CVE-2024-34064: HTML attribute injection / XSS via xmlattr filter.", "Upgrade to Jinja2>=3.1.4"),
    "werkzeug": ("<3.0.3", "CVE-2024-34069: Debugger remote code execution under specific host conditions.", "Upgrade to Werkzeug>=3.0.3"),
    "pyjwt": ("<2.4.0", "CVE-2022-29217: Algorithm confusion with asymmetric public keys.", "Upgrade to PyJWT>=2.8.0"),
}

_VULN_JS_PACKAGES: dict[str, tuple[str, str, str]] = {
    "lodash": ("<4.17.21", "CVE-2021-23337: Command injection & prototype pollution in lodash.", "Upgrade to lodash>=4.17.21"),
    "express": ("<4.19.2", "CVE-2024-29041: Open redirect vulnerability in Express.", "Upgrade to express>=4.19.2"),
    "axios": ("<1.6.0", "CVE-2023-45857: Accidental XSRF-TOKEN exposure to third parties.", "Upgrade to axios>=1.6.0"),
    "jsonwebtoken": ("<9.0.0", "CVE-2022-23529: Insecure key retrieval / verification bypass.", "Upgrade to jsonwebtoken>=9.0.0"),
    "minimist": ("<1.2.6", "CVE-2021-44906: Prototype pollution in minimist.", "Upgrade to minimist>=1.2.6"),
}


def _parse_version_tuple(ver_str: str) -> tuple[int, int, int]:
    nums = [int(n) for n in re.findall(r"\d+", ver_str)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


def _is_version_below(pinned: str, min_safe_expr: str) -> bool:
    min_ver = min_safe_expr.lstrip("<=")
    return _parse_version_tuple(pinned) < _parse_version_tuple(min_ver)


def get_safe_package_upgrades() -> tuple[dict[str, tuple[str, str]], dict[str, tuple[str, str]]]:
    """Return (python_pkg -> (min_expr, safe_ver), js_pkg -> (min_expr, safe_ver))."""
    py_map = {k: (v[0], v[0].lstrip("<=")) for k, v in _VULN_PYTHON_PACKAGES.items()}
    js_map = {k: (v[0], v[0].lstrip("<=")) for k, v in _VULN_JS_PACKAGES.items()}
    return py_map, js_map


def _scan_dependencies(code: str, filename: str) -> list[dict[str, Any]]:
    """Scan requirements.txt or package.json for known vulnerable dependency versions."""
    findings: list[dict[str, Any]] = []
    meta = get_vuln_metadata("Vulnerable Dependency")
    lines = code.splitlines()

    if filename.lower().endswith(".json") or '"dependencies"' in code:
        try:
            data = json.loads(code)
            deps = {}
            for section in ("dependencies", "devDependencies"):
                if isinstance(data.get(section), dict):
                    deps.update(data[section])
            for pkg, ver_spec in deps.items():
                key = pkg.lower()
                if key in _VULN_JS_PACKAGES:
                    min_expr, cve_desc, fix_hint = _VULN_JS_PACKAGES[key]
                    if _is_version_below(str(ver_spec), min_expr):
                        line_no = next(
                            (i + 1 for i, ln in enumerate(lines) if f'"{pkg}"' in ln),
                            1,
                        )
                        findings.append(
                            {
                                "rule_id": f"DEP-NPM-{key.upper()}",
                                "title": f"Vulnerable npm package `{pkg}` ({ver_spec})",
                                "category": "Vulnerable Dependency",
                                "owasp_category": meta.owasp_category,
                                "cwe_id": meta.cwe_id,
                                "severity": "High",
                                "confidence": "High",
                                "scanner_source": "Dependency-Audit",
                                "line_number": line_no,
                                "end_line": line_no,
                                "code_snippet": lines[line_no - 1].strip() if lines else f'"{pkg}": "{ver_spec}"',
                                "what_is": f"{meta.what_is} Advisory: {cve_desc}",
                                "why_happens": meta.why_happens,
                                "how_exploit": meta.how_exploit,
                                "damage": meta.damage,
                                "prevention": meta.prevention,
                                "beginner_explanation": meta.beginner_explanation,
                                "suggested_fix": fix_hint,
                                "fix_explanation": cve_desc,
                            }
                        )
        except json.JSONDecodeError:
            pass
        return findings

    # requirements.txt parsing
    req_re = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*(?:==|<=|~=)\s*([0-9][A-Za-z0-9_.-]*)")
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = req_re.match(stripped)
        if not m:
            continue
        pkg, ver = m.group(1).lower(), m.group(2)
        if pkg in _VULN_PYTHON_PACKAGES:
            min_expr, cve_desc, fix_hint = _VULN_PYTHON_PACKAGES[pkg]
            if _is_version_below(ver, min_expr):
                findings.append(
                    {
                        "rule_id": f"DEP-PYPI-{pkg.upper()}",
                        "title": f"Vulnerable Python dependency `{pkg}=={ver}`",
                        "category": "Vulnerable Dependency",
                        "owasp_category": meta.owasp_category,
                        "cwe_id": meta.cwe_id,
                        "severity": "High",
                        "confidence": "High",
                        "scanner_source": "Dependency-Audit",
                        "line_number": idx,
                        "end_line": idx,
                        "code_snippet": stripped,
                        "what_is": f"{meta.what_is} Advisory: {cve_desc}",
                        "why_happens": meta.why_happens,
                        "how_exploit": meta.how_exploit,
                        "damage": meta.damage,
                        "prevention": meta.prevention,
                        "beginner_explanation": meta.beginner_explanation,
                        "suggested_fix": fix_hint,
                        "fix_explanation": cve_desc,
                    }
                )
    return findings


def _is_comment_line(line: str, language: str) -> bool:
    s = line.strip()
    if not s:
        return True
    if language in {"Python", "Ruby", "Shell"} and s.startswith("#"):
        return True
    if language in {"JavaScript", "TypeScript", "Java", "C", "C++", "C#", "Go", "Rust", "Kotlin", "PHP", "Swift"} and (
        s.startswith("//") or s.startswith("/*") or s.startswith("*")
    ):
        return True
    if language == "SQL" and s.startswith("--"):
        return True
    if language == "HTML" and s.startswith("<!--"):
        return True
    return False


def analyze_multi_language(code: str, language: str, filename: str = "") -> list[dict[str, Any]]:
    """Run Semgrep-style multi-language SAST patterns and dependency audits."""
    if not code.strip():
        return []

    if language == "Dependencies" or filename.lower().endswith(("requirements.txt", "package.json")):
        return _scan_dependencies(code, filename)

    findings: list[dict[str, Any]] = []
    lines = code.splitlines()
    max_line_len = 2000

    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line[:max_line_len]
        if _is_comment_line(line, language):
            continue

        for rule in _RULES:
            if language not in rule.languages and "*" not in rule.languages:
                continue
            if rule.exclude_if_matches and rule.exclude_if_matches.search(line):
                continue
            if rule.pattern.search(line):
                meta = get_vuln_metadata(rule.category)
                findings.append(
                    {
                        "rule_id": rule.rule_id,
                        "title": rule.title,
                        "category": rule.category,
                        "owasp_category": meta.owasp_category,
                        "cwe_id": meta.cwe_id,
                        "severity": rule.severity,
                        "confidence": rule.confidence,
                        "scanner_source": "MultiLang-SAST",
                        "line_number": idx,
                        "end_line": idx,
                        "code_snippet": line.rstrip(),
                        "what_is": meta.what_is,
                        "why_happens": meta.why_happens,
                        "how_exploit": meta.how_exploit,
                        "damage": meta.damage,
                        "prevention": meta.prevention,
                        "beginner_explanation": meta.beginner_explanation,
                        "suggested_fix": rule.suggested_fix,
                        "fix_explanation": rule.fix_explanation,
                    }
                )

    return findings
