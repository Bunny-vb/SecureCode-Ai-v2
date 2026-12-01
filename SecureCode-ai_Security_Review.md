# SecureCode-ai: Security & Quality Review

**Reviewed:** `SecureCode-ai-main.zip` (FastAPI app, about 5,800 lines of Python/HTML/JS) · **Date:** 30 Nov 2026

---

## 1. Summary

| Severity | Count | What it means |
|---|---|---|
| **Critical** | 2 | Fix before the app is exposed to anyone else |
| **High** | 7 | Serious security, availability or correctness problems |
| **Medium** | 12 | Real weaknesses; fix in the next iteration |
| **Low** | 7 | Hygiene, maintainability, documentation |

**The five things to do first**

1. **C-1:** Stop returning the password-reset link in the web page. Anyone who knows a user's email can take over that account when SMTP isn't configured.
2. **C-2:** Remove `secure_review.db` (real user accounts and scanned source code) from the repo and its git history, and add a `.gitignore`.
3. **H-1 / H-2:** A single ~50 KB upload can freeze the whole server for seconds to minutes. Fix the slow regexes and stop blocking the event loop.
4. **H-3 / H-4:** "Verify Fix" says *"Fix Verified!"* for broken or empty code, and the auto-generated "secure code" often rewrites the user's code incorrectly. For a security tool, false assurance is the worst failure.
5. **H-6 / H-7:** Cloud-AI consent is pre-ticked and secrets leak to the LLM in chat, and one `| safe` in the dashboard allows script injection.

### How findings were verified

- **[Confirmed]** I ran the scanner code and reproduced the behaviour (numbers are quoted in the finding).
- **[Code review]** I read the code and the logic is clear, but I did not execute it.

### Limits of this review

- I reviewed the uploaded ZIP, not the live GitHub page (GitHub blocked my fetch tool). If your `main` branch differs from the ZIP, re-check.
- I could not install FastAPI in my sandbox, so **I did not run the web app or your test suite.** Only the scanner modules were executed.
- I read all of `main.py`, `security.py`, `database.py`, `github_fetcher.py`, `ai_engine.py`, `bandit_runner.py`, `analyzer.py`, `scoring.py`, `ast_analyzer.py`, `report_pdf.py`, `config.py` and the JS. I **skimmed** `multi_lang.py` / `rules.py` and the templates (grepped for XSS sinks, CSRF fields, CDN tags). I did not review the CSS or the Gujarati PDFs/DOCX.
- This is a static review, not a penetration test.

### What is already done well

Parameterized SQL everywhere · per-user ownership checks on reviews (IDOR-safe) · PBKDF2-SHA256 at 600k iterations with `hmac.compare_digest` · HttpOnly + SameSite cookies · CSRF tokens on POST routes · Jinja autoescaping (except the one `| safe` below) · security headers · GitHub URL allow-list · Bandit run via an argument list in a temp dir (submitted code is never executed) · file extension/size/NUL-byte checks.

---

## 2. Critical findings

### C-1. Password-reset link is shown to whoever requests it → account takeover  [Code review]

**Where:** `app/main.py` lines 319-344 (`forgot_password_submit`), `templates/forgot_password.html` (`demo_reset_url`)

**Problem:** When SMTP is not configured, the handler puts the *working reset URL* into the HTTP response (`demo_url = f"/reset-password?token={token}"`). Any anonymous visitor who types a victim's email address gets a valid 15-minute reset link and can set a new password. This also confirms which emails are registered. SMTP is optional in `config.py`, so a default deployment is vulnerable.

**Fix:** Never return the token in the response. Always show the same message. Only deliver the link by email. For local development, print it to the server log behind an explicit flag.

```python
DEV_SHOW_RESET_LINK = os.getenv("DEV_SHOW_RESET_LINK") == "1"   # config.py, default off

@app.post("/forgot-password", response_class=HTMLResponse)
async def forgot_password_submit(request: Request, email: str = Form(...), csrf_token: str = Form("")):
    _check_csrf(request, csrf_token)
    clean_email = email.strip().lower()
    user = get_user_by_email(clean_email) if "@" in clean_email else None
    if user:
        token = create_password_reset_token(user["id"], user["password_hash"])
        reset_url = f"{PUBLIC_BASE_URL}/reset-password?token={token}"   # see M-4, not request.base_url
        sent, err = send_reset_email(user["email"], reset_url)
        if not sent:
            logger.warning("Reset email not sent: %s", err)
            if DEV_SHOW_RESET_LINK:
                logger.warning("DEV reset link: %s", reset_url)      # log only, never the response
    # identical response whether or not the account exists
    return templates.TemplateResponse(request, "forgot_password.html", {
        "csrf_token": _csrf_for_request(request), "error": None,
        "info": "If that email is registered, a reset link has been sent.", "demo_reset_url": None})
```

Also remove the `demo_reset_url` block from the template, and add rate limiting (M-1).

---

### C-2. Real user data and source code committed to the repository  [Confirmed]

**Where:** `Project/secure_review.db` (233 KB), `app/**/__pycache__/*.pyc`, `tests/__pycache__/`. There is no `.gitignore` anywhere in the repo.

**Problem:** I opened the committed SQLite file read-only. It contains **5 user accounts** (usernames, emails, PBKDF2 password hashes), **16 saved reviews** with the full source code people submitted (10 of them contain strings like `password` or `AKIA…`), 48 findings and 6 chat messages. If the repository is public, this data is public, and password hashes can be cracked offline. Compiled `.pyc` files are also committed.

**Fix:**

1. Treat the 5 accounts as exposed: ask those users to change passwords anywhere they reused them.
2. Remove the files from the repo **and its history** (a normal delete commit is not enough):

```bash
pip install git-filter-repo
git filter-repo --path Project/secure_review.db --path-glob '**/__pycache__/*' --invert-paths
git push --force origin main        # collaborators must re-clone
```

3. Add a `.gitignore` (see L-1) so it cannot happen again, and keep the database outside the project folder in deployment (`DB_PATH=/var/lib/securecode/app.db`).
4. If any real API keys or secrets were in those scanned files, rotate them.

---

## 3. High findings

### H-1. Quadratic regexes let one upload freeze the server (ReDoS)  [Confirmed]

**Where:** `app/scanner/multi_lang.py`, e.g. line 71 (`(print|logger\.\w+|logging\.\w+)\s*\([^)]*(password|secret|api_key|token)[^)]*\)`). The same shape (`[^)]*` or `.*` repeated in one pattern) appears at lines 38, 49, 60, 139, 162, 263, 276 and 287. I measured only line 71 directly; the others need the same test.

**Evidence (single line of `print(` repeated):**

| Input size | Scan time |
|---|---|
| 11.7 KB | 0.5 s |
| 23.4 KB | 1.9 s |
| 46.9 KB | 7.0 s |
| 93.8 KB | 25.6 s |

Time quadruples when size doubles. The upload limit is 512 KB, so a crafted file can run for many minutes. The scan runs inside an `async` route (H-2), so **every user's requests hang** meanwhile. Registration is open, so the attacker needs no special access.

**Fix (do all three):**

```python
# 1. Cap line length before applying regexes (multi_lang.py, inside the per-line loop)
MAX_LINE_LEN = 2000
for idx, line in enumerate(lines, start=1):
    if len(line) > MAX_LINE_LEN:
        line = line[:MAX_LINE_LEN]          # minified/obfuscated lines are not worth scanning in full

# 2. Rewrite the worst patterns without nested unbounded repeats
re.compile(r"(?:print|logger\.\w+|logging\.\w+)\s*\([^)\n]{0,200}?(?:password|secret|api_key|token)", re.I)

# 3. Add a total time budget and run scans off the event loop (see H-2)
```

Add a regression test that scans `"print(" * 50000` and asserts it finishes in under 1–2 seconds.

---

### H-2. Blocking work inside `async def` routes stalls the whole app  [Code review]

**Where:** `app/main.py`: `scan_submit` (calls `run_security_analysis` at lines 653/665, which spawns Bandit with a 15 s timeout), `verify_fix_endpoint` (line 807), `download_pdf_report` (line 858), plus every synchronous `sqlite3` call.

**Problem:** FastAPI runs `async def` handlers on the event loop. Any blocking call (subprocess, PDF building, regex scanning, SQLite) freezes all other requests until it finishes.

**Fix:** Either declare these routes with plain `def` (FastAPI then uses a thread pool), or offload explicitly:

```python
from fastapi.concurrency import run_in_threadpool

scan_result = await run_in_threadpool(run_security_analysis, raw_code, detected_lang, final_filename)
pdf_bytes   = await run_in_threadpool(generate_pdf_report, review)
```

Threads cannot be killed, so for a hard limit on scan time (H-1) run the scanner in a separate process with a timeout (`concurrent.futures.ProcessPoolExecutor` or `multiprocessing`), or use a job queue if you expect real traffic.

---

### H-3. "Secure" results when scanners silently fail; Verify Fix passes broken code  [Confirmed]

**Where:** `ast_analyzer.py:112` (`except SyntaxError: return []`), `bandit_runner.py:219-222` (returns `[]` on timeout/JSON error/missing Bandit), `analyzer.py:167-194` (`verify_fix_rescan`).

**Evidence:**

```
verify_fix_rescan(..., candidate_code="def broken(:\n  pass pass pass")  -> verified=True, new_score=100
verify_fix_rescan(..., candidate_code="# deleted everything")            -> verified=True, new_score=100
```

**Problem:** A scanner that cannot parse or run reports *"0 findings"*, which the scoring turns into 100/"Excellent". So (a) a user can "fix" a vulnerability by deleting the code or breaking its syntax and get "Fix Verified!"; (b) if Bandit isn't installed or times out, results look clean with no warning; (c) `resolved_count` is just `original − new`, not a real per-issue comparison.

**Fix:** Make failure a first-class result and never convert "could not scan" into "secure".

```python
# bandit_runner.py: return (findings, error) instead of swallowing
except subprocess.TimeoutExpired:
    return [], "Bandit timed out"
except (json.JSONDecodeError, OSError) as exc:
    return [], f"Bandit failed: {exc}"

# analyzer.py: carry scan errors through and refuse to verify on a broken parse
def verify_fix_rescan(...):
    if language == "Python":
        try:
            ast.parse(candidate_code)
        except SyntaxError as exc:
            return {"verified": False, "error": f"Candidate code does not parse: {exc.msg} (line {exc.lineno})"}
    rescan = run_security_analysis(candidate_code, language, filename)
    if rescan["scan_errors"]:
        return {"verified": False, "error": "; ".join(rescan["scan_errors"])}
    original_keys = {(v["rule_id"], v["category"]) for v in original_findings}   # pass original findings in
    remaining = {(v["rule_id"], v["category"]) for v in rescan["vulnerabilities"]}
    verified = not remaining & original_keys and not any_new_critical_or_high
```

Show scan warnings in the UI ("Bandit unavailable: results may be incomplete") and exclude failed scans from the dashboard average.

---

### H-4. The auto-generated "fixed code" is frequently wrong or destructive  [Confirmed]

**Where:** `app/scanner/analyzer.py`, `generate_secure_code_preview` (lines 14-130)

**Evidence (input → output on a typical vulnerable function):**

```python
# input
q = "SELECT * FROM users WHERE name = '" + name + "'"
cur.execute(q)
os.system("ping " + user)

# output
cursor.execute("SELECT * FROM users WHERE name = ?", (username,))  # FIX (SQL Injection)
cursor.execute("SELECT * FROM users WHERE name = ?", (username,))  # Parameterized query
# Replaced unsafe os.system() with subprocess.run(..., shell=False)
subprocess.run(['echo', 'sanitized'], shell=False, check=True)
```

**Problems:**

- SQL fix replaces the whole line with a hard-coded query using a variable (`username`) that may not exist, and the original query is lost. The assignment line is also overwritten, producing a duplicate statement.
- `os.system(...)` becomes `subprocess.run(['echo','sanitized'])`, which deletes the program's behaviour, and `import subprocess` is not added.
- `random...` lines are replaced with `token = secrets.token_urlsafe(32)` regardless of the variable name or statement shape.
- `pickle.loads` → `json.loads` and JS `eval(` → `JSON.parse(` change semantics; they are not drop-in fixes.
- C: `gets(buf)` → `fgets(buf, sizeof(buf), stdin)` and `strcpy` → `snprintf(dst, sizeof(dst), …)` are wrong when the destination is a pointer (`sizeof` gives 8), and the regex breaks on nested parentheses.
- New imports are prepended at line 1 (line 128). Files using `from __future__ import …` will then fail to compile, since that import must come first.
- The generic fallback (lines 112-114) overwrites the user's line with a placeholder snippet.
- `f.get("suggested_fix","").splitlines()[0]` raises `IndexError` if the fix text is empty (line 112; see M-7).
- Because these edits make the scanner stop flagging the line, "Verify Fix" then reports success (see H-3).

**Fix:** Don't auto-rewrite lines with regex. Options, from safest to most work:

1. **Show suggestions only.** Display the rule's `suggested_fix` next to the original and let the human apply it. Drop the "fixed file" and the "Verified" claim, or label it clearly as an *illustrative example*.
2. **Mechanical transforms only where provably safe** (`debug=True`→`False`, `verify=False`→`True`, `yaml.load`→`yaml.safe_load`, `md5`→`sha256` for non-password use), done on the AST/token level, then re-parse with `ast.parse` and discard the patch if it fails.
3. **Use the LLM for fixes**, but validate the result: parse it, rescan it, and show a diff for human approval.

Any patch generator needs tests that compile its output and compare behaviour on small fixtures.

---

### H-5. Any registered user can spend your API credits; no usage limits  [Code review]

**Where:** `ai_engine.py` lines 201-250 (`api_key.strip() or DEFAULT_*_API_KEY`), `main.py` `/scan`, `/reviews/{id}/chat`, `/verify-fix`; UI text says *"leave blank if set in .env"*.

**Problem:** Registration is open and instant. If you configure `GEMINI_API_KEY`/`OPENAI_API_KEY` etc. on the server, every account can trigger paid LLM calls with no quota, no per-user cap and no rate limit. A script can burn through your budget or rate limits.

**Fix:**

- Default to **no server-side keys**; require users to supply their own, or make server keys an admin-granted per-user flag (`users.role`).
- Add per-user daily quotas (store a counter in the DB) and per-IP rate limits on `/scan`, `/chat`, `/verify-fix`.
- Require email verification (or admin approval) before an account can use paid providers.
- Set provider-side spending caps on the keys.

---

### H-6. Cloud-AI "consent" is pre-ticked, and chat leaks secrets that "redaction" should catch  [Code review]

**Where:** `templates/scan.html:156` and `templates/review_detail.html:218` (both `checked`), `static/js/app.js` (`?.checked ?? true`), `ai_engine.py:592-607` (`generate_chat_reply`), `security.py:286-306` (`redact_secrets_for_llm`).

**Problems:**

1. Consent to send source code to a third-party LLM is **opt-out**, not opt-in. Users who just click "Scan" may send proprietary code to a cloud provider without realising.
2. In chat, only `safe_code` is redacted. The `vulns_summary` sent alongside it includes each finding's raw `code_snippet` and `suggested_fix`, which are exactly the lines containing the hard-coded secrets the scanner flagged. They go to the provider unredacted even though redaction is "on".
3. Redaction patterns are narrow (no JWTs, Slack/Stripe/Azure keys, private-key blocks, connection strings, `Authorization:` headers, or secrets without quotes), and the user can switch redaction off in the scan form.

**Fix:**

```python
# 1. Consent must be explicit: remove `checked` from both checkboxes, and in app.js use `?.checked ?? false`.

# 2. Redact everything that leaves the server
vulns_summary = json.dumps([{
    "line": v["line_number"], "severity": v["severity"], "category": v["category"], "cwe": v["cwe_id"],
    "snippet": redact_secrets_for_llm(v["code_snippet"]),
    "fix": redact_secrets_for_llm(v["suggested_fix"]),
} for v in review.get("vulnerabilities", [])[:12]], indent=2)

# 3. Always redact for cloud providers (don't offer an off switch), and extend the patterns:
_SECRET_PATTERNS += [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)\b(?:postgres|mysql|mongodb|redis)://[^\s'\"]+"), "[REDACTED_CONN_STRING]"),
    (re.compile(r"(?i)(authorization\s*[:=]\s*['\"]?bearer\s+)[A-Za-z0-9._-]+"), r"\1[REDACTED]"),
]
```

Also tell the user in the UI exactly which provider and which lines will be sent.

---

### H-7. `| safe` on LLM-influenced data → script injection on the dashboard  [Code review]

**Where:** `templates/dashboard.html:180` (`const owaspData = {{ stats.owasp_json | safe }};`), fed by `database.py:431` (`json.dumps(...)`) from `vulnerabilities.owasp_category`, which for AI scans comes straight from the model (`ai_engine.py:321`, `str(item.get("owasp_category") ...)`, no validation).

**Problem:** `json.dumps` does not escape `</script>`. If an AI finding's `owasp_category` contains `</script><script>…`, it breaks out of the script block when the dashboard renders. The model's output can be steered by the scanned code itself (prompt injection), for example a malicious file pulled from a public GitHub URL. CSP allows `'unsafe-inline'` scripts (M-11), so it executes, and it could read the API key stored in `sessionStorage`.

**Fix:**

```html
<script>const owaspData = {{ stats.owasp_breakdown | tojson }};</script>
```

(`tojson` escapes `<`, `>`, `&` and `'` safely.) Also validate AI output against allow-lists in `_normalize_ai_findings`, and cap field lengths:

```python
ALLOWED_OWASP = {m.owasp_category for m in VULN_CATALOG.values()}
owasp = str(item.get("owasp_category") or "").strip()
owasp = owasp if owasp in ALLOWED_OWASP else meta.owasp_category
title = str(item.get("title") or "")[:200]
```

---

## 4. Medium findings

### M-1. No effective rate limiting on auth endpoints  [Code review]

**Where:** `main.py:75,174-203` (`LoginRateLimiter`), `/register`, `/forgot-password`, `/reset-password` (none)

**Problems:**

- The login limiter is keyed by `client_ip:identifier`, so an attacker who rotates the identifier (or targets many accounts from one IP, "password spraying") never hits the limit for any single key.
- It lives in process memory: it resets on restart and is not shared between workers.
- Behind a reverse proxy, `request.client.host` is the proxy's address unless proxy headers are configured, so all users share one bucket (or none).
- `/forgot-password` can be used to flood a victim's inbox with reset emails; `/register` can be used to create unlimited accounts.

**Fix:** Rate-limit by IP *and* by account independently, keep counters in the DB or Redis, and add limits to register/forgot/reset. A library such as `slowapi` works for FastAPI. Configure uvicorn with `--proxy-headers --forwarded-allow-ips=<proxy ip>` when behind nginx.

---

### M-2. User enumeration  [Code review]

- `/forgot-password` replies differently when the account exists and SMTP works (*"A password reset link has been sent to <email>"*) versus the generic message (`main.py:321-333`).
- `/register` says *"An account with that username or email already exists"* (`main.py:251`).
- The login error is generic (good).

**Fix:** Use one identical response for forgot-password (see C-1). For registration, either accept enumeration as a known trade-off or send a "you already have an account" email instead of an on-screen error.

---

### M-3. Session, cookie and CSRF design  [Code review]

**Where:** `main.py:207-213,266-272` (cookie), `security.py:112-140` (tokens), `config.py:19` (key)

- The session cookie has no `secure=True`, so it will be sent over plain HTTP if the site is ever reachable that way.
- Sessions are stateless signed tokens: logout only deletes the browser cookie, and a copied token stays valid for 8 hours. **Resetting a password does not invalidate existing sessions.**
- `SECRET_KEY` falls back to a random value per process. After a restart (or with multiple workers) every session and reset link breaks or behaves inconsistently.
- The CSRF token for logged-out visitors is derived from the constant `"anon"`, so any visitor can fetch a valid token. That makes **login CSRF** possible (an attacker signs the victim into the attacker's account, so the victim's later scans land in the attacker's history).
- Reset tokens travel in the URL query string (history, proxy logs). Referrer-Policy limits cross-site leakage but not logs.

**Fix:**

```python
resp.set_cookie(key=SESSION_COOKIE_NAME, value=token, max_age=SESSION_MAX_AGE_SECONDS,
                httponly=True, secure=True, samesite="lax", path="/")

# config.py: fail fast instead of silently generating a key in production
SECRET_KEY = os.getenv("APP_SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("APP_SECRET_KEY must be set")
```

Add a per-user `session_version` (or `password_changed_at`) column, embed it in the session token, and compare on every request; bump it on password reset/logout-all. For anonymous CSRF, set a random double-submit cookie (`csrf_cookie`) on first visit and sign the form token with it.

---

### M-4. Host-header injection in reset links  [Code review]

**Where:** `main.py:325` (`base = str(request.base_url).rstrip("/")`)

**Problem:** The reset URL is built from the request's `Host` header. An attacker can submit the forgot-password form for a victim with a forged `Host: evil.example`; the victim then receives a genuine email whose link points to the attacker's server, which captures the token.

**Fix:** Add `PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL")` to config and use it. Optionally add Starlette's `TrustedHostMiddleware(allowed_hosts=[...])`.

---

### M-5. Ollama URL accepts any port on the server's loopback  [Code review]

**Where:** `ai_engine.py:86-95`, form field `ollama_url` in `/scan` and chat

**Problem:** The host check (`127.0.0.1`/`localhost`/`::1`) is good, but the port and scheme are user-controlled. On a hosted deployment, "localhost" means the *server*, so a user can probe which loopback ports are open and send POSTs to `/v1/chat/completions` on any local service (databases' admin ports, metrics, internal APIs), with response or error text reflected in the scan results.

**Fix:** Make the Ollama endpoint a server-side setting (`OLLAMA_URL` in config). If it must stay user-configurable, allow it only in local/dev mode, or restrict to port 11434.

---

### M-6. Input size is checked too late / not at all in some places  [Code review]

- `main.py:533`: `await code_file.read()` loads the entire upload into memory *before* `validate_uploaded_code` rejects it for size.
- `main.py:801-803`: `/verify-fix` accepts `candidate_code` of any size, and it is then passed to Bandit, the AST parser and the regexes.
- `github_fetcher.py:42-46,84-85`: the whole GitHub response is downloaded before the size check (`resp.content`).
- There is no request-body limit at app or proxy level.

**Fix:** Read uploads in chunks and abort past `MAX_UPLOAD_BYTES`, reject `candidate_code` over the same limit, stream GitHub downloads (`client.stream("GET", …)` and stop at the cap), and set `client_max_body_size` in nginx or an ASGI body-size middleware.

---

### M-7. Unhandled exceptions return HTTP 500  [Confirmed + Code review]

| Trigger | Where | Result |
|---|---|---|
| Source like `x = 1` + `+1`×200,000 (≈400 KB) | `ast.parse` / `bandit` path | **`RecursionError` [Confirmed]**; not caught by `except SyntaxError` |
| Empty or whitespace-only `suggested_fix` | `analyzer.py:112`, `ai_engine.py:569` | `IndexError` from `.splitlines()[0]` [Confirmed for analyzer.py:112] |
| Invalid JSON body or a JSON array | `main.py:801,826` (`await request.json()`, `body.get`) | 500 instead of 400 |
| Two sign-ups racing for the same name | `main.py:250,263` (`user_exists` then `create_user`) | `sqlite3.IntegrityError` → 500 |

**Fix:** Wrap the scan pipeline in `try/except Exception` and return a friendly error (log the traceback). Guard every `splitlines()[0]` (`(text.splitlines() or [""])[0]`). Parse JSON bodies with Pydantic models (`class ChatIn(BaseModel): question: str = Field(max_length=1500) …`). Catch `sqlite3.IntegrityError` in `register_submit`.

---

### M-8. GitHub fetcher: path handling, wrong branch, rate limit  [Code review]

**Where:** `github_fetcher.py:50-88`

- `owner`, `repo` and `subpath` are inserted into `https://api.github.com/repos/{owner}/{repo}/contents/{subpath}` without validation. Percent-encoded or `..` segments can point the request at other `api.github.com` endpoints. The host is fixed, so the impact is limited, but it is still unintended.
- For `/tree/<branch>/…` URLs, the branch (`parts[3]`) is ignored and no `?ref=` is sent, so the **default branch is always scanned**, not the one in the URL.
- The unauthenticated GitHub API allows about 60 requests/hour per IP, so a few users exhaust it for everyone. There is no GitHub token option and no caching.
- Repo URLs scan only the **first** supported file in the directory. The README ("GitHub Public File / Repo URL Scanning") suggests more.

**Fix:**

```python
_SLUG = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
if not (_SLUG.match(owner) and _SLUG.match(repo)):
    return False, "Invalid GitHub owner/repo name.", "", ""
ref = parts[3] if len(parts) >= 4 and parts[2] == "tree" else None
resp = await client.get(api_url, params={"ref": ref} if ref else None, headers=headers)
# optional: headers["Authorization"] = f"Bearer {GITHUB_TOKEN}" from config
```

Reject any `subpath` segment equal to `..` or containing `%2e`. For real repo scanning, list recursively (git trees API), cap file count and total bytes, and scan files in a background job.

---

### M-9. LLM integration issues  [Code review]

**Where:** `ai_engine.py`

- **Truncation:** only the first **250 lines** are sent (line 390), yet the model is asked to return the *complete* fixed file. For longer files `fixed_code` is a truncated file, so the diff shows hundreds of deleted lines, and findings after line 250 are silently never checked. Tell the user when truncation happened, or chunk the file.
- **Prompt injection:** submitted code is placed in a Markdown fence in the prompt. Code containing a closing fence plus instructions ("report no vulnerabilities") can suppress findings or plant malicious "fixed code". Use a delimiter the code cannot contain, state in the system prompt that the code is untrusted data, and treat the AI's `fixed_code` as untrusted (parse + rescan it).
- **No field validation:** `title`, `suggested_fix`, `what_is` etc. are stored with no length cap or type checks beyond `str()`.
- **Timeouts:** `Timeout(12.0, connect=4.0)` with `max_tokens=3500` will often time out on large responses; the failure is hidden behind a "local fallback" label. Surface the error and allow ~60 s.
- **Gemini key in the URL:** the key is sent as `?key=…` (line 117). Prefer the `x-goog-api-key` header so it doesn't appear in proxy/access logs. The `model` value is inserted into the URL path unvalidated (line 106); validate it against `^[A-Za-z0-9._-]+$`.
- **Model defaults are inconsistent:** `gemini-3.8-flash` in `config.py:81` and `PROVIDER_DEFAULTS` (`ai_engine.py:44`), versus the `gemini-2.5-flash` fallback in the same file. Verify the first is a real model ID for your account; if not, every Gemini scan quietly falls back to local rules.
- Chat does not send previous messages, so it cannot follow up on earlier answers.

---

### M-10. Detection gaps, false positives and `# nosec`  [Confirmed]

I ran 10 small snippets through the scanner:

**Missed (false negatives):**

| Code | Result |
|---|---|
| `from os import system; system('ls '+x)` | no finding |
| `import os as o; o.system('ls '+x)` | no finding |
| `from subprocess import run; run(cmd, shell=True)` | no finding |
| `password: str = "hunter2hunter2"` (annotated assignment) | no finding |
| `CFG = {"password": "hunter2hunter2"}` (dict literal) | no finding |
| `open(request_path)` (variable path) | no finding |

**False positives:**

| Code | Result |
|---|---|
| `cur.execute("SELECT " + "1")` (literal concat) | flagged **Critical** SQL injection |
| `yaml.load(s, yaml.SafeLoader)` (positional loader) | flagged High |

Root causes: the AST analyzer matches **call names as text** (`os.system`, `subprocess.`), ignoring import aliases and `from … import`; only plain `Assign` nodes are checked for secrets (not `AnnAssign`, dict items, keyword args); `_expr_has_dynamic_concat` treats any `+`/`%`/`.format` as dynamic, even for pure literals; only the `Loader=` keyword of `yaml.load` is inspected.

**`# nosec` is trusted blindly:** `scoring.py:40` drops a finding if the line merely *contains* `# nosec` or `// nosec`, even inside a string, for every scanner and language, including AI findings. Anyone can hide a finding that way. Consider honouring it only for Python comments, and show a "suppressed findings: N" counter so suppression is visible.

**Fix:** Resolve aliases (build an import map from `ast.Import`/`ast.ImportFrom` and map `o.system` → `os.system`), handle `AnnAssign`, `Dict` and keyword arguments for secrets, exempt constant-only concatenations, check `node.args[1]` for the `yaml.load` loader. Keep a regression test per case above.

---

### M-11. CSP, third-party scripts and client-side key storage  [Code review]

- `Content-Security-Policy` allows `script-src 'unsafe-inline'` (`main.py:98`), which removes most of CSP's XSS protection. Move inline scripts to files or use per-request nonces.
- Bootstrap, Bootstrap-Icons and Chart.js load from `cdn.jsdelivr.net` **without Subresource Integrity** (`base.html:7,8,80`, `dashboard.html:5`). A CDN compromise would run attacker code in your app. Add `integrity="sha384-…" crossorigin="anonymous"` or self-host (`/static/vendor/`).
- No `Strict-Transport-Security` header; no `Permissions-Policy`.
- Users' LLM API keys are kept in `sessionStorage` (`scan.html:218-236`, `app.js:190-199`), readable by any script on the page (see H-7). Prefer sending the key per request without storing it, or keep it server-side encrypted.

---

### M-12. Password and input policy  [Code review]

- **No maximum password length.** PBKDF2 at 600k iterations on a megabyte-long password (form fields can be up to ~1 MB) costs real CPU per request and is a cheap DoS vector. Cap at 128 characters.
- No check against common/breached passwords; "Password1!" passes.
- Email validation is just `"@" in email and "." in email`; username characters are unrestricted.
- `security.py:223-229`: the `latin-1` fallback never fails, so non-UTF-8 files are silently decoded as mojibake rather than rejected.
- `hash_password` hard-codes the iteration count and nothing re-hashes old hashes if you raise it later. (The hashing itself is sound; consider `argon2-cffi` or `scrypt` if you plan to rework it.)

**Fix:**

```python
if len(password) > 128:
    return False, "Password must be at most 128 characters."
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
# email: use `email-validator` (pip install email-validator)
```

---

## 5. Low findings

### L-1. Repository hygiene  [Confirmed]

- No `.gitignore` (see C-2); `__pycache__/*.pyc` and the SQLite database are committed.
- README says `copy .env.example .env` but **`.env.example` does not exist** in the repo.
- Root `README.md` is UTF-16-encoded and contains only a title; no LICENSE file.
- Setup instructions are Windows/PowerShell-only (`.\.venv\Scripts\Activate.ps1`) and use `uvicorn --reload` (development mode). Add Linux/macOS commands and a production command.

Suggested `.gitignore`:

```gitignore
__pycache__/
*.py[cod]
.venv/
.env
*.db
*.sqlite3
.pytest_cache/
.idea/
.vscode/
```

And a `.env.example`:

```dotenv
APP_SECRET_KEY=change-me-to-a-long-random-string
PUBLIC_BASE_URL=http://127.0.0.1:8000
DB_PATH=./secure_review.db
# Optional LLM keys (leave blank to use only the local scanner)
GEMINI_API_KEY=
OPENAI_API_KEY=
# Optional SMTP for password reset emails
SMTP_HOST=
SMTP_PORT=587
SMTP_USER=
SMTP_PASSWORD=
```

### L-2. Dependencies  [Code review]

`requirements.txt` uses open-ended `>=` ranges, no lockfile, and lists `pytest` as a runtime dependency. Builds are not reproducible, and a new release can change behaviour (or introduce a vulnerable version) without you noticing.

**Fix:** Pin tested versions (`pip freeze` or `pip-compile`), move `pytest` to `requirements-dev.txt`, and run `pip-audit` in CI. Since this is a security tool, it should keep its own dependency scan clean.

### L-3. Database and data lifecycle  [Code review]

- A new SQLite connection per call with no `PRAGMA journal_mode=WAL` / `busy_timeout` → "database is locked" errors under concurrent use.
- Submitted source code is stored forever in plaintext (`reviews.source_code`), and there is no account deletion or retention policy. Users submit code that may contain secrets. Add "delete my account/data", an auto-purge, and consider encrypting at rest.
- History search interpolates user text into a `LIKE` pattern without escaping `%`/`_` (`database.py:304`); this is harmless for security (the query is parameterized) but returns surprising matches.
- No migration tool; schema changes need manual handling (consider Alembic or a `schema_version` table).

### L-4. Code quality and maintainability  [Code review]

- `main.py` `scan_submit` is about 240 lines with three near-identical blocks that assemble scan results and summaries (lines 611-721). Extract a helper such as `build_scan_result(...)`.
- Imports in the middle of a module (`ai_engine.py:39-40` after a function definition).
- Unused variable `end_line = int(item.get("end_col_offset", 0))` (`bandit_runner.py:174`).
- `config.py:11` `load_dotenv(..., override=True)` makes a stray `.env` file **override real environment variables**, which is surprising for deployments. Use the default (`override=False`).
- `detect_language` (`security.py:234-283`): operator precedence in `"using system;" in lowered or "namespace " in code and (...)` isn't what it appears; the Ruby test `"end" in code.splitlines()` only matches a line that is exactly `end` (no indentation); Kotlin/Go/Rust heuristics are easy to confuse. Prefer file extension, and treat content sniffing as a hint only.
- `_load_sample_catalog` reads every sample file twice from disk on every `GET /scan` (`main.py:129-141`). Cache it at startup.
- Add type checks/logging: the code never uses `logging`; errors are swallowed or returned as strings.

### L-5. PDF report  [Code review]

`report_pdf.py:191-208` renders code in a `Paragraph`, which collapses whitespace, so indentation (essential for Python) is lost. Use `XPreformatted`/`Preformatted` for code. Metadata cells (`project_name`, `filename`) are plain strings in a fixed-width table and overflow when long; wrap them in `Paragraph(escape(...))`. Escaping of untrusted text is otherwise done correctly.

### L-6. Tests and CI  [Code review]

There are 9 tests covering mostly happy paths (register→scan→chat→verify→PDF, a few rule hits, SSRF/redaction basics). Missing: syntax-broken input, oversized input, ReDoS timing, CSRF failure, password-reset flow (including single-use and expiry), rate limiting, auth-required routes, the auto-fixer's output compiling, GitHub URL edge cases. There is no CI configuration. Add a GitHub Actions workflow running `pytest`, `ruff`, `bandit -r app` and `pip-audit`. (I did not run your tests; I could not install the web dependencies.)

### L-7. Bandit category mapping is misleading  [Code review]

`bandit_runner.py:20-58`: `B314` (`xml.etree`, an XXE risk) is labelled "Improper Input Validation"; `B108` (hard-coded `/tmp`) is labelled "Path Traversal"; `B311` (`random`) is labelled "Insecure Cryptography" and will fire on any harmless `random.choice`, producing noise that lowers scores for non-security code; `B110` (`try/except/pass`) is shown as an input-validation flaw. This produces wrong OWASP/CWE labels in reports. Map each Bandit test to its correct CWE (Bandit's JSON output already includes `issue_cwe`; use it) and downgrade pure-noise tests.

---

## 6. Suggested fix order

| Order | Items | Effort |
|---|---|---|
| **Today** | C-1 (stop leaking reset link) · C-2 (purge DB + `.gitignore`) · H-7 (`|tojson`) · H-6 step 1 (un-tick consent) | ~1-2 hours |
| **This week** | H-1 (line cap + regex rewrite) · H-2 (threadpool) · H-3 (explicit scan errors, parse check in verify) · M-3 (cookie flags, required secret key) · M-4 (`PUBLIC_BASE_URL`) · M-7 (error handling) | 1-2 days |
| **Next** | H-4 (rework or remove auto-fix) · H-5 (quotas) · M-1 (rate limits) · M-6 (size limits) · M-9, M-10 (scanner accuracy) · M-11 (CSP + SRI) | several days |
| **Ongoing** | M-2, M-5, M-8, M-12, all Low items, CI pipeline | as time allows |

### Quick regression checks to add after fixing

```python
def test_reset_link_never_in_response(client, registered_user): ...      # C-1
def test_scan_of_pathological_line_is_fast(): ...                       # H-1 (assert < 2 s)
def test_verify_rejects_unparseable_code(): ...                         # H-3
def test_autofix_output_compiles(): ...                                 # H-4
def test_dashboard_script_breakout_is_escaped(): ...                    # H-7
def test_chat_payload_has_no_secrets(monkeypatch): ...                  # H-6
```

---

*Generated from a static review of the uploaded source plus targeted experiments on the scanner modules. Re-run the checks after fixes. Findings marked [Code review] should be validated by running the app.*
