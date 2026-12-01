# SecureCode AI — AI-Powered Secure Code Review Assistant

A full-stack cybersecurity web application built with **Python, FastAPI, Bandit, Python AST, Multi-Language SAST, SQLite, ReportLab, and Hybrid AI** (Local SAST + optional Gemini, OpenAI, Groq, OpenRouter, or local Ollama).

## Key Features

- **Secure Authentication:** Registration, case-sensitive login, logout, PBKDF2-HMAC-SHA256 hashing (600,000 iterations), rate limiting, HttpOnly + SameSite signed session cookies, session invalidation on password reset, and CSRF protection.
- **Multi-Layer Static Analysis (Zero Code Execution):**
  - **Bandit** isolated subprocess scanner with timeout and status tracking.
  - **Python AST Security Engine** with import-alias tracking for SQLi, command injection, `eval`/`exec`, `pickle`/`yaml.load`, hardcoded secrets, weak hashes, disabled TLS verification, and path traversal.
  - **Multi-Language SAST Rules** for 15+ languages (Python, JS/TS, Java, C/C++, PHP, C#, Go, Ruby, Rust, Kotlin, SQL, HTML, Shell) and **Dependency Audit** (`requirements.txt` / `package.json`).
- **Deterministic OWASP Scoring (0–100):** Severity breakdown and code quality rating.
- **Interactive Remediation & Verification:** Before/after unified diff, syntax-checked Fix Verification rescan, and context-aware AI Security Chatbot.
- **Downloadable PDF Reports:** Generated dynamically via ReportLab.
- **SSRF-Protected GitHub URL Scanning:** Allowlisted `https://github.com` and `https://raw.githubusercontent.com` URLs with streaming size caps.

---

## Local Setup

### Windows (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
copy .env.example .env
pytest -v --basetemp=.tmp_pytest
uvicorn app.main:app --reload --port 8000
```

### Linux / macOS
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
pytest -v
uvicorn app.main:app --reload --port 8000
```

Open `http://127.0.0.1:8000` in your browser.

---

## Upload to GitHub

1. Confirm `.env` and `secure_review.db` are **not** staged (`git status` should not show them, as `.gitignore` excludes them).
2. Stage, commit, and push to GitHub:
```bash
git add .
git commit -m "Deploy-ready SecureCode AI app with security fixes and Render config"
git push -u origin main
```

---

## Deploy on Render (Free Web Service)

> **Important:** SecureCode AI is a Python FastAPI backend (not a static HTML site), so deploy it on Render as a **Web Service** (`render.yaml` is already included).

1. Go to [https://dashboard.render.com](https://dashboard.render.com) and sign in with GitHub.
2. Click **New +** -> **Web Service** (or **Blueprint** to auto-import `render.yaml`).
3. Select your GitHub repository (`Bunny-vb/Project`).
4. Verify these settings:
   - **Runtime:** `Python 3`
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `uvicorn app.main:app --host 0.0.0.0 --port $PORT --proxy-headers --forwarded-allow-ips=*`
   - **Health Check Path:** `/login`
5. Add **Environment Variables** in Render (if not using Blueprint):
   - `APP_ENV` = `production`
   - `APP_SECRET_KEY` = *(click Generate)*
   - `COOKIE_SECURE` = `1`
   - `GEMINI_API_KEY` = *(optional — paste only if you want server-side Gemini enabled)*
   - `LLM_MODEL` = `gemini-3.5-flash-lite`
6. Click **Create Web Service**. Once live, open `https://<your-service>.onrender.com/login`.

> **Note about SQLite on Render Free Tier:** Free instances use ephemeral local storage, so `secure_review.db` resets on redeploy unless you attach a Render Persistent Disk (`DB_PATH=/var/data/secure_review.db`).
