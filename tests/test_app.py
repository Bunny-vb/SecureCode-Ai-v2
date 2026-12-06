"""End-to-end integration tests for FastAPI routes, auth, IDOR isolation, chat, fix verify, and PDF."""

from pathlib import Path
from fastapi.testclient import TestClient

from app import config, database
from app.main import app


def _setup_isolated_db(tmp_path: Path):
    test_db = tmp_path / "test_app.db"
    config.DB_PATH = test_db
    database.DB_PATH = test_db
    database.init_db(test_db)
    return test_db


def _extract_csrf(html: str) -> str:
    import re
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert m, "CSRF token missing from HTML form"
    return m.group(1)


def test_full_user_workflow_register_scan_chat_verify_pdf_and_idor(tmp_path):
    _setup_isolated_db(tmp_path)
    client = TestClient(app)

    # 1. Register user A
    reg_page = client.get("/register")
    assert reg_page.status_code == 200
    csrf = _extract_csrf(reg_page.text)

    resp = client.post(
        "/register",
        data={
            "username": "alice_sec",
            "email": "alice@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
            "csrf_token": csrf,
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert "Security Overview Dashboard" in resp.text

    # 2. Submit a vulnerable Python scan
    scan_page = client.get("/scan")
    assert scan_page.status_code == 200
    csrf = _extract_csrf(scan_page.text)

    vuln_code = (
        "import sqlite3\n"
        "def find(u):\n"
        "    cur.execute('SELECT * FROM users WHERE name=' + u)\n"
    )
    scan_resp = client.post(
        "/scan",
        data={
            "project_name": "Campus Portal",
            "filename_hint": "auth.py",
            "language": "Python",
            "code_text": vuln_code,
            "ai_provider": "local",
            "csrf_token": csrf,
        },
        follow_redirects=True,
    )
    assert scan_resp.status_code == 200
    assert "Campus Portal" in scan_resp.text
    assert "SQL Injection" in scan_resp.text
    assert (" AM" in scan_resp.text or " PM" in scan_resp.text)

    review_id = int(str(scan_resp.url).rstrip("/").split("/")[-1])
    detail_csrf = _extract_csrf(scan_resp.text)

    # 3. AI Chatbot interaction
    chat_resp = client.post(
        f"/reviews/{review_id}/chat",
        json={"csrf_token": detail_csrf, "question": "What is SQL Injection?"},
    )
    assert chat_resp.status_code == 200
    assert "CWE-89" in chat_resp.json()["reply"]

    # 4. Fix Verification rescan
    verify_resp = client.post(
        f"/reviews/{review_id}/verify-fix",
        json={
            "csrf_token": detail_csrf,
            "candidate_code": "def find(u):\n    cur.execute('SELECT * FROM users WHERE name = ?', (u,))\n",
        },
    )
    assert verify_resp.status_code == 200
    assert verify_resp.json()["verified"] is True
    assert verify_resp.json()["new_score"] == 100

    # 5. PDF report download
    pdf_resp = client.get(f"/reviews/{review_id}/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF")

    # 6. IDOR check: another user B cannot view Alice's review
    client_b = TestClient(app)
    reg_b = client_b.get("/register")
    csrf_b = _extract_csrf(reg_b.text)
    client_b.post(
        "/register",
        data={
            "username": "bob_other",
            "email": "bob@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
            "csrf_token": csrf_b,
        },
        follow_redirects=True,
    )
    idor_resp = client_b.get(f"/reviews/{review_id}")
    assert idor_resp.status_code == 404

    # 7. Strict case-sensitivity for both username and password + weak password rejection
    client_c = TestClient(app)
    login_page = client_c.get("/login")
    csrf_c = _extract_csrf(login_page.text)
    bad_user_case = client_c.post(
        "/login",
        data={"identifier": "ALICE_SEC", "password": "Password123!", "csrf_token": csrf_c},
    )
    assert bad_user_case.status_code == 401

    bad_pw_case = client_c.post(
        "/login",
        data={"identifier": "alice_sec", "password": "password123!", "csrf_token": csrf_c},
    )
    assert bad_pw_case.status_code == 401

    reg_c = client_c.get("/register")
    csrf_rc = _extract_csrf(reg_c.text)
    weak_reg = client_c.post(
        "/register",
        data={
            "username": "weak_user",
            "email": "weak@example.com",
            "password": "weakpassword",
            "confirm_password": "weakpassword",
            "csrf_token": csrf_rc,
        },
    )
    assert weak_reg.status_code == 400

    # 8. Forgot password -> reset link NEVER leaked in HTTP response (C-1) -> reset password -> login -> old session invalidated (M-3)
    fp_page = client_c.get("/forgot-password")
    assert fp_page.status_code == 200
    csrf_fp = _extract_csrf(fp_page.text)
    fp_resp = client_c.post(
        "/forgot-password",
        data={"email": "alice@example.com", "csrf_token": csrf_fp},
    )
    assert fp_resp.status_code == 200
    assert "/reset-password?token=" not in fp_resp.text

    # Generate token server-side as email delivery would, and verify reset + single-use + session invalidation
    from app.security import create_password_reset_token
    alice_rec = database.get_user_by_email("alice@example.com")
    reset_token = create_password_reset_token(alice_rec["id"], alice_rec["password_hash"])

    rp_page = client_c.get(f"/reset-password?token={reset_token}")
    assert rp_page.status_code == 200
    csrf_rp = _extract_csrf(rp_page.text)
    rp_resp = client_c.post(
        "/reset-password",
        data={
            "token": reset_token,
            "password": "NewPassword@456",
            "confirm_password": "NewPassword@456",
            "csrf_token": csrf_rp,
        },
    )
    assert rp_resp.status_code == 200
    assert "reset successfully" in rp_resp.text

    # Alice's old session cookie must be invalidated after password reset (M-3)
    assert client.get("/dashboard", follow_redirects=False).status_code == 302

    # Old password fails, new password succeeds, and reused token fails
    csrf_l2 = _extract_csrf(rp_resp.text)
    assert client_c.post(
        "/login",
        data={"identifier": "alice_sec", "password": "Password123!", "csrf_token": csrf_l2},
    ).status_code == 401
    assert client_c.post(
        "/login",
        data={"identifier": "alice_sec", "password": "NewPassword@456", "csrf_token": csrf_l2},
        follow_redirects=True,
    ).status_code == 200
    assert client_c.get(f"/reset-password?token={reset_token}").status_code == 400


def test_dashboard_escapes_script_breakout_in_owasp_chart(tmp_path):
    _setup_isolated_db(tmp_path)
    client = TestClient(app)
    reg = client.get("/register")
    csrf = _extract_csrf(reg.text)
    client.post(
        "/register",
        data={
            "username": "xss_tester",
            "email": "xss@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
            "csrf_token": csrf,
        },
        follow_redirects=True,
    )
    user = database.get_user_by_email("xss@example.com")
    database.save_review(
        user_id=user["id"],
        project_name="XSS Test",
        filename="t.py",
        language="Python",
        source_type="paste",
        source_code="x = 1",
        fixed_code="x = 1",
        total_lines=1,
        security_score=90,
        code_quality="Good",
        security_level="Low",
        counts={"Critical": 0, "High": 0, "Medium": 1, "Low": 0, "Informational": 0},
        ai_provider="local",
        summary="test",
        vulnerabilities=[
            {
                "rule_id": "T-1",
                "title": "Test",
                "category": "Test",
                "owasp_category": "</script><script>alert(1)</script>",
                "cwe_id": "CWE-79",
                "severity": "Medium",
                "confidence": "High",
                "scanner_source": "test",
                "line_number": 1,
                "end_line": 1,
                "code_snippet": "x = 1",
                "what_is": "w",
                "why_happens": "y",
                "how_exploit": "h",
                "damage": "d",
                "prevention": "p",
                "beginner_explanation": "b",
                "suggested_fix": "x = 1",
                "fix_explanation": "f",
            }
        ],
    )
    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert "</script><script>alert(1)</script>" not in dash.text
    assert "getChartPalette" in dash.text
    assert "refreshDashboardCharts" in dash.text
    assert "scr:themechange" in dash.text


def test_review_detail_highlights_vulnerable_lines_and_diff(tmp_path):
    _setup_isolated_db(tmp_path)
    client = TestClient(app)
    reg = client.get("/register")
    csrf = _extract_csrf(reg.text)
    client.post(
        "/register",
        data={
            "username": "ui_tester",
            "email": "ui@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
            "csrf_token": csrf,
        },
        follow_redirects=True,
    )
    scan_page = client.get("/scan")
    scan_csrf = _extract_csrf(scan_page.text)
    vuln_code = (
        "import hashlib\n"
        "API_KEY = 'hardcoded-secret-value-1234'\n"
        "def digest(pw):\n"
        "    return hashlib.md5(pw.encode()).hexdigest()\n"
    )
    resp = client.post(
        "/scan",
        data={
            "project_name": "UI Highlight Check",
            "filename_hint": "sample.py",
            "language": "Python",
            "code_text": vuln_code,
            "ai_provider": "local",
            "csrf_token": scan_csrf,
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert 'class="code-line sev-High code-line-vuln"' in resp.text
    assert 'data-card-target="1"' in resp.text
    assert "js-code-highlight" in resp.text
    assert "js-diff-highlight" in resp.text
    assert "Flagged Line" in resp.text
    assert "score-shield" in resp.text
    assert "score-shield-svg" in resp.text

    login_html = client.get("/login").text
    assert "/static/img/favicon.png" in login_html
    assert "/static/img/logo-dark.png" in login_html
    assert "/static/img/logo-light.png" in login_html
    assert client.get("/static/img/favicon.png").status_code == 200
    assert client.get("/static/img/logo-dark.png").status_code == 200
    assert client.get("/static/img/logo-light.png").status_code == 200


def test_forgot_password_dev_link_and_smtp_ssl_support(tmp_path, monkeypatch):
    import smtplib
    from unittest.mock import MagicMock
    from app import security

    _setup_isolated_db(tmp_path)
    client = TestClient(app)
    reg = client.get("/register")
    csrf = _extract_csrf(reg.text)
    client.post(
        "/register",
        data={
            "username": "fp_tester",
            "email": "fp@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
            "csrf_token": csrf,
        },
        follow_redirects=True,
    )

    # 1. Explicit DEV_SHOW_RESET_LINK=1 works in dev (non-production) when SMTP is unset
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DEV_SHOW_RESET_LINK", "1")
    fp_page = client.get("/forgot-password")
    fp_csrf = _extract_csrf(fp_page.text)
    fp_dev = client.post("/forgot-password", data={"email": "fp@example.com", "csrf_token": fp_csrf})
    assert fp_dev.status_code == 200
    assert "/reset-password?token=" in fp_dev.text

    # 2. Never leak dev reset link when APP_ENV=production even if DEV_SHOW_RESET_LINK=1
    monkeypatch.setenv("APP_ENV", "production")
    fp_prod = client.post("/forgot-password", data={"email": "fp@example.com", "csrf_token": fp_csrf})
    assert fp_prod.status_code == 200
    assert "/reset-password?token=" not in fp_prod.text

    # 3. send_reset_email supports SMTP_SSL on port 465
    monkeypatch.setenv("SMTP_HOST", "smtp.example.com")
    monkeypatch.setenv("SMTP_PORT", "465")
    monkeypatch.setenv("SMTP_USER", "sender@example.com")
    monkeypatch.setenv("SMTP_PASSWORD", "app-pass")
    mock_ssl = MagicMock()
    monkeypatch.setattr(smtplib, "SMTP_SSL", mock_ssl)
    ok, err = security.send_reset_email("fp@example.com", "https://example.com/reset-password?token=abc")
    assert ok is True and err == ""
    mock_ssl.assert_called_once_with("smtp.example.com", 465, timeout=10)


def test_profile_edit_username_email_and_picture(tmp_path, monkeypatch):
    _setup_isolated_db(tmp_path)
    avatar_dir = tmp_path / "avatars"
    monkeypatch.setattr(config, "PROFILE_UPLOAD_DIR", avatar_dir)
    client = TestClient(app)

    # Unauthenticated /profile redirects to /login
    anon_resp = client.get("/profile", follow_redirects=False)
    assert anon_resp.status_code == 302
    assert anon_resp.headers["location"] == "/login"

    # Register user A and user B
    reg_a = client.get("/register")
    client.post(
        "/register",
        data={
            "username": "prof_alice",
            "email": "prof_alice@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
            "csrf_token": _extract_csrf(reg_a.text),
        },
        follow_redirects=True,
    )

    client_b = TestClient(app)
    reg_b = client_b.get("/register")
    client_b.post(
        "/register",
        data={
            "username": "prof_bob",
            "email": "prof_bob@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
            "csrf_token": _extract_csrf(reg_b.text),
        },
        follow_redirects=True,
    )

    # View profile page
    prof_page = client.get("/profile")
    assert prof_page.status_code == 200
    assert "prof_alice" in prof_page.text
    assert "prof_alice@example.com" in prof_page.text
    csrf = _extract_csrf(prof_page.text)

    # Reject duplicate username taken by Bob
    dup_resp = client.post(
        "/profile",
        data={"username": "prof_bob", "email": "prof_alice@example.com", "csrf_token": csrf},
    )
    assert dup_resp.status_code == 400
    assert "already taken" in dup_resp.text

    # Reject invalid image payload (e.g. SVG/XSS disguised as PNG)
    bad_img_resp = client.post(
        "/profile",
        data={"username": "prof_alice", "email": "prof_alice@example.com", "csrf_token": csrf},
        files={"profile_picture": ("evil.png", b"<svg onload=alert(1)>", "image/png")},
    )
    assert bad_img_resp.status_code == 400
    assert "Unsupported image format" in bad_img_resp.text

    # Valid update: username + email + PNG profile picture
    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
    ok_resp = client.post(
        "/profile",
        data={"username": "prof_alice_new", "email": "alice_new@example.com", "csrf_token": csrf},
        files={"profile_picture": ("avatar.png", png_bytes, "image/png")},
    )
    assert ok_resp.status_code == 200
    assert "Profile updated successfully." in ok_resp.text
    assert "prof_alice_new" in ok_resp.text
    assert "alice_new@example.com" in ok_resp.text
    assert "/static/uploads/avatars/" in ok_resp.text

    saved_files = list(avatar_dir.glob("avatar_*.png"))
    assert len(saved_files) == 1

    # Session remains valid after username change
    dash_resp = client.get("/dashboard")
    assert dash_resp.status_code == 200
    assert "prof_alice_new" in dash_resp.text

    # Remove profile picture
    prof_csrf = _extract_csrf(ok_resp.text)
    rem_resp = client.post("/profile/remove-picture", data={"csrf_token": prof_csrf})
    assert rem_resp.status_code == 200
    assert "Profile picture removed." in rem_resp.text
    assert list(avatar_dir.glob("avatar_*.png")) == []


def test_full_project_zip_and_multi_file_scan(tmp_path):
    import io
    import zipfile

    _setup_isolated_db(tmp_path)
    client = TestClient(app)

    reg = client.get("/register")
    client.post(
        "/register",
        data={
            "username": "proj_tester",
            "email": "proj@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
            "csrf_token": _extract_csrf(reg.text),
        },
        follow_redirects=True,
    )

    scan_page = client.get("/scan")
    assert scan_page.status_code == 200
    assert "Full Project (ZIP / Files)" in scan_page.text
    csrf = _extract_csrf(scan_page.text)

    # 1. Build a project ZIP with Python + JS + ignored node_modules file
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("backend/db.py", "def get_user(u):\n    cur.execute('SELECT * FROM users WHERE id=' + u)\n")
        zf.writestr("frontend/main.js", "function run(x) {\n  return eval(x);\n}\n")
        zf.writestr("node_modules/pkg/index.js", "eval('should_be_skipped');\n")
    buf.seek(0)

    zip_resp = client.post(
        "/scan",
        data={"project_name": "Full Stack App", "ai_provider": "local", "csrf_token": csrf},
        files={"project_zip": ("my_project.zip", buf.getvalue(), "application/zip")},
        follow_redirects=True,
    )
    assert zip_resp.status_code == 200
    assert "Full Stack App" in zip_resp.text
    assert "backend/db.py" in zip_resp.text
    assert "frontend/main.js" in zip_resp.text
    assert "should_be_skipped" not in zip_resp.text

    # 2. Multi-file upload
    scan_page2 = client.get("/scan")
    csrf2 = _extract_csrf(scan_page2.text)
    multi_resp = client.post(
        "/scan",
        data={"project_name": "Multi File App", "ai_provider": "local", "csrf_token": csrf2},
        files=[
            ("project_files", ("api.py", b"import subprocess\nsubprocess.run(cmd, shell=True)\n", "text/x-python")),
            ("project_files", ("ui.js", b"document.body.innerHTML = userInput;\n", "application/javascript")),
        ],
        follow_redirects=True,
    )
    assert multi_resp.status_code == 200
    assert "Multi File App" in multi_resp.text
    assert "api.py" in multi_resp.text
    assert "ui.js" in multi_resp.text
    assert "Full Project Scan: 2 files scanned" in multi_resp.text


def test_github_repo_zipball_scans_all_nested_files(tmp_path, monkeypatch):
    import io
    import zipfile
    from unittest.mock import AsyncMock

    from app import github_fetcher, main as main_mod

    _setup_isolated_db(tmp_path)
    main_mod.auth_action_limiter.reset("reg:testclient")

    # Build a realistic GitHub archive ZIP (with top-level repo-main/ wrapper)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("demo-repo-main/README.txt", "ignored readme")
        zf.writestr("demo-repo-main/backend/app.py", "def q(u):\n    cur.execute('SELECT * FROM t WHERE id=' + u)\n")
        zf.writestr("demo-repo-main/frontend/index.js", "function go(x) { return eval(x); }\n")
        zf.writestr("demo-repo-main/utils/clean.py", "def add(a, b):\n    return a + b\n")
        zf.writestr("demo-repo-main/node_modules/bad.js", "eval('skip_me');\n")

    monkeypatch.setattr(
        github_fetcher,
        "_stream_archive_bytes",
        AsyncMock(return_value=(200, buf.getvalue(), False)),
    )

    client = TestClient(app)
    reg = client.get("/register")
    client.post(
        "/register",
        data={
            "username": "gh_tester",
            "email": "gh@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
            "csrf_token": _extract_csrf(reg.text),
        },
        follow_redirects=True,
    )

    scan_page = client.get("/scan")
    csrf = _extract_csrf(scan_page.text)
    resp = client.post(
        "/scan",
        data={
            "project_name": "GitHub Full Repo",
            "github_url": "https://github.com/octocat/demo-repo",
            "ai_provider": "local",
            "csrf_token": csrf,
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert "GitHub Full Repo" in resp.text
    assert "Full Project Scan: 3 files scanned (1 clean, 2 with findings)" in resp.text
    assert "backend/app.py" in resp.text
    assert "frontend/index.js" in resp.text
    assert "skip_me" not in resp.text
    assert 'id="projectFileSelect"' in resp.text
    assert 'id="vulnFileFilterSelect"' in resp.text
    assert "project-file-pane" in resp.text
