"""Unit and integration tests for direct AI (Gemini / OpenAI / Groq / Ollama) code scanning."""

import json
import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from app import config, database
from app.ai_engine import run_ai_code_scan
from app.main import app


def test_gemini_direct_ai_code_scan_parses_structured_findings_and_redacts_secrets():
    sample_code = (
        'API_KEY = "sk-verysecretvalue1234567890abcd"\n'
        "def get_profile(user_id, db):\n"
        "    return db.execute(f'SELECT * FROM profiles WHERE id={user_id}')\n"
    )
    mock_gemini_json = json.dumps(
        {
            "summary": "Gemini found SQL Injection on line 3 and a hardcoded API key on line 1.",
            "fixed_code": (
                "import os\n"
                'API_KEY = os.environ.get("API_KEY", "")\n'
                "def get_profile(user_id, db):\n"
                '    return db.execute("SELECT * FROM profiles WHERE id = ?", (user_id,))\n'
            ),
            "vulnerabilities": [
                {
                    "line_number": 3,
                    "end_line": 3,
                    "title": "SQL Injection via f-string in db.execute",
                    "category": "SQL Injection",
                    "owasp_category": "A03:2021 - Injection",
                    "cwe_id": "CWE-89",
                    "severity": "Critical",
                    "confidence": "High",
                    "what_is": "Untrusted user_id is interpolated directly into SQL.",
                    "why_happens": "f-string formatting builds SQL instead of binding parameters.",
                    "how_exploit": "Attacker supplies `1 OR 1=1`.",
                    "damage": "Full table disclosure.",
                    "prevention": "Use parameterized queries.",
                    "beginner_explanation": "Never glue user input directly into SQL commands.",
                    "suggested_fix": 'db.execute("SELECT * FROM profiles WHERE id = ?", (user_id,))',
                    "fix_explanation": "Parameterized query treats input strictly as data.",
                }
            ],
        }
    )

    with patch(
        "app.ai_engine._call_gemini_api",
        new=AsyncMock(return_value=(mock_gemini_json, "")),
    ) as mocked_gemini:
        res = asyncio.run(
            run_ai_code_scan(
                code=sample_code,
                filename="profile.py",
                language="Python",
                provider="gemini",
                api_key="AIzaFakeTestKey12345",
                model="gemini-2.5-flash",
                consent_external=True,
                redact_secrets=True,
            )
        )

    assert res["ok"] is True
    assert "Google Gemini" in res["provider_label"]
    assert len(res["vulnerabilities"]) == 1
    v = res["vulnerabilities"][0]
    assert v["category"] == "SQL Injection"
    assert v["line_number"] == 3
    assert "db.execute" in v["code_snippet"]

    # Ensure secret was redacted before sending to Gemini
    sent_prompt = mocked_gemini.call_args.args[0]
    assert "sk-verysecretvalue1234567890abcd" not in sent_prompt
    assert "[REDACTED" in sent_prompt


def test_ai_scan_graceful_fallback_without_consent():
    res = asyncio.run(
        run_ai_code_scan(
            code="print('hello')",
            filename="app.py",
            language="Python",
            provider="gemini",
            api_key="AIzaFakeTestKey12345",
            consent_external=False,
        )
    )
    assert res["ok"] is False
    assert "consent" in res["error"].lower()


def test_hybrid_scan_route_merges_sast_and_ai_findings(tmp_path: Path):
    test_db = tmp_path / "ai_route.db"
    config.DB_PATH = test_db
    database.DB_PATH = test_db
    database.init_db(test_db)

    client = TestClient(app)
    import re

    reg = client.get("/register")
    csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', reg.text).group(1)
    client.post(
        "/register",
        data={
            "username": "gemini_user",
            "email": "gemini@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
            "csrf_token": csrf,
        },
        follow_redirects=True,
    )

    scan_page = client.get("/scan")
    csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', scan_page.text).group(1)

    mock_ai_result = {
        "ok": True,
        "provider_label": "Google Gemini (gemini-2.5-flash)",
        "error": "",
        "summary": "Hybrid AI summary: detected missing authorization check on line 2.",
        "fixed_code": "def delete_account(current_user, target_id):\n    if current_user.id != target_id: raise PermissionError()\n",
        "vulnerabilities": [
            {
                "rule_id": "AI-001",
                "title": "Missing Authorization / IDOR in delete_account",
                "category": "Insecure Authentication",
                "owasp_category": "A01:2021 - Broken Access Control",
                "cwe_id": "CWE-639",
                "severity": "High",
                "confidence": "High",
                "scanner_source": "Google Gemini (gemini-2.5-flash)",
                "line_number": 2,
                "end_line": 2,
                "code_snippet": "def delete_account(user_id):",
                "what_is": "Missing ownership verification.",
                "why_happens": "Function deletes account without verifying caller.",
                "how_exploit": "Any user passes another user_id.",
                "damage": "Account deletion.",
                "prevention": "Verify caller identity.",
                "beginner_explanation": "Check that the user owns the account first.",
                "suggested_fix": "if current_user.id != user_id: raise PermissionError()",
                "fix_explanation": "Enforces ownership check.",
            }
        ],
    }

    with patch("app.main.run_ai_code_scan", new=AsyncMock(return_value=mock_ai_result)):
        resp = client.post(
            "/scan",
            data={
                "project_name": "Gemini Hybrid Demo",
                "filename_hint": "accounts.py",
                "language": "Python",
                "code_text": "import hashlib\ndef delete_account(user_id):\n    return hashlib.md5(str(user_id).encode()).hexdigest()\n",
                "scan_mode": "hybrid",
                "ai_provider": "gemini",
                "ai_model": "gemini-2.5-flash",
                "api_key": "AIzaTestKey",
                "external_consent": "on",
                "redact_secrets": "on",
                "csrf_token": csrf,
            },
            follow_redirects=True,
        )

    assert resp.status_code == 200
    assert "Hybrid: SAST + Google Gemini" in resp.text
    assert "Missing Authorization / IDOR" in resp.text
    assert "Insecure Cryptography" in resp.text or "Weak Password Handling" in resp.text


def test_gemini_timeout_never_leaves_blank_error_reason():
    import httpx
    from app.ai_engine import _call_gemini_api

    class _TimeoutClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, *args, **kwargs):
            raise httpx.ReadTimeout("")

    with patch("app.ai_engine.httpx.AsyncClient", new=_TimeoutClient):
        text, err = asyncio.run(_call_gemini_api("test", "AIzaFakeKey", "gemini-3.5-flash-lite"))

    assert text is None
    assert "ReadTimeout:" in err and "timed out" in err.lower()
