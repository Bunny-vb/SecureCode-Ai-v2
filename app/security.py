"""Authentication, input validation, CSRF protection, and secret redaction helpers."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import smtplib
import time
from collections import defaultdict
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import urlparse

from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from app.config import (
    ALLOWED_EXTENSIONS,
    MAX_UPLOAD_BYTES,
    SECRET_KEY,
    SESSION_MAX_AGE_SECONDS,
    SMTP_FROM,
    SMTP_HOST,
    SMTP_PASSWORD,
    SMTP_PORT,
    SMTP_USER,
)

_PBKDF2_ITERATIONS = 600_000
_serializer = URLSafeTimedSerializer(SECRET_KEY, salt="secure-review-session")
_csrf_serializer = URLSafeTimedSerializer(SECRET_KEY, salt="secure-review-csrf")
_reset_serializer = URLSafeTimedSerializer(SECRET_KEY, salt="secure-review-pw-reset")


def hash_password(password: str) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a 16-byte random salt."""
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        _PBKDF2_ITERATIONS,
    )
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification of a PBKDF2-HMAC-SHA256 password hash."""
    try:
        algo, iter_str, salt, expected_hex = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            iterations,
        )
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def validate_password_strength(password: str) -> tuple[bool, str]:
    """Enforce strong password complexity (length + upper + lower + digit + special)."""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if len(password) > 128:
        return False, "Password must be at most 128 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter (A-Z)."
    if not re.search(r"[a-z]", password):
        return False, "Password must include at least one lowercase letter (a-z)."
    if not re.search(r"[0-9]", password):
        return False, "Password must include at least one digit (0-9)."
    if not re.search(r"[^A-Za-z0-9]", password):
        return False, "Password must include at least one special character (e.g. !@#$%)."
    return True, ""


class LoginRateLimiter:
    """In-memory sliding-window rate limiter to mitigate brute-force login attempts."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 300) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._failures: dict[str, list[float]] = defaultdict(list)

    def _prune(self, key: str, now: float) -> None:
        cutoff = now - self.window_seconds
        self._failures[key] = [ts for ts in self._failures[key] if ts > cutoff]

    def is_blocked(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        self._prune(key, now)
        attempts = self._failures[key]
        if len(attempts) >= self.max_attempts:
            retry_after = max(1, int(self.window_seconds - (now - attempts[0])))
            return True, retry_after
        return False, 0

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        if len(self._failures) > 1000:
            cutoff = now - self.window_seconds
            stale = [k for k, ts_list in self._failures.items() if not ts_list or ts_list[-1] <= cutoff]
            for k in stale:
                del self._failures[k]
        self._prune(key, now)
        self._failures[key].append(now)

    def reset(self, key: str) -> None:
        self._failures.pop(key, None)


def create_session_token(user_id: int, username: str, session_version: int = 1) -> str:
    return _serializer.dumps({"uid": user_id, "uname": username, "sv": session_version})


def verify_session_token(token: str) -> dict | None:
    if not token:
        return None
    try:
        data = _serializer.loads(token, max_age=SESSION_MAX_AGE_SECONDS)
        if isinstance(data, dict) and "uid" in data:
            return data
        return None
    except (BadSignature, SignatureExpired):
        return None


def generate_csrf_token(session_token: str = "anon") -> str:
    return _csrf_serializer.dumps({"s": hashlib.sha256(session_token.encode()).hexdigest()[:16]})


def verify_csrf_token(csrf_token: str, session_token: str = "anon") -> bool:
    if not csrf_token:
        return False
    try:
        data = _csrf_serializer.loads(csrf_token, max_age=SESSION_MAX_AGE_SECONDS)
        expected = hashlib.sha256(session_token.encode()).hexdigest()[:16]
        return hmac.compare_digest(data.get("s", ""), expected)
    except (BadSignature, SignatureExpired):
        return False


def create_password_reset_token(user_id: int, current_password_hash: str) -> str:
    """Create a 15-minute, single-use signed token bound to the user's current password hash."""
    fp = hashlib.sha256(current_password_hash.encode("utf-8")).hexdigest()[:16]
    return _reset_serializer.dumps({"uid": user_id, "fp": fp})


def verify_password_reset_token(token: str) -> dict | None:
    """Verify signature and 15-minute expiry of a password reset token."""
    if not token:
        return None
    try:
        data = _reset_serializer.loads(token, max_age=900)
        if isinstance(data, dict) and "uid" in data and "fp" in data:
            return data
        return None
    except (BadSignature, SignatureExpired):
        return None


def reset_token_matches_user(token_data: dict, current_password_hash: str) -> bool:
    """Ensure the reset token has not already been used (fingerprint still matches)."""
    expected_fp = hashlib.sha256(current_password_hash.encode("utf-8")).hexdigest()[:16]
    return hmac.compare_digest(str(token_data.get("fp", "")), expected_fp)


def is_smtp_configured() -> bool:
    """Return True when SMTP host (and credentials for non-local relays) is configured."""
    host = (os.getenv("SMTP_HOST") or SMTP_HOST or "").strip()
    if not host:
        return False
    if host in {"127.0.0.1", "localhost", "::1"}:
        return True
    user = (os.getenv("SMTP_USER") or SMTP_USER or "").strip()
    pw = (os.getenv("SMTP_PASSWORD") or SMTP_PASSWORD or "").strip()
    return bool(user and pw)


def send_reset_email(to_email: str, reset_url: str) -> tuple[bool, str]:
    """Send password reset email via SMTP (SSL on 465 or STARTTLS). Returns (sent_via_smtp, error_or_note)."""
    host = (os.getenv("SMTP_HOST") or SMTP_HOST or "").strip()
    port_raw = os.getenv("SMTP_PORT", "").strip()
    port = int(port_raw) if port_raw.isdigit() else SMTP_PORT
    user = (os.getenv("SMTP_USER") or SMTP_USER or "").strip()
    password = (os.getenv("SMTP_PASSWORD") or SMTP_PASSWORD or "").strip()
    sender = (os.getenv("SMTP_FROM") or SMTP_FROM or user or "noreply@securecode.local").strip()

    if not is_smtp_configured():
        return False, "SMTP not configured"

    msg = EmailMessage()
    msg["Subject"] = "SecureCode AI - Password Reset Request"
    msg["From"] = sender
    msg["To"] = to_email
    msg.set_content(
        "Hello,\n\n"
        "You requested a password reset for your SecureCode AI account.\n"
        f"Click the link below to set a new password (valid for 15 minutes):\n\n{reset_url}\n\n"
        "If you did not request this, you can safely ignore this email.\n"
    )
    try:
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=10) as server:
                if user and password:
                    server.login(user, password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=10) as server:
                server.ehlo()
                if server.has_extn("starttls"):
                    server.starttls()
                    server.ehlo()
                if user and password:
                    server.login(user, password)
                server.send_message(msg)
        return True, ""
    except Exception as exc:
        return False, str(exc)


def sanitize_filename(filename: str) -> str:
    """Strip path components and unsafe characters from uploaded filenames."""
    base = os.path.basename(filename or "snippet.py")
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._")
    return cleaned or "snippet.py"


def validate_uploaded_code(
    filename: str, raw_bytes: bytes
) -> tuple[bool, str, str, str]:
    """Validate uploaded file extension, size, and UTF-8 text integrity.

    Returns (ok, error_message, sanitized_filename, decoded_text).
    """
    if not raw_bytes:
        return False, "Uploaded file or code input is empty.", "", ""

    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        kb = MAX_UPLOAD_BYTES // 1024
        return False, f"File exceeds the maximum allowed size of {kb} KB.", "", ""

    if b"\x00" in raw_bytes:
        return False, "Binary files are not permitted. Upload plain-text source code only.", "", ""

    clean_name = sanitize_filename(filename)
    ext = Path(clean_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        allowed = ", ".join(sorted(ALLOWED_EXTENSIONS.keys()))
        return False, f"Unsupported file extension '{ext}'. Allowed: {allowed}", "", ""

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return False, "Could not decode file as valid UTF-8 source text.", "", ""

    return True, "", clean_name, text


def detect_language(
    filename: str,
    code: str,
    requested_language: str = "Auto-Detect",
    ignore_filename_ext: bool = False,
) -> str:
    """Determine source code language from user selection, extension, or content heuristics."""
    if requested_language and requested_language != "Auto-Detect":
        return requested_language

    if not ignore_filename_ext:
        ext = Path(filename or "").suffix.lower()
        if ext in ALLOWED_EXTENSIONS:
            lang = ALLOWED_EXTENSIONS[ext]
            if lang != "Dependencies":
                return lang
            if filename.lower().endswith(("requirements.txt", "package.json")):
                return "Dependencies"

    # Smart content heuristics across all major languages
    lowered = code.lower()
    if "<?php" in lowered or "$_get" in lowered or "$_post" in lowered or "$_request" in lowered:
        return "PHP"
    if "using system;" in lowered or ("namespace " in code and ("console.writeline" in lowered or "sqlcommand" in lowered)):
        return "C#"
    if "package main" in code or ("func " in code and "fmt." in code) or (":= " in code and "import (" in code):
        return "Go"
    if "fn main()" in code or ("let mut " in code and "println!" in code):
        return "Rust"
    if "fun main(" in code or ("val " in code and "println(" in code and "import " in code):
        return "Kotlin"
    if "public class " in code or "system.out.println" in lowered or "import java." in lowered or "preparedstatement" in lowered:
        return "Java"
    if "#include" in code and ("std::" in code or "iostream" in lowered or "cout" in lowered):
        return "C++"
    if "#include" in code and ("printf(" in code or "strcpy(" in code or "malloc(" in code or "gets(" in code):
        return "C"
    if "<!doctype html" in lowered or ("<html" in lowered and "<body" in lowered):
        return "HTML"
    if code.lstrip().startswith("#!/bin/") or ("echo $" in code and "fi\n" in lowered):
        return "Shell"
    if re.search(r"^\s*(SELECT|INSERT|UPDATE|DELETE|CREATE\s+TABLE)\b", code, re.IGNORECASE | re.MULTILINE) and (
        "def " not in code and "function " not in code and "public class" not in code
    ):
        return "SQL"
    if "puts " in code and ("def " in code and re.search(r"^\s*end\b", code, re.MULTILINE)):
        return "Ruby"
    if "function " in code or "const " in code or "let " in code or "document." in code or "=>" in code or "console.log" in code:
        return "JavaScript"
    return "Python"


_SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "[REDACTED_JWT]"),
    (re.compile(r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s'\"]+", re.IGNORECASE), "[REDACTED_CONN_STRING]"),
    (re.compile(r"(authorization\s*[:=]\s*['\"]?bearer\s+)[A-Za-z0-9._-]+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(AIza[0-9A-Za-z\-_]{35})"), "[REDACTED_GOOGLE_API_KEY]"),
    (re.compile(r"(sk-[A-Za-z0-9_-]{20,})"), "[REDACTED_API_KEY]"),
    (re.compile(r"(xox[baprs]-[0-9A-Za-z-]{10,})"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"((?:sk|rk)_live_[0-9A-Za-z]{16,})"), "[REDACTED_STRIPE_KEY]"),
    (re.compile(r"(ghp_[A-Za-z0-9]{30,})"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"(AKIA[0-9A-Z]{16})"), "[REDACTED_AWS_KEY]"),
    (
        re.compile(
            r"""((?:password|passwd|secret|api_key|apikey|token|private_key)\s*[:=]\s*['"])([^'"]{4,})(['"])""",
            re.IGNORECASE,
        ),
        r"\1[REDACTED_SECRET]\3",
    ),
]


def redact_secrets_for_llm(code: str) -> str:
    """Redact potential hardcoded secrets before sending code to an external LLM."""
    redacted = code
    for pattern, replacement in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def validate_github_url(url: str) -> tuple[bool, str]:
    """Allow only HTTPS URLs pointing to github.com or raw.githubusercontent.com (SSRF protection)."""
    try:
        parsed = urlparse(url.strip())
    except Exception:
        return False, "Invalid URL format."

    if parsed.scheme != "https":
        return False, "Only HTTPS GitHub URLs are permitted."

    host = (parsed.hostname or "").lower()
    if host not in {"github.com", "www.github.com", "raw.githubusercontent.com"}:
        return False, "Only github.com and raw.githubusercontent.com URLs are allowed."

    if not parsed.path or parsed.path == "/":
        return False, "Please provide a valid GitHub repository or file URL."

    return True, ""


def format_datetime_ampm(dt_str: str) -> str:
    """Convert stored UTC timestamp strings to local 12-hour AM/PM format."""
    raw = (dt_str or "").strip()
    if not raw:
        return ""
    for fmt, is_utc in (
        ("%Y-%m-%d %H:%M:%S UTC", True),
        ("%Y-%m-%d %H:%M:%S", True),
        ("%Y-%m-%dT%H:%M:%SZ", True),
        ("%Y-%m-%dT%H:%M:%S%z", False),
    ):
        try:
            dt = datetime.strptime(raw, fmt)
            if is_utc:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone().strftime("%d %b %Y, %I:%M %p")
        except ValueError:
            continue
    return raw


def validate_avatar_image(raw: bytes, max_bytes: int) -> tuple[bool, str, str]:
    """Validate uploaded avatar bytes by size and magic-byte signature (no SVG/scripts)."""
    if not raw:
        return False, "", "Uploaded image file is empty."
    if len(raw) > max_bytes:
        max_mb = max(1, max_bytes // (1024 * 1024))
        return False, "", f"Profile picture must be {max_mb} MB or smaller."

    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return True, ".png", ""
    if raw.startswith(b"\xff\xd8\xff"):
        return True, ".jpg", ""
    if raw.startswith((b"GIF87a", b"GIF89a")):
        return True, ".gif", ""
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return True, ".webp", ""

    return False, "", "Unsupported image format. Please upload a PNG, JPG, GIF, or WEBP image."
