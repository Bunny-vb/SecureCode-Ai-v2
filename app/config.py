"""Application configuration and security constants."""

from __future__ import annotations

import logging
import os
import secrets
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env", override=False)

_logger = logging.getLogger("securecode")

DB_PATH = Path(os.getenv("DB_PATH", str(BASE_DIR / "secure_review.db")))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"
PROFILE_UPLOAD_DIR = STATIC_DIR / "uploads" / "avatars"
SAMPLES_DIR = BASE_DIR / "samples"

# Session & cookie security
_env_secret = os.getenv("APP_SECRET_KEY", "").strip()
if not _env_secret:
    if os.getenv("APP_ENV", "").lower() == "production":
        raise RuntimeError("APP_SECRET_KEY must be set in production.")
    _logger.warning("APP_SECRET_KEY is not set; using an ephemeral key for this process.")
    _env_secret = secrets.token_urlsafe(32)
SECRET_KEY = _env_secret
SESSION_COOKIE_NAME = "scr_session"
CSRF_ANON_COOKIE_NAME = "scr_csrf_anon"
SESSION_MAX_AGE_SECONDS = 60 * 60 * 8  # 8 hours
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "0") == "1"
PUBLIC_BASE_URL = (
    os.getenv("PUBLIC_BASE_URL")
    or os.getenv("RENDER_EXTERNAL_URL")
    or "http://127.0.0.1:8000"
).rstrip("/")
DEV_SHOW_RESET_LINK = os.getenv("DEV_SHOW_RESET_LINK", "0") == "1"

# Upload and scanning limits (Section 11 security requirements)
MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", str(512 * 1024)))  # 512 KB
MAX_PROJECT_BYTES = int(os.getenv("MAX_PROJECT_BYTES", str(5 * 1024 * 1024)))  # 5 MB
MAX_PROJECT_FILES = int(os.getenv("MAX_PROJECT_FILES", "150"))
MAX_GITHUB_ZIP_BYTES = int(os.getenv("MAX_GITHUB_ZIP_BYTES", str(15 * 1024 * 1024)))  # 15 MB
MAX_AVATAR_BYTES = int(os.getenv("MAX_AVATAR_BYTES", str(2 * 1024 * 1024)))  # 2 MB
SCAN_TIMEOUT_SECONDS = int(os.getenv("SCAN_TIMEOUT_SECONDS", "15"))

ALLOWED_EXTENSIONS: dict[str, str] = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".java": "Java",
    ".c": "C",
    ".cpp": "C++",
    ".cc": "C++",
    ".h": "C",
    ".hpp": "C++",
    ".php": "PHP",
    ".cs": "C#",
    ".go": "Go",
    ".rb": "Ruby",
    ".rs": "Rust",
    ".kt": "Kotlin",
    ".swift": "Swift",
    ".sql": "SQL",
    ".html": "HTML",
    ".htm": "HTML",
    ".sh": "Shell",
    ".bash": "Shell",
    ".txt": "Dependencies",
    ".json": "Dependencies",
}

LANGUAGE_OPTIONS = [
    "Auto-Detect",
    "Python",
    "JavaScript",
    "TypeScript",
    "Java",
    "C",
    "C++",
    "PHP",
    "C#",
    "Go",
    "Ruby",
    "Rust",
    "Kotlin",
    "SQL",
    "HTML",
    "Shell",
]

# Optional LLM defaults
DEFAULT_GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
DEFAULT_OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
DEFAULT_GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
DEFAULT_OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY", "")
DEFAULT_LLM_PROVIDER = os.getenv("LLM_PROVIDER", "gemini" if DEFAULT_GEMINI_API_KEY else "local")
DEFAULT_LLM_MODEL = os.getenv("LLM_MODEL", "gemini-3.5-flash-lite")
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "").strip()
DAILY_LLM_QUOTA = int(os.getenv("DAILY_LLM_QUOTA", "30"))

# Optional SMTP settings for Forgot Password emails
SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM = os.getenv("SMTP_FROM", SMTP_USER or "noreply@securecode.local")
