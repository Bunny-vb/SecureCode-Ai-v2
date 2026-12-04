"""FastAPI web application for AI-Powered Secure Code Review Assistant."""

from __future__ import annotations

import difflib
import logging
import os
import secrets
import sqlite3
from functools import lru_cache
from pathlib import Path
from typing import Any

from fastapi import (
    FastAPI,
    File,
    Form,
    HTTPException,
    Request,
    Response,
    UploadFile,
)
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field, ValidationError
from starlette.middleware.base import BaseHTTPMiddleware

from app.ai_engine import (
    build_local_review_summary,
    generate_chat_reply,
    get_configured_providers,
    run_ai_code_scan,
)
import app.config as app_config
from app.config import (
    COOKIE_SECURE,
    CSRF_ANON_COOKIE_NAME,
    DAILY_LLM_QUOTA,
    DEV_SHOW_RESET_LINK,
    LANGUAGE_OPTIONS,
    MAX_AVATAR_BYTES,
    MAX_UPLOAD_BYTES,
    PUBLIC_BASE_URL,
    SAMPLES_DIR,
    SESSION_COOKIE_NAME,
    SESSION_MAX_AGE_SECONDS,
    STATIC_DIR,
    TEMPLATES_DIR,
)
from app.database import (
    add_chat_message,
    check_and_increment_llm_quota,
    create_user,
    delete_review,
    email_taken_by_other,
    get_dashboard_stats,
    get_review_detail,
    get_user_by_email,
    get_user_by_id,
    get_user_by_username_or_email,
    get_user_reviews,
    init_db,
    save_review,
    update_user_password,
    update_user_profile,
    update_user_profile_picture,
    user_exists,
    username_taken_by_other,
)
from app.github_fetcher import fetch_github_source
from app.report_pdf import generate_pdf_report
from app.scanner.analyzer import generate_secure_code_preview, run_security_analysis, verify_fix_rescan
from app.scanner.scoring import compute_security_score, filter_and_deduplicate
from app.security import (
    EMAIL_RE,
    USERNAME_RE,
    LoginRateLimiter,
    create_password_reset_token,
    create_session_token,
    detect_language,
    format_datetime_ampm,
    generate_csrf_token,
    hash_password,
    is_smtp_configured,
    reset_token_matches_user,
    sanitize_filename,
    send_reset_email,
    validate_avatar_image,
    validate_password_strength,
    validate_uploaded_code,
    verify_csrf_token,
    verify_password,
    verify_password_reset_token,
    verify_session_token,
)

logger = logging.getLogger("securecode")

init_db()
login_limiter = LoginRateLimiter(max_attempts=5, window_seconds=300)
ip_login_limiter = LoginRateLimiter(max_attempts=15, window_seconds=300)
auth_action_limiter = LoginRateLimiter(max_attempts=10, window_seconds=300)

app = FastAPI(
    title="AI-Powered Secure Code Review Assistant",
    description="Static code analysis (Bandit + AST + Multi-Language SAST) combined with AI explanations, fix suggestions, OWASP scoring, and PDF reporting.",
    version="1.0.0",
)

STATIC_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
templates.env.filters["format_dt"] = format_datetime_ampm


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach defensive HTTP security headers to every response."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        if request.url.scheme == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
            "font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "connect-src 'self';"
        )
        new_csrf_anon = getattr(request.state, "csrf_anon", None)
        if new_csrf_anon:
            response.set_cookie(
                key=CSRF_ANON_COOKIE_NAME,
                value=new_csrf_anon,
                max_age=SESSION_MAX_AGE_SECONDS,
                httponly=True,
                samesite="lax",
                secure=COOKIE_SECURE or (request.url.scheme == "https"),
                path="/",
            )
        return response


app.add_middleware(SecurityHeadersMiddleware)


class VerifyFixRequest(BaseModel):
    csrf_token: str = ""
    candidate_code: str = ""


class ChatRequest(BaseModel):
    csrf_token: str = ""
    question: str = Field("", max_length=1500)
    ai_provider: str = "local"
    api_key: str = ""
    ai_model: str = ""
    ollama_url: str = ""
    external_consent: bool = False


def _set_session_cookie(resp: Response, request: Request, token: str) -> None:
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_MAX_AGE_SECONDS,
        httponly=True,
        samesite="lax",
        secure=COOKIE_SECURE or (request.url.scheme == "https"),
        path="/",
    )


def _current_user(request: Request) -> dict[str, Any] | None:
    token = request.cookies.get(SESSION_COOKIE_NAME, "")
    payload = verify_session_token(token)
    if not payload:
        return None
    user = get_user_by_id(int(payload["uid"]))
    if not user:
        return None
    if int(user.get("session_version", 1)) != int(payload.get("sv", 1)):
        return None
    return user


def _csrf_for_request(request: Request) -> str:
    session_token = request.cookies.get(SESSION_COOKIE_NAME)
    if session_token:
        return generate_csrf_token(session_token)
    anon_token = request.cookies.get(CSRF_ANON_COOKIE_NAME) or getattr(request.state, "csrf_anon", None)
    if not anon_token:
        anon_token = secrets.token_urlsafe(24)
        request.state.csrf_anon = anon_token
    return generate_csrf_token(anon_token)


def _check_csrf(request: Request, csrf_token: str) -> None:
    session_token = (
        request.cookies.get(SESSION_COOKIE_NAME)
        or request.cookies.get(CSRF_ANON_COOKIE_NAME)
        or "anon"
    )
    if not verify_csrf_token(csrf_token, session_token):
        raise HTTPException(status_code=403, detail="Invalid or expired CSRF token.")


@lru_cache(maxsize=1)
def _load_sample_catalog() -> list[dict[str, str]]:
    samples = []
    if SAMPLES_DIR.exists():
        for p in sorted(SAMPLES_DIR.iterdir()):
            if p.is_file():
                text = p.read_text(encoding="utf-8", errors="ignore")
                samples.append(
                    {
                        "name": p.name,
                        "language": detect_language(p.name, text),
                        "code": text,
                    }
                )
    return samples


# ---------------- Authentication Routes ---------------- #


@app.get("/", response_class=HTMLResponse)
async def root(request: Request):
    user = _current_user(request)
    if user:
        return RedirectResponse(url="/dashboard", status_code=302)
    return RedirectResponse(url="/login", status_code=302)


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    if _current_user(request):
        return RedirectResponse(url="/dashboard", status_code=302)
    return templates.TemplateResponse(
        request,
        "login.html",
        {"csrf_token": _csrf_for_request(request), "error": None, "info": None},
    )


@app.post("/login", response_class=HTMLResponse)
async def login_submit(
    request: Request,
    identifier: str = Form(...),
    password: str = Form(...),
    csrf_token: str = Form(""),
):
    _check_csrf(request, csrf_token)
    client_ip = request.client.host if request.client else "unknown"
    rate_key = f"{client_ip}:{identifier.strip()}"
    blocked_acct, retry_acct = login_limiter.is_blocked(rate_key)
    blocked_ip, retry_ip = ip_login_limiter.is_blocked(client_ip)
    if blocked_acct or blocked_ip:
        retry_after = max(retry_acct, retry_ip)
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "csrf_token": _csrf_for_request(request),
                "error": f"Too many failed login attempts. Try again in {retry_after} seconds.",
                "info": None,
            },
            status_code=429,
        )

    user = get_user_by_username_or_email(identifier)
    if not user or not verify_password(password, user["password_hash"]):
        login_limiter.record_failure(rate_key)
        ip_login_limiter.record_failure(client_ip)
        return templates.TemplateResponse(
            request,
            "login.html",
            {
                "csrf_token": _csrf_for_request(request),
                "error": "Invalid username/email or password (note: both username and password are case-sensitive).",
                "info": None,
            },
            status_code=401,
        )

    login_limiter.reset(rate_key)
    ip_login_limiter.reset(client_ip)

    token = create_session_token(
        user["id"], user["username"], int(user.get("session_version", 1))
    )
    resp = RedirectResponse(url="/dashboard", status_code=302)
    _set_session_cookie(resp, request, token)
    return resp


@app.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    if _current_user(request):
        return RedirectResponse(url="/dashboard", status_code=302)
    return templates.TemplateResponse(
        request,
        "register.html",
        {"csrf_token": _csrf_for_request(request), "error": None},
    )


@app.post("/register", response_class=HTMLResponse)
async def register_submit(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
    csrf_token: str = Form(""),
):
    _check_csrf(request, csrf_token)
    client_ip = request.client.host if request.client else "unknown"
    blocked_reg, retry_reg = auth_action_limiter.is_blocked(f"reg:{client_ip}")
    if blocked_reg:
        return templates.TemplateResponse(
            request,
            "register.html",
            {"csrf_token": _csrf_for_request(request), "error": f"Too many attempts. Try again in {retry_reg}s."},
            status_code=429,
        )
    auth_action_limiter.record_failure(f"reg:{client_ip}")

    username = username.strip()
    email = email.strip().lower()

    ok_pw, pw_err = validate_password_strength(password)
    if not USERNAME_RE.match(username):
        err = "Username must be 3-32 characters using letters, numbers, '.', '_', or '-'."
    elif not EMAIL_RE.match(email):
        err = "Please enter a valid email address."
    elif not ok_pw:
        err = pw_err
    elif password != confirm_password:
        err = "Passwords do not match."
    elif user_exists(username, email):
        err = "An account with that username or email already exists."
    else:
        err = ""

    if err:
        return templates.TemplateResponse(
            request,
            "register.html",
            {"csrf_token": _csrf_for_request(request), "error": err},
            status_code=400,
        )

    try:
        user_id = create_user(username, email, hash_password(password))
    except sqlite3.IntegrityError:
        return templates.TemplateResponse(
            request,
            "register.html",
            {"csrf_token": _csrf_for_request(request), "error": "An account with that username or email already exists."},
            status_code=400,
        )
    token = create_session_token(user_id, username, 1)
    resp = RedirectResponse(url="/dashboard", status_code=302)
    _set_session_cookie(resp, request, token)
    return resp


@app.post("/logout")
async def logout(request: Request, csrf_token: str = Form("")):
    _check_csrf(request, csrf_token)
    resp = RedirectResponse(url="/login", status_code=302)
    resp.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return resp


@app.get("/forgot-password", response_class=HTMLResponse)
async def forgot_password_page(request: Request):
    smtp_ready = is_smtp_configured()
    is_prod = os.getenv("APP_ENV", "").strip().lower() == "production"
    show_dev_link = (not is_prod) and (
        DEV_SHOW_RESET_LINK or os.getenv("DEV_SHOW_RESET_LINK", "0") == "1"
    )
    smtp_notice = (
        "Email sending (SMTP) is not configured in .env yet. Add SMTP_HOST, SMTP_USER, and SMTP_PASSWORD to receive reset emails, or set DEV_SHOW_RESET_LINK=1 for local dev testing."
        if (not smtp_ready and not is_prod and not show_dev_link)
        else None
    )
    return templates.TemplateResponse(
        request,
        "forgot_password.html",
        {
            "csrf_token": _csrf_for_request(request),
            "error": None,
            "info": None,
            "smtp_missing_notice": smtp_notice,
            "demo_reset_url": None,
        },
    )


@app.post("/forgot-password", response_class=HTMLResponse)
async def forgot_password_submit(
    request: Request,
    email: str = Form(...),
    csrf_token: str = Form(""),
):
    _check_csrf(request, csrf_token)
    client_ip = request.client.host if request.client else "unknown"
    blocked, retry_after = auth_action_limiter.is_blocked(f"fp:{client_ip}")
    if blocked:
        return templates.TemplateResponse(
            request,
            "forgot_password.html",
            {
                "csrf_token": _csrf_for_request(request),
                "error": f"Too many reset requests. Try again in {retry_after} seconds.",
                "info": None,
                "smtp_missing_notice": None,
                "demo_reset_url": None,
            },
            status_code=429,
        )
    auth_action_limiter.record_failure(f"fp:{client_ip}")

    clean_email = email.strip().lower()
    if not EMAIL_RE.match(clean_email):
        return templates.TemplateResponse(
            request,
            "forgot_password.html",
            {
                "csrf_token": _csrf_for_request(request),
                "error": "Please enter a valid email address.",
                "info": None,
                "smtp_missing_notice": None,
                "demo_reset_url": None,
            },
            status_code=400,
        )

    smtp_ready = is_smtp_configured()
    is_prod = os.getenv("APP_ENV", "").strip().lower() == "production"
    show_dev_link = (not is_prod) and (
        DEV_SHOW_RESET_LINK or os.getenv("DEV_SHOW_RESET_LINK", "0") == "1"
    )
    demo_reset_url: str | None = None
    sent = False

    user = get_user_by_email(clean_email)
    if user:
        token = create_password_reset_token(user["id"], user["password_hash"])
        reset_url = f"{PUBLIC_BASE_URL}/reset-password?token={token}"
        sent, err = send_reset_email(user["email"], reset_url)
        if not sent:
            uvicorn_err_logger = logging.getLogger("uvicorn.error")
            logger.warning("Reset email not sent for user_id=%s: %s", user["id"], err)
            uvicorn_err_logger.warning("Reset email not sent for user_id=%s: %s", user["id"], err)
            if show_dev_link:
                uvicorn_err_logger.warning("DEV password reset link: %s", reset_url)
                demo_reset_url = f"/reset-password?token={token}"

    if smtp_ready and (sent or not user or is_prod):
        info_msg = "If that email is registered, password reset instructions have been sent."
        smtp_notice = None
    elif smtp_ready:
        info_msg = None
        smtp_notice = "Could not deliver reset email via SMTP. Check your SMTP credentials and server logs."
    elif show_dev_link:
        info_msg = "Local dev mode active. If that email is registered, open the reset link below."
        smtp_notice = None
    elif not is_prod:
        info_msg = None
        smtp_notice = "SMTP email is not configured in .env, so no reset email was sent. Add SMTP_HOST/SMTP_USER/SMTP_PASSWORD in .env, or set DEV_SHOW_RESET_LINK=1 for local dev testing."
    else:
        info_msg = "If that email is registered, password reset instructions have been sent."
        smtp_notice = None

    return templates.TemplateResponse(
        request,
        "forgot_password.html",
        {
            "csrf_token": _csrf_for_request(request),
            "error": None,
            "info": info_msg,
            "smtp_missing_notice": smtp_notice,
            "demo_reset_url": demo_reset_url,
        },
    )


@app.get("/reset-password", response_class=HTMLResponse)
async def reset_password_page(request: Request, token: str = ""):
    data = verify_password_reset_token(token)
    valid = False
    if data:
        user_pub = get_user_by_id(int(data["uid"]))
        if user_pub:
            user_full = get_user_by_email(user_pub["email"])
            if user_full and reset_token_matches_user(data, user_full["password_hash"]):
                valid = True

    return templates.TemplateResponse(
        request,
        "reset_password.html",
        {
            "csrf_token": _csrf_for_request(request),
            "token": token,
            "valid": valid,
            "error": None if valid else "This password reset link is invalid or has expired.",
        },
        status_code=200 if valid else 400,
    )


@app.post("/reset-password", response_class=HTMLResponse)
async def reset_password_submit(
    request: Request,
    token: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
    csrf_token: str = Form(""),
):
    _check_csrf(request, csrf_token)
    client_ip = request.client.host if request.client else "unknown"
    blocked, retry_after = auth_action_limiter.is_blocked(f"rp:{client_ip}")
    if blocked:
        return templates.TemplateResponse(
            request,
            "reset_password.html",
            {
                "csrf_token": _csrf_for_request(request),
                "token": token,
                "valid": False,
                "error": f"Too many attempts. Try again in {retry_after} seconds.",
            },
            status_code=429,
        )
    auth_action_limiter.record_failure(f"rp:{client_ip}")
    data = verify_password_reset_token(token)
    user_full = None
    if data:
        user_pub = get_user_by_id(int(data["uid"]))
        if user_pub:
            user_full = get_user_by_email(user_pub["email"])

    if not data or not user_full or not reset_token_matches_user(data, user_full["password_hash"]):
        return templates.TemplateResponse(
            request,
            "reset_password.html",
            {
                "csrf_token": _csrf_for_request(request),
                "token": token,
                "valid": False,
                "error": "This password reset link is invalid, expired, or already used.",
            },
            status_code=400,
        )

    ok_pw, pw_err = validate_password_strength(password)
    if not ok_pw:
        err = pw_err
    elif password != confirm_password:
        err = "Passwords do not match."
    else:
        err = ""

    if err:
        return templates.TemplateResponse(
            request,
            "reset_password.html",
            {
                "csrf_token": _csrf_for_request(request),
                "token": token,
                "valid": True,
                "error": err,
            },
            status_code=400,
        )

    update_user_password(user_full["id"], hash_password(password))
    client_ip = request.client.host if request.client else "unknown"
    login_limiter.reset(f"{client_ip}:{user_full['username']}")
    login_limiter.reset(f"{client_ip}:{user_full['email']}")

    return templates.TemplateResponse(
        request,
        "login.html",
        {
            "csrf_token": _csrf_for_request(request),
            "error": None,
            "info": "Your password has been reset successfully. You can now sign in with your new password.",
        },
    )


# ---------------- Profile Routes ---------------- #


def _delete_avatar_file(picture_url: str | None) -> None:
    """Safely remove an existing avatar file inside PROFILE_UPLOAD_DIR."""
    if not picture_url or not picture_url.startswith("/static/uploads/avatars/"):
        return
    filename = Path(picture_url).name
    if not filename:
        return
    upload_dir = app_config.PROFILE_UPLOAD_DIR.resolve()
    target = (upload_dir / filename).resolve()
    if target.parent == upload_dir and target.is_file():
        try:
            target.unlink()
        except OSError:
            pass


@app.get("/profile", response_class=HTMLResponse)
async def profile_page(request: Request):
    user = _current_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    return templates.TemplateResponse(
        request,
        "profile.html",
        {
            "user": user,
            "csrf_token": _csrf_for_request(request),
            "active_page": "profile",
            "error": None,
            "info": None,
        },
    )


@app.post("/profile", response_class=HTMLResponse)
async def profile_update(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    profile_picture: UploadFile | None = File(None),
    csrf_token: str = Form(""),
):
    user = _current_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    _check_csrf(request, csrf_token)

    new_username = username.strip()
    new_email = email.strip().lower()

    if not USERNAME_RE.match(new_username):
        err = "Username must be 3-32 characters using letters, numbers, '.', '_', or '-'."
    elif not EMAIL_RE.match(new_email):
        err = "Please enter a valid email address."
    elif username_taken_by_other(new_username, user["id"]):
        err = "That username is already taken by another account."
    elif email_taken_by_other(new_email, user["id"]):
        err = "That email address is already registered to another account."
    else:
        err = ""

    new_picture_url: str | None = None
    update_picture = False
    if not err and profile_picture and profile_picture.filename:
        raw_bytes = await profile_picture.read(MAX_AVATAR_BYTES + 1)
        ok_img, ext, img_err = validate_avatar_image(raw_bytes, MAX_AVATAR_BYTES)
        if not ok_img:
            err = img_err
        else:
            upload_dir = app_config.PROFILE_UPLOAD_DIR
            upload_dir.mkdir(parents=True, exist_ok=True)
            safe_name = f"avatar_{user['id']}_{secrets.token_hex(8)}{ext}"
            dest = upload_dir / safe_name
            dest.write_bytes(raw_bytes)
            new_picture_url = f"/static/uploads/avatars/{safe_name}"
            update_picture = True

    if err:
        return templates.TemplateResponse(
            request,
            "profile.html",
            {
                "user": {**user, "username": new_username, "email": new_email},
                "csrf_token": _csrf_for_request(request),
                "active_page": "profile",
                "error": err,
                "info": None,
            },
            status_code=400,
        )

    old_picture_url = user.get("profile_picture")
    try:
        update_user_profile(
            user["id"],
            new_username,
            new_email,
            profile_picture=new_picture_url,
            update_picture=update_picture,
        )
    except sqlite3.IntegrityError:
        if new_picture_url:
            _delete_avatar_file(new_picture_url)
        return templates.TemplateResponse(
            request,
            "profile.html",
            {
                "user": user,
                "csrf_token": _csrf_for_request(request),
                "active_page": "profile",
                "error": "That username or email is already in use.",
                "info": None,
            },
            status_code=400,
        )

    if update_picture and old_picture_url and old_picture_url != new_picture_url:
        _delete_avatar_file(old_picture_url)

    updated_user = get_user_by_id(user["id"]) or user
    new_token: str | None = None
    if new_username != user["username"]:
        new_token = create_session_token(
            updated_user["id"],
            updated_user["username"],
            int(updated_user.get("session_version", 1)),
        )
        csrf_for_page = generate_csrf_token(new_token)
    else:
        csrf_for_page = _csrf_for_request(request)

    resp = templates.TemplateResponse(
        request,
        "profile.html",
        {
            "user": updated_user,
            "csrf_token": csrf_for_page,
            "active_page": "profile",
            "error": None,
            "info": "Profile updated successfully.",
        },
    )
    if new_token:
        _set_session_cookie(resp, request, new_token)
    return resp


@app.post("/profile/remove-picture", response_class=HTMLResponse)
async def profile_remove_picture(request: Request, csrf_token: str = Form("")):
    user = _current_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    _check_csrf(request, csrf_token)

    old_picture_url = user.get("profile_picture")
    update_user_profile_picture(user["id"], None)
    _delete_avatar_file(old_picture_url)

    updated_user = get_user_by_id(user["id"]) or user
    return templates.TemplateResponse(
        request,
        "profile.html",
        {
            "user": updated_user,
            "csrf_token": _csrf_for_request(request),
            "active_page": "profile",
            "error": None,
            "info": "Profile picture removed.",
        },
    )


# ---------------- Dashboard & History Routes ---------------- #


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    user = _current_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    stats = get_dashboard_stats(user["id"])
    for r in stats.get("recent_reviews", []):
        r["created_at"] = format_datetime_ampm(str(r.get("created_at", "")))
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "user": user,
            "stats": stats,
            "csrf_token": _csrf_for_request(request),
            "active_page": "dashboard",
        },
    )


@app.get("/history", response_class=HTMLResponse)
async def history_page(request: Request, q: str = "", lang: str = "All"):
    user = _current_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    reviews = get_user_reviews(user["id"], search=q, language=lang)
    for r in reviews:
        r["created_at"] = format_datetime_ampm(str(r.get("created_at", "")))
    return templates.TemplateResponse(
        request,
        "history.html",
        {
            "user": user,
            "reviews": reviews,
            "search_query": q,
            "selected_lang": lang,
            "languages": ["All"] + [l for l in LANGUAGE_OPTIONS if l != "Auto-Detect"] + ["Dependencies"],
            "csrf_token": _csrf_for_request(request),
            "active_page": "history",
        },
    )


async def _read_upload_limited(upload: UploadFile, max_bytes: int) -> tuple[bytes, bool]:
    """Read an UploadFile in chunks, aborting if it exceeds max_bytes."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(64 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            return b"", True
        chunks.append(chunk)
    return b"".join(chunks), False


def _assemble_scan_result(
    *,
    filename: str,
    language: str,
    raw_code: str,
    vulns: list[dict[str, Any]],
    fixed_code: str,
    summary_text: str,
    scan_errors: list[str] | None = None,
) -> tuple[dict[str, Any], str]:
    total_lines = max(1, len(raw_code.splitlines()))
    clean_vulns = filter_and_deduplicate(vulns, raw_code)
    scoring = compute_security_score(clean_vulns, total_lines)
    if not summary_text:
        summary_text = build_local_review_summary(
            filename=filename,
            language=language,
            score=scoring["security_score"],
            quality=scoring["code_quality"],
            counts=scoring["counts"],
            vulnerabilities=clean_vulns,
        )
    if scan_errors:
        summary_text = f"[Scanner Warning: {'; '.join(scan_errors)}]\n\n{summary_text}"
    return (
        {
            "language": language,
            "filename": filename,
            "total_lines": total_lines,
            "vulnerabilities": clean_vulns,
            "total_vulnerabilities": len(clean_vulns),
            "security_score": scoring["security_score"],
            "code_quality": scoring["code_quality"],
            "security_level": scoring["security_level"],
            "counts": scoring["counts"],
            "fixed_code": fixed_code,
        },
        summary_text,
    )


@app.get("/scan", response_class=HTMLResponse)
async def scan_page(request: Request):
    user = _current_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    return templates.TemplateResponse(
        request,
        "scan.html",
        {
            "user": user,
            "languages": LANGUAGE_OPTIONS,
            "samples": _load_sample_catalog(),
            "configured_providers": get_configured_providers(),
            "csrf_token": _csrf_for_request(request),
            "error": None,
            "active_page": "scan",
        },
    )


@app.post("/scan", response_class=HTMLResponse)
async def scan_submit(
    request: Request,
    project_name: str = Form("My Security Review"),
    language: str = Form("Auto-Detect"),
    code_text: str = Form(""),
    filename_hint: str = Form("snippet.py"),
    github_url: str = Form(""),
    scan_mode: str = Form("hybrid"),
    ai_provider: str = Form("local"),
    ai_model: str = Form(""),
    ollama_url: str = Form("http://127.0.0.1:11434"),
    api_key: str = Form(""),
    external_consent: str = Form(""),
    redact_secrets: str = Form("on"),
    code_file: UploadFile | None = File(None),
    csrf_token: str = Form(""),
):
    user = _current_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    _check_csrf(request, csrf_token)

    error_msg = ""
    raw_code = ""
    final_filename = sanitize_filename(filename_hint or "snippet.py")
    source_type = "paste"

    # Priority 1: Uploaded file (chunked read with early abort)
    if code_file and code_file.filename:
        source_type = "upload"
        content, exceeded = await _read_upload_limited(code_file, MAX_UPLOAD_BYTES)
        if exceeded:
            kb = MAX_UPLOAD_BYTES // 1024
            error_msg = f"File exceeds the maximum allowed size of {kb} KB."
        else:
            ok, err, clean_name, decoded = validate_uploaded_code(code_file.filename, content)
            if not ok:
                error_msg = err
            else:
                final_filename = clean_name
                raw_code = decoded
    # Priority 2: GitHub URL
    elif github_url.strip():
        source_type = "github"
        ok, err, gh_name, gh_code = await fetch_github_source(github_url.strip())
        if not ok:
            error_msg = err
        else:
            final_filename = gh_name
            raw_code = gh_code
    # Priority 3: Pasted code
    elif code_text.strip():
        source_type = "paste"
        user_hint = filename_hint.strip()
        is_auto_hint = not user_hint or user_hint in {"app.py", "snippet.py"}
        ext_map = {
            "Python": ".py",
            "JavaScript": ".js",
            "TypeScript": ".ts",
            "Java": ".java",
            "C": ".c",
            "C++": ".cpp",
            "PHP": ".php",
            "C#": ".cs",
            "Go": ".go",
            "Ruby": ".rb",
            "Rust": ".rs",
            "Kotlin": ".kt",
            "SQL": ".sql",
            "HTML": ".html",
            "Shell": ".sh",
        }
        pre_lang = detect_language(user_hint, code_text, language, ignore_filename_ext=is_auto_hint)
        if is_auto_hint:
            final_filename = "snippet" + ext_map.get(pre_lang, ".py")
        else:
            final_filename = sanitize_filename(user_hint)
            if not Path(final_filename).suffix:
                final_filename += ext_map.get(pre_lang, ".py")
        ok, err, clean_name, decoded = validate_uploaded_code(
            final_filename, code_text.encode("utf-8")
        )
        if not ok:
            error_msg = err
        else:
            final_filename = clean_name
            raw_code = decoded
    else:
        error_msg = "Please upload a source code file, paste code, or provide a public GitHub URL."

    if error_msg:
        return templates.TemplateResponse(
            request,
            "scan.html",
            {
                "user": user,
                "languages": LANGUAGE_OPTIONS,
                "samples": _load_sample_catalog(),
                "configured_providers": get_configured_providers(),
                "csrf_token": _csrf_for_request(request),
                "error": error_msg,
                "active_page": "scan",
            },
            status_code=400,
        )

    detected_lang = detect_language(final_filename, raw_code, language)
    chosen_mode = (scan_mode or "hybrid").lower()
    chosen_provider = (ai_provider or "local").lower()
    consent = external_consent.lower() in {"on", "true", "1", "yes"}
    redact = True  # Always redact secrets for cloud LLMs

    # Enforce per-user daily quota when using server-side .env API keys
    using_server_key = (
        chosen_provider in {"gemini", "openai", "groq", "openrouter"}
        and not api_key.strip()
        and chosen_mode != "sast_only"
    )
    if using_server_key:
        allowed, _ = check_and_increment_llm_quota(user["id"], DAILY_LLM_QUOTA)
        if not allowed:
            chosen_provider = "local"

    try:
        if chosen_mode == "ai_only" and chosen_provider != "local":
            ai_res = await run_ai_code_scan(
                code=raw_code,
                filename=final_filename,
                language=detected_lang,
                provider=chosen_provider,
                api_key=api_key,
                model=ai_model,
                ollama_url=ollama_url,
                consent_external=consent,
                redact_secrets=redact,
                sast_findings=None,
            )
            if ai_res["ok"]:
                fixed_code = ai_res["fixed_code"] or await run_in_threadpool(
                    generate_secure_code_preview, raw_code, detected_lang, ai_res["vulnerabilities"]
                )
                scan_result, summary_text = _assemble_scan_result(
                    filename=final_filename,
                    language=detected_lang,
                    raw_code=raw_code,
                    vulns=ai_res["vulnerabilities"],
                    fixed_code=fixed_code,
                    summary_text=ai_res["summary"],
                )
                provider_label = f"{ai_res['provider_label']} (Direct AI Scan)"
            else:
                scan_result = await run_in_threadpool(
                    run_security_analysis, raw_code, detected_lang, final_filename
                )
                scan_result, summary_text = _assemble_scan_result(
                    filename=final_filename,
                    language=detected_lang,
                    raw_code=raw_code,
                    vulns=scan_result["vulnerabilities"],
                    fixed_code=scan_result["fixed_code"],
                    summary_text="",
                    scan_errors=scan_result.get("scan_errors"),
                )
                provider_label = ai_res["provider_label"]
        else:
            scan_result = await run_in_threadpool(
                run_security_analysis, raw_code, detected_lang, final_filename
            )
            if chosen_mode != "sast_only" and chosen_provider != "local":
                ai_res = await run_ai_code_scan(
                    code=raw_code,
                    filename=final_filename,
                    language=detected_lang,
                    provider=chosen_provider,
                    api_key=api_key,
                    model=ai_model,
                    ollama_url=ollama_url,
                    consent_external=consent,
                    redact_secrets=redact,
                    sast_findings=scan_result["vulnerabilities"],
                )
                if ai_res["ok"]:
                    fixed_code = ai_res["fixed_code"] or scan_result["fixed_code"]
                    scan_result, summary_text = _assemble_scan_result(
                        filename=final_filename,
                        language=detected_lang,
                        raw_code=raw_code,
                        vulns=scan_result["vulnerabilities"] + ai_res["vulnerabilities"],
                        fixed_code=fixed_code,
                        summary_text=ai_res["summary"],
                        scan_errors=scan_result.get("scan_errors"),
                    )
                    provider_label = f"Hybrid: SAST + {ai_res['provider_label']}"
                else:
                    scan_result, summary_text = _assemble_scan_result(
                        filename=final_filename,
                        language=detected_lang,
                        raw_code=raw_code,
                        vulns=scan_result["vulnerabilities"],
                        fixed_code=scan_result["fixed_code"],
                        summary_text="",
                        scan_errors=scan_result.get("scan_errors"),
                    )
                    provider_label = ai_res["provider_label"]
            else:
                scan_result, summary_text = _assemble_scan_result(
                    filename=final_filename,
                    language=detected_lang,
                    raw_code=raw_code,
                    vulns=scan_result["vulnerabilities"],
                    fixed_code=scan_result["fixed_code"],
                    summary_text="",
                    scan_errors=scan_result.get("scan_errors"),
                )
                provider_label = "Bandit + SAST + Local AI"
    except Exception as exc:
        logger.exception("Unhandled error during scan_submit")
        return templates.TemplateResponse(
            request,
            "scan.html",
            {
                "user": user,
                "languages": LANGUAGE_OPTIONS,
                "samples": _load_sample_catalog(),
                "configured_providers": get_configured_providers(),
                "csrf_token": _csrf_for_request(request),
                "error": f"Analysis failed unexpectedly: {exc}",
                "active_page": "scan",
            },
            status_code=500,
        )

    review_id = save_review(
        user_id=user["id"],
        project_name=project_name.strip() or "Untitled Project",
        filename=final_filename,
        language=detected_lang,
        source_type=source_type,
        source_code=raw_code,
        fixed_code=scan_result["fixed_code"],
        total_lines=scan_result["total_lines"],
        security_score=scan_result["security_score"],
        code_quality=scan_result["code_quality"],
        security_level=scan_result["security_level"],
        counts=scan_result["counts"],
        ai_provider=provider_label,
        summary=summary_text,
        vulnerabilities=scan_result["vulnerabilities"],
    )

    return RedirectResponse(url=f"/reviews/{review_id}", status_code=302)


# ---------------- Review Detail, Diff, Fix Verification, Chat & PDF ---------------- #


@app.get("/reviews/{review_id}", response_class=HTMLResponse)
async def review_detail(request: Request, review_id: int):
    user = _current_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    review = get_review_detail(review_id, user["id"])
    if not review:
        raise HTTPException(status_code=404, detail="Code review not found.")
    review["created_at"] = format_datetime_ampm(str(review.get("created_at", "")))

    # Map line numbers -> highest severity & finding metadata for line-by-line highlighting
    sev_order = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Informational": 1}
    line_severities: dict[int, str] = {}
    line_findings: dict[int, list[dict[str, Any]]] = {}
    source_lines = review["source_code"].splitlines()
    total_src_lines = len(source_lines)

    if total_src_lines > 0:
        for idx, v in enumerate(review["vulnerabilities"], start=1):
            start_ln = max(1, min(total_src_lines, int(v["line_number"])))
            raw_end = int(v.get("end_line") or start_ln)
            # Highlight multi-line spans (up to 8 lines) without painting huge blocks
            end_ln = (
                min(total_src_lines, raw_end)
                if raw_end >= start_ln and (raw_end - start_ln) <= 8
                else start_ln
            )
            finding_ref = {
                "card_index": idx,
                "title": v["title"],
                "severity": v["severity"],
                "cwe_id": v["cwe_id"],
            }
            for ln in range(start_ln, end_ln + 1):
                cur = line_severities.get(ln)
                if not cur or sev_order.get(v["severity"], 0) > sev_order.get(cur, 0):
                    line_severities[ln] = v["severity"]
                existing = line_findings.setdefault(ln, [])
                if all(item["card_index"] != idx for item in existing):
                    existing.append(finding_ref)

    diff_lines = list(
        difflib.unified_diff(
            source_lines,
            review["fixed_code"].splitlines(),
            fromfile=f"vulnerable/{review['filename']}",
            tofile=f"secure/{review['filename']}",
            lineterm="",
        )
    )
    has_removals = any(ln.startswith("-") and not ln.startswith("---") for ln in diff_lines)
    if (
        review["vulnerabilities"]
        and not has_removals
        and "Direct AI Scan" not in str(review.get("ai_provider", ""))
        and "Hybrid:" not in str(review.get("ai_provider", ""))
    ):
        refreshed = generate_secure_code_preview(
            review["source_code"], review["language"], review["vulnerabilities"]
        )
        if refreshed != review["fixed_code"]:
            review["fixed_code"] = refreshed
            diff_lines = list(
                difflib.unified_diff(
                    source_lines,
                    refreshed.splitlines(),
                    fromfile=f"vulnerable/{review['filename']}",
                    tofile=f"secure/{review['filename']}",
                    lineterm="",
                )
            )

    return templates.TemplateResponse(
        request,
        "review_detail.html",
        {
            "user": user,
            "review": review,
            "source_lines": source_lines,
            "line_severities": line_severities,
            "line_findings": line_findings,
            "diff_text": "\n".join(diff_lines) if diff_lines else "No line changes suggested.",
            "configured_providers": get_configured_providers(),
            "csrf_token": _csrf_for_request(request),
            "active_page": "history",
        },
    )


@app.post("/reviews/{review_id}/verify-fix")
async def verify_fix_endpoint(request: Request, review_id: int):
    user = _current_user(request)
    if not user:
        return JSONResponse({"error": "Authentication required"}, status_code=401)
    review = get_review_detail(review_id, user["id"])
    if not review:
        return JSONResponse({"error": "Review not found"}, status_code=404)

    try:
        raw_body = await request.json()
        body = VerifyFixRequest.model_validate(raw_body)
    except (ValueError, ValidationError):
        return JSONResponse({"error": "Invalid JSON request body"}, status_code=400)

    _check_csrf(request, body.csrf_token)
    candidate_code = body.candidate_code
    if not candidate_code.strip():
        return JSONResponse({"error": "Candidate code cannot be empty"}, status_code=400)
    if len(candidate_code.encode("utf-8")) > MAX_UPLOAD_BYTES:
        return JSONResponse({"error": "Candidate code exceeds maximum allowed size."}, status_code=400)

    result = await run_in_threadpool(
        verify_fix_rescan,
        original_findings_count=review["total_vulnerabilities"],
        original_score=review["security_score"],
        candidate_code=candidate_code,
        language=review["language"],
        filename=review["filename"],
        original_findings=review["vulnerabilities"],
    )
    return JSONResponse(result)


@app.post("/reviews/{review_id}/chat")
async def review_chat_endpoint(request: Request, review_id: int):
    user = _current_user(request)
    if not user:
        return JSONResponse({"error": "Authentication required"}, status_code=401)
    review = get_review_detail(review_id, user["id"])
    if not review:
        return JSONResponse({"error": "Review not found"}, status_code=404)

    try:
        raw_body = await request.json()
        body = ChatRequest.model_validate(raw_body)
    except (ValueError, ValidationError):
        return JSONResponse({"error": "Invalid JSON request body"}, status_code=400)

    _check_csrf(request, body.csrf_token)
    question = body.question.strip()
    if not question:
        return JSONResponse({"error": "Question cannot be empty"}, status_code=400)

    chosen_provider = body.ai_provider.lower()
    if chosen_provider in {"gemini", "openai", "groq", "openrouter"} and not body.api_key.strip():
        allowed, _ = check_and_increment_llm_quota(user["id"], DAILY_LLM_QUOTA)
        if not allowed:
            chosen_provider = "local"

    reply = await generate_chat_reply(
        question=question,
        review=review,
        provider=chosen_provider,
        api_key=body.api_key,
        model=body.ai_model,
        ollama_url=body.ollama_url,
        consent_external=body.external_consent,
    )

    add_chat_message(review_id, user["id"], "user", question)
    add_chat_message(review_id, user["id"], "assistant", reply)
    return JSONResponse({"reply": reply})


@app.get("/reviews/{review_id}/pdf")
async def download_pdf_report(request: Request, review_id: int):
    user = _current_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    review = get_review_detail(review_id, user["id"])
    if not review:
        raise HTTPException(status_code=404, detail="Review not found.")

    pdf_bytes = await run_in_threadpool(generate_pdf_report, review)
    safe_proj = sanitize_filename(review["project_name"]).replace(" ", "_")
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="Security_Report_{safe_proj}_{review_id}.pdf"'
        },
    )


@app.post("/reviews/{review_id}/delete")
async def delete_review_route(
    request: Request, review_id: int, csrf_token: str = Form("")
):
    user = _current_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    _check_csrf(request, csrf_token)
    delete_review(review_id, user["id"])
    return RedirectResponse(url="/history", status_code=302)
