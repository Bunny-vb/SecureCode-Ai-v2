"""SQLite database initialization and parameterized data-access layer."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.config import DB_PATH


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


@contextmanager
def get_db(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    """Yield a SQLite connection with foreign keys, WAL mode, and Row factory enabled."""
    target = db_path or DB_PATH
    conn = sqlite3.connect(str(target), check_same_thread=False, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | None = None) -> None:
    """Create tables if they do not exist."""
    with get_db(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'developer',
                session_version INTEGER NOT NULL DEFAULT 1,
                profile_picture TEXT DEFAULT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS llm_usage (
                user_id INTEGER NOT NULL,
                usage_date TEXT NOT NULL,
                call_count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (user_id, usage_date),
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS reviews (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                project_name TEXT NOT NULL,
                filename TEXT NOT NULL,
                language TEXT NOT NULL,
                source_type TEXT NOT NULL DEFAULT 'paste',
                source_code TEXT NOT NULL,
                fixed_code TEXT NOT NULL,
                total_lines INTEGER NOT NULL,
                security_score INTEGER NOT NULL,
                code_quality TEXT NOT NULL,
                security_level TEXT NOT NULL,
                total_vulnerabilities INTEGER NOT NULL,
                critical_count INTEGER NOT NULL DEFAULT 0,
                high_count INTEGER NOT NULL DEFAULT 0,
                medium_count INTEGER NOT NULL DEFAULT 0,
                low_count INTEGER NOT NULL DEFAULT 0,
                info_count INTEGER NOT NULL DEFAULT 0,
                ai_provider TEXT NOT NULL DEFAULT 'local',
                summary TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                review_id INTEGER NOT NULL,
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                owasp_category TEXT NOT NULL,
                cwe_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                confidence TEXT NOT NULL,
                scanner_source TEXT NOT NULL,
                line_number INTEGER NOT NULL,
                end_line INTEGER NOT NULL,
                code_snippet TEXT NOT NULL,
                what_is TEXT NOT NULL,
                why_happens TEXT NOT NULL,
                how_exploit TEXT NOT NULL,
                damage TEXT NOT NULL,
                prevention TEXT NOT NULL,
                beginner_explanation TEXT NOT NULL,
                suggested_fix TEXT NOT NULL,
                fix_explanation TEXT NOT NULL,
                FOREIGN KEY (review_id) REFERENCES reviews (id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS chat_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                review_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                role TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (review_id) REFERENCES reviews (id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_reviews_user_id ON reviews(user_id);
            CREATE INDEX IF NOT EXISTS idx_vulns_review_id ON vulnerabilities(review_id);
            CREATE INDEX IF NOT EXISTS idx_chat_review_id ON chat_messages(review_id);
            """
        )
        # Lightweight schema migration for existing DBs
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "session_version" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1;")
        if "profile_picture" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN profile_picture TEXT DEFAULT NULL;")


def create_user(
    username: str,
    email: str,
    password_hash: str,
    db_path: Path | None = None,
) -> int:
    with get_db(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO users (username, email, password_hash, role, created_at)
            VALUES (?, ?, ?, 'developer', ?)
            """,
            (username.strip(), email.strip().lower(), password_hash, _utc_now_iso()),
        )
        return int(cur.lastrowid)


def get_user_by_username_or_email(
    identifier: str, db_path: Path | None = None
) -> dict[str, Any] | None:
    """Lookup user with strictly case-sensitive username (or exact lowercase email)."""
    ident = identifier.strip()
    with get_db(db_path) as conn:
        row = conn.execute(
            """
            SELECT id, username, email, password_hash, role, session_version, created_at
            FROM users
            WHERE username = ? OR LOWER(email) = LOWER(?)
            """,
            (ident, ident),
        ).fetchone()
        return dict(row) if row else None


def user_exists(username: str, email: str, db_path: Path | None = None) -> bool:
    """Check if username or email is already taken (case-insensitive to block lookalikes)."""
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT 1 FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)",
            (username.strip(), email.strip().lower()),
        ).fetchone()
        return row is not None


def get_user_by_id(user_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT id, username, email, role, session_version, profile_picture, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        return dict(row) if row else None


def get_user_by_email(email: str, db_path: Path | None = None) -> dict[str, Any] | None:
    with get_db(db_path) as conn:
        row = conn.execute(
            """
            SELECT id, username, email, password_hash, role, session_version, created_at
            FROM users
            WHERE LOWER(email) = LOWER(?)
            """,
            (email.strip(),),
        ).fetchone()
        return dict(row) if row else None


def update_user_password(
    user_id: int, new_password_hash: str, db_path: Path | None = None
) -> None:
    with get_db(db_path) as conn:
        conn.execute(
            "UPDATE users SET password_hash = ?, session_version = session_version + 1 WHERE id = ?",
            (new_password_hash, user_id),
        )


def username_taken_by_other(
    username: str, exclude_user_id: int, db_path: Path | None = None
) -> bool:
    """Return True if another user already uses this username (case-insensitive)."""
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT 1 FROM users WHERE LOWER(username) = LOWER(?) AND id != ?",
            (username.strip(), exclude_user_id),
        ).fetchone()
        return row is not None


def email_taken_by_other(
    email: str, exclude_user_id: int, db_path: Path | None = None
) -> bool:
    """Return True if another user already uses this email (case-insensitive)."""
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT 1 FROM users WHERE LOWER(email) = LOWER(?) AND id != ?",
            (email.strip().lower(), exclude_user_id),
        ).fetchone()
        return row is not None


def update_user_profile(
    user_id: int,
    username: str,
    email: str,
    profile_picture: str | None = None,
    update_picture: bool = False,
    db_path: Path | None = None,
) -> None:
    """Update username, email, and optionally profile_picture for a user."""
    with get_db(db_path) as conn:
        if update_picture:
            conn.execute(
                "UPDATE users SET username = ?, email = ?, profile_picture = ? WHERE id = ?",
                (username.strip(), email.strip().lower(), profile_picture, user_id),
            )
        else:
            conn.execute(
                "UPDATE users SET username = ?, email = ? WHERE id = ?",
                (username.strip(), email.strip().lower(), user_id),
            )


def update_user_profile_picture(
    user_id: int,
    profile_picture: str | None,
    db_path: Path | None = None,
) -> None:
    """Update or clear a user's profile_picture path."""
    with get_db(db_path) as conn:
        conn.execute(
            "UPDATE users SET profile_picture = ? WHERE id = ?",
            (profile_picture, user_id),
        )


def check_and_increment_llm_quota(
    user_id: int, daily_limit: int, db_path: Path | None = None
) -> tuple[bool, int]:
    """Enforce per-user daily quota for server-side LLM API calls."""
    if daily_limit <= 0:
        return True, 0
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT call_count FROM llm_usage WHERE user_id = ? AND usage_date = ?",
            (user_id, today),
        ).fetchone()
        current = int(row["call_count"]) if row else 0
        if current >= daily_limit:
            return False, current
        conn.execute(
            """
            INSERT INTO llm_usage (user_id, usage_date, call_count)
            VALUES (?, ?, 1)
            ON CONFLICT(user_id, usage_date) DO UPDATE SET call_count = call_count + 1
            """,
            (user_id, today),
        )
        return True, current + 1


def save_review(
    *,
    user_id: int,
    project_name: str,
    filename: str,
    language: str,
    source_type: str,
    source_code: str,
    fixed_code: str,
    total_lines: int,
    security_score: int,
    code_quality: str,
    security_level: str,
    counts: dict[str, int],
    ai_provider: str,
    summary: str,
    vulnerabilities: list[dict[str, Any]],
    db_path: Path | None = None,
) -> int:
    """Persist a completed code review and all its findings atomically."""
    with get_db(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO reviews (
                user_id, project_name, filename, language, source_type,
                source_code, fixed_code, total_lines, security_score,
                code_quality, security_level, total_vulnerabilities,
                critical_count, high_count, medium_count, low_count, info_count,
                ai_provider, summary, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                project_name,
                filename,
                language,
                source_type,
                source_code,
                fixed_code,
                total_lines,
                security_score,
                code_quality,
                security_level,
                len(vulnerabilities),
                counts.get("Critical", 0),
                counts.get("High", 0),
                counts.get("Medium", 0),
                counts.get("Low", 0),
                counts.get("Informational", 0),
                ai_provider,
                summary,
                _utc_now_iso(),
            ),
        )
        review_id = int(cur.lastrowid)
        for v in vulnerabilities:
            conn.execute(
                """
                INSERT INTO vulnerabilities (
                    review_id, rule_id, title, category, owasp_category, cwe_id,
                    severity, confidence, scanner_source, line_number, end_line,
                    code_snippet, what_is, why_happens, how_exploit, damage,
                    prevention, beginner_explanation, suggested_fix, fix_explanation
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    review_id,
                    v["rule_id"],
                    v["title"],
                    v["category"],
                    v["owasp_category"],
                    v["cwe_id"],
                    v["severity"],
                    v["confidence"],
                    v["scanner_source"],
                    int(v["line_number"]),
                    int(v.get("end_line", v["line_number"])),
                    v["code_snippet"],
                    v["what_is"],
                    v["why_happens"],
                    v["how_exploit"],
                    v["damage"],
                    v["prevention"],
                    v["beginner_explanation"],
                    v["suggested_fix"],
                    v["fix_explanation"],
                ),
            )
        return review_id


def get_user_reviews(
    user_id: int,
    limit: int = 100,
    search: str = "",
    language: str = "",
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    query = """
        SELECT id, user_id, project_name, filename, language, source_type,
               total_lines, security_score, code_quality, security_level,
               total_vulnerabilities, critical_count, high_count, medium_count,
               low_count, info_count, ai_provider, created_at
        FROM reviews
        WHERE user_id = ?
    """
    params: list[Any] = [user_id]
    if search:
        escaped = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query += " AND (LOWER(project_name) LIKE LOWER(?) ESCAPE '\\' OR LOWER(filename) LIKE LOWER(?) ESCAPE '\\')"
        like = f"%{escaped}%"
        params.extend([like, like])
    if language and language != "All":
        query += " AND language = ?"
        params.append(language)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    with get_db(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]


def get_review_detail(
    review_id: int, user_id: int, db_path: Path | None = None
) -> dict[str, Any] | None:
    """Fetch review and vulnerabilities only if owned by user_id (IDOR protection)."""
    with get_db(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM reviews WHERE id = ? AND user_id = ?",
            (review_id, user_id),
        ).fetchone()
        if not row:
            return None
        review = dict(row)
        vuln_rows = conn.execute(
            """
            SELECT * FROM vulnerabilities
            WHERE review_id = ?
            ORDER BY
                CASE severity
                    WHEN 'Critical' THEN 1
                    WHEN 'High' THEN 2
                    WHEN 'Medium' THEN 3
                    WHEN 'Low' THEN 4
                    ELSE 5
                END,
                line_number ASC
            """,
            (review_id,),
        ).fetchall()
        review["vulnerabilities"] = [dict(v) for v in vuln_rows]
        chat_rows = conn.execute(
            """
            SELECT role, message, created_at
            FROM chat_messages
            WHERE review_id = ? AND user_id = ?
            ORDER BY id ASC
            """,
            (review_id, user_id),
        ).fetchall()
        review["chat_history"] = [dict(c) for c in chat_rows]
        return review


def delete_review(review_id: int, user_id: int, db_path: Path | None = None) -> bool:
    with get_db(db_path) as conn:
        cur = conn.execute(
            "DELETE FROM reviews WHERE id = ? AND user_id = ?",
            (review_id, user_id),
        )
        return cur.rowcount > 0


def add_chat_message(
    review_id: int,
    user_id: int,
    role: str,
    message: str,
    db_path: Path | None = None,
) -> None:
    with get_db(db_path) as conn:
        conn.execute(
            """
            INSERT INTO chat_messages (review_id, user_id, role, message, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (review_id, user_id, role, message, _utc_now_iso()),
        )


def get_dashboard_stats(user_id: int, db_path: Path | None = None) -> dict[str, Any]:
    with get_db(db_path) as conn:
        agg = conn.execute(
            """
            SELECT
                COUNT(*) AS total_reviews,
                COALESCE(SUM(total_vulnerabilities), 0) AS total_vulnerabilities,
                COALESCE(SUM(critical_count), 0) AS critical_issues,
                COALESCE(SUM(high_count), 0) AS high_issues,
                COALESCE(SUM(medium_count), 0) AS medium_issues,
                COALESCE(SUM(low_count), 0) AS low_issues,
                COALESCE(SUM(info_count), 0) AS info_issues,
                COALESCE(ROUND(AVG(security_score), 1), 100) AS avg_score
            FROM reviews
            WHERE user_id = ?
            """,
            (user_id,),
        ).fetchone()
        owasp_rows = conn.execute(
            """
            SELECT v.owasp_category, COUNT(*) AS cnt
            FROM vulnerabilities v
            JOIN reviews r ON r.id = v.review_id
            WHERE r.user_id = ?
            GROUP BY v.owasp_category
            ORDER BY cnt DESC
            LIMIT 8
            """,
            (user_id,),
        ).fetchall()
        recent_rows = conn.execute(
            """
            SELECT id, project_name, filename, language, security_score,
                   code_quality, total_vulnerabilities, critical_count,
                   high_count, created_at
            FROM reviews
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 6
            """,
            (user_id,),
        ).fetchall()
        stats = dict(agg) if agg else {}
        stats["owasp_breakdown"] = [dict(r) for r in owasp_rows]
        stats["recent_reviews"] = [dict(r) for r in recent_rows]
        stats["owasp_json"] = json.dumps(stats["owasp_breakdown"])
        return stats
