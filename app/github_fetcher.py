"""SSRF-safe GitHub URL / repository fetcher for scanning public source files."""

from __future__ import annotations

import re
from urllib.parse import unquote, urlparse

import httpx

from app.config import ALLOWED_EXTENSIONS, GITHUB_TOKEN, MAX_UPLOAD_BYTES
from app.security import sanitize_filename, validate_github_url

_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")


def _has_traversal(path_str: str) -> bool:
    decoded = unquote(path_str)
    for seg in decoded.split("/"):
        if seg in {"..", "."}:
            return True
    return "%2e" in path_str.lower()


def _to_raw_github_url(url: str) -> str | None:
    """Convert a github.com blob URL or raw URL to a raw.githubusercontent.com URL."""
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").lower()
    if host == "raw.githubusercontent.com":
        return url.strip()
    if host in {"github.com", "www.github.com"}:
        parts = [p for p in parsed.path.split("/") if p]
        # e.g. /owner/repo/blob/branch/path/to/file.py
        if len(parts) >= 5 and parts[2] == "blob":
            owner, repo, _, branch = parts[:4]
            rest = "/".join(parts[4:])
            if _SLUG_RE.match(owner) and _SLUG_RE.match(repo) and not _has_traversal(rest):
                return f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{rest}"
    return None


async def _stream_text_limited(
    client: httpx.AsyncClient, url: str, headers: dict[str, str]
) -> tuple[int, str, bool]:
    """Stream a remote file up to MAX_UPLOAD_BYTES. Returns (status_code, text, exceeded)."""
    async with client.stream("GET", url, headers=headers) as resp:
        if resp.status_code != 200:
            return resp.status_code, "", False
        chunks: list[bytes] = []
        total = 0
        async for chunk in resp.aiter_bytes():
            total += len(chunk)
            if total > MAX_UPLOAD_BYTES:
                return 200, "", True
            chunks.append(chunk)
        raw = b"".join(chunks)
        return 200, raw.decode("utf-8", errors="replace"), False


async def fetch_github_source(url: str) -> tuple[bool, str, str, str]:
    """Fetch a public GitHub file or primary scannable file from a repo URL.

    Returns (ok, error_message, filename, code_text).
    """
    ok, err = validate_github_url(url)
    if not ok:
        return False, err, "", ""

    gh_headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "SecureCodeReviewAssistant/1.0",
    }
    if GITHUB_TOKEN:
        gh_headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"

    raw_url = _to_raw_github_url(url)
    try:
        async with httpx.AsyncClient(timeout=12.0, follow_redirects=False) as client:
            if raw_url:
                status, text, exceeded = await _stream_text_limited(
                    client, raw_url, {"Accept": "text/plain"}
                )
                if status != 200:
                    return False, f"GitHub returned HTTP {status} for that file.", "", ""
                if exceeded:
                    return False, "Remote GitHub file exceeds maximum allowed size (512 KB).", "", ""
                fname = sanitize_filename(raw_url.rsplit("/", 1)[-1])
                return True, "", fname, text

            # Repo root URL: /owner/repo -> query GitHub Contents API for scannable files
            parsed = urlparse(url.strip())
            parts = [p for p in parsed.path.split("/") if p]
            if len(parts) < 2:
                return False, "Provide a full GitHub repository URL (https://github.com/owner/repo) or file URL.", "", ""
            owner, repo = parts[0], parts[1].removesuffix(".git")
            if not (_SLUG_RE.match(owner) and _SLUG_RE.match(repo)):
                return False, "Invalid GitHub owner or repository name.", "", ""

            api_url = f"https://api.github.com/repos/{owner}/{repo}/contents"
            ref = None
            if len(parts) >= 4 and parts[2] == "tree":
                ref = parts[3]
                subpath = "/".join(parts[4:])
                if subpath:
                    if _has_traversal(subpath):
                        return False, "Invalid GitHub path.", "", ""
                    api_url = f"{api_url}/{subpath}"

            resp = await client.get(
                api_url,
                params={"ref": ref} if ref else None,
                headers=gh_headers,
            )
            if resp.status_code != 200:
                return False, f"Could not list repository contents (GitHub HTTP {resp.status_code}).", "", ""
            items = resp.json()
            if not isinstance(items, list):
                return False, "Unexpected GitHub API response format.", "", ""

            skip_names = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "tsconfig.json", "composer.lock"}
            for item in items:
                if item.get("type") != "file":
                    continue
                name = item.get("name", "")
                lower_name = name.lower()
                if lower_name in skip_names:
                    continue
                if lower_name.endswith(".txt") and lower_name != "requirements.txt":
                    continue
                dl_url = item.get("download_url")
                if not dl_url:
                    continue
                if any(lower_name.endswith(ext) for ext in ALLOWED_EXTENSIONS):
                    ok_dl, _ = validate_github_url(dl_url)
                    if not ok_dl:
                        continue
                    status, text, exceeded = await _stream_text_limited(
                        client, dl_url, {"Accept": "text/plain"}
                    )
                    if status == 200 and not exceeded:
                        return True, "", sanitize_filename(name), text

            return False, "No supported source files (.py, .js, .java, .c, .cpp, requirements.txt) found in that GitHub directory.", "", ""
    except httpx.RequestError as exc:
        return False, f"Network error while contacting GitHub: {exc}", "", ""
