"""Deduplication, false-positive reduction, and deterministic OWASP security scoring."""

from __future__ import annotations

import re
from typing import Any

_SEVERITY_RANK = {
    "Critical": 5,
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Informational": 1,
}

_SEVERITY_PENALTY = {
    "Critical": 22,
    "High": 14,
    "Medium": 7,
    "Low": 3,
    "Informational": 1,
}

# False-positive suppression patterns (e.g., parameterized SQL, SafeLoader, localhost dev comments)
_SAFE_SQL_RE = re.compile(r"""execute\s*\(\s*["'][^"']*(\?|%s|\$\d+)[^"']*["']\s*,""", re.IGNORECASE)
_SAFE_ENV_RE = re.compile(r"(os\.environ\.get|os\.getenv|process\.env|System\.getenv)")


def filter_and_deduplicate(findings: list[dict[str, Any]], code: str) -> list[dict[str, Any]]:
    """Reduce false positives and deduplicate overlapping findings across scanners."""
    deduped: dict[tuple[int, str], dict[str, Any]] = {}
    lines = code.splitlines()

    for f in findings:
        line_no = int(f.get("line_number", 1))
        line_text = lines[line_no - 1] if 1 <= line_no <= len(lines) else f.get("code_snippet", "")
        category = f.get("category", "Improper Input Validation")

        # False positive reduction checks
        if "# nosec" in line_text or "// nosec" in line_text:
            continue
        if category == "SQL Injection" and _SAFE_SQL_RE.search(line_text):
            continue
        if category == "Hardcoded Passwords" and _SAFE_ENV_RE.search(line_text):
            continue

        key = (line_no, category)
        # Merge overlapping Weak Password Handling / Insecure Cryptography on the same line
        if category == "Insecure Cryptography" and (line_no, "Weak Password Handling") in deduped:
            key = (line_no, "Weak Password Handling")
        elif category == "Weak Password Handling" and (line_no, "Insecure Cryptography") in deduped:
            old_entry = deduped.pop((line_no, "Insecure Cryptography"))
            sources = {old_entry["scanner_source"], f["scanner_source"]}
            f["scanner_source"] = " + ".join(sorted(sources))
            deduped[key] = f
            continue
        existing = deduped.get(key)
        if existing is None:
            deduped[key] = f
        else:
            # Prefer higher severity or Python-AST/Bandit over generic regex if tied
            cur_rank = _SEVERITY_RANK.get(f.get("severity", "Low"), 1)
            old_rank = _SEVERITY_RANK.get(existing.get("severity", "Low"), 1)
            if cur_rank > old_rank:
                # Preserve merged scanner provenance
                sources = {existing["scanner_source"], f["scanner_source"]}
                f["scanner_source"] = " + ".join(sorted(sources))
                deduped[key] = f
            else:
                sources = {existing["scanner_source"], f["scanner_source"]}
                existing["scanner_source"] = " + ".join(sorted(sources))

    result = list(deduped.values())
    result.sort(
        key=lambda item: (
            -_SEVERITY_RANK.get(item.get("severity", "Low"), 1),
            int(item.get("line_number", 1)),
        )
    )
    return result


def compute_security_score(findings: list[dict[str, Any]], total_lines: int) -> dict[str, Any]:
    """Compute a deterministic OWASP rule-based security score (0-100)."""
    counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    }
    raw_penalty = 0
    for f in findings:
        sev = f.get("severity", "Informational")
        if sev not in counts:
            sev = "Informational"
        counts[sev] += 1
        raw_penalty += _SEVERITY_PENALTY[sev]

    # Normalize lightly for very large files so 1 medium issue in 500 lines isn't overly punished,
    # while critical/high issues still strongly pull the score down.
    size_cushion = min(10, max(0, total_lines // 80))
    effective_penalty = max(0, raw_penalty - (size_cushion if counts["Critical"] == 0 and counts["High"] == 0 else 0))
    score = max(0, min(100, 100 - effective_penalty))

    if score >= 90 and counts["Critical"] == 0 and counts["High"] == 0:
        quality = "Excellent"
        level = "Strong"
    elif score >= 75 and counts["Critical"] == 0:
        quality = "Good"
        level = "Moderate"
    elif score >= 50:
        quality = "Fair"
        level = "Elevated Risk"
    elif score >= 25:
        quality = "Poor"
        level = "High Risk"
    else:
        quality = "Critical"
        level = "Severe Risk"

    return {
        "security_score": int(score),
        "code_quality": quality,
        "security_level": level,
        "counts": counts,
    }
