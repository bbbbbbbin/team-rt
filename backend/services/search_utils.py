from __future__ import annotations

from datetime import date, datetime
import re
from typing import Iterable

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_BATCH_SEP_RE = re.compile(r"[\r\n,;\uff0c\uff1b]+")


def parse_smart_search(raw_query: str | None) -> tuple[str, list[str], list[str]]:
    """Parse a user search query into ``(mode, include_terms, exclude_terms)``.

    Modes:
      - ``"empty"``: no filter
      - ``"batch"``: OR match across multiple pasted emails / credential lines / comma-separated tokens
      - ``"and"``:   AND match across whitespace-separated tokens (with ``-term`` exclusions)
    """
    q = (raw_query or "").strip()
    if not q:
        return "empty", [], []

    emails_found = _EMAIL_RE.findall(q)
    is_batch = (
        "\n" in q
        or "\r" in q
        or "," in q
        or ";" in q
        or "\uff0c" in q
        or "\uff1b" in q
        or "----" in q
        or len(emails_found) >= 2
    )

    includes: list[str] = []
    excludes: list[str] = []

    if is_batch:
        chunks = [c.strip() for c in _BATCH_SEP_RE.split(q) if c.strip()]
        for chunk in chunks:
            is_exc = chunk.startswith("-") and len(chunk) > 1
            body = chunk[1:].strip() if is_exc else chunk
            if "----" in body:
                body = body.split("----", 1)[0].strip()
            m = _EMAIL_RE.search(body)
            tok = (m.group(0) if m else body).strip().lower()
            if not tok:
                continue
            if is_exc:
                excludes.append(tok)
            else:
                includes.append(tok)
        if not includes and not excludes:
            return "empty", [], []
        return "batch", list(dict.fromkeys(includes)), list(dict.fromkeys(excludes))

    for part in q.split():
        low = part.strip().lower()
        if not low:
            continue
        if low.startswith("-") and len(low) > 1:
            excludes.append(low[1:])
        else:
            includes.append(low)
    if not includes and not excludes:
        return "empty", [], []
    return "and", includes, excludes


def matches_smart_search(raw_query: str | None, fields: Iterable[str | None]) -> bool:
    """Evaluate unified smart search against an iterable of string fields."""
    mode, includes, excludes = parse_smart_search(raw_query)
    if mode == "empty":
        return True
    hay = " ".join(str(f) for f in fields if f).lower()
    if excludes and any(exc in hay for exc in excludes):
        return False
    if not includes:
        return True
    if mode == "batch":
        return any(inc in hay for inc in includes)
    return all(inc in hay for inc in includes)


def parse_iso_date(raw: str | None) -> date | None:
    text = (raw or "").strip()
    if not text:
        return None
    try:
        return date.fromisoformat(text[:10])
    except ValueError:
        return None


def dt_matches_date_range(
    dt: datetime | None,
    date_from: str | None = None,
    date_to: str | None = None,
) -> bool:
    """Return True if ``dt`` falls within optional inclusive ``YYYY-MM-DD`` bounds."""
    d_from = parse_iso_date(date_from)
    d_to = parse_iso_date(date_to)
    if d_from is None and d_to is None:
        return True
    if dt is None:
        return False
    d_val = dt.date()
    if d_from is not None and d_val < d_from:
        return False
    if d_to is not None and d_val > d_to:
        return False
    return True
