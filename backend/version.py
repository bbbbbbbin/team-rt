from __future__ import annotations

import hashlib
from functools import lru_cache
from pathlib import Path

from backend.crypto import dt_to_iso, utcnow

APP_VERSION = "1.0"
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_HASH_EXTS = {".py", ".js", ".html", ".css"}
_STARTED_AT = dt_to_iso(utcnow()) or ""


@lru_cache(maxsize=1)
def compute_code_fingerprint() -> str:
    """Compute a deterministic 7-char content hash across backend/ and frontend/ sources."""
    h = hashlib.sha256()
    for folder_name in ("backend", "frontend"):
        base = _PROJECT_ROOT / folder_name
        if not base.exists():
            continue
        files = sorted(
            p for p in base.rglob("*") if p.is_file() and p.suffix in _HASH_EXTS and "__pycache__" not in p.parts
        )
        for fp in files:
            rel = fp.relative_to(_PROJECT_ROOT).as_posix()
            h.update(rel.encode("utf-8"))
            try:
                h.update(fp.read_bytes())
            except OSError:
                pass
    return h.hexdigest()[:7]


def get_build_info() -> dict[str, str]:
    build = compute_code_fingerprint()
    return {
        "version": APP_VERSION,
        "build": build,
        "label": f"v{APP_VERSION} · #{build}",
        "started_at": _STARTED_AT,
    }
