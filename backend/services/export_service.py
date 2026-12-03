from __future__ import annotations

import io
import json
import re
import zipfile
from typing import Any

from sqlalchemy.orm import Session

from backend.crypto import dt_to_iso, get_crypto
from backend.models import Account, Team, TeamMember
from backend.schemas import ExportRequest


def build_cpa_dict(account: Account) -> dict[str, Any]:
    """Build CLIProxyAPI (CPA) compatible codex auth JSON object."""
    crypto = get_crypto()
    return {
        "type": "codex",
        "account_id": account.chatgpt_account_id or "",
        "chatgpt_account_id": account.chatgpt_account_id or "",
        "chatgpt_user_id": account.chatgpt_user_id or "",
        "email": account.email,
        "plan_type": account.plan_type or "team",
        "id_token": crypto.decrypt(account.id_token_enc) or "",
        "access_token": crypto.decrypt(account.access_token_enc) or "",
        "refresh_token": crypto.decrypt(account.refresh_token_enc) or "",
        "last_refresh": dt_to_iso(account.last_refresh_at) or "",
        "expired": dt_to_iso(account.at_expires_at) or "",
    }


def query_accounts_for_export(db: Session, req: ExportRequest) -> list[Account]:
    q = db.query(Account)

    if req.account_ids:
        q = q.filter(Account.id.in_(req.account_ids))
    else:
        if req.role in {"owner", "member"}:
            q = q.filter(Account.role == req.role)
        if req.team_id is not None:
            team = db.get(Team, req.team_id)
            if team is None:
                return []
            member_emails = [
                row[0].lower()
                for row in db.query(TeamMember.email).filter(TeamMember.team_id == req.team_id).all()
            ]
            # Match accounts whose email is in the team's members (or the team owner)
            owner = db.get(Account, team.owner_account_id)
            if owner:
                member_emails.append(owner.email.lower())
            if not member_emails:
                return []
            q = q.filter(Account.email.in_(set(member_emails)))

    accounts = q.order_by(Account.id.asc()).all()
    if req.only_with_rt:
        accounts = [a for a in accounts if a.refresh_token_enc]
    return accounts


def _safe_filename(email: str) -> str:
    return re.sub(r"[^A-Za-z0-9._\-@]+", "_", email).strip("_") or "account"


def render_export(db: Session, req: ExportRequest) -> tuple[bytes, str, str, int]:
    """
    Generate export payload.
    Returns (content_bytes, media_type, filename, exported_count).
    """
    accounts = query_accounts_for_export(db, req)
    crypto = get_crypto()

    if req.format == "rt_only":
        lines = []
        for a in accounts:
            rt = crypto.decrypt(a.refresh_token_enc)
            if rt:
                lines.append(rt)
        return ("\n".join(lines)).encode("utf-8"), "text/plain; charset=utf-8", "team-rt-tokens.txt", len(lines)

    if req.format == "email_rt":
        lines = []
        for a in accounts:
            rt = crypto.decrypt(a.refresh_token_enc)
            if rt:
                lines.append(f"{a.email}----{rt}")
        return ("\n".join(lines)).encode("utf-8"), "text/plain; charset=utf-8", "team-rt-email-tokens.txt", len(lines)

    if req.format == "cpa_json":
        items = [build_cpa_dict(a) for a in accounts]
        payload = items[0] if len(items) == 1 else items
        return (
            json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"),
            "application/json; charset=utf-8",
            "team-rt-cpa.json",
            len(items),
        )

    if req.format == "cpa_zip":
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for a in accounts:
                cpa = build_cpa_dict(a)
                fname = f"codex-{_safe_filename(a.email)}.json"
                zf.writestr(fname, json.dumps(cpa, ensure_ascii=False, indent=2))
        return buf.getvalue(), "application/zip", "team-rt-cpa-bundle.zip", len(accounts)

    # Default: full standard json
    items = []
    for a in accounts:
        items.append(
            {
                "id": a.id,
                "email": a.email,
                "role": a.role,
                "label": a.label,
                "chatgpt_account_id": a.chatgpt_account_id,
                "chatgpt_user_id": a.chatgpt_user_id,
                "plan_type": a.plan_type,
                "access_token": crypto.decrypt(a.access_token_enc),
                "refresh_token": crypto.decrypt(a.refresh_token_enc),
                "session_token": crypto.decrypt(a.session_token_enc),
                "id_token": crypto.decrypt(a.id_token_enc),
                "at_expires_at": dt_to_iso(a.at_expires_at),
                "last_refresh_at": dt_to_iso(a.last_refresh_at),
            }
        )
    return (
        json.dumps(items, ensure_ascii=False, indent=2).encode("utf-8"),
        "application/json; charset=utf-8",
        "team-rt-accounts.json",
        len(items),
    )
