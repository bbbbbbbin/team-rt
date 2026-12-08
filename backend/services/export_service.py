from __future__ import annotations

from datetime import timedelta
import io
import json
import re
import zipfile
from typing import Any

from sqlalchemy.orm import Session

from backend.crypto import dt_to_iso, get_crypto, utcnow
from backend.models import Account, Team, TeamInvite, TeamMember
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
        accounts = q.order_by(Account.id.asc()).all()
        if req.exclude_banned:
            accounts = [a for a in accounts if a.auth_status != "banned"]
        if req.only_with_rt:
            accounts = [a for a in accounts if a.refresh_token_enc]
        return accounts

    if req.role in {"owner", "member"}:
        q = q.filter(Account.role == req.role)
    if req.exclude_banned:
        q = q.filter(Account.auth_status != "banned")

    accounts = q.order_by(Account.id.asc()).all()
    if req.only_with_rt:
        accounts = [a for a in accounts if a.refresh_token_enc]

    team_search_norm = (req.team_search or "").strip().lower()
    co_owner_norm = (req.co_owner_email or "").strip().lower()
    explicit_team_ids = [int(tid) for tid in (req.team_ids or []) if tid is not None]
    needs_space_filtering = any(
        [
            req.team_id is not None,
            bool(explicit_team_ids),
            req.team_status != "all",
            req.team_expiry != "all",
            bool(team_search_norm),
            bool(co_owner_norm),
            req.member_account_id is not None,
            req.dual_owner != "all",
            req.space_count != "all",
            req.workspace_role != "all",
        ]
    )
    if not needs_space_filtering or not accounts:
        return accounts

    teams = db.query(Team).all()
    teams_by_id: dict[int, Team] = {t.id: t for t in teams}
    active_team_ids: set[int] = {
        t.id
        for t in teams
        if (t.subscription_status or "").lower() not in {"deactivated", "banned"}
    }

    owner_email_by_acc_id: dict[int, str] = {
        aid: (em or "").strip().lower()
        for aid, em in db.query(Account.id, Account.email).all()
        if em
    }

    owned_tids_by_acc_id: dict[int, set[int]] = {}
    team_emails: dict[int, set[str]] = {}
    primary_owner_email_by_tid: dict[int, str] = {}
    for t in teams:
        owned_tids_by_acc_id.setdefault(t.owner_account_id, set()).add(t.id)
        oem = owner_email_by_acc_id.get(t.owner_account_id)
        if oem:
            team_emails.setdefault(t.id, set()).add(oem)
            primary_owner_email_by_tid[t.id] = oem

    team_owners_count: dict[int, int] = {}
    member_tids_by_email: dict[str, set[int]] = {}
    member_roles_by_email: dict[str, dict[int, str]] = {}
    co_owner_emails_by_tid: dict[int, set[str]] = {}
    for m_tid, m_email, m_role in db.query(TeamMember.team_id, TeamMember.email, TeamMember.role).all():
        if m_tid not in teams_by_id or not m_email:
            continue
        em = m_email.strip().lower()
        role_norm = (m_role or "standard-user").strip().lower()
        member_tids_by_email.setdefault(em, set()).add(m_tid)
        member_roles_by_email.setdefault(em, {})[m_tid] = role_norm
        team_emails.setdefault(m_tid, set()).add(em)
        if role_norm == "account-owner":
            team_owners_count[m_tid] = team_owners_count.get(m_tid, 0) + 1
            if em != primary_owner_email_by_tid.get(m_tid, ""):
                co_owner_emails_by_tid.setdefault(m_tid, set()).add(em)

    invite_tids_by_email: dict[str, set[int]] = {}
    pending_owner_emails_by_tid: dict[int, set[str]] = {}
    for i_tid, i_email, i_role in db.query(TeamInvite.team_id, TeamInvite.email, TeamInvite.role).all():
        if i_tid not in teams_by_id or not i_email:
            continue
        em = i_email.strip().lower()
        invite_tids_by_email.setdefault(em, set()).add(i_tid)
        if (i_role or "").strip().lower() == "account-owner":
            pending_owner_emails_by_tid.setdefault(i_tid, set()).add(em)

    # 1. Build scoped team set when explicit team_ids / team_id / member_account_id / space filters are selected
    scoped_tids: set[int] | None = None
    if explicit_team_ids:
        scoped_tids = {tid for tid in explicit_team_ids if tid in teams_by_id}
        if not scoped_tids:
            return []

    if req.team_id is not None:
        if req.team_id not in teams_by_id:
            return []
        scoped_tids = {req.team_id} if scoped_tids is None else (scoped_tids & {req.team_id})
        if not scoped_tids:
            return []

    if req.member_account_id is not None:
        ref_acc = db.get(Account, req.member_account_id)
        if ref_acc is None:
            return []
        ref_em = ref_acc.email.strip().lower()
        ref_tids = (
            member_tids_by_email.get(ref_em, set())
            | invite_tids_by_email.get(ref_em, set())
            | owned_tids_by_acc_id.get(ref_acc.id, set())
        )
        # Exclude deactivated/banned workspaces from sub-account group scope unless explicitly requested
        if req.team_id is None and not explicit_team_ids and req.team_status != "deactivated":
            ref_tids = ref_tids & active_team_ids
        if not ref_tids:
            return []
        scoped_tids = ref_tids if scoped_tids is None else (scoped_tids & ref_tids)
        if not scoped_tids:
            return []

    # 1b. Space status filter (active / expired / deactivated)
    if req.team_status != "all":
        status_matched: set[int] = set()
        for tid, t in teams_by_id.items():
            sub_st = (t.subscription_status or "").lower()
            if req.team_status == "deactivated" and sub_st in {"deactivated", "banned"}:
                status_matched.add(tid)
            elif req.team_status == "expired" and sub_st == "expired":
                status_matched.add(tid)
            elif req.team_status == "active" and sub_st == "active":
                status_matched.add(tid)
        scoped_tids = status_matched if scoped_tids is None else (scoped_tids & status_matched)
        if not scoped_tids:
            return []

    # 1c. Space expiry / renewal date filter
    if req.team_expiry != "all":
        now = utcnow()
        exp_days_map = {"3d": 3, "7d": 7, "15d": 15, "30d": 30}
        exp_matched: set[int] = set()
        for tid, t in teams_by_id.items():
            eff_dt = t.renewal_date or t.active_until
            if eff_dt is None:
                continue
            if req.team_expiry == "expired":
                if eff_dt <= now:
                    exp_matched.add(tid)
            elif req.team_expiry in exp_days_map:
                if eff_dt <= now + timedelta(days=exp_days_map[req.team_expiry]):
                    exp_matched.add(tid)
        scoped_tids = exp_matched if scoped_tids is None else (scoped_tids & exp_matched)
        if not scoped_tids:
            return []

    # 1d. Space search filter (name / workspace account_id / owner email / co-owner emails)
    if team_search_norm:
        search_matched: set[int] = set()
        for tid, t in teams_by_id.items():
            oem = owner_email_by_acc_id.get(t.owner_account_id, "")
            co_part = " ".join(co_owner_emails_by_tid.get(tid, set()) | pending_owner_emails_by_tid.get(tid, set()))
            hay = f"{t.name or ''} {t.account_id or ''} {oem} {co_part}".lower()
            if team_search_norm in hay:
                search_matched.add(tid)
        scoped_tids = search_matched if scoped_tids is None else (scoped_tids & search_matched)
        if not scoped_tids:
            return []

    # 1e. Co-owner email filter (matches both manual external emails and local sub-accounts, joined or pending)
    if co_owner_norm:
        co_matched: set[int] = set()
        for tid in teams_by_id:
            candidates = co_owner_emails_by_tid.get(tid, set()) | pending_owner_emails_by_tid.get(tid, set())
            if any(co_owner_norm in em for em in candidates):
                co_matched.add(tid)
        if req.team_id is None and not explicit_team_ids and req.team_status != "deactivated":
            co_matched = co_matched & active_team_ids
        scoped_tids = co_matched if scoped_tids is None else (scoped_tids & co_matched)
        if not scoped_tids:
            return []

    # 2. Apply dual-owner team filter onto team scope
    dual_base_tids = set(teams_by_id.keys()) if req.team_status == "deactivated" else active_team_ids
    dual_tids = {tid for tid in dual_base_tids if team_owners_count.get(tid, 0) >= 2}
    single_tids = {tid for tid in dual_base_tids if team_owners_count.get(tid, 0) < 2}
    if req.dual_owner == "yes":
        scoped_tids = dual_tids if scoped_tids is None else (scoped_tids & dual_tids)
        if not scoped_tids:
            return []
    elif req.dual_owner == "no":
        scoped_tids = single_tids if scoped_tids is None else (scoped_tids & single_tids)
        if not scoped_tids:
            return []

    allowed_emails_by_scope: set[str] | None = None
    if scoped_tids is not None:
        allowed_emails_by_scope = set()
        for tid in scoped_tids:
            allowed_emails_by_scope.update(team_emails.get(tid, set()))

    filtered: list[Account] = []
    for acc in accounts:
        em = acc.email.strip().lower()
        if allowed_emails_by_scope is not None and em not in allowed_emails_by_scope:
            continue

        acc_all_tids = member_tids_by_email.get(em, set()) | owned_tids_by_acc_id.get(acc.id, set())
        acc_active_tids = acc_all_tids & active_team_ids

        # 3. Account active space count filter (none=0 / single=1 / multi>=2)
        if req.space_count == "none" and len(acc_active_tids) != 0:
            continue
        if req.space_count == "single" and len(acc_active_tids) != 1:
            continue
        if req.space_count == "multi" and len(acc_active_tids) < 2:
            continue

        # 4. Workspace role / membership filter (evaluated within scoped_tids when scoped)
        if req.workspace_role != "all":
            eval_tids = (acc_all_tids & scoped_tids) if scoped_tids is not None else acc_active_tids
            if req.workspace_role == "in_space":
                if not eval_tids:
                    continue
            elif req.workspace_role == "not_in_space":
                if acc_active_tids:
                    continue
            else:
                role_map = member_roles_by_email.get(em, {})
                acc_roles = {
                    role_map.get(tid) or ("account-owner" if tid in owned_tids_by_acc_id.get(acc.id, set()) else "")
                    for tid in eval_tids
                }
                if req.workspace_role not in acc_roles:
                    continue

        filtered.append(acc)

    return filtered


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

    if req.format == "email_pass_2fa":
        lines = []
        for a in accounts:
            pwd = (crypto.decrypt(a.password_enc) or "").strip()
            totp = (crypto.decrypt(a.totp_secret_enc) or "").strip()
            if totp:
                lines.append(f"{a.email}----{pwd}----{totp}")
            elif pwd:
                lines.append(f"{a.email}----{pwd}")
            else:
                lines.append(a.email)
        return (
            ("\n".join(lines)).encode("utf-8"),
            "text/plain; charset=utf-8",
            "team-rt-credentials.txt",
            len(lines),
        )

    if req.format == "email_only":
        lines = [a.email for a in accounts if a.email]
        return ("\n".join(lines)).encode("utf-8"), "text/plain; charset=utf-8", "team-rt-emails.txt", len(lines)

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

    # Default: full standard json (include active team memberships for easy space grouping)
    teams_by_id = {
        t.id: t
        for t in db.query(Team).all()
        if (t.subscription_status or "").lower() not in {"deactivated", "banned"}
    }
    member_teams_by_email: dict[str, list[dict[str, Any]]] = {}
    for m_tid, m_email, m_role in db.query(TeamMember.team_id, TeamMember.email, TeamMember.role).all():
        t = teams_by_id.get(m_tid)
        if t is None or not m_email:
            continue
        member_teams_by_email.setdefault(m_email.strip().lower(), []).append(
            {
                "team_id": t.id,
                "team_name": t.name,
                "account_id": t.account_id,
                "role": m_role or "standard-user",
            }
        )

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
                "teams": member_teams_by_email.get(a.email.strip().lower(), []),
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
