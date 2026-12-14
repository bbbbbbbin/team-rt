from __future__ import annotations

from datetime import datetime, timedelta
import io
import json
import re
import zipfile
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.crypto import dt_to_iso, get_crypto, utcnow
from backend.models import Account, BrowserProfile, Team, TeamInvite, TeamMember
from backend.schemas import ExportRequest
from backend.services.search_utils import dt_matches_date_range, matches_smart_search
from backend.services.team_client import _parse_dt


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


def _apply_export_sort(
    accounts: list[Account],
    sort_by: str,
    nearest_expiry_by_acc_id: dict[int, datetime | None] | None = None,
) -> list[Account]:
    sort_norm = (sort_by or "default").strip().lower()
    if sort_norm == "created_desc":
        return sorted(accounts, key=lambda a: (a.created_at or datetime.min, a.id), reverse=True)
    if sort_norm == "email_asc":
        return sorted(accounts, key=lambda a: (a.email or "").lower())
    if sort_norm == "team_exp_asc" and nearest_expiry_by_acc_id is not None:
        return sorted(
            accounts,
            key=lambda a: (
                nearest_expiry_by_acc_id.get(a.id) is None,
                nearest_expiry_by_acc_id.get(a.id) or datetime.max,
                a.id,
            ),
        )
    if sort_norm == "team_exp_desc" and nearest_expiry_by_acc_id is not None:
        return sorted(
            accounts,
            key=lambda a: (
                nearest_expiry_by_acc_id.get(a.id) is None,
                -(nearest_expiry_by_acc_id[a.id].timestamp()) if nearest_expiry_by_acc_id.get(a.id) else 0.0,
                a.id,
            ),
        )
    return accounts


def query_accounts_for_export(db: Session, req: ExportRequest) -> list[Account]:
    q = db.query(Account)

    if req.account_ids:
        q = q.filter(Account.id.in_(req.account_ids))
        accounts = q.order_by(Account.id.asc()).all()
        if req.exclude_banned:
            accounts = [a for a in accounts if a.auth_status != "banned"]
        if req.only_with_rt:
            accounts = [a for a in accounts if a.refresh_token_enc]
        if req.sort_by in {"created_desc", "email_asc"}:
            return _apply_export_sort(accounts, req.sort_by)
        return accounts

    if req.role in {"owner", "member"}:
        q = q.filter(Account.role == req.role)
    if req.exclude_banned:
        q = q.filter(Account.auth_status != "banned")

    auth_norm = (req.auth_status or "all").strip().lower()
    if auth_norm in {"active", "unverified", "expired", "error", "banned", "logging_in", "needs_human"}:
        q = q.filter(Account.auth_status == auth_norm)
    elif auth_norm == "in_progress":
        q = q.filter(Account.auth_status.in_(["logging_in", "needs_human"]))
    elif auth_norm == "attention":
        q = q.filter(Account.auth_status.in_(["unverified", "expired", "error", "banned"]))

    totp_norm = (req.totp_status or "all").strip().lower()
    if totp_norm == "rotated":
        q = q.filter(Account.totp_secret_enc.isnot(None), Account.totp_rotated_at.isnot(None))
    elif totp_norm == "unrotated":
        q = q.filter(Account.totp_secret_enc.isnot(None), Account.totp_rotated_at.is_(None))
    elif totp_norm == "has":
        q = q.filter(Account.totp_secret_enc.isnot(None))
    elif totp_norm == "none":
        q = q.filter(Account.totp_secret_enc.is_(None))
    elif totp_norm == "has_recovery":
        q = q.filter(Account.totp_recovery_codes_enc.isnot(None))

    now = utcnow()
    at_norm = (req.at_status or "all").strip().lower()
    if at_norm == "valid":
        q = q.filter(
            Account.access_token_enc.isnot(None),
            (Account.at_expires_at.is_(None)) | (Account.at_expires_at > now),
        )
    elif at_norm == "expired":
        q = q.filter(
            Account.access_token_enc.isnot(None),
            Account.at_expires_at.isnot(None),
            Account.at_expires_at <= now,
        )
    elif at_norm == "missing":
        q = q.filter(Account.access_token_enc.is_(None))

    if req.has_st is True:
        q = q.filter(Account.session_token_enc.isnot(None))
    elif req.has_st is False:
        q = q.filter(Account.session_token_enc.is_(None))

    accounts = q.order_by(Account.id.asc()).all()
    if req.only_with_rt:
        accounts = [a for a in accounts if a.refresh_token_enc]

    label_norm = (req.label or "all").strip()
    if label_norm and label_norm.lower() != "all":
        if label_norm == "__none__":
            accounts = [a for a in accounts if not (a.label or "").strip()]
        else:
            lbl_low = label_norm.lower()
            accounts = [a for a in accounts if (a.label or "").strip().lower() == lbl_low]

    domain_norm = (req.email_domain or "all").strip().lower().lstrip("@")
    if domain_norm and domain_norm != "all":
        accounts = [
            a
            for a in accounts
            if "@" in (a.email or "") and a.email.rsplit("@", 1)[-1].lower() == domain_norm
        ]

    if req.created_from or req.created_to:
        accounts = [
            a for a in accounts if dt_matches_date_range(a.created_at, req.created_from, req.created_to)
        ]

    if not accounts:
        return []

    acc_search_raw = (req.account_search or "").strip()
    team_search_raw = (req.team_search or "").strip()
    co_owner_norm = (req.co_owner_email or "").strip().lower()
    explicit_team_ids = [int(tid) for tid in (req.team_ids or []) if tid is not None]
    needs_space_filtering = any(
        [
            req.team_id is not None,
            bool(explicit_team_ids),
            req.team_status != "all",
            req.team_expiry != "all",
            bool((req.expiry_from or "").strip()),
            bool((req.expiry_to or "").strip()),
            bool((req.team_created_from or "").strip()),
            bool((req.team_created_to or "").strip()),
            bool(team_search_raw),
            bool(co_owner_norm),
            req.member_account_id is not None,
            req.has_seats is not None,
            req.pending_invites != "all",
            req.dual_owner != "all",
            req.space_count != "all",
            req.workspace_role != "all",
        ]
    )
    needs_team_context = needs_space_filtering or bool(acc_search_raw) or req.sort_by in {"team_exp_asc", "team_exp_desc"}
    if not needs_team_context:
        return _apply_export_sort(accounts, req.sort_by)

    teams = db.query(Team).all()
    teams_by_id: dict[int, Team] = {t.id: t for t in teams}
    active_team_ids: set[int] = {
        t.id
        for t in teams
        if (t.subscription_status or "").lower() not in {"deactivated", "banned"}
    }

    all_acc_rows = db.query(Account.id, Account.email, Account.label, Account.notes, Account.auth_status).all()
    owner_meta_by_acc_id: dict[int, tuple[str, str, str, str]] = {
        aid: (
            (em or "").strip().lower(),
            (lbl or "").strip(),
            (nts or "").strip(),
            (ast or "").strip().lower(),
        )
        for aid, em, lbl, nts, ast in all_acc_rows
    }
    owner_email_by_acc_id: dict[int, str] = {
        aid: meta[0] for aid, meta in owner_meta_by_acc_id.items() if meta[0]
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
    team_pending_owners_count: dict[int, int] = {}
    member_tids_by_email: dict[str, set[int]] = {}
    member_roles_by_email: dict[str, dict[int, str]] = {}
    co_owner_emails_by_tid: dict[int, set[str]] = {}
    member_emails_by_tid: dict[int, set[str]] = {}
    for m_tid, m_email, m_role in db.query(TeamMember.team_id, TeamMember.email, TeamMember.role).all():
        if m_tid not in teams_by_id or not m_email:
            continue
        em = m_email.strip().lower()
        role_norm = (m_role or "standard-user").strip().lower()
        member_tids_by_email.setdefault(em, set()).add(m_tid)
        member_roles_by_email.setdefault(em, {})[m_tid] = role_norm
        team_emails.setdefault(m_tid, set()).add(em)
        member_emails_by_tid.setdefault(m_tid, set()).add(em)
        if role_norm == "account-owner":
            team_owners_count[m_tid] = team_owners_count.get(m_tid, 0) + 1
            if em != primary_owner_email_by_tid.get(m_tid, ""):
                co_owner_emails_by_tid.setdefault(m_tid, set()).add(em)

    invite_tids_by_email: dict[str, set[int]] = {}
    pending_owner_emails_by_tid: dict[int, set[str]] = {}
    pending_invite_emails_by_tid: dict[int, set[str]] = {}
    for i_tid, i_email, i_role in db.query(TeamInvite.team_id, TeamInvite.email, TeamInvite.role).all():
        if i_tid not in teams_by_id or not i_email:
            continue
        em = i_email.strip().lower()
        invite_tids_by_email.setdefault(em, set()).add(i_tid)
        pending_invite_emails_by_tid.setdefault(i_tid, set()).add(em)
        if (i_role or "").strip().lower() == "account-owner":
            team_pending_owners_count[i_tid] = team_pending_owners_count.get(i_tid, 0) + 1
            pending_owner_emails_by_tid.setdefault(i_tid, set()).add(em)

    # Apply smart account_search (account's own fields + profile + associated team names/IDs)
    if acc_search_raw:
        prof_by_acc = {
            p.account_id: p
            for p in db.query(BrowserProfile)
            .filter(BrowserProfile.account_id.in_([a.id for a in accounts]))
            .all()
        }
        matched_accs: list[Account] = []
        for a in accounts:
            em = a.email.strip().lower()
            prof = prof_by_acc.get(a.id)
            rel_tids = owned_tids_by_acc_id.get(a.id, set()) | member_tids_by_email.get(em, set()) | invite_tids_by_email.get(em, set())
            fields: list[str | None] = [
                a.email,
                a.label,
                a.notes,
                a.chatgpt_account_id,
                a.proxy_url,
                prof.exit_region if prof else None,
                prof.last_exit_ip if prof else None,
            ]
            for tid in rel_tids:
                t = teams_by_id.get(tid)
                if t:
                    fields.append(t.name)
                    fields.append(t.account_id)
            if matches_smart_search(acc_search_raw, fields):
                matched_accs.append(a)
        accounts = matched_accs
        if not accounts:
            return []

    scoped_tids: set[int] | None = None
    if needs_space_filtering:
        # 1. Explicit team_ids / team_id / member_account_id scope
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
            if req.team_id is None and not explicit_team_ids and req.team_status != "deactivated":
                ref_tids = ref_tids & active_team_ids
            if not ref_tids:
                return []
            scoped_tids = ref_tids if scoped_tids is None else (scoped_tids & ref_tids)
            if not scoped_tids:
                return []

        # 1b. Space status filter (active / expired / deactivated / attention)
        if req.team_status != "all":
            status_matched: set[int] = set()
            for tid, t in teams_by_id.items():
                sub_st = (t.subscription_status or "").lower()
                own_auth = owner_meta_by_acc_id.get(t.owner_account_id, ("", "", "", ""))[3]
                if req.team_status == "deactivated" and sub_st in {"deactivated", "banned"}:
                    status_matched.add(tid)
                elif req.team_status == "expired" and sub_st == "expired":
                    status_matched.add(tid)
                elif req.team_status == "active" and sub_st == "active":
                    status_matched.add(tid)
                elif req.team_status == "attention" and (
                    sub_st != "active" or bool(t.sync_error) or own_auth == "banned"
                ):
                    status_matched.add(tid)
            scoped_tids = status_matched if scoped_tids is None else (scoped_tids & status_matched)
            if not scoped_tids:
                return []

        # 1c. Space expiry preset + custom date range filter
        if req.team_expiry != "all":
            exp_days_map = {"3d": 3, "7d": 7, "15d": 15, "30d": 30}
            exp_matched: set[int] = set()
            for tid, t in teams_by_id.items():
                if req.team_expiry == "missing":
                    if t.renewal_date is None:
                        exp_matched.add(tid)
                    continue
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

        if (req.expiry_from or "").strip() or (req.expiry_to or "").strip():
            rng_matched = {
                tid
                for tid, t in teams_by_id.items()
                if dt_matches_date_range(t.renewal_date or t.active_until, req.expiry_from, req.expiry_to)
            }
            scoped_tids = rng_matched if scoped_tids is None else (scoped_tids & rng_matched)
            if not scoped_tids:
                return []

        if (req.team_created_from or "").strip() or (req.team_created_to or "").strip():
            earliest_ct_map = {
                int(tid): str(ct)
                for tid, ct in db.query(TeamMember.team_id, func.min(TeamMember.created_time))
                .filter(TeamMember.created_time.isnot(None), TeamMember.created_time != "")
                .group_by(TeamMember.team_id)
                .all()
                if ct
            }
            ct_matched: set[int] = set()
            for tid, t in teams_by_id.items():
                ws_dt = t.remote_created_at or _parse_dt(earliest_ct_map.get(tid)) or t.created_at
                if dt_matches_date_range(ws_dt, req.team_created_from, req.team_created_to):
                    ct_matched.add(tid)
            scoped_tids = ct_matched if scoped_tids is None else (scoped_tids & ct_matched)
            if not scoped_tids:
                return []

        # 1d. Seats & pending invites filter
        if req.has_seats is not None:
            seat_matched: set[int] = set()
            for tid, t in teams_by_id.items():
                avail = max(0, (t.seats_entitled or 0) - (t.seats_in_use or 0) - (t.pending_invites_count or 0))
                if req.has_seats is True and avail > 0:
                    seat_matched.add(tid)
                elif req.has_seats is False and avail <= 0:
                    seat_matched.add(tid)
            scoped_tids = seat_matched if scoped_tids is None else (scoped_tids & seat_matched)
            if not scoped_tids:
                return []

        if req.pending_invites != "all":
            pi_matched: set[int] = set()
            for tid, t in teams_by_id.items():
                has_pi = (t.pending_invites_count or 0) > 0 or bool(pending_invite_emails_by_tid.get(tid))
                if req.pending_invites == "yes" and has_pi:
                    pi_matched.add(tid)
                elif req.pending_invites == "no" and not has_pi:
                    pi_matched.add(tid)
            scoped_tids = pi_matched if scoped_tids is None else (scoped_tids & pi_matched)
            if not scoped_tids:
                return []

        # 1e. Space smart search (name / workspace ID / owner email+label+notes / co-owners / ALL members & pending invites!)
        if team_search_raw:
            search_matched: set[int] = set()
            for tid, t in teams_by_id.items():
                oem, olbl, onts, _ = owner_meta_by_acc_id.get(t.owner_account_id, ("", "", "", ""))
                fields = [
                    t.name,
                    t.account_id,
                    oem,
                    olbl,
                    onts,
                    *co_owner_emails_by_tid.get(tid, set()),
                    *pending_owner_emails_by_tid.get(tid, set()),
                    *member_emails_by_tid.get(tid, set()),
                    *pending_invite_emails_by_tid.get(tid, set()),
                ]
                if matches_smart_search(team_search_raw, fields):
                    search_matched.add(tid)
            scoped_tids = search_matched if scoped_tids is None else (scoped_tids & search_matched)
            if not scoped_tids:
                return []

        # 1f. Co-owner email filter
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
        dual_base_tids = set(teams_by_id.keys()) if req.team_status in {"deactivated", "attention"} else active_team_ids
        if req.dual_owner == "yes":
            dual_tids = {tid for tid in dual_base_tids if team_owners_count.get(tid, 0) >= 2}
            scoped_tids = dual_tids if scoped_tids is None else (scoped_tids & dual_tids)
            if not scoped_tids:
                return []
        elif req.dual_owner == "no":
            single_tids = {tid for tid in dual_base_tids if team_owners_count.get(tid, 0) < 2}
            scoped_tids = single_tids if scoped_tids is None else (scoped_tids & single_tids)
            if not scoped_tids:
                return []
        elif req.dual_owner == "no_incl_pending":
            strict_single_tids = {
                tid
                for tid in dual_base_tids
                if (team_owners_count.get(tid, 0) + team_pending_owners_count.get(tid, 0)) < 2
            }
            scoped_tids = strict_single_tids if scoped_tids is None else (scoped_tids & strict_single_tids)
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

    nearest_exp_map: dict[int, datetime | None] | None = None
    if req.sort_by in {"team_exp_asc", "team_exp_desc"}:
        nearest_exp_map = {}
        for acc in filtered:
            em = acc.email.strip().lower()
            tids = owned_tids_by_acc_id.get(acc.id, set()) if acc.role == "owner" else (
                member_tids_by_email.get(em, set()) or invite_tids_by_email.get(em, set()) or owned_tids_by_acc_id.get(acc.id, set())
            )
            dts = [
                dt
                for tid in tids
                if (t := teams_by_id.get(tid)) is not None and (dt := (t.renewal_date or t.active_until)) is not None
            ]
            nearest_exp_map[acc.id] = min(dts) if dts else None

    return _apply_export_sort(filtered, req.sort_by, nearest_expiry_by_acc_id=nearest_exp_map)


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
