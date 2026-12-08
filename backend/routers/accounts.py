from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
import json
import secrets
import shutil
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import case, func
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.crypto import (
    dt_to_iso,
    extract_openai_claims,
    generate_totp,
    get_crypto,
    mask_secret,
    normalize_totp_secret,
    parse_batch_accounts,
    utcnow,
)
from backend.database import SessionLocal, get_db
from backend.models import Account, BrowserProfile, DeletedAccount, Team, TeamInvite, TeamMember
from backend.routers.auth import require_admin
from backend.schemas import (
    AccountCreate,
    AccountInviteCheckOut,
    AccountOut,
    AccountSecretsOut,
    AccountUpdate,
    BatchActionResponse,
    ActionItemResult,
    BatchImportRequest,
    BatchImportResponse,
    DeletedAccountOut,
    DeletedAccountSecretsOut,
    ManualOAuthCompleteRequest,
    ManualOAuthStartOut,
    TokenImportRequest,
    TotpCodeOut,
)
from backend.services.export_service import build_cpa_dict
from backend.services.login_worker import login_queue
from backend.services.profile_service import profile_browser_manager
from backend.services.settings_service import (
    get_runtime_settings,
    open_runtime_proxy,
    resolve_account_proxy_context,
    resolve_effective_proxy,
    write_log,
)
from backend.services.sync_service import sync_account_invited_teams, sync_owner_account
from backend.services.token_service import (
    TokenRefreshError,
    apply_token_bundle,
    build_oauth_authorize_url,
    exchange_code_for_tokens_sync,
    fetch_web_session_json_sync,
    generate_pkce_pair,
    refresh_account_token,
)

router = APIRouter(prefix="/api/accounts", tags=["accounts"], dependencies=[Depends(require_admin)])

# In-memory store for manual OAuth PKCE sessions (TTL 15 min)
_MANUAL_OAUTH_SESSIONS: dict[str, dict[str, Any]] = {}
_MANUAL_OAUTH_TTL_SECONDS = 900


def _team_effective_expiry_dt(team: Team) -> datetime | None:
    return team.renewal_date or team.active_until


def _account_nearest_expiry_dt(
    acc: Account,
    *,
    owned_teams_raw: dict[int, list[Team]],
    member_teams_raw: dict[str, list[Team]],
    invite_teams_raw: dict[str, list[Team]],
) -> datetime | None:
    email_key = acc.email.lower()
    if acc.role == "owner":
        pool = owned_teams_raw.get(acc.id) or member_teams_raw.get(email_key) or []
    else:
        pool = member_teams_raw.get(email_key) or invite_teams_raw.get(email_key) or owned_teams_raw.get(acc.id) or []
    dts = [dt for t in pool if (dt := _team_effective_expiry_dt(t)) is not None]
    return min(dts) if dts else None


def _serialize_account(
    acc: Account,
    *,
    effective_proxy: str | None,
    member_map: dict[str, list[dict[str, Any]]],
    invite_map: dict[str, list[dict[str, Any]]],
    owned_teams_map: dict[int, list[dict[str, Any]]],
    nearest_expiry_dt: datetime | None = None,
    has_banned_team: bool = False,
) -> AccountOut:
    crypto = get_crypto()
    at_plain = crypto.decrypt(acc.access_token_enc)
    rt_plain = crypto.decrypt(acc.refresh_token_enc)
    now = utcnow()
    at_expired = bool(acc.at_expires_at is not None and acc.at_expires_at <= now)
    eff_proxy = (effective_proxy or "").strip() or None
    email_key = acc.email.lower()
    owned_list = owned_teams_map.get(acc.id, [])

    return AccountOut(
        id=acc.id,
        email=acc.email,
        role=acc.role,
        label=acc.label,
        notes=acc.notes,
        has_password=bool(acc.password_enc),
        has_totp=bool(acc.totp_secret_enc),
        totp_rotated=bool(acc.totp_rotated_at is not None and acc.totp_secret_enc),
        totp_rotated_at=dt_to_iso(acc.totp_rotated_at),
        has_at=bool(acc.access_token_enc),
        has_rt=bool(acc.refresh_token_enc),
        has_st=bool(acc.session_token_enc),
        has_id_token=bool(acc.id_token_enc),
        at_preview=mask_secret(at_plain),
        rt_preview=mask_secret(rt_plain),
        proxy_url=acc.proxy_url,
        effective_proxy=eff_proxy,
        token_source=acc.token_source,
        client_id=acc.client_id,
        chatgpt_user_id=acc.chatgpt_user_id,
        chatgpt_account_id=acc.chatgpt_account_id,
        plan_type=acc.plan_type,
        at_expires_at=dt_to_iso(acc.at_expires_at),
        at_is_expired=at_expired,
        last_refresh_at=dt_to_iso(acc.last_refresh_at),
        auth_status=acc.auth_status,
        last_error=acc.last_error,
        member_of_teams=member_map.get(email_key, []),
        pending_in_teams=invite_map.get(email_key, []),
        owned_teams=owned_list,
        owned_team_count=len(owned_list),
        nearest_team_expiry=dt_to_iso(nearest_expiry_dt),
        has_banned_team=has_banned_team,
        created_at=dt_to_iso(acc.created_at) or "",
        updated_at=dt_to_iso(acc.updated_at) or "",
    )


def _build_team_lookup_maps(
    db: Session,
) -> tuple[
    dict[str, list[dict[str, Any]]],
    dict[str, list[dict[str, Any]]],
    dict[int, list[dict[str, Any]]],
    dict[int, list[Team]],
    dict[str, list[Team]],
    dict[str, list[Team]],
]:
    teams_by_id = {t.id: t for t in db.query(Team).all()}
    owners_count_map = dict(
        db.query(TeamMember.team_id, func.count(TeamMember.id))
        .filter(TeamMember.role == "account-owner")
        .group_by(TeamMember.team_id)
        .all()
    )

    owned_teams_map: dict[int, list[dict[str, Any]]] = {}
    owned_teams_raw: dict[int, list[Team]] = {}
    for t in teams_by_id.values():
        avail = max(0, (t.seats_entitled or 0) - (t.seats_in_use or 0) - (t.pending_invites_count or 0))
        owned_teams_raw.setdefault(t.owner_account_id, []).append(t)
        owned_teams_map.setdefault(t.owner_account_id, []).append(
            {
                "team_id": t.id,
                "team_name": t.name,
                "account_id": t.account_id,
                "subscription_status": t.subscription_status,
                "renewal_date": dt_to_iso(t.renewal_date),
                "active_until": dt_to_iso(t.active_until),
                "seats_available": avail,
                "owners_count": int(owners_count_map.get(t.id, 0)),
            }
        )

    member_map: dict[str, list[dict[str, Any]]] = {}
    member_teams_raw: dict[str, list[Team]] = {}
    for m in db.query(TeamMember).all():
        t = teams_by_id.get(m.team_id)
        if not t:
            continue
        em = m.email.lower()
        member_teams_raw.setdefault(em, []).append(t)
        member_map.setdefault(em, []).append(
            {
                "team_id": t.id,
                "team_name": t.name,
                "account_id": t.account_id,
                "role": m.role,
                "subscription_status": t.subscription_status,
                "renewal_date": dt_to_iso(t.renewal_date),
                "active_until": dt_to_iso(t.active_until),
            }
        )

    invite_map: dict[str, list[dict[str, Any]]] = {}
    invite_teams_raw: dict[str, list[Team]] = {}
    for inv in db.query(TeamInvite).all():
        t = teams_by_id.get(inv.team_id)
        if not t:
            continue
        em = inv.email.lower()
        invite_teams_raw.setdefault(em, []).append(t)
        invite_map.setdefault(em, []).append(
            {
                "team_id": t.id,
                "team_name": t.name,
                "account_id": t.account_id,
                "subscription_status": t.subscription_status,
                "renewal_date": dt_to_iso(t.renewal_date),
                "active_until": dt_to_iso(t.active_until),
            }
        )

    return member_map, invite_map, owned_teams_map, owned_teams_raw, member_teams_raw, invite_teams_raw


@router.get("", response_model=list[AccountOut])
def list_accounts(
    response: Response,
    role: str = Query(default="all"),
    search: str = Query(default=""),
    auth_status: str = Query(default="all"),
    has_rt: bool | None = Query(default=None),
    at_status: str = Query(default="all"),
    has_st: bool | None = Query(default=None),
    team_status: str = Query(default="all"),
    expiry: str = Query(default="all"),
    sort_by: str = Query(default="default"),
    page: int | None = Query(default=None, ge=1),
    page_size: int | None = Query(default=None, ge=1, le=500),
    db: Session = Depends(get_db),
) -> list[AccountOut]:
    total_all = db.query(Account).count()
    response.headers["X-Total-Count"] = str(total_all)

    q = db.query(Account)
    if role in {"owner", "member"}:
        q = q.filter(Account.role == role)

    auth_norm = (auth_status or "all").strip().lower()
    if auth_norm in {"active", "unverified", "expired", "error", "banned", "logging_in", "needs_human"}:
        q = q.filter(Account.auth_status == auth_norm)
    elif auth_norm == "in_progress":
        q = q.filter(Account.auth_status.in_(["logging_in", "needs_human"]))
    elif auth_norm == "attention":
        q = q.filter(Account.auth_status.in_(["unverified", "expired", "error", "banned"]))

    if has_rt is True:
        q = q.filter(Account.refresh_token_enc.isnot(None))
    elif has_rt is False:
        q = q.filter(Account.refresh_token_enc.is_(None))

    at_norm = (at_status or "all").strip().lower()
    now = utcnow()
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

    if has_st is True:
        q = q.filter(Account.session_token_enc.isnot(None))
    elif has_st is False:
        q = q.filter(Account.session_token_enc.is_(None))

    sort_norm = (sort_by or "default").strip().lower()
    if sort_norm == "created_desc":
        q = q.order_by(Account.created_at.desc(), Account.id.desc())
    elif sort_norm == "refresh_desc":
        q = q.order_by(
            case((Account.last_refresh_at.is_(None), 1), else_=0).asc(),
            Account.last_refresh_at.desc(),
            Account.id.desc(),
        )
    elif sort_norm == "at_exp_asc":
        q = q.order_by(
            case((Account.at_expires_at.is_(None), 1), else_=0).asc(),
            Account.at_expires_at.asc(),
            Account.id.desc(),
        )
    elif sort_norm == "email_asc":
        q = q.order_by(Account.email.asc())
    else:
        q = q.order_by(Account.role.desc(), Account.id.desc())

    accounts = q.all()
    runtime = get_runtime_settings(db)
    (
        member_map,
        invite_map,
        owned_teams_map,
        owned_teams_raw,
        member_teams_raw,
        invite_teams_raw,
    ) = _build_team_lookup_maps(db)

    team_norm = (team_status or "all").strip().lower()
    exp_norm = (expiry or "all").strip().lower()
    search_norm = (search or "").strip().lower()
    expiry_days_map = {"3d": 3, "7d": 7, "15d": 15, "30d": 30}

    enriched: list[tuple[Account, datetime | None, bool]] = []
    for a in accounts:
        em = a.email.lower()
        owned_list = owned_teams_raw.get(a.id, [])
        joined_list = member_teams_raw.get(em, [])
        invited_list = invite_teams_raw.get(em, [])
        if search_norm:
            hay_parts = [
                a.email or "",
                a.label or "",
                a.notes or "",
                a.chatgpt_account_id or "",
            ]
            for t in (*owned_list, *joined_list, *invited_list):
                if t.name:
                    hay_parts.append(t.name)
                if t.account_id:
                    hay_parts.append(t.account_id)
            if search_norm not in " ".join(hay_parts).lower():
                continue
        has_banned = any(
            (t.subscription_status or "").lower() in {"deactivated", "banned"}
            for t in (*owned_list, *joined_list)
        )
        nearest_dt = _account_nearest_expiry_dt(
            a,
            owned_teams_raw=owned_teams_raw,
            member_teams_raw=member_teams_raw,
            invite_teams_raw=invite_teams_raw,
        )

        # Filter by team ownership / membership
        has_any_team = bool(owned_list or joined_list or invited_list)
        if team_norm == "has_team" and not has_any_team:
            continue
        if team_norm == "no_team" and has_any_team:
            continue
        if team_norm == "owner_has_team" and not (a.role == "owner" and owned_list):
            continue
        if team_norm == "owner_no_team" and not (a.role == "owner" and not owned_list):
            continue
        if team_norm == "has_banned_team" and not has_banned:
            continue
        if team_norm == "has_pending_invites" and not invited_list:
            continue

        # Filter by nearest associated team expiry / renewal date
        if exp_norm == "expired":
            if nearest_dt is None or nearest_dt > now:
                continue
        elif exp_norm in expiry_days_map:
            cutoff = now + timedelta(days=expiry_days_map[exp_norm])
            if nearest_dt is None or nearest_dt > cutoff:
                continue
        elif exp_norm == "none":
            if nearest_dt is not None:
                continue

        enriched.append((a, nearest_dt, has_banned))

    if sort_norm == "team_exp_asc":
        enriched.sort(key=lambda pair: (pair[1] is None, pair[1] or datetime.max, -pair[0].id))
    elif sort_norm == "team_exp_desc":
        enriched.sort(
            key=lambda pair: (
                pair[1] is None,
                -(pair[1].timestamp()) if pair[1] is not None else 0.0,
                -pair[0].id,
            )
        )

    filtered_total = len(enriched)
    response.headers["X-Filtered-Count"] = str(filtered_total)
    if page is not None or page_size is not None:
        eff_size = page_size or 30
        total_pages = max(1, (filtered_total + eff_size - 1) // eff_size)
        eff_page = min(max(1, page or 1), total_pages)
        start = (eff_page - 1) * eff_size
        enriched = enriched[start : start + eff_size]
        response.headers["X-Page"] = str(eff_page)
        response.headers["X-Page-Size"] = str(eff_size)
        response.headers["X-Total-Pages"] = str(total_pages)

    return [
        _serialize_account(
            a,
            effective_proxy=resolve_effective_proxy(db, a, runtime=runtime),
            member_map=member_map,
            invite_map=invite_map,
            owned_teams_map=owned_teams_map,
            nearest_expiry_dt=nearest_dt,
            has_banned_team=has_banned,
        )
        for a, nearest_dt, has_banned in enriched
    ]


@router.post("", response_model=AccountOut)
def create_account(payload: AccountCreate, db: Session = Depends(get_db)) -> AccountOut:
    email = payload.email.strip().lower()
    if "@" not in email:
        raise HTTPException(status_code=400, detail="邮箱格式无效")
    existing = db.query(Account).filter(Account.email == email).first()
    if existing is not None:
        raise HTTPException(status_code=409, detail=f"账号 {email} 已存在")

    crypto = get_crypto()
    runtime = get_runtime_settings(db)
    totp_clean = normalize_totp_secret(payload.totp_secret)

    acc = Account(
        email=email,
        role=payload.role,
        label=(payload.label or "").strip() or None,
        notes=(payload.notes or "").strip() or None,
        password_enc=crypto.encrypt(payload.password),
        totp_secret_enc=crypto.encrypt(totp_clean),
        proxy_url=(payload.proxy_url or "").strip() or None,
        client_id=(payload.client_id or "").strip() or runtime.oauth_client_id,
    )
    db.add(acc)
    db.flush()

    if any([payload.access_token, payload.refresh_token, payload.session_token, payload.id_token]):
        apply_token_bundle(
            db,
            acc,
            access_token=payload.access_token,
            refresh_token=payload.refresh_token,
            session_token=payload.session_token,
            id_token=payload.id_token,
            oai_device_id=payload.oai_device_id,
            token_source="manual",
            commit=False,
        )

    db.commit()
    db.refresh(acc)
    write_log(db, "system", f"新增{'母号' if acc.role == 'owner' else '子号'}: {acc.email}", target=acc.email)
    member_map, invite_map, owned_teams_map, owned_raw, member_raw, invite_raw = _build_team_lookup_maps(db)
    return _serialize_account(
        acc,
        effective_proxy=resolve_effective_proxy(db, acc),
        member_map=member_map,
        invite_map=invite_map,
        owned_teams_map=owned_teams_map,
        nearest_expiry_dt=_account_nearest_expiry_dt(
            acc,
            owned_teams_raw=owned_raw,
            member_teams_raw=member_raw,
            invite_teams_raw=invite_raw,
        ),
        has_banned_team=any(
            (t.subscription_status or "").lower() in {"deactivated", "banned"}
            for t in (*owned_raw.get(acc.id, []), *member_raw.get(acc.email.lower(), []))
        ),
    )


@router.post("/batch-import", response_model=BatchImportResponse)
def batch_import_accounts(payload: BatchImportRequest, db: Session = Depends(get_db)) -> BatchImportResponse:
    items, errors = parse_batch_accounts(payload.raw_text)
    crypto = get_crypto()
    runtime = get_runtime_settings(db)

    created = 0
    updated = 0
    skipped = 0
    protected_2fa = 0
    protected_2fa_emails: list[str] = []
    account_ids: list[int] = []

    for item in items:
        email = item["email"].strip().lower()
        acc = db.query(Account).filter(Account.email == email).first()
        proxy_val = (item.get("proxy_url") or payload.default_proxy_url or "").strip() or None

        if acc is None:
            acc = Account(
                email=email,
                role=payload.role,
                label=(item.get("label") or payload.label or "").strip() or None,
                notes=(item.get("notes") or "").strip() or None,
                password_enc=crypto.encrypt(item.get("password")),
                totp_secret_enc=crypto.encrypt(normalize_totp_secret(item.get("totp_secret"))),
                proxy_url=proxy_val,
                client_id=runtime.oauth_client_id,
            )
            db.add(acc)
            db.flush()
            created += 1
        elif not payload.overwrite_existing:
            skipped += 1
            account_ids.append(acc.id)
            continue
        else:
            # Never accidentally demote an existing Team Owner to 'member' during a batch import
            if not (
                acc.role == "owner"
                and payload.role != "owner"
                and db.query(Team.id).filter(Team.owner_account_id == acc.id).first() is not None
            ):
                acc.role = payload.role
            if item.get("password"):
                acc.password_enc = crypto.encrypt(item["password"])
            if item.get("totp_secret"):
                incoming_totp = normalize_totp_secret(item["totp_secret"])
                if acc.totp_rotated_at is not None and acc.totp_secret_enc is not None:
                    existing_totp = normalize_totp_secret(crypto.decrypt(acc.totp_secret_enc))
                    if incoming_totp and incoming_totp != existing_totp:
                        protected_2fa += 1
                        protected_2fa_emails.append(acc.email)
                elif incoming_totp:
                    acc.totp_secret_enc = crypto.encrypt(incoming_totp)
            if proxy_val:
                acc.proxy_url = proxy_val
            if item.get("label") or payload.label:
                acc.label = (item.get("label") or payload.label or "").strip() or acc.label
            if item.get("notes"):
                acc.notes = item["notes"]
            updated += 1

        if any(item.get(k) for k in ("access_token", "refresh_token", "session_token", "id_token")):
            apply_token_bundle(
                db,
                acc,
                access_token=item.get("access_token"),
                refresh_token=item.get("refresh_token"),
                session_token=item.get("session_token"),
                id_token=item.get("id_token"),
                token_source="manual",
                commit=False,
            )
        if item.get("chatgpt_account_id") and not acc.chatgpt_account_id:
            acc.chatgpt_account_id = str(item["chatgpt_account_id"])
        if item.get("chatgpt_user_id") and not acc.chatgpt_user_id:
            acc.chatgpt_user_id = str(item["chatgpt_user_id"])
        if item.get("plan_type") and not acc.plan_type:
            acc.plan_type = str(item["plan_type"])

        account_ids.append(acc.id)

    db.commit()
    prot_note = f"，🔒 保护线上已改 2FA 未覆盖 {protected_2fa} 个" if protected_2fa else ""
    write_log(
        db,
        "system",
        f"批量导入{'母号' if payload.role == 'owner' else '子号'}完成：新增 {created}，更新 {updated}，跳过 {skipped}{prot_note}",
        details="\n".join(errors) if errors else None,
    )
    return BatchImportResponse(
        created=created,
        updated=updated,
        skipped=skipped,
        protected_2fa=protected_2fa,
        protected_2fa_emails=protected_2fa_emails,
        errors=errors,
        account_ids=account_ids,
    )


_TRASH_RETENTION_DAYS = 30


def _decrypt_recovery_codes(enc_val: str | None) -> list[str]:
    if not enc_val:
        return []
    plain = get_crypto().decrypt(enc_val)
    if not plain:
        return []
    return [ln.strip() for ln in plain.splitlines() if ln.strip()]


def _prune_expired_trash(db: Session) -> int:
    cutoff = utcnow() - timedelta(days=_TRASH_RETENTION_DAYS)
    purged = db.query(DeletedAccount).filter(DeletedAccount.deleted_at < cutoff).delete(synchronize_session=False)
    if purged:
        db.commit()
    return int(purged)


def _archive_deleted_account(db: Session, acc: Account, *, reason: str) -> DeletedAccount:
    snap = DeletedAccount(
        original_account_id=acc.id,
        email=acc.email,
        role=acc.role,
        label=acc.label,
        notes=acc.notes,
        password_enc=acc.password_enc,
        totp_secret_enc=acc.totp_secret_enc,
        totp_rotated_at=acc.totp_rotated_at,
        totp_recovery_codes_enc=acc.totp_recovery_codes_enc,
        proxy_url=acc.proxy_url,
        access_token_enc=acc.access_token_enc,
        refresh_token_enc=acc.refresh_token_enc,
        session_token_enc=acc.session_token_enc,
        id_token_enc=acc.id_token_enc,
        oai_device_id=acc.oai_device_id,
        client_id=acc.client_id,
        chatgpt_user_id=acc.chatgpt_user_id,
        chatgpt_account_id=acc.chatgpt_account_id,
        plan_type=acc.plan_type,
        deleted_reason=reason,
        deleted_at=utcnow(),
    )
    db.add(snap)
    return snap


def _serialize_deleted_account(item: DeletedAccount) -> DeletedAccountOut:
    crypto = get_crypto()
    totp_plain = crypto.decrypt(item.totp_secret_enc) if item.totp_secret_enc else None
    expires_dt = item.deleted_at + timedelta(days=_TRASH_RETENTION_DAYS)
    return DeletedAccountOut(
        id=item.id,
        original_account_id=item.original_account_id,
        email=item.email,
        role=item.role,
        label=item.label,
        has_password=bool(item.password_enc),
        has_totp=bool(item.totp_secret_enc),
        totp_rotated=bool(item.totp_rotated_at is not None and item.totp_secret_enc),
        totp_rotated_at=dt_to_iso(item.totp_rotated_at),
        totp_preview=mask_secret(totp_plain, head=4, tail=4) if totp_plain else None,
        has_recovery_codes=bool(item.totp_recovery_codes_enc),
        has_rt=bool(item.refresh_token_enc),
        has_at=bool(item.access_token_enc),
        deleted_reason=item.deleted_reason,
        deleted_at=dt_to_iso(item.deleted_at) or "",
        expires_at=dt_to_iso(expires_dt) or "",
    )


@router.get("/trash", response_model=list[DeletedAccountOut])
def list_deleted_accounts(db: Session = Depends(get_db)) -> list[DeletedAccountOut]:
    _prune_expired_trash(db)
    rows = db.query(DeletedAccount).order_by(DeletedAccount.deleted_at.desc(), DeletedAccount.id.desc()).all()
    return [_serialize_deleted_account(r) for r in rows]


@router.get("/trash/{trash_id}/secrets", response_model=DeletedAccountSecretsOut)
def get_deleted_account_secrets(trash_id: int, db: Session = Depends(get_db)) -> DeletedAccountSecretsOut:
    item = db.get(DeletedAccount, trash_id)
    if item is None:
        raise HTTPException(status_code=404, detail="回收站记录不存在")
    crypto = get_crypto()
    return DeletedAccountSecretsOut(
        id=item.id,
        email=item.email,
        role=item.role,
        password=crypto.decrypt(item.password_enc),
        totp_secret=crypto.decrypt(item.totp_secret_enc),
        totp_recovery_codes=_decrypt_recovery_codes(item.totp_recovery_codes_enc),
        totp_rotated=bool(item.totp_rotated_at is not None and item.totp_secret_enc),
        deleted_at=dt_to_iso(item.deleted_at) or "",
    )


@router.post("/trash/{trash_id}/restore", response_model=AccountOut)
def restore_deleted_account(trash_id: int, db: Session = Depends(get_db)) -> AccountOut:
    item = db.get(DeletedAccount, trash_id)
    if item is None:
        raise HTTPException(status_code=404, detail="回收站记录不存在")
    runtime = get_runtime_settings(db)
    existing = db.query(Account).filter(Account.email == item.email.strip().lower()).first()
    merged = False
    if existing is not None:
        # Even if user re-imported the email with stale 2FA after mis-delete, rescue archived 2FA & recovery codes!
        acc = existing
        merged = True
        if item.totp_secret_enc and (item.totp_rotated_at is not None or not acc.totp_secret_enc):
            acc.totp_secret_enc = item.totp_secret_enc
            if item.totp_rotated_at is not None:
                acc.totp_rotated_at = item.totp_rotated_at
        if item.totp_recovery_codes_enc:
            acc.totp_recovery_codes_enc = item.totp_recovery_codes_enc
        if item.password_enc and not acc.password_enc:
            acc.password_enc = item.password_enc
        if item.refresh_token_enc and not acc.refresh_token_enc:
            acc.refresh_token_enc = item.refresh_token_enc
        if item.access_token_enc and not acc.access_token_enc:
            acc.access_token_enc = item.access_token_enc
        if item.session_token_enc and not acc.session_token_enc:
            acc.session_token_enc = item.session_token_enc
        if item.id_token_enc and not acc.id_token_enc:
            acc.id_token_enc = item.id_token_enc
        if item.oai_device_id and not acc.oai_device_id:
            acc.oai_device_id = item.oai_device_id
        if item.notes and not acc.notes:
            acc.notes = item.notes
        if item.label and not acc.label:
            acc.label = item.label
        acc.updated_at = utcnow()
    else:
        acc = Account(
            email=item.email.strip().lower(),
            role=item.role or "member",
            label=item.label,
            notes=item.notes,
            password_enc=item.password_enc,
            totp_secret_enc=item.totp_secret_enc,
            totp_rotated_at=item.totp_rotated_at,
            totp_recovery_codes_enc=item.totp_recovery_codes_enc,
            proxy_url=item.proxy_url,
            access_token_enc=item.access_token_enc,
            refresh_token_enc=item.refresh_token_enc,
            session_token_enc=item.session_token_enc,
            id_token_enc=item.id_token_enc,
            oai_device_id=item.oai_device_id,
            client_id=item.client_id or runtime.oauth_client_id,
            chatgpt_user_id=item.chatgpt_user_id,
            chatgpt_account_id=item.chatgpt_account_id,
            plan_type=item.plan_type,
            auth_status="active" if (item.access_token_enc or item.refresh_token_enc or item.session_token_enc) else "unverified",
        )
        db.add(acc)
        db.flush()

    db.delete(item)
    db.commit()
    db.refresh(acc)
    verb = "合并还原回收站 2FA/凭证到已有账号" if merged else "从回收站恢复账号"
    write_log(db, "system", f"{verb}: {acc.email}", target=acc.email)
    member_map, invite_map, owned_teams_map, owned_raw, member_raw, invite_raw = _build_team_lookup_maps(db)
    return _serialize_account(
        acc,
        effective_proxy=resolve_effective_proxy(db, acc),
        member_map=member_map,
        invite_map=invite_map,
        owned_teams_map=owned_teams_map,
        nearest_expiry_dt=_account_nearest_expiry_dt(
            acc,
            owned_teams_raw=owned_raw,
            member_teams_raw=member_raw,
            invite_teams_raw=invite_raw,
        ),
        has_banned_team=any(
            (t.subscription_status or "").lower() in {"deactivated", "banned"}
            for t in (*owned_raw.get(acc.id, []), *member_raw.get(acc.email.lower(), []))
        ),
    )


@router.delete("/trash/{trash_id}")
def purge_deleted_account(trash_id: int, db: Session = Depends(get_db)) -> dict[str, bool]:
    item = db.get(DeletedAccount, trash_id)
    if item is None:
        raise HTTPException(status_code=404, detail="回收站记录不存在")
    em = item.email
    db.delete(item)
    db.commit()
    write_log(db, "system", f"从回收站彻底删除账号记录: {em}", target=em)
    return {"ok": True}


@router.delete("/trash")
def clear_trash(db: Session = Depends(get_db)) -> dict[str, int]:
    deleted = db.query(DeletedAccount).delete(synchronize_session=False)
    db.commit()
    if deleted:
        write_log(db, "system", f"清空账号回收站（共 {deleted} 条记录）")
    return {"deleted": int(deleted)}


@router.patch("/{account_id}", response_model=AccountOut)
def update_account(account_id: int, payload: AccountUpdate, db: Session = Depends(get_db)) -> AccountOut:
    acc = db.get(Account, account_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="账号不存在")
    crypto = get_crypto()

    if payload.role is not None:
        acc.role = payload.role
    if payload.password is not None:
        acc.password_enc = crypto.encrypt(payload.password) if payload.password.strip() else None
    if payload.totp_secret is not None:
        cleaned = normalize_totp_secret(payload.totp_secret)
        existing_totp = normalize_totp_secret(crypto.decrypt(acc.totp_secret_enc)) if acc.totp_secret_enc else None
        if cleaned != existing_totp:
            if acc.totp_rotated_at is not None and acc.totp_secret_enc is not None and not payload.force_overwrite_totp:
                raise HTTPException(
                    status_code=409,
                    detail="该账号 2FA 已在线上更换并受保护，默认禁止覆盖；如需强制修改请二次确认",
                )
            acc.totp_secret_enc = crypto.encrypt(cleaned) if cleaned else None
            acc.totp_rotated_at = utcnow() if cleaned else None
    if payload.proxy_url is not None:
        acc.proxy_url = payload.proxy_url.strip() or None
    if payload.label is not None:
        acc.label = payload.label.strip() or None
    if payload.notes is not None:
        acc.notes = payload.notes.strip() or None
    if payload.client_id is not None and payload.client_id.strip():
        acc.client_id = payload.client_id.strip()

    acc.updated_at = utcnow()
    db.commit()
    db.refresh(acc)
    runtime = get_runtime_settings(db)
    member_map, invite_map, owned_teams_map, owned_raw, member_raw, invite_raw = _build_team_lookup_maps(db)
    return _serialize_account(
        acc,
        effective_proxy=resolve_effective_proxy(db, acc),
        member_map=member_map,
        invite_map=invite_map,
        owned_teams_map=owned_teams_map,
        nearest_expiry_dt=_account_nearest_expiry_dt(
            acc,
            owned_teams_raw=owned_raw,
            member_teams_raw=member_raw,
            invite_teams_raw=invite_raw,
        ),
        has_banned_team=any(
            (t.subscription_status or "").lower() in {"deactivated", "banned"}
            for t in (*owned_raw.get(acc.id, []), *member_raw.get(acc.email.lower(), []))
        ),
    )


def _remove_account_profile_dir(account_id: int) -> None:
    profile_dir = get_settings().data_path / "profiles" / f"acc_{account_id}"
    if profile_dir.exists():
        shutil.rmtree(profile_dir, ignore_errors=True)


@router.delete("/{account_id}")
async def delete_account(account_id: int, db: Session = Depends(get_db)) -> dict[str, bool]:
    acc = db.get(Account, account_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="账号不存在")
    email = acc.email
    login_queue.cancel_tasks_for_account(acc.id)
    await profile_browser_manager.close_active(only_account_id=acc.id)
    _archive_deleted_account(db, acc, reason="manual_delete")
    db.delete(acc)
    db.commit()
    _remove_account_profile_dir(account_id)
    write_log(db, "system", f"删除账号（已归档回收站保留 30 天）: {email}", target=email)
    return {"ok": True}


@router.post("/batch-delete")
async def batch_delete_accounts(account_ids: list[int], db: Session = Depends(get_db)) -> dict[str, int]:
    if not account_ids:
        return {"deleted": 0}
    targets = db.query(Account).filter(Account.id.in_(account_ids)).all()
    deleted_ids: list[int] = []
    for acc in targets:
        login_queue.cancel_tasks_for_account(acc.id)
        await profile_browser_manager.close_active(only_account_id=acc.id)
        _archive_deleted_account(db, acc, reason="batch_delete")
        deleted_ids.append(acc.id)
        db.delete(acc)
    db.commit()
    for aid in deleted_ids:
        _remove_account_profile_dir(aid)
    write_log(db, "system", f"批量删除 {len(deleted_ids)} 个账号（已归档回收站保留 30 天）")
    return {"deleted": len(deleted_ids)}


@router.post("/{account_id}/tokens", response_model=AccountOut)
def import_account_tokens(account_id: int, payload: TokenImportRequest, db: Session = Depends(get_db)) -> AccountOut:
    acc = db.get(Account, account_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="账号不存在")

    at = payload.access_token
    rt = payload.refresh_token
    st = payload.session_token
    id_token = payload.id_token
    did = payload.oai_device_id

    if payload.raw_json and payload.raw_json.strip():
        try:
            obj = json.loads(payload.raw_json.strip())
            if isinstance(obj, dict):
                at = at or obj.get("access_token") or obj.get("accessToken")
                rt = rt or obj.get("refresh_token") or obj.get("refreshToken")
                st = st or obj.get("session_token") or obj.get("sessionToken")
                id_token = id_token or obj.get("id_token") or obj.get("idToken")
                did = did or obj.get("oai_device_id")
                if obj.get("chatgpt_account_id") or obj.get("account_id"):
                    acc.chatgpt_account_id = str(obj.get("chatgpt_account_id") or obj.get("account_id"))
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail=f"JSON 解析失败: {exc}")

    if not any([at, rt, st, id_token]):
        raise HTTPException(status_code=400, detail="请至少填写 AT / RT / ST / JSON 中的一项")

    if payload.client_id and payload.client_id.strip():
        acc.client_id = payload.client_id.strip()

    # Validate JWT email if mismatch warning isn't fatal
    if at:
        claims = extract_openai_claims(at)
        if claims.get("chatgpt_account_id") and not acc.chatgpt_account_id:
            acc.chatgpt_account_id = str(claims["chatgpt_account_id"])

    apply_token_bundle(
        db,
        acc,
        access_token=at,
        refresh_token=rt,
        session_token=st,
        id_token=id_token,
        oai_device_id=did,
        token_source="manual",
        commit=True,
    )
    write_log(db, "auth", "手动导入更新 Token", target=acc.email)
    runtime = get_runtime_settings(db)
    member_map, invite_map, owned_teams_map, owned_raw, member_raw, invite_raw = _build_team_lookup_maps(db)
    return _serialize_account(
        acc,
        effective_proxy=resolve_effective_proxy(db, acc),
        member_map=member_map,
        invite_map=invite_map,
        owned_teams_map=owned_teams_map,
        nearest_expiry_dt=_account_nearest_expiry_dt(
            acc,
            owned_teams_raw=owned_raw,
            member_teams_raw=member_raw,
            invite_teams_raw=invite_raw,
        ),
        has_banned_team=any(
            (t.subscription_status or "").lower() in {"deactivated", "banned"}
            for t in (*owned_raw.get(acc.id, []), *member_raw.get(acc.email.lower(), []))
        ),
    )


@router.get("/{account_id}/secrets", response_model=AccountSecretsOut)
def get_account_secrets(account_id: int, db: Session = Depends(get_db)) -> AccountSecretsOut:
    acc = db.get(Account, account_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="账号不存在")
    crypto = get_crypto()
    return AccountSecretsOut(
        id=acc.id,
        email=acc.email,
        role=acc.role,
        totp_secret=crypto.decrypt(acc.totp_secret_enc),
        totp_recovery_codes=_decrypt_recovery_codes(acc.totp_recovery_codes_enc),
        access_token=crypto.decrypt(acc.access_token_enc),
        refresh_token=crypto.decrypt(acc.refresh_token_enc),
        session_token=crypto.decrypt(acc.session_token_enc),
        id_token=crypto.decrypt(acc.id_token_enc),
        chatgpt_account_id=acc.chatgpt_account_id,
        chatgpt_user_id=acc.chatgpt_user_id,
        plan_type=acc.plan_type,
        at_expires_at=dt_to_iso(acc.at_expires_at),
        cpa_json=build_cpa_dict(acc),
    )


@router.get("/{account_id}/session")
async def get_account_session(
    account_id: int, db: Session = Depends(get_db)
) -> dict[str, Any]:
    """Return the complete live ``/api/auth/session`` JSON for the 凭证 dialog."""
    acc = db.get(Account, account_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="账号不存在")
    crypto = get_crypto()
    st = crypto.decrypt(acc.session_token_enc) or ""
    if not st:
        raise HTTPException(status_code=400, detail="该账号没有 Session Token，请先浏览器登录")

    runtime = get_runtime_settings(db)
    account_proxy, account_hint, exit_region = resolve_account_proxy_context(db, acc)
    try:
        async with open_runtime_proxy(
            runtime,
            account_proxy_url=account_proxy,
            account_hint=account_hint,
            region_override=exit_region,
        ) as (proxy_url, _chain_desc):
            result = await asyncio.to_thread(
                fetch_web_session_json_sync,
                st,
                proxy_url,
                runtime.default_impersonate,
            )
    except TokenRefreshError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    new_st = result.get("session_token")
    if new_st and new_st != st:
        # OpenAI may rotate the session cookie on this call; keep it.
        acc.session_token_enc = crypto.encrypt(new_st)
        db.commit()
    return result["session"]


@router.get("/{account_id}/totp", response_model=TotpCodeOut)
def get_account_totp(account_id: int, db: Session = Depends(get_db)) -> TotpCodeOut:
    acc = db.get(Account, account_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="账号不存在")
    secret = get_crypto().decrypt(acc.totp_secret_enc)
    if not secret:
        raise HTTPException(status_code=400, detail="该账号未配置 2FA 密钥")
    try:
        info = generate_totp(secret)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"2FA 密钥格式无效: {exc}")
    return TotpCodeOut(
        account_id=acc.id,
        email=acc.email,
        code=info["code"],
        remaining=info["remaining"],
        period=info["period"],
    )


@router.post("/{account_id}/refresh")
async def refresh_single_account(
    account_id: int,
    prefer: str = Query(default="auto"),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        res = await refresh_account_token(db, account_id, prefer=prefer, force=True)
        return {"ok": True, "method": res["method"], "rotated": res.get("rotated")}
    except TokenRefreshError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/refresh-all", response_model=BatchActionResponse)
async def refresh_all_accounts(
    role: str = Query(default="all"),
    db: Session = Depends(get_db),
) -> BatchActionResponse:
    q = db.query(Account).filter(
        (Account.refresh_token_enc.isnot(None)) | (Account.session_token_enc.isnot(None))
    )
    if role in {"owner", "member"}:
        q = q.filter(Account.role == role)
    acc_specs = [(a.id, a.email) for a in q.all()]
    sem = asyncio.Semaphore(5)

    async def _refresh_one(acc_id: int, email: str) -> ActionItemResult:
        async with sem:
            worker_db = SessionLocal()
            try:
                res = await refresh_account_token(worker_db, acc_id, prefer="auto", force=True)
                note = "，AT 未轮换" if res.get("rotated") is False else ""
                return ActionItemResult(target=email, ok=True, detail=f"刷新成功 ({res['method']}{note})")
            except Exception as exc:
                return ActionItemResult(target=email, ok=False, detail=str(exc))
            finally:
                worker_db.close()

    results = list(await asyncio.gather(*(_refresh_one(aid, em) for aid, em in acc_specs)))
    succeeded = sum(1 for r in results if r.ok)
    failed = len(results) - succeeded
    return BatchActionResponse(total=len(acc_specs), succeeded=succeeded, failed=failed, results=results)


@router.post("/{account_id}/sync-teams")
async def sync_account_teams(account_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        return await sync_owner_account(db, account_id)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/{account_id}/oauth/start", response_model=ManualOAuthStartOut)
def start_manual_oauth(account_id: int, db: Session = Depends(get_db)) -> ManualOAuthStartOut:
    acc = db.get(Account, account_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="账号不存在")

    # Purge expired sessions
    now_ts = time.time()
    for sid in [k for k, v in _MANUAL_OAUTH_SESSIONS.items() if now_ts - v["created_at"] > _MANUAL_OAUTH_TTL_SECONDS]:
        _MANUAL_OAUTH_SESSIONS.pop(sid, None)

    env = get_settings()
    runtime = get_runtime_settings(db)
    client_id = acc.client_id or runtime.oauth_client_id
    redirect_uri = f"http://localhost:{env.oauth_callback_port}/auth/callback"
    state = secrets.token_urlsafe(24)
    code_verifier, code_challenge = generate_pkce_pair()
    authorize_url = build_oauth_authorize_url(
        state=state,
        code_challenge=code_challenge,
        client_id=client_id,
        redirect_uri=redirect_uri,
    )
    session_id = secrets.token_urlsafe(16)
    _MANUAL_OAUTH_SESSIONS[session_id] = {
        "account_id": acc.id,
        "state": state,
        "code_verifier": code_verifier,
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "created_at": now_ts,
    }
    return ManualOAuthStartOut(
        session_id=session_id,
        account_id=acc.id,
        email=acc.email,
        authorize_url=authorize_url,
        redirect_uri=redirect_uri,
        expires_in=_MANUAL_OAUTH_TTL_SECONDS,
    )


@router.post("/{account_id}/oauth/complete", response_model=AccountOut)
async def complete_manual_oauth(
    account_id: int,
    payload: ManualOAuthCompleteRequest,
    db: Session = Depends(get_db),
) -> AccountOut:
    acc = db.get(Account, account_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="账号不存在")

    sess = _MANUAL_OAUTH_SESSIONS.get(payload.session_id)
    if sess is None or sess["account_id"] != account_id:
        raise HTTPException(status_code=400, detail="OAuth 授权会话不存在或已过期，请重新生成链接")
    if time.time() - sess["created_at"] > _MANUAL_OAUTH_TTL_SECONDS:
        _MANUAL_OAUTH_SESSIONS.pop(payload.session_id, None)
        raise HTTPException(status_code=400, detail="OAuth 授权会话已超时（15 分钟），请重新生成链接")

    raw_cb = (payload.callback_url or "").strip()
    if not raw_cb:
        raise HTTPException(status_code=400, detail="请粘贴回调 URL 或授权 code")

    code = ""
    returned_state = ""
    if "code=" in raw_cb:
        parsed = urlparse(raw_cb if "://" in raw_cb else f"http://localhost/?{raw_cb.lstrip('?')}")
        qs = parse_qs(parsed.query)
        if qs.get("error"):
            err = (qs.get("error") or [""])[0]
            desc = (qs.get("error_description") or [""])[0]
            raise HTTPException(status_code=400, detail=f"OpenAI 返回授权错误: {err} {desc}".strip())
        code = (qs.get("code") or [""])[0]
        returned_state = (qs.get("state") or [""])[0]
    else:
        code = raw_cb

    if not code:
        raise HTTPException(status_code=400, detail="未从回调链接中提取到 code 参数")
    if returned_state and returned_state != sess["state"]:
        raise HTTPException(status_code=400, detail="回调 URL 的 state 与本次授权链接不匹配，请确认未粘错账号")

    runtime = get_runtime_settings(db)
    account_proxy, account_hint, exit_region = resolve_account_proxy_context(db, acc)
    try:
        async with open_runtime_proxy(
            runtime,
            account_proxy_url=account_proxy,
            account_hint=account_hint,
            region_override=exit_region,
        ) as (proxy_url, chain_desc):
            token_data = await asyncio.to_thread(
                exchange_code_for_tokens_sync,
                code,
                sess["code_verifier"],
                sess["client_id"],
                sess["redirect_uri"],
                proxy_url,
                runtime.default_impersonate,
            )
    except TokenRefreshError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"换取 Token 失败: {exc}")

    _MANUAL_OAUTH_SESSIONS.pop(payload.session_id, None)
    apply_token_bundle(
        db,
        acc,
        access_token=token_data.get("access_token"),
        refresh_token=token_data.get("refresh_token"),
        id_token=token_data.get("id_token"),
        token_source="oauth",
        expires_in=token_data.get("expires_in"),
        commit=True,
    )
    write_log(
        db,
        "auth",
        f"手动 OAuth 回调授权成功：已保存 {'RT + AT' if token_data.get('refresh_token') else 'AT'}（通道: {chain_desc}）",
        target=acc.email,
    )

    if acc.role == "owner":
        try:
            await sync_owner_account(db, acc.id)
        except Exception:
            pass

    member_map, invite_map, owned_teams_map, owned_raw, member_raw, invite_raw = _build_team_lookup_maps(db)
    return _serialize_account(
        acc,
        effective_proxy=resolve_effective_proxy(db, acc),
        member_map=member_map,
        invite_map=invite_map,
        owned_teams_map=owned_teams_map,
        nearest_expiry_dt=_account_nearest_expiry_dt(
            acc,
            owned_teams_raw=owned_raw,
            member_teams_raw=member_raw,
            invite_teams_raw=invite_raw,
        ),
        has_banned_team=any(
            (t.subscription_status or "").lower() in {"deactivated", "banned"}
            for t in (*owned_raw.get(acc.id, []), *member_raw.get(acc.email.lower(), []))
        ),
    )


@router.post("/{account_id}/check-invites", response_model=AccountInviteCheckOut)
async def check_account_pending_invites(
    account_id: int,
    db: Session = Depends(get_db),
) -> AccountInviteCheckOut:
    """Pure-API check of an account's remote pending invites & workspaces, auto-syncing affected local Teams."""
    acc = db.get(Account, account_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="账号不存在")
    if not (acc.access_token_enc or acc.refresh_token_enc or acc.session_token_enc):
        raise HTTPException(status_code=400, detail="该账号暂无可用 Token，请先执行「重登接邀」")
    try:
        info = await sync_account_invited_teams(db, account_id)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    rem = int(info.get("remote_pending_count") or 0)
    ws_cnt = int(info.get("remote_workspaces_count") or 0)
    synced_ids = list(info.get("synced_team_ids") or [])
    if rem == 0 and synced_ids:
        detail = f"远端已无待接邀（共在 {ws_cnt} 个空间），已联动同步 {len(synced_ids)} 个关联车队"
    elif rem == 0:
        detail = f"远端已无待接邀（共在 {ws_cnt} 个空间），本地车队已是最新"
    elif synced_ids:
        detail = f"远端仍剩 {rem} 条待接邀（已联动同步 {len(synced_ids)} 个车队）；可点「重登接邀」接受剩余邀请"
    else:
        detail = f"远端仍有 {rem} 条待接受邀请（共在 {ws_cnt} 个空间），请点击「重登接邀」触发接受"

    return AccountInviteCheckOut(
        account_id=acc.id,
        email=acc.email,
        remote_pending_count=rem,
        remote_pending_invites=list(info.get("remote_pending_invites") or []),
        remote_workspaces_count=ws_cnt,
        synced_team_ids=synced_ids,
        detail=detail,
    )


@router.delete("/{account_id}/browser-profile")
def clear_account_browser_profile(account_id: int, db: Session = Depends(get_db)) -> dict[str, bool]:
    acc = db.get(Account, account_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="账号不存在")
    profile_dir = get_settings().data_path / "profiles" / f"acc_{acc.id}"
    if profile_dir.exists():
        shutil.rmtree(profile_dir, ignore_errors=True)
    write_log(db, "system", f"已清理账号 {acc.email} 的独立浏览器 Profile 缓存", target=acc.email)
    return {"ok": True}
