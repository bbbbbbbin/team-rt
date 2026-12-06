from __future__ import annotations

import asyncio
import json
import secrets
import shutil
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

from fastapi import APIRouter, Depends, HTTPException, Query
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
from backend.models import Account, BrowserProfile, Team, TeamInvite, TeamMember
from backend.routers.auth import require_admin
from backend.schemas import (
    AccountCreate,
    AccountOut,
    AccountSecretsOut,
    AccountUpdate,
    BatchActionResponse,
    ActionItemResult,
    BatchImportRequest,
    BatchImportResponse,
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
    resolve_effective_proxy,
    write_log,
)
from backend.services.sync_service import sync_owner_account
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


def _serialize_account(
    acc: Account,
    *,
    effective_proxy: str | None,
    member_map: dict[str, list[dict[str, Any]]],
    invite_map: dict[str, list[dict[str, Any]]],
    owned_count_map: dict[int, int],
) -> AccountOut:
    crypto = get_crypto()
    at_plain = crypto.decrypt(acc.access_token_enc)
    rt_plain = crypto.decrypt(acc.refresh_token_enc)
    now = utcnow()
    at_expired = bool(acc.at_expires_at is not None and acc.at_expires_at <= now)
    eff_proxy = (effective_proxy or "").strip() or None
    email_key = acc.email.lower()

    return AccountOut(
        id=acc.id,
        email=acc.email,
        role=acc.role,
        label=acc.label,
        notes=acc.notes,
        has_password=bool(acc.password_enc),
        has_totp=bool(acc.totp_secret_enc),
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
        owned_team_count=owned_count_map.get(acc.id, 0),
        created_at=dt_to_iso(acc.created_at) or "",
        updated_at=dt_to_iso(acc.updated_at) or "",
    )


def _build_team_lookup_maps(db: Session) -> tuple[dict[str, list[dict[str, Any]]], dict[str, list[dict[str, Any]]], dict[int, int]]:
    teams_by_id = {t.id: t for t in db.query(Team).all()}
    owned_count: dict[int, int] = {}
    for t in teams_by_id.values():
        owned_count[t.owner_account_id] = owned_count.get(t.owner_account_id, 0) + 1

    member_map: dict[str, list[dict[str, Any]]] = {}
    for m in db.query(TeamMember).all():
        t = teams_by_id.get(m.team_id)
        if not t:
            continue
        member_map.setdefault(m.email.lower(), []).append(
            {"team_id": t.id, "team_name": t.name, "account_id": t.account_id, "role": m.role}
        )

    invite_map: dict[str, list[dict[str, Any]]] = {}
    for inv in db.query(TeamInvite).all():
        t = teams_by_id.get(inv.team_id)
        if not t:
            continue
        invite_map.setdefault(inv.email.lower(), []).append(
            {"team_id": t.id, "team_name": t.name, "account_id": t.account_id}
        )

    return member_map, invite_map, owned_count


@router.get("", response_model=list[AccountOut])
def list_accounts(
    role: str = Query(default="all"),
    search: str = Query(default=""),
    has_rt: bool | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[AccountOut]:
    q = db.query(Account)
    if role in {"owner", "member"}:
        q = q.filter(Account.role == role)
    if search.strip():
        like = f"%{search.strip().lower()}%"
        q = q.filter(
            (Account.email.ilike(like))
            | (Account.label.ilike(like))
            | (Account.notes.ilike(like))
            | (Account.chatgpt_account_id.ilike(like))
        )
    if has_rt is True:
        q = q.filter(Account.refresh_token_enc.isnot(None))
    elif has_rt is False:
        q = q.filter(Account.refresh_token_enc.is_(None))

    accounts = q.order_by(Account.role.desc(), Account.id.desc()).all()
    runtime = get_runtime_settings(db)
    member_map, invite_map, owned_count = _build_team_lookup_maps(db)
    return [
        _serialize_account(
            a,
            effective_proxy=resolve_effective_proxy(db, a, runtime=runtime),
            member_map=member_map,
            invite_map=invite_map,
            owned_count_map=owned_count,
        )
        for a in accounts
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
    member_map, invite_map, owned_count = _build_team_lookup_maps(db)
    return _serialize_account(
        acc,
        effective_proxy=resolve_effective_proxy(db, acc),
        member_map=member_map,
        invite_map=invite_map,
        owned_count_map=owned_count,
    )


@router.post("/batch-import", response_model=BatchImportResponse)
def batch_import_accounts(payload: BatchImportRequest, db: Session = Depends(get_db)) -> BatchImportResponse:
    items, errors = parse_batch_accounts(payload.raw_text)
    crypto = get_crypto()
    runtime = get_runtime_settings(db)

    created = 0
    updated = 0
    skipped = 0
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
            acc.role = payload.role
            if item.get("password"):
                acc.password_enc = crypto.encrypt(item["password"])
            if item.get("totp_secret"):
                acc.totp_secret_enc = crypto.encrypt(normalize_totp_secret(item["totp_secret"]))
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
    write_log(
        db,
        "system",
        f"批量导入{'母号' if payload.role == 'owner' else '子号'}完成：新增 {created}，更新 {updated}，跳过 {skipped}",
        details="\n".join(errors) if errors else None,
    )
    return BatchImportResponse(
        created=created,
        updated=updated,
        skipped=skipped,
        errors=errors,
        account_ids=account_ids,
    )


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
        acc.totp_secret_enc = crypto.encrypt(cleaned) if cleaned else None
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
    member_map, invite_map, owned_count = _build_team_lookup_maps(db)
    return _serialize_account(
        acc,
        effective_proxy=resolve_effective_proxy(db, acc),
        member_map=member_map,
        invite_map=invite_map,
        owned_count_map=owned_count,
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
    db.delete(acc)
    db.commit()
    _remove_account_profile_dir(account_id)
    write_log(db, "system", f"删除账号: {email}", target=email)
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
        deleted_ids.append(acc.id)
        db.delete(acc)
    db.commit()
    for aid in deleted_ids:
        _remove_account_profile_dir(aid)
    write_log(db, "system", f"批量删除 {len(deleted_ids)} 个账号")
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
    member_map, invite_map, owned_count = _build_team_lookup_maps(db)
    return _serialize_account(
        acc,
        effective_proxy=resolve_effective_proxy(db, acc),
        member_map=member_map,
        invite_map=invite_map,
        owned_count_map=owned_count,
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
    profile = db.query(BrowserProfile).filter(BrowserProfile.account_id == acc.id).first()
    exit_region = ((profile.exit_region if profile else None) or "").strip() or None
    account_proxy = ((profile.proxy_override or "").strip() or acc.proxy_url) if profile else acc.proxy_url
    try:
        async with open_runtime_proxy(
            runtime,
            account_proxy_url=account_proxy,
            account_hint=acc.email.split("@")[0],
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
    profile = db.query(BrowserProfile).filter(BrowserProfile.account_id == acc.id).first()
    exit_region = ((profile.exit_region if profile else None) or "").strip() or None
    try:
        async with open_runtime_proxy(
            runtime,
            account_proxy_url=acc.proxy_url,
            account_hint=acc.email.split("@")[0],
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

    member_map, invite_map, owned_count = _build_team_lookup_maps(db)
    return _serialize_account(
        acc,
        effective_proxy=resolve_effective_proxy(db, acc),
        member_map=member_map,
        invite_map=invite_map,
        owned_count_map=owned_count,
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
