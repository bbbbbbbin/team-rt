from __future__ import annotations

import asyncio
from typing import Any, Callable, TypeVar

from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.crypto import get_crypto, utcnow
from backend.database import SessionLocal
from backend.models import Account, BrowserProfile, Team, TeamInvite, TeamMember
from backend.services.ban_detection import (
    detect_account_banned_reason,
    detect_workspace_banned_reason,
)
from backend.services.settings_service import (
    get_runtime_settings,
    open_runtime_proxy,
    write_log,
)
from backend.services.team_client import ChatGPTTeamClient, TeamAPIError
from backend.services.token_service import (
    TokenRefreshError,
    ensure_valid_access_token,
    exchange_workspace_access_token_sync,
    refresh_account_token,
)

T = TypeVar("T")


async def run_with_team_client(
    db: Session,
    owner_account: Account,
    fn: Callable[[ChatGPTTeamClient], T],
) -> T:
    """
    Execute a synchronous ChatGPTTeamClient call in a thread,
    routing through the configured proxy chain and auto-refreshing AT on HTTP 401 once.
    """
    runtime = get_runtime_settings(db)
    token = await ensure_valid_access_token(db, owner_account.id)
    # Same country as the browser environment so team sync never looks like a
    # request from a different region than the one the session was created in.
    profile = (
        db.query(BrowserProfile)
        .filter(BrowserProfile.account_id == owner_account.id)
        .first()
    )
    exit_region = ((profile.exit_region if profile else None) or "").strip() or None
    async with open_runtime_proxy(
        runtime,
        account_proxy_url=owner_account.proxy_url,
        account_hint=owner_account.email.split("@")[0],
        region_override=exit_region,
    ) as (proxy_url, _chain_desc):
        client = ChatGPTTeamClient(
            access_token=token,
            proxy_url=proxy_url,
            oai_device_id=owner_account.oai_device_id,
            impersonate=runtime.default_impersonate,
        )
        try:
            return await asyncio.to_thread(fn, client)
        except TeamAPIError as exc:
            if exc.status_code == 401 and (owner_account.refresh_token_enc or owner_account.session_token_enc):
                refreshed = await refresh_account_token(db, owner_account.id, prefer="auto", force=True)
                retry_client = ChatGPTTeamClient(
                    access_token=refreshed["access_token"],
                    proxy_url=proxy_url,
                    oai_device_id=owner_account.oai_device_id,
                    impersonate=runtime.default_impersonate,
                )
                return await asyncio.to_thread(fn, retry_client)
            raise


async def fetch_team_billing_preview(
    db: Session,
    owner_account: Account,
    remote_acc_id: str,
    *,
    known_seats: int = 0,
) -> dict[str, Any]:
    """
    Fetch exact renewal_date & +1 seat cost via /backend-api/subscriptions/update/preview.
    Tries the owner's active AT first; on 401/403 with a stored Session Token, exchanges a
    workspace-scoped AT (without overwriting the stored primary AT) and retries once.
    """
    try:
        return await run_with_team_client(
            db,
            owner_account,
            lambda c: c.preview_single_seat_billing(remote_acc_id, known_seats=known_seats),
        )
    except TeamAPIError as exc:
        if exc.status_code not in (401, 403) or not owner_account.session_token_enc:
            raise
        session_token = get_crypto().decrypt(owner_account.session_token_enc)
        if not session_token:
            raise
        runtime = get_runtime_settings(db)
        profile = (
            db.query(BrowserProfile)
            .filter(BrowserProfile.account_id == owner_account.id)
            .first()
        )
        exit_region = ((profile.exit_region if profile else None) or "").strip() or None
        async with open_runtime_proxy(
            runtime,
            account_proxy_url=owner_account.proxy_url,
            account_hint=owner_account.email.split("@")[0],
            region_override=exit_region,
        ) as (proxy_url, _chain_desc):
            ws_token = await asyncio.to_thread(
                exchange_workspace_access_token_sync,
                session_token,
                remote_acc_id,
                proxy_url,
                runtime.default_impersonate,
            )
            if not ws_token:
                raise
            ws_client = ChatGPTTeamClient(
                access_token=ws_token,
                proxy_url=proxy_url,
                oai_device_id=owner_account.oai_device_id,
                impersonate=runtime.default_impersonate,
            )
            return await asyncio.to_thread(
                ws_client.preview_single_seat_billing,
                remote_acc_id,
                known_seats=known_seats,
            )


def _replace_members_and_invites(
    db: Session,
    team: Team,
    members_data: list[dict[str, Any]],
    invites_data: list[dict[str, Any]],
) -> None:
    now = utcnow()
    db.query(TeamMember).filter(TeamMember.team_id == team.id).delete()
    db.query(TeamInvite).filter(TeamInvite.team_id == team.id).delete()

    seen_uids: set[str] = set()
    for m in members_data:
        uid = m["remote_user_id"]
        if uid in seen_uids:
            continue
        seen_uids.add(uid)
        db.add(
            TeamMember(
                team_id=team.id,
                remote_user_id=uid,
                email=m["email"],
                name=m.get("name"),
                role=m.get("role") or "standard-user",
                seat_type=m.get("seat_type"),
                created_time=m.get("created_time"),
                synced_at=now,
            )
        )

    seen_inv: set[str] = set()
    for inv in invites_data:
        em = inv["email"]
        if em in seen_inv:
            continue
        seen_inv.add(em)
        db.add(
            TeamInvite(
                team_id=team.id,
                remote_invite_id=inv.get("remote_invite_id"),
                email=em,
                role=inv.get("role") or "standard-user",
                created_time=inv.get("created_time"),
                synced_at=now,
            )
        )

    team.seats_in_use = len(seen_uids)
    team.pending_invites_count = len(seen_inv)
    team.last_synced_at = now
    team.sync_error = None
    team.updated_at = now


async def sync_owner_account(db: Session, owner_account_id: int) -> dict[str, Any]:
    """Discover all Team workspaces under an owner account and sync members/invites."""
    owner = db.get(Account, owner_account_id)
    if owner is None:
        raise ValueError(f"母号 ID={owner_account_id} 不存在")

    try:
        workspaces = await run_with_team_client(db, owner, lambda c: c.check_accounts())
    except (TeamAPIError, TokenRefreshError) as exc:
        err_text = str(exc)
        banned_why = detect_account_banned_reason(err_text)
        if banned_why:
            owner.auth_status = "banned"
            owner.last_error = f"账号已被封禁/停用（{err_text}）"
        else:
            owner.last_error = err_text
        owner.updated_at = utcnow()
        db.commit()
        write_log(
            db,
            "sync",
            f"{'检测到母号已被封禁/停用' if banned_why else '母号同步失败'}: {err_text}",
            level="error",
            target=owner.email,
        )
        raise

    # Read-only lookup of already cached teams BEFORE Phase 1 so we only fetch
    # billing preview ONCE (when a team has no cached renewal_date yet), never
    # spamming /subscriptions/update/preview on routine syncs.
    ws_ids = [ws["account_id"] for ws in workspaces]
    existing_teams_by_aid: dict[str, Team] = (
        {t.account_id: t for t in db.query(Team).filter(Team.account_id.in_(ws_ids)).all()}
        if ws_ids
        else {}
    )
    prev_owned_teams = (
        db.query(Team)
        .filter(Team.owner_account_id == owner.id)
        .all()
    )
    missing_owned_teams = [
        t for t in prev_owned_teams
        if t.account_id not in set(ws_ids) and (t.subscription_status or "").lower() == "active"
    ]

    # Phase 1: fetch all remote workspace data BEFORE opening any SQLite write transaction
    # so concurrent sync_all_teams / batch-invite tasks never hold a SQLite write lock across network I/O.
    fetched_workspaces: list[dict[str, Any]] = []
    for ws in workspaces:
        ws_copy = dict(ws)
        remote_acc_id = ws_copy["account_id"]
        existing_team = existing_teams_by_aid.get(remote_acc_id)
        # Skip workspaces where this account is only a standard-user (not owner/admin),
        # so syncing a secondary account never hijacks a Team managed by its primary owner.
        ws_role = str(ws_copy.get("user_role") or "").strip().lower()
        if ws_role and ws_role not in {"account-owner", "account-admin", "owner", "admin"}:
            continue

        if not ws_copy.get("seats_entitled") and ws_copy.get("subscription_status") != "deactivated":
            sub = await run_with_team_client(db, owner, lambda c, aid=remote_acc_id: c.get_subscription(aid))
            if sub.get("seats_entitled"):
                ws_copy["seats_entitled"] = int(sub["seats_entitled"])

        members: list[dict[str, Any]] | None = None
        invites: list[dict[str, Any]] | None = None
        billing: dict[str, Any] | None = None
        sync_error: str | None = None

        if ws_copy.get("subscription_status") == "deactivated":
            ban_note = ws_copy.get("ban_reason") or "该 Team 空间已被 OpenAI 封禁/停用"
            sync_error = f"空间已封禁/停用: {ban_note}"
        else:
            try:
                members = await run_with_team_client(db, owner, lambda c, aid=remote_acc_id: c.list_members(aid))
                invites = await run_with_team_client(db, owner, lambda c, aid=remote_acc_id: c.list_invites(aid))
            except TeamAPIError as exc:
                err_str = str(exc)
                if detect_workspace_banned_reason(err_str):
                    ws_copy["subscription_status"] = "deactivated"
                    sync_error = f"空间已封禁/停用: {err_str}"
                else:
                    sync_error = err_str

        # Only auto-fetch billing preview on FIRST discovery (when renewal_date is missing).
        # Subsequent syncs reuse the cached billing date/price unless user clicks "查账单".
        needs_initial_billing = existing_team is None or existing_team.renewal_date is None
        if (
            needs_initial_billing
            and sync_error is None
            and ws_copy.get("subscription_status") not in ("deactivated", "expired")
        ):
            try:
                billing = await fetch_team_billing_preview(
                    db,
                    owner,
                    remote_acc_id,
                    known_seats=int(ws_copy.get("seats_entitled") or 0),
                )
            except Exception:
                billing = None

        fetched_workspaces.append(
            {
                "ws": ws_copy,
                "members": members,
                "invites": invites,
                "billing": billing,
                "sync_error": sync_error,
            }
        )

    # Probe previously active teams that vanished from check_accounts() to detect silent bans
    missing_team_updates: list[tuple[int, str | None, str]] = []
    for mt in missing_owned_teams:
        try:
            await run_with_team_client(db, owner, lambda c, aid=mt.account_id: c.list_members(aid))
        except TeamAPIError as exc:
            err_str = str(exc)
            if detect_workspace_banned_reason(err_str):
                missing_team_updates.append((mt.id, "deactivated", f"空间已封禁/停用: {err_str}"))
            elif exc.status_code in (403, 404):
                missing_team_updates.append((mt.id, None, f"母号空间列表中已不存在该空间（{err_str}）"))
        except Exception:
            pass

    # Phase 2: apply all DB mutations in one brief transaction and commit immediately
    synced_teams: list[int] = []
    deactivated_names: list[str] = []
    for item in fetched_workspaces:
        ws = item["ws"]
        remote_acc_id = ws["account_id"]
        team = db.query(Team).filter(Team.account_id == remote_acc_id).first()
        if team is None:
            team = Team(
                owner_account_id=owner.id,
                account_id=remote_acc_id,
                name=ws["name"],
            )
            db.add(team)
            db.flush()
        elif team.owner_account_id != owner.id:
            # Preserve an active primary owner when syncing a co-owner/admin account;
            # only rebind automatically if the previous primary owner is gone, banned, or has no creds.
            prev_owner = db.get(Account, team.owner_account_id)
            prev_has_cred = bool(
                prev_owner
                and prev_owner.auth_status != "banned"
                and (prev_owner.access_token_enc or prev_owner.refresh_token_enc or prev_owner.session_token_enc)
            )
            if not prev_has_cred:
                team.owner_account_id = owner.id
        team.name = ws["name"]
        team.plan_type = ws["plan_type"]
        team.subscription_status = ws["subscription_status"]
        if ws["subscription_status"] == "deactivated":
            deactivated_names.append(team.name)
        if ws.get("seats_entitled"):
            team.seats_entitled = ws["seats_entitled"]
        if ws.get("active_until"):
            team.active_until = ws["active_until"]
        if ws.get("remote_created_at"):
            team.remote_created_at = ws["remote_created_at"]
        if team.renewal_date is None and ws.get("renews_at"):
            team.renewal_date = ws["renews_at"]
        billing = item.get("billing")
        if isinstance(billing, dict):
            if billing.get("renewal_date"):
                team.renewal_date = billing["renewal_date"]
            if billing.get("seat_price_amount"):
                team.seat_price_amount = billing["seat_price_amount"]
            if billing.get("seat_price_currency"):
                team.seat_price_currency = billing["seat_price_currency"]

        if item["sync_error"] is not None:
            team.sync_error = item["sync_error"]
            team.updated_at = utcnow()
        else:
            _replace_members_and_invites(db, team, item["members"] or [], item["invites"] or [])

        synced_teams.append(team.id)

    for mt_id, new_status, err_msg in missing_team_updates:
        mt = db.get(Team, mt_id)
        if mt is None:
            continue
        if new_status:
            mt.subscription_status = new_status
            if new_status == "deactivated":
                deactivated_names.append(mt.name)
        mt.sync_error = err_msg
        mt.updated_at = utcnow()

    # Also update owner's active chatgpt_account_id if unset
    if workspaces and not owner.chatgpt_account_id:
        owner.chatgpt_account_id = workspaces[0]["account_id"]
    owner.last_error = None
    owner.updated_at = utcnow()
    db.commit()

    if deactivated_names:
        write_log(
            db,
            "sync",
            f"检测到 {len(deactivated_names)} 个 Team 空间已封禁/停用: {', '.join(deactivated_names[:5])}",
            level="error",
            target=owner.email,
        )
    write_log(
        db,
        "sync",
        f"母号同步完成：发现 {len(synced_teams)} 个 Team 空间",
        target=owner.email,
    )
    return {"owner_account_id": owner.id, "email": owner.email, "synced_team_ids": synced_teams}


async def sync_single_team(db: Session, team_id: int) -> Team:
    team = db.get(Team, team_id)
    if team is None:
        raise ValueError(f"Team ID={team_id} 不存在")
    owner = db.get(Account, team.owner_account_id)
    if owner is None:
        raise ValueError("关联母号不存在")

    remote_acc_id = team.account_id
    needs_initial_billing = team.renewal_date is None
    stage = "check_accounts"
    try:
        # Fetch all upstream data before mutating ORM objects so no write lock spans network I/O
        workspaces = await run_with_team_client(db, owner, lambda c: c.check_accounts())
        matched_ws = next((ws for ws in workspaces if ws["account_id"] == remote_acc_id), None)

        if matched_ws is not None and matched_ws.get("subscription_status") == "deactivated":
            team.name = matched_ws["name"]
            team.plan_type = matched_ws["plan_type"]
            team.subscription_status = "deactivated"
            ban_note = matched_ws.get("ban_reason") or "该 Team 空间已被 OpenAI 封禁/停用"
            team.sync_error = f"空间已封禁/停用: {ban_note}"
            team.last_synced_at = utcnow()
            team.updated_at = utcnow()
            db.commit()
            db.refresh(team)
            write_log(
                db,
                "sync",
                f"检测到 Team [{team.name}] 空间已封禁/停用（{ban_note}）",
                level="error",
                target=team.account_id,
            )
            return team

        stage = "workspace"
        members = await run_with_team_client(db, owner, lambda c, aid=remote_acc_id: c.list_members(aid))
        invites = await run_with_team_client(db, owner, lambda c, aid=remote_acc_id: c.list_invites(aid))

        billing: dict[str, Any] | None = None
        ws_status = (matched_ws.get("subscription_status") if matched_ws else team.subscription_status) or ""
        # Only auto-fetch billing preview if this team has NEVER fetched renewal_date yet
        if needs_initial_billing and ws_status not in ("deactivated", "expired"):
            try:
                known = int((matched_ws.get("seats_entitled") if matched_ws else 0) or team.seats_entitled or 0)
                billing = await fetch_team_billing_preview(db, owner, remote_acc_id, known_seats=known)
            except Exception:
                billing = None

        if matched_ws is not None:
            team.name = matched_ws["name"]
            team.plan_type = matched_ws["plan_type"]
            team.subscription_status = matched_ws["subscription_status"]
            if matched_ws.get("seats_entitled"):
                team.seats_entitled = matched_ws["seats_entitled"]
            if matched_ws.get("active_until"):
                team.active_until = matched_ws["active_until"]
            if matched_ws.get("remote_created_at"):
                team.remote_created_at = matched_ws["remote_created_at"]
            if team.renewal_date is None and matched_ws.get("renews_at"):
                team.renewal_date = matched_ws["renews_at"]
        if isinstance(billing, dict):
            if billing.get("renewal_date"):
                team.renewal_date = billing["renewal_date"]
            if billing.get("seat_price_amount"):
                team.seat_price_amount = billing["seat_price_amount"]
            if billing.get("seat_price_currency"):
                team.seat_price_currency = billing["seat_price_currency"]

        _replace_members_and_invites(db, team, members, invites)
        db.commit()
        db.refresh(team)
        write_log(
            db,
            "sync",
            f"Team [{team.name}] 同步成功（成员 {team.seats_in_use} / 待接受 {team.pending_invites_count}）",
            target=team.account_id,
        )
        return team
    except (TeamAPIError, TokenRefreshError) as exc:
        err_str = str(exc)
        is_token_err = isinstance(exc, TokenRefreshError)
        # Only classify as workspace ban when we are calling workspace-scoped endpoints
        # (after check_accounts already succeeded), so a workspace `account_deactivated`
        # never falsely flags the owner's personal account as banned, and vice versa.
        ws_banned = (stage == "workspace" and not is_token_err) and bool(detect_workspace_banned_reason(err_str))
        acc_banned = (stage == "check_accounts" or is_token_err) and bool(detect_account_banned_reason(err_str))
        if ws_banned:
            team.subscription_status = "deactivated"
            team.sync_error = f"空间已封禁/停用: {err_str}"
        else:
            team.sync_error = err_str
        if acc_banned:
            owner.auth_status = "banned"
            owner.last_error = f"账号已被封禁/停用（{err_str}）"
            owner.updated_at = utcnow()
        team.updated_at = utcnow()
        db.commit()
        write_log(
            db,
            "sync",
            f"{'检测到 Team 空间已封禁/停用' if ws_banned else ('检测到母号已被封禁/停用' if acc_banned else 'Team 同步失败')} [{team.name}]: {err_str}",
            level="error",
            target=team.account_id,
        )
        raise


async def sync_account_invited_teams(db: Session, account_id: int) -> dict[str, Any]:
    """
    Check a sub-account / co-owner's live remote pending invites and joined workspaces
    via OpenAI API, then concurrently re-sync every affected local Team so dual-owner
    counts and pending-invite badges update immediately.
    """
    acc = db.get(Account, account_id)
    if acc is None:
        raise ValueError(f"账号 ID={account_id} 不存在")

    email_low = acc.email.strip().lower()
    try:
        remote_pending = await run_with_team_client(db, acc, lambda c: c.list_my_pending_invites())
        remote_workspaces = await run_with_team_client(db, acc, lambda c: c.check_accounts())
    except (TeamAPIError, TokenRefreshError) as exc:
        err_text = str(exc)
        if detect_account_banned_reason(err_text):
            acc.auth_status = "banned"
            acc.last_error = f"账号已被封禁/停用（{err_text}）"
            acc.updated_at = utcnow()
            db.commit()
            write_log(
                db,
                "sync",
                f"核验待接邀时检测到账号已被封禁/停用: {err_text}",
                level="error",
                target=acc.email,
            )
        raise

    remote_ws_by_aid = {
        ws["account_id"]: ws for ws in remote_workspaces if ws.get("account_id")
    }
    remote_ws_ids = set(remote_ws_by_aid.keys())
    remote_pending_aids = {
        inv["inviting_account_id"]
        for inv in remote_pending
        if inv.get("inviting_account_id")
    }

    # 1. Local teams where this email currently has a pending TeamInvite row
    invite_tids = {
        r[0]
        for r in db.query(TeamInvite.team_id)
        .filter(func.lower(TeamInvite.email) == email_low)
        .all()
    }
    local_invited_teams = (
        db.query(Team).filter(Team.id.in_(invite_tids)).all()
        if invite_tids
        else []
    )

    # 2. Local teams matching any remote workspace this account already belongs to
    matched_local_teams = (
        db.query(Team).filter(Team.account_id.in_(remote_ws_ids)).all()
        if remote_ws_ids
        else []
    )
    existing_mem_roles = {
        r[0]: (r[1] or "").strip().lower()
        for r in db.query(TeamMember.team_id, TeamMember.role)
        .filter(func.lower(TeamMember.email) == email_low)
        .all()
    }

    target_tids: list[int] = []
    seen_tids: set[int] = set()

    for t in local_invited_teams:
        # Only re-sync when the invite disappeared remotely or the account is already in the workspace
        if t.account_id not in remote_pending_aids or t.account_id in remote_ws_ids:
            if t.id not in seen_tids:
                seen_tids.add(t.id)
                target_tids.append(t.id)

    for t in matched_local_teams:
        ws_role = str(remote_ws_by_aid[t.account_id].get("user_role") or "").strip().lower()
        if t.id not in existing_mem_roles or (ws_role and existing_mem_roles[t.id] != ws_role):
            if t.id not in seen_tids:
                seen_tids.add(t.id)
                target_tids.append(t.id)

    # Release any read transaction on caller's session before concurrent worker sessions write
    db.commit()

    sem = asyncio.Semaphore(5)

    async def _sync_one_team(tid: int) -> int | None:
        async with sem:
            wdb = SessionLocal()
            try:
                try:
                    await sync_single_team(wdb, tid)
                    return tid
                except Exception:
                    # Fallback: if primary owner failed/lacks creds, but THIS account is already
                    # account-owner/admin in that workspace, refresh members & invites using this
                    # account without changing team.owner_account_id.
                    wdb.rollback()
                    wteam = wdb.get(Team, tid)
                    wacc = wdb.get(Account, account_id)
                    if wteam is None or wacc is None:
                        return None
                    ws_info = remote_ws_by_aid.get(wteam.account_id)
                    ws_role = str((ws_info or {}).get("user_role") or "").strip().lower()
                    if ws_role not in {"account-owner", "account-admin", "owner", "admin"}:
                        return None
                    try:
                        members = await run_with_team_client(
                            wdb, wacc, lambda c, aid=wteam.account_id: c.list_members(aid)
                        )
                        invites = await run_with_team_client(
                            wdb, wacc, lambda c, aid=wteam.account_id: c.list_invites(aid)
                        )
                        _replace_members_and_invites(wdb, wteam, members, invites)
                        wdb.commit()
                        return tid
                    except Exception:
                        return None
            finally:
                wdb.close()

    synced_ids: list[int] = []
    if target_tids:
        results = await asyncio.gather(*(_sync_one_team(tid) for tid in target_tids))
        synced_ids = [tid for tid in results if tid is not None]
        db.expire_all()

    write_log(
        db,
        "sync",
        (
            f"核验接邀状态完成：远端待接邀 {len(remote_pending)} 条 · "
            f"远端已入空间 {len(remote_workspaces)} 个 · 联动同步 {len(synced_ids)} 个本地车队"
        ),
        target=acc.email,
    )
    return {
        "account_id": acc.id,
        "email": acc.email,
        "remote_pending_count": len(remote_pending),
        "remote_pending_invites": remote_pending,
        "remote_workspaces_count": len(remote_workspaces),
        "synced_team_ids": synced_ids,
    }
