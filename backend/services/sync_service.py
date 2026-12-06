from __future__ import annotations

import asyncio
from typing import Any, Callable, TypeVar

from sqlalchemy.orm import Session

from backend.crypto import utcnow
from backend.models import Account, BrowserProfile, Team, TeamInvite, TeamMember
from backend.services.settings_service import (
    get_runtime_settings,
    open_runtime_proxy,
    write_log,
)
from backend.services.team_client import ChatGPTTeamClient, TeamAPIError
from backend.services.token_service import (
    TokenRefreshError,
    ensure_valid_access_token,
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
        owner.last_error = str(exc)
        owner.updated_at = utcnow()
        db.commit()
        write_log(db, "sync", f"母号同步失败: {exc}", level="error", target=owner.email)
        raise

    synced_teams: list[int] = []
    for ws in workspaces:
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

        team.owner_account_id = owner.id
        team.name = ws["name"]
        team.plan_type = ws["plan_type"]
        team.subscription_status = ws["subscription_status"]
        if ws.get("seats_entitled"):
            team.seats_entitled = ws["seats_entitled"]
        if ws.get("active_until"):
            team.active_until = ws["active_until"]

        # Fetch optional subscription info whenever /accounts/check omits seats_entitled
        if not ws.get("seats_entitled"):
            sub = await run_with_team_client(db, owner, lambda c, aid=remote_acc_id: c.get_subscription(aid))
            if sub.get("seats_entitled"):
                team.seats_entitled = int(sub["seats_entitled"])

        try:
            members = await run_with_team_client(db, owner, lambda c, aid=remote_acc_id: c.list_members(aid))
            invites = await run_with_team_client(db, owner, lambda c, aid=remote_acc_id: c.list_invites(aid))
            _replace_members_and_invites(db, team, members, invites)
        except TeamAPIError as exc:
            team.sync_error = str(exc)
            team.updated_at = utcnow()

        synced_teams.append(team.id)

    # Also update owner's active chatgpt_account_id if unset
    if workspaces and not owner.chatgpt_account_id:
        owner.chatgpt_account_id = workspaces[0]["account_id"]
    owner.last_error = None
    owner.updated_at = utcnow()
    db.commit()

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

    try:
        # Refresh workspace metadata + members + invites
        workspaces = await run_with_team_client(db, owner, lambda c: c.check_accounts())
        for ws in workspaces:
            if ws["account_id"] == team.account_id:
                team.name = ws["name"]
                team.plan_type = ws["plan_type"]
                team.subscription_status = ws["subscription_status"]
                if ws.get("seats_entitled"):
                    team.seats_entitled = ws["seats_entitled"]
                if ws.get("active_until"):
                    team.active_until = ws["active_until"]
                break

        members = await run_with_team_client(db, owner, lambda c, aid=team.account_id: c.list_members(aid))
        invites = await run_with_team_client(db, owner, lambda c, aid=team.account_id: c.list_invites(aid))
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
        team.sync_error = str(exc)
        team.updated_at = utcnow()
        db.commit()
        write_log(db, "sync", f"Team [{team.name}] 同步失败: {exc}", level="error", target=team.account_id)
        raise
