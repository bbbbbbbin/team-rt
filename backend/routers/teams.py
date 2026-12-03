from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend.crypto import dt_to_iso
from backend.database import SessionLocal, get_db
from backend.models import Account, Team, TeamInvite, TeamMember
from backend.routers.auth import require_admin
from backend.schemas import (
    ActionItemResult,
    BatchActionResponse,
    InviteMembersRequest,
    KickMembersRequest,
    RevokeInvitesRequest,
    TeamDetailOut,
    TeamInviteOut,
    TeamMemberOut,
    TeamOut,
)
from backend.services.settings_service import write_log
from backend.services.sync_service import (
    run_with_team_client,
    sync_owner_account,
    sync_single_team,
)

router = APIRouter(prefix="/api/teams", tags=["teams"], dependencies=[Depends(require_admin)])


def _serialize_team(team: Team, owner: Account | None) -> TeamOut:
    available = max(0, (team.seats_entitled or 0) - (team.seats_in_use or 0) - (team.pending_invites_count or 0))
    return TeamOut(
        id=team.id,
        owner_account_id=team.owner_account_id,
        owner_email=owner.email if owner else "(未知母号)",
        owner_auth_status=owner.auth_status if owner else "error",
        owner_has_at=bool(owner and owner.access_token_enc),
        owner_has_rt=bool(owner and owner.refresh_token_enc),
        account_id=team.account_id,
        name=team.name,
        plan_type=team.plan_type,
        subscription_status=team.subscription_status,
        seats_entitled=team.seats_entitled,
        seats_in_use=team.seats_in_use,
        pending_invites_count=team.pending_invites_count,
        seats_available=available,
        active_until=dt_to_iso(team.active_until),
        last_synced_at=dt_to_iso(team.last_synced_at),
        sync_error=team.sync_error,
    )


@router.get("", response_model=list[TeamOut])
def list_teams(db: Session = Depends(get_db)) -> list[TeamOut]:
    teams = db.query(Team).order_by(Team.id.desc()).all()
    owners = {a.id: a for a in db.query(Account).filter(Account.id.in_([t.owner_account_id for t in teams])).all()} if teams else {}
    return [_serialize_team(t, owners.get(t.owner_account_id)) for t in teams]


@router.get("/{team_id}", response_model=TeamDetailOut)
def get_team_detail(team_id: int, db: Session = Depends(get_db)) -> TeamDetailOut:
    team = db.get(Team, team_id)
    if team is None:
        raise HTTPException(status_code=404, detail="Team 不存在")
    owner = db.get(Account, team.owner_account_id)
    base = _serialize_team(team, owner)

    # Cross-link members and pending invites to our own managed accounts pool by email
    local_accounts = {a.email.lower(): a for a in db.query(Account).all()}

    members_out: list[TeamMemberOut] = []
    for m in db.query(TeamMember).filter(TeamMember.team_id == team.id).order_by(TeamMember.role.asc(), TeamMember.email.asc()).all():
        local_acc = local_accounts.get(m.email.lower())
        members_out.append(
            TeamMemberOut(
                id=m.id,
                remote_user_id=m.remote_user_id,
                email=m.email,
                name=m.name,
                role=m.role,
                seat_type=m.seat_type,
                created_time=m.created_time,
                is_owner=(m.role == "account-owner"),
                local_account_id=local_acc.id if local_acc else None,
                local_account_role=local_acc.role if local_acc else None,
                local_has_rt=bool(local_acc and local_acc.refresh_token_enc),
                local_has_at=bool(local_acc and local_acc.access_token_enc),
                local_auth_status=local_acc.auth_status if local_acc else None,
            )
        )

    invites_out: list[TeamInviteOut] = []
    for inv in db.query(TeamInvite).filter(TeamInvite.team_id == team.id).order_by(TeamInvite.email.asc()).all():
        local_acc = local_accounts.get(inv.email.lower())
        invites_out.append(
            TeamInviteOut(
                id=inv.id,
                remote_invite_id=inv.remote_invite_id,
                email=inv.email,
                role=inv.role,
                created_time=inv.created_time,
                local_account_id=local_acc.id if local_acc else None,
                local_account_role=local_acc.role if local_acc else None,
                local_has_rt=bool(local_acc and local_acc.refresh_token_enc),
            )
        )

    return TeamDetailOut(**base.model_dump(), members=members_out, invites=invites_out)


@router.post("/sync-all", response_model=BatchActionResponse)
async def sync_all_teams(db: Session = Depends(get_db)) -> BatchActionResponse:
    owners = (
        db.query(Account)
        .filter(Account.role == "owner")
        .filter(
            (Account.access_token_enc.isnot(None))
            | (Account.refresh_token_enc.isnot(None))
            | (Account.session_token_enc.isnot(None))
        )
        .all()
    )
    owner_specs = [(o.id, o.email) for o in owners]
    sem = asyncio.Semaphore(5)

    async def _sync_one(owner_id: int, email: str) -> ActionItemResult:
        async with sem:
            worker_db = SessionLocal()
            try:
                info = await sync_owner_account(worker_db, owner_id)
                return ActionItemResult(
                    target=email,
                    ok=True,
                    detail=f"同步成功（{len(info['synced_team_ids'])} 个 Team）",
                )
            except Exception as exc:
                return ActionItemResult(target=email, ok=False, detail=str(exc))
            finally:
                worker_db.close()

    results = list(await asyncio.gather(*(_sync_one(oid, em) for oid, em in owner_specs)))
    succeeded = sum(1 for r in results if r.ok)
    failed = len(results) - succeeded
    return BatchActionResponse(total=len(owner_specs), succeeded=succeeded, failed=failed, results=results)


@router.post("/{team_id}/sync", response_model=TeamDetailOut)
async def sync_one_team(team_id: int, db: Session = Depends(get_db)) -> TeamDetailOut:
    try:
        await sync_single_team(db, team_id)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return get_team_detail(team_id, db)


@router.post("/{team_id}/invite", response_model=BatchActionResponse)
async def invite_members_to_team(
    team_id: int,
    payload: InviteMembersRequest,
    db: Session = Depends(get_db),
) -> BatchActionResponse:
    team = db.get(Team, team_id)
    if team is None:
        raise HTTPException(status_code=404, detail="Team 不存在")
    owner = db.get(Account, team.owner_account_id)
    if owner is None:
        raise HTTPException(status_code=400, detail="关联母号不存在")

    target_emails: list[str] = []
    seen: set[str] = set()

    # Resolve self-owned sub-accounts selected by ID
    if payload.account_ids:
        selected_accounts = db.query(Account).filter(Account.id.in_(payload.account_ids)).all()
        for acc in selected_accounts:
            em = acc.email.strip().lower()
            if em and em not in seen:
                seen.add(em)
                target_emails.append(em)

    # Resolve manually typed emails
    for raw_email in payload.emails:
        em = raw_email.strip().lower()
        if em and "@" in em and em not in seen:
            seen.add(em)
            target_emails.append(em)

    if not target_emails:
        raise HTTPException(status_code=400, detail="请至少选择一个自有账号或输入一个有效邮箱")

    results: list[ActionItemResult] = []
    succeeded = 0
    failed = 0

    for em in target_emails:
        try:
            await run_with_team_client(
                db,
                owner,
                lambda c, email=em: c.invite_members(
                    team.account_id,
                    [email],
                    role=payload.role,
                    resend_emails=payload.resend_emails,
                ),
            )
            succeeded += 1
            results.append(ActionItemResult(target=em, ok=True, detail="邀请已发送"))
            write_log(db, "invite", f"向 Team [{team.name}] 发送邀请: {em}", target=em)
        except Exception as exc:
            failed += 1
            results.append(ActionItemResult(target=em, ok=False, detail=str(exc)))
            write_log(db, "invite", f"向 Team [{team.name}] 邀请 {em} 失败: {exc}", level="error", target=em)

    # Best-effort resync so UI reflects updated pending invites immediately
    try:
        await sync_single_team(db, team_id)
    except Exception:
        pass

    return BatchActionResponse(total=len(target_emails), succeeded=succeeded, failed=failed, results=results)


@router.post("/{team_id}/kick", response_model=BatchActionResponse)
async def kick_members_from_team(
    team_id: int,
    payload: KickMembersRequest,
    db: Session = Depends(get_db),
) -> BatchActionResponse:
    team = db.get(Team, team_id)
    if team is None:
        raise HTTPException(status_code=404, detail="Team 不存在")
    owner = db.get(Account, team.owner_account_id)
    if owner is None:
        raise HTTPException(status_code=400, detail="关联母号不存在")

    member_by_uid = {
        m.remote_user_id: m
        for m in db.query(TeamMember).filter(TeamMember.team_id == team.id).all()
    }

    results: list[ActionItemResult] = []
    succeeded = 0
    failed = 0

    for uid in payload.remote_user_ids:
        member = member_by_uid.get(uid)
        label = member.email if member else uid
        # Hard protection against removing Team owner
        if member and (member.role == "account-owner" or member.email.lower() == owner.email.lower()):
            failed += 1
            results.append(ActionItemResult(target=label, ok=False, detail="禁止踢出母号所有者 (account-owner)"))
            continue

        try:
            await run_with_team_client(
                db,
                owner,
                lambda c, u=uid: c.remove_member(team.account_id, u),
            )
            succeeded += 1
            results.append(ActionItemResult(target=label, ok=True, detail="已移出 Team"))
            write_log(db, "kick", f"从 Team [{team.name}] 移除成员: {label}", target=label)
        except Exception as exc:
            failed += 1
            results.append(ActionItemResult(target=label, ok=False, detail=str(exc)))
            write_log(db, "kick", f"从 Team [{team.name}] 移除成员 {label} 失败: {exc}", level="error", target=label)

    try:
        await sync_single_team(db, team_id)
    except Exception:
        pass

    return BatchActionResponse(total=len(payload.remote_user_ids), succeeded=succeeded, failed=failed, results=results)


@router.post("/{team_id}/revoke-invites", response_model=BatchActionResponse)
async def revoke_team_invites(
    team_id: int,
    payload: RevokeInvitesRequest,
    db: Session = Depends(get_db),
) -> BatchActionResponse:
    team = db.get(Team, team_id)
    if team is None:
        raise HTTPException(status_code=404, detail="Team 不存在")
    owner = db.get(Account, team.owner_account_id)
    if owner is None:
        raise HTTPException(status_code=400, detail="关联母号不存在")

    results: list[ActionItemResult] = []
    succeeded = 0
    failed = 0

    for raw_email in payload.emails:
        em = raw_email.strip().lower()
        if not em:
            continue
        try:
            await run_with_team_client(
                db,
                owner,
                lambda c, email=em: c.revoke_invite(team.account_id, email),
            )
            succeeded += 1
            results.append(ActionItemResult(target=em, ok=True, detail="已撤回邀请"))
            write_log(db, "revoke", f"撤回 Team [{team.name}] 待接受邀请: {em}", target=em)
        except Exception as exc:
            failed += 1
            results.append(ActionItemResult(target=em, ok=False, detail=str(exc)))
            write_log(db, "revoke", f"撤回 Team [{team.name}] 邀请 {em} 失败: {exc}", level="error", target=em)

    try:
        await sync_single_team(db, team_id)
    except Exception:
        pass

    return BatchActionResponse(total=len(payload.emails), succeeded=succeeded, failed=failed, results=results)


@router.delete("/{team_id}")
def delete_cached_team(team_id: int, db: Session = Depends(get_db)) -> dict[str, bool]:
    team = db.get(Team, team_id)
    if team is None:
        raise HTTPException(status_code=404, detail="Team 不存在")
    db.delete(team)
    db.commit()
    return {"ok": True}
