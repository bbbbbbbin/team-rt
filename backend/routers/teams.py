from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.crypto import dt_to_iso, utcnow
from backend.database import SessionLocal, get_db
from backend.models import Account, Team, TeamInvite, TeamMember
from backend.routers.auth import require_admin
from backend.schemas import (
    ActionItemResult,
    BatchActionResponse,
    BatchTeamInvitePlanItem,
    BatchTeamInviteRequest,
    BatchTeamInviteResponse,
    CoOwnerSummaryOut,
    InviteMembersRequest,
    KickMembersRequest,
    RevokeInvitesRequest,
    SwitchTeamOwnerRequest,
    TeamBillingPreviewOut,
    TeamDetailOut,
    TeamInviteOut,
    TeamMemberOut,
    TeamOut,
    UpdateMemberRoleRequest,
)
from backend.services.ban_detection import detect_workspace_banned_reason
from backend.services.search_utils import dt_matches_date_range, matches_smart_search
from backend.services.settings_service import write_log
from backend.services.sync_service import (
    fetch_team_billing_preview,
    run_with_team_client,
    sync_owner_account,
    sync_single_team,
)
from backend.services.team_client import _parse_dt, format_currency_display, normalize_team_role

router = APIRouter(prefix="/api/teams", tags=["teams"], dependencies=[Depends(require_admin)])


def _build_team_people_maps(
    db: Session,
    team_ids: list[int] | None = None,
    primary_owner_email_by_tid: dict[int, str] | None = None,
) -> tuple[
    dict[int, int],
    dict[int, int],
    dict[int, list[str]],
    dict[int, list[str]],
    dict[int, list[str]],
    dict[int, list[str]],
]:
    mq = db.query(TeamMember.team_id, TeamMember.email, TeamMember.role)
    iq = db.query(TeamInvite.team_id, TeamInvite.email, TeamInvite.role)
    if team_ids is not None:
        if not team_ids:
            return {}, {}, {}, {}, {}, {}
        mq = mq.filter(TeamMember.team_id.in_(team_ids))
        iq = iq.filter(TeamInvite.team_id.in_(team_ids))

    primary_map = primary_owner_email_by_tid or {}
    owners_count_map: dict[int, int] = {}
    co_owner_sets: dict[int, set[str]] = {}
    member_sets: dict[int, set[str]] = {}
    for tid_raw, email_raw, role_raw in mq.all():
        tid = int(tid_raw)
        em = (email_raw or "").strip().lower()
        if em:
            member_sets.setdefault(tid, set()).add(em)
        if (role_raw or "").strip().lower() == "account-owner":
            owners_count_map[tid] = owners_count_map.get(tid, 0) + 1
            if em and em != primary_map.get(tid, ""):
                co_owner_sets.setdefault(tid, set()).add(em)

    pending_owners_count_map: dict[int, int] = {}
    pending_owner_sets: dict[int, set[str]] = {}
    pending_invite_sets: dict[int, set[str]] = {}
    for tid_raw, email_raw, role_raw in iq.all():
        tid = int(tid_raw)
        em = (email_raw or "").strip().lower()
        if em:
            pending_invite_sets.setdefault(tid, set()).add(em)
        if (role_raw or "").strip().lower() == "account-owner":
            pending_owners_count_map[tid] = pending_owners_count_map.get(tid, 0) + 1
            if em:
                pending_owner_sets.setdefault(tid, set()).add(em)

    co_owner_emails_map = {tid: sorted(ems) for tid, ems in co_owner_sets.items()}
    pending_owner_emails_map = {tid: sorted(ems) for tid, ems in pending_owner_sets.items()}
    member_emails_map = {tid: sorted(ems) for tid, ems in member_sets.items()}
    pending_invite_emails_map = {tid: sorted(ems) for tid, ems in pending_invite_sets.items()}
    return (
        owners_count_map,
        pending_owners_count_map,
        co_owner_emails_map,
        pending_owner_emails_map,
        member_emails_map,
        pending_invite_emails_map,
    )


def _build_owner_details_maps(
    db: Session,
    team_ids: list[int] | None = None,
    primary_owner_email_by_tid: dict[int, str] | None = None,
) -> tuple[dict[int, int], dict[int, int], dict[int, list[str]], dict[int, list[str]]]:
    oc, poc, co_map, po_map, _, _ = _build_team_people_maps(
        db,
        team_ids=team_ids,
        primary_owner_email_by_tid=primary_owner_email_by_tid,
    )
    return oc, poc, co_map, po_map


def _build_owner_count_maps(db: Session, team_ids: list[int] | None = None) -> tuple[dict[int, int], dict[int, int]]:
    owners_map, pending_owners_map, _, _ = _build_owner_details_maps(db, team_ids)
    return owners_map, pending_owners_map


def _build_earliest_member_created_map(db: Session, team_ids: list[int] | None = None) -> dict[int, str]:
    q = db.query(TeamMember.team_id, func.min(TeamMember.created_time)).filter(
        TeamMember.created_time.isnot(None),
        TeamMember.created_time != "",
    )
    if team_ids is not None:
        if not team_ids:
            return {}
        q = q.filter(TeamMember.team_id.in_(team_ids))
    return {int(tid): str(ct) for tid, ct in q.group_by(TeamMember.team_id).all() if ct}


def _serialize_team(
    team: Team,
    owner: Account | None,
    *,
    owners_count: int = 0,
    pending_owner_invites_count: int = 0,
    co_owner_emails: list[str] | None = None,
    pending_owner_emails: list[str] | None = None,
    member_emails: list[str] | None = None,
    pending_invite_emails: list[str] | None = None,
    earliest_member_created_time: str | None = None,
) -> TeamOut:
    available = max(0, (team.seats_entitled or 0) - (team.seats_in_use or 0) - (team.pending_invites_count or 0))
    ws_created_dt = team.remote_created_at or _parse_dt(earliest_member_created_time) or team.created_at
    return TeamOut(
        id=team.id,
        owner_account_id=team.owner_account_id,
        owner_email=owner.email if owner else "(未知母号)",
        owner_auth_status=owner.auth_status if owner else "error",
        owner_has_at=bool(owner and owner.access_token_enc),
        owner_has_rt=bool(owner and owner.refresh_token_enc),
        owner_label=owner.label if owner else None,
        owner_notes=owner.notes if owner else None,
        owner_has_totp=bool(owner and owner.totp_secret_enc),
        owner_totp_rotated=bool(owner and owner.totp_rotated_at is not None and owner.totp_secret_enc),
        owner_has_recovery_codes=bool(owner and owner.totp_recovery_codes_enc),
        account_id=team.account_id,
        name=team.name,
        plan_type=team.plan_type,
        subscription_status=team.subscription_status,
        seats_entitled=team.seats_entitled,
        seats_in_use=team.seats_in_use,
        pending_invites_count=team.pending_invites_count,
        seats_available=available,
        owners_count=owners_count,
        pending_owner_invites_count=pending_owner_invites_count,
        has_dual_owner=(owners_count >= 2),
        co_owner_emails=list(co_owner_emails or []),
        pending_owner_emails=list(pending_owner_emails or []),
        member_emails=list(member_emails or []),
        pending_invite_emails=list(pending_invite_emails or []),
        active_until=dt_to_iso(team.active_until),
        renewal_date=dt_to_iso(team.renewal_date),
        workspace_created_at=dt_to_iso(ws_created_dt),
        created_at=dt_to_iso(team.created_at),
        seat_price_amount=team.seat_price_amount,
        seat_price_currency=team.seat_price_currency,
        seat_price_formatted=format_currency_display(team.seat_price_amount, team.seat_price_currency),
        last_synced_at=dt_to_iso(team.last_synced_at),
        sync_error=team.sync_error,
    )


def _price_sort_value(amount_str: str | None) -> Decimal | None:
    if not amount_str:
        return None
    try:
        return Decimal(str(amount_str).strip())
    except (InvalidOperation, ValueError):
        return None


@router.get("", response_model=list[TeamOut])
def list_teams(
    response: Response,
    status: str = Query(default="all"),
    has_seats: bool | None = Query(default=None),
    dual_owner: str = Query(default="all"),
    expiry: str = Query(default="all"),
    expiry_from: str = Query(default=""),
    expiry_to: str = Query(default=""),
    created_from: str = Query(default=""),
    created_to: str = Query(default=""),
    co_owner: str = Query(default=""),
    owner_auth_status: str = Query(default="all"),
    owner_totp_status: str = Query(default="all"),
    owner_label: str = Query(default="all"),
    pending_invites: str = Query(default="all"),
    has_price: bool | None = Query(default=None),
    search: str = Query(default=""),
    sort_by: str = Query(default="default"),
    db: Session = Depends(get_db),
) -> list[TeamOut]:
    teams = db.query(Team).order_by(Team.id.desc()).all()
    response.headers["X-Total-Count"] = str(len(teams))
    if not teams:
        response.headers["X-Filtered-Count"] = "0"
        return []

    owners = {
        a.id: a
        for a in db.query(Account).filter(Account.id.in_([t.owner_account_id for t in teams])).all()
    }
    primary_email_by_tid = {
        t.id: owners[t.owner_account_id].email.strip().lower()
        for t in teams
        if t.owner_account_id in owners and owners[t.owner_account_id].email
    }
    (
        owners_map,
        pending_owners_map,
        co_owner_emails_map,
        pending_owner_emails_map,
        member_emails_map,
        pending_invite_emails_map,
    ) = _build_team_people_maps(
        db,
        [t.id for t in teams],
        primary_owner_email_by_tid=primary_email_by_tid,
    )
    earliest_ct_map = _build_earliest_member_created_map(db, [t.id for t in teams])

    now = utcnow()
    st_norm = (status or "all").strip().lower()
    dual_norm = (dual_owner or "all").strip().lower()
    exp_norm = (expiry or "all").strip().lower()
    co_owner_norm = (co_owner or "").strip().lower()
    own_auth_norm = (owner_auth_status or "all").strip().lower()
    own_totp_norm = (owner_totp_status or "all").strip().lower()
    own_label_norm = (owner_label or "all").strip()
    pend_inv_norm = (pending_invites or "all").strip().lower()
    expiry_days_map = {"3d": 3, "7d": 7, "15d": 15, "30d": 30}

    filtered: list[tuple[Team, Account | None, int, int, list[str], list[str], list[str], list[str]]] = []
    for t in teams:
        own = owners.get(t.owner_account_id)
        oc = owners_map.get(t.id, 0)
        poc = pending_owners_map.get(t.id, 0)
        co_ems = co_owner_emails_map.get(t.id, [])
        pend_ems = pending_owner_emails_map.get(t.id, [])
        mem_ems = member_emails_map.get(t.id, [])
        inv_ems = pending_invite_emails_map.get(t.id, [])
        avail = max(0, (t.seats_entitled or 0) - (t.seats_in_use or 0) - (t.pending_invites_count or 0))
        sub_st = (t.subscription_status or "").lower()

        if co_owner_norm:
            if not any(co_owner_norm in em for em in (*co_ems, *pend_ems)):
                continue

        if search and search.strip():
            search_fields = [
                t.name,
                own.email if own else None,
                own.label if own else None,
                own.notes if own else None,
                t.account_id,
                *co_ems,
                *pend_ems,
                *mem_ems,
                *inv_ems,
            ]
            if not matches_smart_search(search, search_fields):
                continue

        if st_norm == "active" and sub_st != "active":
            continue
        elif st_norm in {"deactivated", "banned"} and sub_st not in {"deactivated", "banned"}:
            continue
        elif st_norm == "expired" and sub_st != "expired":
            continue
        elif st_norm == "error" and not t.sync_error and sub_st == "active":
            continue
        elif st_norm == "attention" and sub_st == "active" and not t.sync_error and (not own or own.auth_status != "banned"):
            continue

        if has_seats is True and avail <= 0:
            continue
        elif has_seats is False and avail > 0:
            continue

        if pend_inv_norm == "yes" and not ((t.pending_invites_count or 0) > 0 or inv_ems):
            continue
        elif pend_inv_norm == "no" and ((t.pending_invites_count or 0) > 0 or inv_ems):
            continue

        if has_price is True and not t.seat_price_amount:
            continue
        elif has_price is False and t.seat_price_amount:
            continue

        if dual_norm == "no" and oc >= 2:
            continue
        elif dual_norm == "no_incl_pending" and (oc + poc) >= 2:
            continue
        elif dual_norm == "yes" and oc < 2:
            continue

        own_auth = (own.auth_status if own else "error") or "error"
        if own_auth_norm in {"active", "unverified", "expired", "error", "banned", "logging_in", "needs_human"}:
            if own_auth != own_auth_norm:
                continue
        elif own_auth_norm == "in_progress":
            if own_auth not in {"logging_in", "needs_human"}:
                continue
        elif own_auth_norm == "attention":
            if own_auth not in {"unverified", "expired", "error", "banned"}:
                continue

        own_has_totp = bool(own and own.totp_secret_enc)
        own_rotated = bool(own and own.totp_rotated_at is not None and own.totp_secret_enc)
        own_has_rec = bool(own and own.totp_recovery_codes_enc)
        if own_totp_norm == "rotated" and not own_rotated:
            continue
        elif own_totp_norm == "unrotated" and not (own_has_totp and not own_rotated):
            continue
        elif own_totp_norm == "has" and not own_has_totp:
            continue
        elif own_totp_norm == "none" and own_has_totp:
            continue
        elif own_totp_norm == "has_recovery" and not own_has_rec:
            continue

        if own_label_norm and own_label_norm.lower() != "all":
            lbl = (own.label or "").strip() if own else ""
            if own_label_norm == "__none__":
                if lbl:
                    continue
            elif lbl.lower() != own_label_norm.lower():
                continue

        eff_exp = t.renewal_date or t.active_until
        if exp_norm == "expired":
            if eff_exp is None or eff_exp > now:
                continue
        elif exp_norm in expiry_days_map:
            cutoff = now + timedelta(days=expiry_days_map[exp_norm])
            if eff_exp is None or eff_exp > cutoff:
                continue
        elif exp_norm == "missing":
            if t.renewal_date is not None:
                continue

        if (expiry_from or expiry_to) and not dt_matches_date_range(eff_exp, expiry_from, expiry_to):
            continue

        if created_from or created_to:
            ws_created_dt = t.remote_created_at or _parse_dt(earliest_ct_map.get(t.id)) or t.created_at
            if not dt_matches_date_range(ws_created_dt, created_from, created_to):
                continue

        filtered.append((t, own, oc, poc, co_ems, pend_ems, mem_ems, inv_ems))

    sort_norm = (sort_by or "default").strip().lower()
    if sort_norm == "expiry_asc":
        filtered.sort(key=lambda x: ((x[0].renewal_date or x[0].active_until) is None, x[0].renewal_date or x[0].active_until or datetime.max, -x[0].id))
    elif sort_norm == "expiry_desc":
        filtered.sort(
            key=lambda x: (
                (x[0].renewal_date or x[0].active_until) is None,
                -((x[0].renewal_date or x[0].active_until).timestamp()) if (x[0].renewal_date or x[0].active_until) else 0.0,
                -x[0].id,
            )
        )
    elif sort_norm == "avail_desc":
        filtered.sort(
            key=lambda x: (
                -max(0, (x[0].seats_entitled or 0) - (x[0].seats_in_use or 0) - (x[0].pending_invites_count or 0)),
                -x[0].id,
            )
        )
    elif sort_norm == "price_asc":
        filtered.sort(
            key=lambda x: (
                _price_sort_value(x[0].seat_price_amount) is None,
                _price_sort_value(x[0].seat_price_amount) or Decimal("999999999"),
                -x[0].id,
            )
        )
    elif sort_norm == "price_desc":
        filtered.sort(
            key=lambda x: (
                _price_sort_value(x[0].seat_price_amount) is None,
                -(_price_sort_value(x[0].seat_price_amount) or Decimal(0)),
                -x[0].id,
            )
        )
    elif sort_norm == "owners_asc":
        filtered.sort(key=lambda x: (x[2], x[3], -x[0].id))
    elif sort_norm == "name_asc":
        filtered.sort(key=lambda x: (x[0].name or "").lower())

    response.headers["X-Filtered-Count"] = str(len(filtered))
    return [
        _serialize_team(
            t,
            own,
            owners_count=oc,
            pending_owner_invites_count=poc,
            co_owner_emails=co_ems,
            pending_owner_emails=pend_ems,
            member_emails=mem_ems,
            pending_invite_emails=inv_ems,
            earliest_member_created_time=earliest_ct_map.get(t.id),
        )
        for t, own, oc, poc, co_ems, pend_ems, mem_ems, inv_ems in filtered
    ]


@router.get("/co-owners", response_model=list[CoOwnerSummaryOut])
def list_co_owners(db: Session = Depends(get_db)) -> list[CoOwnerSummaryOut]:
    """List all distinct secondary owners (both manual external emails and local sub-accounts)."""
    teams = db.query(Team).all()
    if not teams:
        return []

    local_accounts = db.query(Account).all()
    acc_by_id = {a.id: a for a in local_accounts}
    acc_by_email = {a.email.strip().lower(): a for a in local_accounts if a.email}

    primary_email_by_tid = {
        t.id: acc_by_id[t.owner_account_id].email.strip().lower()
        for t in teams
        if t.owner_account_id in acc_by_id and acc_by_id[t.owner_account_id].email
    }
    active_tids = {
        t.id
        for t in teams
        if (t.subscription_status or "").lower() not in {"deactivated", "banned"}
    }

    _, _, co_owner_emails_map, pending_owner_emails_map = _build_owner_details_maps(
        db,
        [t.id for t in teams],
        primary_owner_email_by_tid=primary_email_by_tid,
    )

    joined_tids_by_em: dict[str, set[int]] = {}
    pending_tids_by_em: dict[str, set[int]] = {}
    for tid, ems in co_owner_emails_map.items():
        for em in ems:
            joined_tids_by_em.setdefault(em, set()).add(tid)
    for tid, ems in pending_owner_emails_map.items():
        for em in ems:
            pending_tids_by_em.setdefault(em, set()).add(tid)

    all_emails = set(joined_tids_by_em.keys()) | set(pending_tids_by_em.keys())
    items: list[CoOwnerSummaryOut] = []
    for em in all_emails:
        jt = joined_tids_by_em.get(em, set())
        pt = pending_tids_by_em.get(em, set())
        all_t = jt | pt
        act_t = all_t & active_tids
        local_acc = acc_by_email.get(em)
        items.append(
            CoOwnerSummaryOut(
                email=em,
                joined_count=len(jt),
                pending_count=len(pt),
                active_team_count=len(act_t),
                total_count=len(all_t),
                is_local_account=(local_acc is not None),
                local_account_id=local_acc.id if local_acc else None,
                local_account_role=local_acc.role if local_acc else None,
            )
        )

    items.sort(key=lambda x: (-x.active_team_count, -x.total_count, -x.joined_count, x.email))
    return items


@router.get("/{team_id}", response_model=TeamDetailOut)
def get_team_detail(team_id: int, db: Session = Depends(get_db)) -> TeamDetailOut:
    team = db.get(Team, team_id)
    if team is None:
        raise HTTPException(status_code=404, detail="Team 不存在")
    owner = db.get(Account, team.owner_account_id)
    primary_map = {team.id: owner.email.strip().lower()} if (owner and owner.email) else {}
    (
        owners_map,
        pending_owners_map,
        co_owner_emails_map,
        pending_owner_emails_map,
        member_emails_map,
        pending_invite_emails_map,
    ) = _build_team_people_maps(
        db,
        [team.id],
        primary_owner_email_by_tid=primary_map,
    )
    earliest_ct_map = _build_earliest_member_created_map(db, [team.id])
    base = _serialize_team(
        team,
        owner,
        owners_count=owners_map.get(team.id, 0),
        pending_owner_invites_count=pending_owners_map.get(team.id, 0),
        co_owner_emails=co_owner_emails_map.get(team.id, []),
        pending_owner_emails=pending_owner_emails_map.get(team.id, []),
        member_emails=member_emails_map.get(team.id, []),
        pending_invite_emails=pending_invite_emails_map.get(team.id, []),
        earliest_member_created_time=earliest_ct_map.get(team.id),
    )

    # Cross-link members and pending invites to our own managed accounts pool by email
    local_accounts = {a.email.lower(): a for a in db.query(Account).all()}

    members_out: list[TeamMemberOut] = []
    for m in db.query(TeamMember).filter(TeamMember.team_id == team.id).order_by(TeamMember.role.asc(), TeamMember.email.asc()).all():
        local_acc = local_accounts.get(m.email.lower())
        is_primary = bool(owner is not None and m.email.lower() == owner.email.lower())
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
                is_primary_owner=is_primary,
                local_account_id=local_acc.id if local_acc else None,
                local_account_role=local_acc.role if local_acc else None,
                local_has_rt=bool(local_acc and local_acc.refresh_token_enc),
                local_has_at=bool(local_acc and local_acc.access_token_enc),
                local_auth_status=local_acc.auth_status if local_acc else None,
            )
        )

    role_rank = {"account-owner": 1, "account-admin": 2, "standard-user": 3}
    members_out.sort(key=lambda x: (0 if x.is_primary_owner else role_rank.get(x.role, 9), x.email.lower()))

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


@router.post("/batch-invite", response_model=BatchTeamInviteResponse)
async def batch_invite_across_teams(
    payload: BatchTeamInviteRequest,
    db: Session = Depends(get_db),
) -> BatchTeamInviteResponse:
    """
    Invite members across multiple Team workspaces in one operation.
    Supports two modes:
      - distribute: pack candidates across teams respecting each team's remaining seats (1 email -> at most 1 team)
      - broadcast: invite the same candidate list into every selected team (skipping existing members/invites)
    Set dry_run=True to preview the exact allocation plan without sending any requests.
    """
    try:
        wire_role = normalize_team_role(payload.role)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    # Deduplicate team_ids while preserving requested order
    ordered_team_ids: list[int] = []
    seen_tids: set[int] = set()
    for tid in payload.team_ids:
        if tid not in seen_tids:
            seen_tids.add(tid)
            ordered_team_ids.append(tid)

    teams_by_id = {
        t.id: t for t in db.query(Team).filter(Team.id.in_(ordered_team_ids)).all()
    }
    selected_teams = [teams_by_id[tid] for tid in ordered_team_ids if tid in teams_by_id]
    if not selected_teams:
        raise HTTPException(status_code=404, detail="未找到所选的 Team 空间")

    # Collect & deduplicate candidate emails (selected accounts first, then manual emails)
    candidate_emails: list[str] = []
    seen_emails: set[str] = set()
    if payload.account_ids:
        acc_by_id = {
            a.id: a for a in db.query(Account).filter(Account.id.in_(payload.account_ids)).all()
        }
        for aid in payload.account_ids:
            acc = acc_by_id.get(aid)
            if acc is None:
                continue
            em = acc.email.strip().lower()
            if em and "@" in em and em not in seen_emails:
                seen_emails.add(em)
                candidate_emails.append(em)
    for raw_email in payload.emails:
        em = raw_email.strip().lower()
        if em and "@" in em and em not in seen_emails:
            seen_emails.add(em)
            candidate_emails.append(em)

    if not candidate_emails:
        raise HTTPException(status_code=400, detail="请至少勾选一个账号或输入一个有效邮箱")

    owner_ids = list({t.owner_account_id for t in selected_teams})
    owners_by_id = {
        a.id: a for a in db.query(Account).filter(Account.id.in_(owner_ids)).all()
    } if owner_ids else {}

    # Existing members & invites per selected team
    sel_tid_list = [t.id for t in selected_teams]
    owners_count_map, pending_owners_map = _build_owner_count_maps(db, sel_tid_list)
    existing_per_team: dict[int, set[str]] = {tid: set() for tid in sel_tid_list}
    for m_tid, m_email in db.query(TeamMember.team_id, TeamMember.email).filter(TeamMember.team_id.in_(sel_tid_list)).all():
        existing_per_team.setdefault(m_tid, set()).add((m_email or "").strip().lower())
    for i_tid, i_email in db.query(TeamInvite.team_id, TeamInvite.email).filter(TeamInvite.team_id.in_(sel_tid_list)).all():
        existing_per_team.setdefault(i_tid, set()).add((i_email or "").strip().lower())

    def _team_precheck_skip_reason(team: Team, owner: Account | None, avail: int) -> str | None:
        sub_st = (team.subscription_status or "").lower()
        if sub_st in {"deactivated", "banned"}:
            return "空间已封禁/停用"
        if sub_st == "expired":
            return "空间订阅已过期"
        if payload.only_without_dual_owner:
            oc = owners_count_map.get(team.id, 0)
            poc = pending_owners_map.get(team.id, 0)
            if payload.include_pending_owner_in_dual_check:
                if (oc + poc) >= 2:
                    return f"已有双所有者（现役 {oc} + 待邀 {poc}）"
            elif oc >= 2:
                return f"已有双所有者（现役 {oc}）"
        has_cred = bool(
            owner and (owner.access_token_enc or owner.refresh_token_enc or owner.session_token_enc)
        )
        if not has_cred:
            return "母号未登录或无可用凭证"
        if owner and owner.auth_status == "banned":
            return "母号账号已封禁"
        if avail <= 0:
            return "当前无剩余空位"
        return None

    # Track banned local accounts so we never waste invites on deactivated/banned targets
    banned_candidate_emails: set[str] = {
        (em or "").strip().lower()
        for (em,) in db.query(Account.email).filter(Account.auth_status == "banned").all()
        if em
    }

    # Global membership set (used only when mode=distribute & skip_already_in_any_team=True)
    global_occupied: set[str] = set()
    if payload.mode == "distribute" and payload.skip_already_in_any_team:
        for (em,) in db.query(TeamMember.email).all():
            if em:
                global_occupied.add(em.strip().lower())
        for (em,) in db.query(TeamInvite.email).all():
            if em:
                global_occupied.add(em.strip().lower())

    plan: list[BatchTeamInvitePlanItem] = []
    skipped_emails: list[str] = []
    unassigned_emails: list[str] = []

    if payload.mode == "distribute":
        pool: list[str] = []
        for em in candidate_emails:
            if em in banned_candidate_emails or (payload.skip_already_in_any_team and em in global_occupied):
                skipped_emails.append(em)
            else:
                pool.append(em)

        remaining = list(pool)
        for team in selected_teams:
            owner = owners_by_id.get(team.owner_account_id)
            owner_email = owner.email if owner else "(未知母号)"
            avail = max(
                0,
                (team.seats_entitled or 0) - (team.seats_in_use or 0) - (team.pending_invites_count or 0),
            )
            skip_why = _team_precheck_skip_reason(team, owner, avail)
            if skip_why:
                plan.append(
                    BatchTeamInvitePlanItem(
                        team_id=team.id,
                        team_name=team.name,
                        owner_email=owner_email,
                        seats_available=avail,
                        emails=[],
                        skipped_reason=skip_why,
                    )
                )
                continue

            cap = min(avail, payload.max_per_team) if payload.max_per_team else avail
            team_existing = existing_per_team.get(team.id, set()) | {owner_email.lower()}
            assigned: list[str] = []
            still_remaining: list[str] = []
            for em in remaining:
                if len(assigned) < cap and em not in team_existing:
                    assigned.append(em)
                else:
                    still_remaining.append(em)
            remaining = still_remaining
            plan.append(
                BatchTeamInvitePlanItem(
                    team_id=team.id,
                    team_name=team.name,
                    owner_email=owner_email,
                    seats_available=avail,
                    emails=assigned,
                    skipped_reason=None if assigned else "无可分配新邮箱",
                )
            )
        unassigned_emails = remaining
    elif payload.mode == "balance":
        # Balanced pairing mode: spread target teams evenly across selected backup accounts
        # while respecting each email's global active-team cap (default 10 spaces per account).
        per_email_cap = payload.max_teams_per_email or 10
        deactivated_tids = {
            r[0]
            for r in db.query(Team.id)
            .filter(Team.subscription_status.in_(["deactivated", "banned"]))
            .all()
        }
        occupied_teams_per_email: dict[str, set[int]] = {}
        for m_tid, m_email in db.query(TeamMember.team_id, TeamMember.email).all():
            if m_email and m_tid not in deactivated_tids:
                occupied_teams_per_email.setdefault(m_email.strip().lower(), set()).add(m_tid)
        for i_tid, i_email in db.query(TeamInvite.team_id, TeamInvite.email).all():
            if i_email and i_tid not in deactivated_tids:
                occupied_teams_per_email.setdefault(i_email.strip().lower(), set()).add(i_tid)

        live_load: dict[str, int] = {}
        pool: list[str] = []
        candidate_order: dict[str, int] = {}
        for idx, em in enumerate(candidate_emails):
            cur_load = len(occupied_teams_per_email.get(em, set()))
            if em in banned_candidate_emails or cur_load >= per_email_cap:
                skipped_emails.append(em)
            else:
                live_load[em] = cur_load
                candidate_order[em] = idx
                pool.append(em)

        assigned_counts: dict[str, int] = {em: 0 for em in pool}
        for team in selected_teams:
            owner = owners_by_id.get(team.owner_account_id)
            owner_email = owner.email if owner else "(未知母号)"
            avail = max(
                0,
                (team.seats_entitled or 0) - (team.seats_in_use or 0) - (team.pending_invites_count or 0),
            )
            skip_why = _team_precheck_skip_reason(team, owner, avail)
            if skip_why:
                plan.append(
                    BatchTeamInvitePlanItem(
                        team_id=team.id,
                        team_name=team.name,
                        owner_email=owner_email,
                        seats_available=avail,
                        emails=[],
                        skipped_reason=skip_why,
                    )
                )
                continue

            # Default to 1 backup invitee per team in balance mode unless user specifies max_per_team
            cap = min(avail, payload.max_per_team or 1)
            team_existing = existing_per_team.get(team.id, set()) | {owner_email.lower()}
            eligible = [
                em
                for em in pool
                if em not in team_existing and live_load[em] < per_email_cap
            ]
            eligible.sort(key=lambda em: (live_load[em], candidate_order[em]))
            assigned = eligible[:cap]
            for em in assigned:
                live_load[em] += 1
                assigned_counts[em] += 1

            reason: str | None = None
            if not assigned:
                reason = f"候选账号均已达每号上限 ({per_email_cap} 车) 或已在本车"
            elif len(assigned) < cap:
                reason = f"受候选账号每号上限 ({per_email_cap} 车) 约束，本车仅分配 {len(assigned)} 人"
            plan.append(
                BatchTeamInvitePlanItem(
                    team_id=team.id,
                    team_name=team.name,
                    owner_email=owner_email,
                    seats_available=avail,
                    emails=assigned,
                    skipped_reason=reason,
                )
            )
        unassigned_emails = [em for em in pool if assigned_counts.get(em, 0) == 0]
    else:
        # broadcast mode: send same candidate list to every selected team (skipping already-present members/invites)
        skipped_seen: set[str] = set()
        for team in selected_teams:
            owner = owners_by_id.get(team.owner_account_id)
            owner_email = owner.email if owner else "(未知母号)"
            avail = max(
                0,
                (team.seats_entitled or 0) - (team.seats_in_use or 0) - (team.pending_invites_count or 0),
            )
            skip_why = _team_precheck_skip_reason(team, owner, avail)
            if skip_why:
                plan.append(
                    BatchTeamInvitePlanItem(
                        team_id=team.id,
                        team_name=team.name,
                        owner_email=owner_email,
                        seats_available=avail,
                        emails=[],
                        skipped_reason=skip_why,
                    )
                )
                continue

            cap = min(avail, payload.max_per_team) if payload.max_per_team else avail
            team_existing = existing_per_team.get(team.id, set()) | {owner_email.lower()}
            eligible: list[str] = []
            for em in candidate_emails:
                if em in banned_candidate_emails or em in team_existing:
                    if em not in skipped_seen:
                        skipped_seen.add(em)
                        skipped_emails.append(em)
                else:
                    eligible.append(em)

            assigned = eligible[:cap]
            reason: str | None = None
            if not assigned:
                reason = "目标邮箱均已在该车队或待邀列表中"
            elif len(eligible) > cap:
                reason = f"受空位/上限约束（{cap}），本车仅分配前 {cap} 人"
            plan.append(
                BatchTeamInvitePlanItem(
                    team_id=team.id,
                    team_name=team.name,
                    owner_email=owner_email,
                    seats_available=avail,
                    emails=assigned,
                    skipped_reason=reason,
                )
            )

    total_planned = sum(len(item.emails) for item in plan)
    if payload.dry_run or total_planned == 0:
        return BatchTeamInviteResponse(
            dry_run=payload.dry_run,
            mode=payload.mode,
            role=wire_role,
            total_teams=len(plan),
            total_planned=total_planned,
            succeeded=0,
            failed=0,
            skipped_emails=skipped_emails,
            unassigned_emails=unassigned_emails,
            plan=plan,
            results=[],
        )

    # Live execution across teams with bounded concurrency (3 teams in parallel, sequential per team)
    sem = asyncio.Semaphore(3)

    async def _exec_team_plan(item: BatchTeamInvitePlanItem) -> list[ActionItemResult]:
        if not item.emails:
            return []
        async with sem:
            worker_db = SessionLocal()
            team_results: list[ActionItemResult] = []
            try:
                worker_team = worker_db.get(Team, item.team_id)
                if worker_team is None:
                    return [
                        ActionItemResult(target=f"[{item.team_name}] {em}", ok=False, detail="Team 不存在")
                        for em in item.emails
                    ]
                worker_owner = worker_db.get(Account, worker_team.owner_account_id)
                if worker_owner is None:
                    return [
                        ActionItemResult(target=f"[{item.team_name}] {em}", ok=False, detail="关联母号不存在")
                        for em in item.emails
                    ]
                for em in item.emails:
                    try:
                        await run_with_team_client(
                            worker_db,
                            worker_owner,
                            lambda c, email=em: c.invite_members(
                                worker_team.account_id,
                                [email],
                                role=wire_role,
                                resend_emails=payload.resend_emails,
                            ),
                        )
                        team_results.append(
                            ActionItemResult(target=f"[{worker_team.name}] {em}", ok=True, detail=f"邀请已发送 ({wire_role})")
                        )
                        write_log(
                            worker_db,
                            "invite",
                            f"[多空间批量] 向 Team [{worker_team.name}] 发送邀请 ({wire_role}): {em}",
                            target=em,
                        )
                    except Exception as exc:
                        err_str = str(exc)
                        if detect_workspace_banned_reason(err_str):
                            worker_team.subscription_status = "deactivated"
                            worker_team.sync_error = f"空间已封禁/停用: {err_str}"
                            worker_team.updated_at = utcnow()
                            worker_db.commit()
                        team_results.append(
                            ActionItemResult(target=f"[{worker_team.name}] {em}", ok=False, detail=err_str)
                        )
                        write_log(
                            worker_db,
                            "invite",
                            f"[多空间批量] 向 Team [{worker_team.name}] 邀请 {em} 失败: {err_str}",
                            level="error",
                            target=em,
                        )
                try:
                    await sync_single_team(worker_db, worker_team.id)
                except Exception:
                    pass
                return team_results
            finally:
                worker_db.close()

    nested_results = await asyncio.gather(*(_exec_team_plan(it) for it in plan if it.emails))
    flat_results = [r for grp in nested_results for r in grp]
    succeeded = sum(1 for r in flat_results if r.ok)
    failed = len(flat_results) - succeeded
    return BatchTeamInviteResponse(
        dry_run=False,
        mode=payload.mode,
        role=wire_role,
        total_teams=len(plan),
        total_planned=total_planned,
        succeeded=succeeded,
        failed=failed,
        skipped_emails=skipped_emails,
        unassigned_emails=unassigned_emails,
        plan=plan,
        results=flat_results,
    )


@router.post("/{team_id}/sync", response_model=TeamDetailOut)
async def sync_one_team(team_id: int, db: Session = Depends(get_db)) -> TeamDetailOut:
    try:
        await sync_single_team(db, team_id)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return get_team_detail(team_id, db)


@router.post("/{team_id}/billing-preview", response_model=TeamBillingPreviewOut)
async def preview_team_billing(team_id: int, db: Session = Depends(get_db)) -> TeamBillingPreviewOut:
    """Read-only billing & single-seat cost preview via /backend-api/subscriptions/update/preview."""
    team = db.get(Team, team_id)
    if team is None:
        raise HTTPException(status_code=404, detail="Team 不存在")
    owner = db.get(Account, team.owner_account_id)
    if owner is None:
        raise HTTPException(status_code=400, detail="关联母号不存在")

    try:
        billing = await fetch_team_billing_preview(
            db,
            owner,
            team.account_id,
            known_seats=team.seats_entitled or 0,
        )
    except Exception as exc:
        err_str = str(exc)
        if detect_workspace_banned_reason(err_str):
            team.subscription_status = "deactivated"
            team.sync_error = f"空间已封禁/停用: {err_str}"
            team.updated_at = utcnow()
            db.commit()
        raise HTTPException(status_code=400, detail=err_str)

    if billing.get("renewal_date"):
        team.renewal_date = billing["renewal_date"]
    if billing.get("seat_price_amount"):
        team.seat_price_amount = billing["seat_price_amount"]
    if billing.get("seat_price_currency"):
        team.seat_price_currency = billing["seat_price_currency"]
    team.updated_at = utcnow()
    db.commit()
    db.refresh(team)

    renewal_iso = dt_to_iso(team.renewal_date)
    formatted_price = billing.get("seat_price_formatted") or format_currency_display(
        team.seat_price_amount, team.seat_price_currency
    )
    write_log(
        db,
        "billing",
        f"查询 Team [{team.name}] 账单预览：账单时间 {renewal_iso or '-'} · 新增1席 {formatted_price or '-'} ({billing['current_seats']}→{billing['updated_seats']}席)",
        target=team.account_id,
    )
    return TeamBillingPreviewOut(
        team_id=team.id,
        account_id=team.account_id,
        team_name=team.name,
        renewal_date=renewal_iso,
        renewal_date_raw=billing.get("renewal_date_raw"),
        current_seats=int(billing["current_seats"]),
        updated_seats=int(billing["updated_seats"]),
        seat_price_amount=team.seat_price_amount,
        seat_price_currency=team.seat_price_currency,
        seat_price_formatted=formatted_price,
        payment_card=billing.get("payment_card"),
    )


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
            err_str = str(exc)
            if detect_workspace_banned_reason(err_str):
                team.subscription_status = "deactivated"
                team.sync_error = f"空间已封禁/停用: {err_str}"
                team.updated_at = utcnow()
                db.commit()
            failed += 1
            results.append(ActionItemResult(target=em, ok=False, detail=err_str))
            write_log(db, "invite", f"向 Team [{team.name}] 邀请 {em} 失败: {err_str}", level="error", target=em)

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


_ROLE_LABELS = {
    "account-owner": "所有者 (account-owner)",
    "account-admin": "管理员 (account-admin)",
    "standard-user": "普通成员 (standard-user)",
}


@router.patch("/{team_id}/members/{remote_user_id}/role")
async def update_team_member_role(
    team_id: int,
    remote_user_id: str,
    payload: UpdateMemberRoleRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    team = db.get(Team, team_id)
    if team is None:
        raise HTTPException(status_code=404, detail="Team 不存在")
    owner = db.get(Account, team.owner_account_id)
    if owner is None:
        raise HTTPException(status_code=400, detail="关联母号不存在")

    member = (
        db.query(TeamMember)
        .filter(TeamMember.team_id == team.id, TeamMember.remote_user_id == remote_user_id)
        .first()
    )
    if member is None:
        raise HTTPException(status_code=404, detail="未找到该 Team 成员，请先点击「同步最新」")

    try:
        target_role = normalize_team_role(payload.role)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    prev_role = member.role
    if prev_role == target_role:
        return {
            "ok": True,
            "already": True,
            "email": member.email,
            "previous_role": prev_role,
            "role": target_role,
            "detail": f"{member.email} 当前已是 {_ROLE_LABELS.get(target_role, target_role)}",
        }

    # Guard 1: protect currently-bound primary mother account from accidental self-demotion
    if member.email.lower() == owner.email.lower() and target_role != "account-owner":
        raise HTTPException(
            status_code=400,
            detail="不能直接降级当前主控母号（否则会立即失去同步与管理权限）；请先将另一位所有者设为主控母号后再操作",
        )

    # Guard 2: verify live upstream members before demoting an account-owner so the last owner is never removed
    if prev_role == "account-owner" and target_role != "account-owner":
        try:
            live_members = await run_with_team_client(
                db, owner, lambda c: c.list_members(team.account_id)
            )
        except Exception as exc:
            raise HTTPException(
                status_code=400,
                detail=f"读取远端实时成员列表失败，为避免误降级最后一个所有者已中止操作: {exc}",
            )
        other_owners = [
            m for m in live_members
            if m.get("role") == "account-owner"
            and m.get("remote_user_id") != remote_user_id
            and str(m.get("email") or "").lower() != member.email.lower()
        ]
        if not other_owners:
            raise HTTPException(
                status_code=400,
                detail="不能降级 Team 中最后一个所有者 (account-owner)",
            )

    try:
        await run_with_team_client(
            db,
            owner,
            lambda c: c.update_member_role(team.account_id, remote_user_id, target_role),
        )
    except Exception as exc:
        write_log(
            db,
            "role",
            f"修改 Team [{team.name}] 成员 {member.email} 角色 ({prev_role} → {target_role}) 失败: {exc}",
            level="error",
            target=member.email,
        )
        raise HTTPException(status_code=400, detail=f"修改成员角色失败: {exc}")

    # Optimistically update cached row, then resync from upstream
    member.role = target_role
    db.commit()
    write_log(
        db,
        "role",
        f"已将 Team [{team.name}] 成员 {member.email} 角色从 {prev_role} 修改为 {target_role}",
        target=member.email,
    )

    try:
        await sync_single_team(db, team_id)
    except Exception:
        pass

    return {
        "ok": True,
        "already": False,
        "email": member.email,
        "previous_role": prev_role,
        "role": target_role,
        "detail": f"已将 {member.email} 修改为 {_ROLE_LABELS.get(target_role, target_role)}",
    }


@router.post("/{team_id}/switch-owner", response_model=TeamDetailOut)
def switch_team_primary_owner(
    team_id: int,
    payload: SwitchTeamOwnerRequest,
    db: Session = Depends(get_db),
) -> TeamDetailOut:
    """Switch the local managing mother account of a Team to another local account that is already an account-owner."""
    team = db.get(Team, team_id)
    if team is None:
        raise HTTPException(status_code=404, detail="Team 不存在")
    new_owner = db.get(Account, payload.account_id)
    if new_owner is None:
        raise HTTPException(status_code=404, detail="目标本地账号不存在")

    member = (
        db.query(TeamMember)
        .filter(TeamMember.team_id == team.id, TeamMember.email.ilike(new_owner.email))
        .first()
    )
    if member is None or member.role != "account-owner":
        raise HTTPException(
            status_code=400,
            detail="目标账号目前不是该 Team 的远端所有者 (account-owner)，请先将其角色改为所有者",
        )
    if not (new_owner.access_token_enc or new_owner.refresh_token_enc or new_owner.session_token_enc):
        raise HTTPException(
            status_code=400,
            detail=f"{new_owner.email} 尚未登录获取凭证（AT/ST/RT），请先登录该账号再设为主控母号",
        )

    old_owner = db.get(Account, team.owner_account_id)
    if new_owner.role != "owner":
        new_owner.role = "owner"
    team.owner_account_id = new_owner.id
    db.commit()
    write_log(
        db,
        "role",
        f"已将 Team [{team.name}] 的主控母号从 {old_owner.email if old_owner else '未知'} 切换为 {new_owner.email}",
        target=new_owner.email,
    )
    return get_team_detail(team_id, db)


@router.delete("/{team_id}")
def delete_cached_team(team_id: int, db: Session = Depends(get_db)) -> dict[str, bool]:
    team = db.get(Team, team_id)
    if team is None:
        raise HTTPException(status_code=404, detail="Team 不存在")
    db.delete(team)
    db.commit()
    return {"ok": True}
