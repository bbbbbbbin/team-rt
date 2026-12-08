from __future__ import annotations

import asyncio
from datetime import timedelta
import time
from typing import Any

from curl_cffi import requests as curl_requests
from fastapi import APIRouter, Depends, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.crypto import dt_to_iso, utcnow
from backend.database import get_db
from backend.models import Account, DeletedAccount, LoginTask, OperationLog, Team, TeamMember
from backend.routers.auth import require_admin
from backend.schemas import OperationLogOut, ProxyTestRequest, SettingsPayload
from backend.services.backup_service import create_sqlite_backup, default_backup_dir, list_backups
from backend.services.scheduler import refresh_scheduler
from backend.services.settings_service import (
    get_runtime_settings,
    normalize_proxy_for_curl,
    open_runtime_proxy,
    save_runtime_settings,
    write_log,
)
from backend.version import get_build_info

router = APIRouter(prefix="/api", tags=["system"], dependencies=[Depends(require_admin)])


@router.get("/overview")
def get_overview(db: Session = Depends(get_db)) -> dict[str, Any]:
    accounts = db.query(Account).all()
    teams = db.query(Team).all()
    now = utcnow()

    owner_count = sum(1 for a in accounts if a.role == "owner")
    member_count = sum(1 for a in accounts if a.role == "member")
    banned_accounts = sum(1 for a in accounts if a.auth_status == "banned")
    with_rt = sum(1 for a in accounts if a.refresh_token_enc)
    member_with_rt = sum(1 for a in accounts if a.role == "member" and a.refresh_token_enc)
    active_at = sum(
        1
        for a in accounts
        if a.access_token_enc and (a.at_expires_at is None or a.at_expires_at > now)
    )

    owned_by_acc_ids = {t.owner_account_id for t in teams}
    owners_without_team = sum(1 for a in accounts if a.role == "owner" and a.id not in owned_by_acc_ids)

    owner_counts_by_team = dict(
        db.query(TeamMember.team_id, func.count(TeamMember.id))
        .filter(TeamMember.role == "account-owner")
        .group_by(TeamMember.team_id)
        .all()
    )
    cutoff_7d = now + timedelta(days=7)

    active_teams = [t for t in teams if (t.subscription_status or "").lower() == "active"]
    deactivated_teams = sum(1 for t in teams if (t.subscription_status or "").lower() in {"deactivated", "banned"})
    expired_teams = sum(1 for t in teams if (t.subscription_status or "").lower() == "expired")
    without_dual_owner = sum(1 for t in active_teams if int(owner_counts_by_team.get(t.id, 0)) < 2)
    expiring_7d = sum(
        1
        for t in active_teams
        if (t.renewal_date or t.active_until) is not None and (t.renewal_date or t.active_until) <= cutoff_7d
    )

    seats_entitled = sum(t.seats_entitled or 0 for t in active_teams)
    seats_in_use = sum(t.seats_in_use or 0 for t in active_teams)
    pending_invites = sum(t.pending_invites_count or 0 for t in active_teams)
    seats_available = sum(
        max(0, (t.seats_entitled or 0) - (t.seats_in_use or 0) - (t.pending_invites_count or 0))
        for t in active_teams
    )

    active_tasks = db.query(LoginTask).filter(LoginTask.status.in_(["queued", "running", "needs_human"])).count()
    needs_human = db.query(LoginTask).filter(LoginTask.status == "needs_human").count()
    trash_count = db.query(DeletedAccount).count()

    return {
        "accounts": {
            "total": len(accounts),
            "owners": owner_count,
            "members": member_count,
            "banned": banned_accounts,
            "owners_without_team": owners_without_team,
            "with_rt": with_rt,
            "member_with_rt": member_with_rt,
            "active_at": active_at,
            "trash": trash_count,
        },
        "teams": {
            "total": len(teams),
            "deactivated": deactivated_teams,
            "expired": expired_teams,
            "without_dual_owner": without_dual_owner,
            "expiring_7d": expiring_7d,
            "seats_entitled": seats_entitled,
            "seats_in_use": seats_in_use,
            "pending_invites": pending_invites,
            "seats_available": seats_available,
        },
        "login_queue": {
            "active": active_tasks,
            "needs_human": needs_human,
        },
        "build_info": get_build_info(),
    }


@router.get("/settings", response_model=SettingsPayload)
def read_settings(db: Session = Depends(get_db)) -> SettingsPayload:
    return get_runtime_settings(db)


@router.put("/settings", response_model=SettingsPayload)
def update_settings(payload: SettingsPayload, db: Session = Depends(get_db)) -> SettingsPayload:
    saved = save_runtime_settings(db, payload)
    refresh_scheduler.reconfigure()
    write_log(db, "system", "已更新系统代理与定时刷新设置")
    return saved


@router.get("/settings/backups")
def get_db_backups() -> dict[str, Any]:
    return {
        "backup_dir": str(default_backup_dir()),
        "backups": list_backups(),
    }


@router.post("/settings/backups/run")
async def run_db_backup_now(db: Session = Depends(get_db)) -> dict[str, Any]:
    res = await asyncio.to_thread(create_sqlite_backup, keep=14, compress=True)
    write_log(
        db,
        "system",
        f"手动数据库热备份完成：{res['filename']} ({res['size_kb']} KB，保留 {res['retained_count']} 份)",
    )
    return {
        "ok": True,
        "backup": res,
        "backups": list_backups(),
    }


@router.post("/settings/test-proxy")
async def test_proxy_chain(payload: ProxyTestRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    runtime = payload.settings_override or get_runtime_settings(db)
    t0 = time.perf_counter()
    chain_desc = ""
    try:
        async with open_runtime_proxy(
            runtime,
            account_proxy_url=payload.account_proxy_override,
            account_hint="probe",
        ) as (proxy_url, desc):
            chain_desc = desc
            proxies = normalize_proxy_for_curl(proxy_url)

            def _do_probe():
                try:
                    r = curl_requests.get(
                        payload.test_url,
                        proxies=proxies,
                        impersonate=runtime.default_impersonate or "chrome152",
                        timeout=20,
                    )
                    if r.status_code == 200:
                        return r
                except Exception:
                    if payload.test_url != "https://ipinfo.io/json":
                        raise
                return curl_requests.get(
                    "https://api.ipify.org?format=json",
                    proxies=proxies,
                    impersonate=runtime.default_impersonate or "chrome152",
                    timeout=20,
                )

            resp = await asyncio.to_thread(_do_probe)
            latency_ms = int((time.perf_counter() - t0) * 1000)
            exit_ip = None
            location = None
            org = None
            try:
                j = resp.json()
                if isinstance(j, dict):
                    exit_ip = j.get("ip") or j.get("origin")
                    loc_parts = [p for p in [j.get("country"), j.get("region"), j.get("city")] if p]
                    if loc_parts:
                        location = " / ".join(loc_parts)
                    org = j.get("org")
            except Exception:
                exit_ip = resp.text.strip()[:64]
            return {
                "ok": resp.status_code == 200,
                "status_code": resp.status_code,
                "chain": chain_desc,
                "exit_ip": exit_ip,
                "location": location,
                "org": org,
                "latency_ms": latency_ms,
                "raw": resp.text[:400],
            }
    except Exception as exc:
        latency_ms = int((time.perf_counter() - t0) * 1000)
        return {
            "ok": False,
            "status_code": 0,
            "chain": chain_desc or "解析失败",
            "exit_ip": None,
            "latency_ms": latency_ms,
            "detail": str(exc),
        }


@router.get("/logs", response_model=list[OperationLogOut])
def list_logs(
    category: str = Query(default="all"),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
) -> list[OperationLogOut]:
    q = db.query(OperationLog)
    if category and category != "all":
        q = q.filter(OperationLog.category == category)
    rows = q.order_by(OperationLog.id.desc()).limit(limit).all()
    return [
        OperationLogOut(
            id=r.id,
            category=r.category,
            level=r.level,
            target=r.target,
            message=r.message,
            details=r.details,
            created_at=dt_to_iso(r.created_at) or "",
        )
        for r in rows
    ]


@router.delete("/logs")
def clear_logs(db: Session = Depends(get_db)) -> dict[str, int]:
    deleted = db.query(OperationLog).delete(synchronize_session=False)
    db.commit()
    return {"deleted": deleted}
