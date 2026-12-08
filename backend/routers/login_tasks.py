from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.crypto import dt_to_iso, utcnow
from backend.database import get_db
from backend.models import Account, LoginTask
from backend.routers.auth import require_admin
from backend.schemas import LoginTaskCreateRequest, LoginTaskOut
from backend.services.login_worker import login_queue
from backend.services.profile_service import rotate_profile_session_nonce
from backend.services.settings_service import get_runtime_settings, write_log

router = APIRouter(prefix="/api/login-tasks", tags=["login-tasks"], dependencies=[Depends(require_admin)])

_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)


def _extract_webmail_url(notes: str | None) -> str | None:
    if not notes:
        return None
    m = _URL_RE.search(notes)
    return m.group(0) if m else None


def _serialize_task(task: LoginTask, account: Account | None) -> LoginTaskOut:
    return LoginTaskOut(
        id=task.id,
        account_id=task.account_id,
        email=account.email if account else "(已删除账号)",
        account_role=account.role if account else "member",
        webmail_url=_extract_webmail_url(account.notes) if account else None,
        mode=task.mode,
        target_workspace_id=task.target_workspace_id,
        rotate_2fa=bool(getattr(task, "rotate_2fa", False)),
        force_relogin=bool(getattr(task, "force_relogin", False)),
        status=task.status,
        step=task.step,
        message=task.message,
        error=task.error,
        created_at=dt_to_iso(task.created_at) or "",
        started_at=dt_to_iso(task.started_at),
        finished_at=dt_to_iso(task.finished_at),
    )


@router.get("")
def list_login_tasks(limit: int = 50, db: Session = Depends(get_db)) -> dict[str, Any]:
    tasks = db.query(LoginTask).order_by(LoginTask.id.desc()).limit(max(1, min(limit, 200))).all()
    acc_ids = {t.account_id for t in tasks}
    accounts = {a.id: a for a in db.query(Account).filter(Account.id.in_(acc_ids)).all()} if acc_ids else {}
    serialized = [_serialize_task(t, accounts.get(t.account_id)) for t in tasks]

    active_task = next((t for t in serialized if t.status in {"running", "needs_human"}), None)
    if active_task is None and any(t.status == "queued" for t in serialized):
        login_queue.ensure_alive_if_started()
    runtime = get_runtime_settings(db)
    env = get_settings()
    return {
        "tasks": [t.model_dump() for t in serialized],
        "active_task": active_task.model_dump() if active_task else None,
        "worker_alive": login_queue.is_alive(),
        "novnc_url": runtime.novnc_url or env.novnc_url,
        "novnc_port": env.novnc_port,
        "running_in_docker": env.running_in_docker,
    }


@router.post("", response_model=list[LoginTaskOut])
def enqueue_login_tasks(payload: LoginTaskCreateRequest, db: Session = Depends(get_db)) -> list[LoginTaskOut]:
    accounts = db.query(Account).filter(Account.id.in_(payload.account_ids)).all()
    if not accounts:
        raise HTTPException(status_code=404, detail="未找到可登录的目标账号")

    created_tasks: list[LoginTask] = []
    acc_map = {a.id: a for a in accounts}

    for acc_id in payload.account_ids:
        acc = acc_map.get(acc_id)
        if acc is None:
            continue
        # Skip if already queued/running
        existing_active = (
            db.query(LoginTask)
            .filter(LoginTask.account_id == acc.id, LoginTask.status.in_(["queued", "running", "needs_human"]))
            .first()
        )
        if existing_active is not None:
            if existing_active.status == "queued":
                if payload.rotate_proxy_session:
                    rotate_profile_session_nonce(db, acc, commit=False)
                    if "切新IP" not in (existing_active.message or ""):
                        existing_active.message = f"{existing_active.message or '已加入登录队列'} · 切新IP"
                if payload.rotate_2fa and not existing_active.rotate_2fa:
                    existing_active.rotate_2fa = True
                    if "更换 2FA" not in (existing_active.message or ""):
                        existing_active.message = f"{existing_active.message or '已加入登录队列'} · 含更换 2FA"
                if payload.force_relogin and not getattr(existing_active, "force_relogin", False):
                    existing_active.force_relogin = True
                    if payload.mode in {"auto", "session_only"}:
                        existing_active.mode = "session_only"
                    if "重登接邀" not in (existing_active.message or ""):
                        existing_active.message = f"{existing_active.message or '已加入登录队列'} · 强制重登接邀"
            created_tasks.append(existing_active)
            continue

        if payload.rotate_proxy_session:
            rotate_profile_session_nonce(db, acc, commit=False)

        effective_mode = payload.mode
        if effective_mode == "auto":
            # Force re-login for accepting Team invites defaults to Web session (AT+ST) so
            # sub-accounts avoid Codex OAuth phone verification and multi-workspace OAuth pickers.
            # Owners only manage Team seats -> Web session (AT+ST) avoids Codex phone verification!
            # Members need RT for CPA/export -> OAuth PKCE + Web session backup.
            effective_mode = (
                "session_only"
                if (payload.force_relogin or acc.role == "owner")
                else "oauth_and_session"
            )

        mode_label = "仅 Web 拿 AT+ST" if effective_mode == "session_only" else "OAuth 拿 RT+AT"
        relogin_suffix = " + 强制重登接邀" if payload.force_relogin else ""
        rotate_suffix = " + 登录后更换 2FA" if payload.rotate_2fa else ""
        proxy_suffix = " + 切新 711 IP" if payload.rotate_proxy_session else ""
        task = LoginTask(
            account_id=acc.id,
            mode=effective_mode,
            target_workspace_id=payload.target_workspace_id,
            rotate_2fa=bool(payload.rotate_2fa),
            force_relogin=bool(payload.force_relogin),
            status="queued",
            step="queued",
            message=f"已加入登录队列（{mode_label}{relogin_suffix}{rotate_suffix}{proxy_suffix}），等待执行...",
            created_at=utcnow(),
        )
        db.add(task)
        db.flush()
        created_tasks.append(task)

    db.commit()
    login_queue.notify()
    flags_txt = "".join(
        [
            " · 强制重登接邀" if payload.force_relogin else "",
            " · 更换2FA" if payload.rotate_2fa else "",
            " · 切新IP" if payload.rotate_proxy_session else "",
        ]
    )
    write_log(
        db,
        "auth",
        f"已将 {len(created_tasks)} 个账号加入浏览器登录队列（模式: {payload.mode}{flags_txt}）",
    )
    return [_serialize_task(t, acc_map.get(t.account_id)) for t in created_tasks]


@router.post("/{task_id}/cancel")
def cancel_login_task(task_id: int) -> dict[str, bool]:
    ok = login_queue.cancel_task(task_id)
    if not ok:
        raise HTTPException(status_code=400, detail="任务不存在或已结束，无法取消")
    return {"ok": True}


@router.delete("/clear")
def clear_finished_tasks(db: Session = Depends(get_db)) -> dict[str, int]:
    deleted = (
        db.query(LoginTask)
        .filter(LoginTask.status.in_(["succeeded", "failed", "cancelled"]))
        .delete(synchronize_session=False)
    )
    db.commit()
    return {"deleted": deleted}
