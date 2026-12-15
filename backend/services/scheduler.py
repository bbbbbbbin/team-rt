from __future__ import annotations

import asyncio
from datetime import timedelta
import logging

from apscheduler.schedulers.asyncio import AsyncIOScheduler

from backend.crypto import utcnow
from backend.database import SessionLocal
from backend.models import Account, DeletedAccount, GatewayRequestLog, SiwcPoolAccount
from backend.services.backup_service import create_sqlite_backup
from backend.services.gateway_service import get_pool_policy
from backend.services.settings_service import get_runtime_settings, write_log
from backend.services.siwc_service import ensure_valid_siwc_access_token, sync_pool_account_quota
from backend.services.token_service import refresh_account_token

logger = logging.getLogger(__name__)


class RefreshScheduler:
    """Background pre-refresh scheduler that renews expiring ATs silently via RT/ST."""

    JOB_ID = "auto_refresh_tokens"
    POOL_MAINT_JOB_ID = "siwc_pool_maintenance"
    BACKUP_JOB_ID = "daily_db_backup"

    def __init__(self) -> None:
        self._scheduler: AsyncIOScheduler | None = None

    def start(self) -> None:
        if self._scheduler is not None and self._scheduler.running:
            return
        self._scheduler = AsyncIOScheduler(timezone="UTC")
        self._scheduler.start()
        self.reconfigure()
        self._scheduler.add_job(
            self.run_daily_backup,
            trigger="interval",
            hours=24,
            id=self.BACKUP_JOB_ID,
            replace_existing=True,
            max_instances=1,
        )

    def stop(self) -> None:
        if self._scheduler is not None:
            try:
                self._scheduler.shutdown(wait=False)
            except Exception:
                pass
            self._scheduler = None

    def reconfigure(self) -> None:
        if self._scheduler is None or not self._scheduler.running:
            return
        db = SessionLocal()
        try:
            runtime = get_runtime_settings(db)
            pool_pol = get_pool_policy(db)
        finally:
            db.close()

        existing = self._scheduler.get_job(self.JOB_ID)
        if existing is not None:
            self._scheduler.remove_job(self.JOB_ID)

        if runtime.auto_refresh_enabled:
            self._scheduler.add_job(
                self.run_once,
                trigger="interval",
                minutes=max(1, runtime.refresh_interval_minutes),
                id=self.JOB_ID,
                replace_existing=True,
                max_instances=1,
            )

        existing_pm = self._scheduler.get_job(self.POOL_MAINT_JOB_ID)
        if existing_pm is not None:
            self._scheduler.remove_job(self.POOL_MAINT_JOB_ID)

        sync_mins = int(pool_pol.get("auto_quota_sync_minutes", 30) or 0)
        maint_interval = max(5, min(sync_mins, 30)) if sync_mins > 0 else 15
        self._scheduler.add_job(
            self.run_siwc_pool_maintenance,
            trigger="interval",
            minutes=maint_interval,
            id=self.POOL_MAINT_JOB_ID,
            replace_existing=True,
            max_instances=1,
        )

    async def run_once(self) -> dict[str, int]:
        db = SessionLocal()
        try:
            runtime = get_runtime_settings(db)
            if not runtime.auto_refresh_enabled:
                return {"checked": 0, "refreshed": 0, "failed": 0}
            cutoff = utcnow() + timedelta(minutes=runtime.refresh_ahead_minutes)
            candidates = (
                db.query(Account)
                .filter(
                    (Account.refresh_token_enc.isnot(None)) | (Account.session_token_enc.isnot(None))
                )
                .all()
            )
            due_ids = [
                a.id
                for a in candidates
                if a.auth_status not in {"logging_in", "needs_human"}
                and (a.access_token_enc is None or a.at_expires_at is None or a.at_expires_at <= cutoff)
            ]
        finally:
            db.close()

        sem = asyncio.Semaphore(5)

        async def _refresh_one(acc_id: int) -> bool:
            async with sem:
                worker_db = SessionLocal()
                try:
                    await refresh_account_token(worker_db, acc_id, prefer="auto", force=True)
                    return True
                except Exception:
                    return False
                finally:
                    worker_db.close()

        outcomes = await asyncio.gather(*(_refresh_one(acc_id) for acc_id in due_ids))
        refreshed = sum(1 for ok in outcomes if ok)
        failed = len(outcomes) - refreshed
        return {"checked": len(due_ids), "refreshed": refreshed, "failed": failed}

    @staticmethod
    def should_sync_pool_account_quota(
        p: SiwcPoolAccount,
        *,
        now,
        active_interval_mins: int,
        idle_interval_mins: int = 360,
        linked_auth_status: str | None = None,
        force_quota: bool = False,
    ) -> bool:
        """Smart adaptive quota sync cadence:
        - Skip accounts with no linked main account or banned status.
        - Sync immediately when a 5h/7d reset window has just crossed and cached usage > 0.
        - Active accounts (requests since last sync, cooling, or never synced): every `active_interval_mins` (default 30m).
        - Idle accounts (0 requests since last sync): drop to `idle_interval_mins` (default 360m = 6h) to save 711 proxy traffic.
        """
        if p.account_id is None:
            return False
        if linked_auth_status == "banned" or p.last_error_code == "account_banned":
            return False
        if force_quota:
            return True
        if active_interval_mins <= 0:
            return False
        if p.quota_synced_at is None:
            return True
        if (
            p.quota_primary_reset_at is not None
            and p.quota_primary_reset_at <= now
            and (p.quota_primary_used_pct or 0) > 0
        ):
            return True
        if (
            p.quota_secondary_reset_at is not None
            and p.quota_secondary_reset_at <= now
            and (p.quota_secondary_used_pct or 0) > 0
        ):
            return True
        is_active = (p.status == "cooling") or (p.last_used_at is not None and p.last_used_at > p.quota_synced_at)
        interval = max(10, active_interval_mins) if is_active else max(active_interval_mins, idle_interval_mins)
        cutoff = now - timedelta(minutes=max(8, interval - 2))
        return p.quota_synced_at <= cutoff

    async def run_siwc_pool_maintenance(self, *, force_quota: bool = False) -> dict[str, int]:
        """Periodic SIWC pool health maintenance: recover expired cooldowns, pre-refresh ATs, adaptive 5h/7d quota sync."""
        now = utcnow()
        recovered = 0
        siwc_due_ids: list[int] = []
        quota_due_ids: list[int] = []
        quota_skipped_idle = 0

        db = SessionLocal()
        try:
            pol = get_pool_policy(db)
            sync_mins = int(pol.get("auto_quota_sync_minutes", 30) or 0)

            rows = (
                db.query(SiwcPoolAccount)
                .filter(SiwcPoolAccount.status.in_(["ready", "cooling"]))
                .all()
            )
            linked_ids = [p.account_id for p in rows if p.account_id is not None]
            linked_status_map = (
                {
                    a.id: str(a.auth_status or "")
                    for a in db.query(Account.id, Account.auth_status).filter(Account.id.in_(linked_ids)).all()
                }
                if linked_ids
                else {}
            )
            for p in rows:
                linked_st = linked_status_map.get(p.account_id) if p.account_id is not None else None
                if linked_st == "banned":
                    p.status = "ineligible"
                    p.cooldown_until = None
                    p.last_error_code = "account_banned"
                    if not (p.last_error and "封禁" in p.last_error):
                        p.last_error = "🚫 关联主号已被 OpenAI 封禁/停用，已移出号池"
                    p.updated_at = now
                    recovered += 1
                    continue
                # 1. Recover expired cooldown accounts automatically
                if p.status == "cooling" and p.cooldown_until is not None and p.cooldown_until <= now:
                    p.status = "ready"
                    p.cooldown_until = None
                    p.consecutive_errors = 0
                    p.updated_at = now
                    recovered += 1
                # 2. Pre-refresh SIWC access tokens nearing expiry
                if p.refresh_token_enc is not None and (
                    (p.earliest_refresh_at is not None and now >= p.earliest_refresh_at)
                    or (p.at_expires_at is not None and p.at_expires_at <= now + timedelta(minutes=15))
                ):
                    siwc_due_ids.append(p.id)
                # 3. Smart adaptive 5h/7d wham quota sync (30m active / 6h idle / immediate on reset cross)
                if self.should_sync_pool_account_quota(
                    p,
                    now=now,
                    active_interval_mins=sync_mins,
                    idle_interval_mins=360,
                    linked_auth_status=linked_st,
                    force_quota=force_quota,
                ):
                    quota_due_ids.append(p.id)
                elif p.account_id is not None and sync_mins > 0:
                    quota_skipped_idle += 1
            if recovered:
                db.commit()
        finally:
            db.close()

        at_ok = 0
        if siwc_due_ids:
            siwc_sem = asyncio.Semaphore(3)

            async def _refresh_siwc(pid: int) -> bool:
                async with siwc_sem:
                    wdb = SessionLocal()
                    try:
                        await ensure_valid_siwc_access_token(wdb, pid, force_refresh=False)
                        return True
                    except Exception:
                        return False
                    finally:
                        wdb.close()

            at_res = await asyncio.gather(*(_refresh_siwc(pid) for pid in siwc_due_ids))
            at_ok = sum(1 for x in at_res if x)

        q_ok = 0
        if quota_due_ids:
            q_sem = asyncio.Semaphore(2)

            async def _sync_quota(pid: int) -> bool:
                async with q_sem:
                    wdb = SessionLocal()
                    try:
                        r = await sync_pool_account_quota(wdb, pid)
                        return bool(r.get("ok"))
                    except Exception:
                        return False
                    finally:
                        wdb.close()

            q_res = await asyncio.gather(*(_sync_quota(pid) for pid in quota_due_ids))
            q_ok = sum(1 for x in q_res if x)

        if recovered or at_ok or q_ok:
            logger.info(
                "SIWC pool maintenance done: recovered=%d at_refreshed=%d/%d quota_synced=%d/%d (idle_skipped=%d)",
                recovered,
                at_ok,
                len(siwc_due_ids),
                q_ok,
                len(quota_due_ids),
                quota_skipped_idle,
            )
        return {
            "recovered": recovered,
            "at_refreshed": at_ok,
            "quota_synced": q_ok,
            "quota_skipped_idle": quota_skipped_idle,
        }

    async def run_daily_backup(self) -> dict[str, object]:
        """Run daily safe online SQLite backup and prune 30-day expired trash records."""
        try:
            res = await asyncio.to_thread(create_sqlite_backup, keep=14, compress=True)
            db = SessionLocal()
            try:
                cutoff = utcnow() - timedelta(days=30)
                purged = (
                    db.query(DeletedAccount)
                    .filter(DeletedAccount.deleted_at < cutoff)
                    .delete(synchronize_session=False)
                )
                pol = get_pool_policy(db)
                log_cutoff = utcnow() - timedelta(days=int(pol.get("log_retention_days", 14)))
                purged_logs = (
                    db.query(GatewayRequestLog)
                    .filter(GatewayRequestLog.created_at < log_cutoff)
                    .delete(synchronize_session=False)
                )
                db.commit()
                purge_note = f"，清理过期回收站 {purged} 条" if purged else ""
                if purged_logs:
                    purge_note += f"，清理过期网关日志 {purged_logs} 条"
                write_log(
                    db,
                    "system",
                    f"自动数据库热备份完成：{res['filename']} ({res['size_kb']} KB，保留 {res['retained_count']} 份){purge_note}",
                )
            finally:
                db.close()
            return res
        except Exception as exc:
            logger.warning("daily db backup failed: %s", exc)
            return {"ok": False, "error": str(exc)}


refresh_scheduler = RefreshScheduler()
