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

        # Also pre-refresh SIWC pool accounts that have passed earliest_refresh_at
        siwc_db = SessionLocal()
        try:
            now = utcnow()
            siwc_due_ids = [
                p.id
                for p in siwc_db.query(SiwcPoolAccount)
                .filter(
                    SiwcPoolAccount.refresh_token_enc.isnot(None),
                    SiwcPoolAccount.status.in_(["ready", "cooling"]),
                )
                .all()
                if (p.earliest_refresh_at is not None and now >= p.earliest_refresh_at)
                or (p.at_expires_at is not None and p.at_expires_at <= now + timedelta(minutes=6))
            ]
        finally:
            siwc_db.close()

        if siwc_due_ids:
            siwc_sem = asyncio.Semaphore(3)

            async def _refresh_siwc(pid: int) -> None:
                async with siwc_sem:
                    wdb = SessionLocal()
                    try:
                        await ensure_valid_siwc_access_token(wdb, pid, force_refresh=False)
                    except Exception:
                        pass
                    finally:
                        wdb.close()

            await asyncio.gather(*(_refresh_siwc(pid) for pid in siwc_due_ids))

        # Best-effort periodic 5h/7d quota sync for linked SIWC pool accounts (> 15 min stale)
        q_db = SessionLocal()
        try:
            q_cutoff = utcnow() - timedelta(minutes=15)
            quota_due_ids = [
                p.id
                for p in q_db.query(SiwcPoolAccount)
                .filter(
                    SiwcPoolAccount.account_id.isnot(None),
                    SiwcPoolAccount.status.in_(["ready", "cooling"]),
                )
                .all()
                if p.quota_synced_at is None or p.quota_synced_at <= q_cutoff
            ]
        finally:
            q_db.close()

        if quota_due_ids:
            q_sem = asyncio.Semaphore(3)

            async def _sync_quota(pid: int) -> None:
                async with q_sem:
                    wdb = SessionLocal()
                    try:
                        await sync_pool_account_quota(wdb, pid)
                    except Exception:
                        pass
                    finally:
                        wdb.close()

            await asyncio.gather(*(_sync_quota(pid) for pid in quota_due_ids))

        return {"checked": len(due_ids), "refreshed": refreshed, "failed": failed}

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
