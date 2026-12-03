from __future__ import annotations

import asyncio
from datetime import timedelta

from apscheduler.schedulers.asyncio import AsyncIOScheduler

from backend.crypto import utcnow
from backend.database import SessionLocal
from backend.models import Account
from backend.services.settings_service import get_runtime_settings
from backend.services.token_service import refresh_account_token


class RefreshScheduler:
    """Background pre-refresh scheduler that renews expiring ATs silently via RT/ST."""

    JOB_ID = "auto_refresh_tokens"

    def __init__(self) -> None:
        self._scheduler: AsyncIOScheduler | None = None

    def start(self) -> None:
        if self._scheduler is not None and self._scheduler.running:
            return
        self._scheduler = AsyncIOScheduler(timezone="UTC")
        self._scheduler.start()
        self.reconfigure()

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

        return {"checked": len(due_ids), "refreshed": refreshed, "failed": failed}


refresh_scheduler = RefreshScheduler()
