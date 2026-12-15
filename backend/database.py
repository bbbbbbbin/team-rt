from __future__ import annotations

from collections.abc import Generator
from typing import Any

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import NullPool

from backend.config import get_settings


class Base(DeclarativeBase):
    pass


def _configure_sqlite(dbapi_conn: Any, _connection_record: Any) -> None:
    cursor = dbapi_conn.cursor()
    try:
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.execute("PRAGMA busy_timeout=15000;")
    finally:
        cursor.close()


def build_engine(database_url: str | None = None) -> Engine:
    url = database_url or get_settings().resolved_database_url
    is_sqlite = url.startswith("sqlite")
    connect_args = {"check_same_thread": False, "timeout": 30} if is_sqlite else {}
    engine_kwargs: dict[str, Any] = {"connect_args": connect_args, "future": True}
    # SQLAlchemy 2.0 defaults file-backed SQLite to QueuePool(5, 10), which exhausts
    # when concurrent async tasks (sync-all / auto-refresh / login worker) hold sessions
    # across slow network calls. NullPool opens/closes lightweight local file handles per
    # SessionLocal() with WAL + busy_timeout, preventing pool starvation.
    if is_sqlite and ":memory:" not in url:
        engine_kwargs["poolclass"] = NullPool
    eng = create_engine(url, **engine_kwargs)
    if is_sqlite:
        event.listen(eng, "connect", _configure_sqlite)
    return eng


engine: Engine = build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def reset_engine(database_url: str) -> Engine:
    """Rebind global engine and reconfigure SessionLocal in-place (used by unit tests)."""
    global engine
    engine.dispose()
    engine = build_engine(database_url)
    SessionLocal.configure(bind=engine)
    return engine


def _ensure_schema_compat() -> None:
    """Idempotent additive column migrations for databases created by older versions."""
    from sqlalchemy import inspect, text

    insp = inspect(engine)
    tables = set(insp.get_table_names())
    if "browser_profiles" in tables:
        cols = {c["name"] for c in insp.get_columns("browser_profiles")}
        missing_bp_cols = [
            (col, sql_def)
            for col, sql_def in (
                ("exit_region", "VARCHAR(8)"),
                ("proxy_session_nonce", "INTEGER NOT NULL DEFAULT 0"),
            )
            if col not in cols
        ]
        if missing_bp_cols:
            with engine.begin() as conn:
                for col, sql_def in missing_bp_cols:
                    conn.execute(text(f"ALTER TABLE browser_profiles ADD COLUMN {col} {sql_def}"))
    if "login_tasks" in tables:
        lt_cols = {c["name"] for c in insp.get_columns("login_tasks")}
        missing_lt_cols = [
            (col, sql_def)
            for col, sql_def in (
                ("rotate_2fa", "BOOLEAN NOT NULL DEFAULT 0"),
                ("force_relogin", "BOOLEAN NOT NULL DEFAULT 0"),
            )
            if col not in lt_cols
        ]
        if missing_lt_cols:
            with engine.begin() as conn:
                for col, sql_def in missing_lt_cols:
                    conn.execute(text(f"ALTER TABLE login_tasks ADD COLUMN {col} {sql_def}"))
    if "teams" in tables:
        team_cols = {c["name"] for c in insp.get_columns("teams")}
        missing_team_cols = [
            (col, sql_type)
            for col, sql_type in (
                ("renewal_date", "DATETIME"),
                ("remote_created_at", "DATETIME"),
                ("seat_price_amount", "VARCHAR(32)"),
                ("seat_price_currency", "VARCHAR(16)"),
                ("siwc_oss_enabled", "BOOLEAN"),
                ("siwc_oss_updated_at", "DATETIME"),
            )
            if col not in team_cols
        ]
        if missing_team_cols:
            with engine.begin() as conn:
                for col, sql_type in missing_team_cols:
                    conn.execute(text(f"ALTER TABLE teams ADD COLUMN {col} {sql_type}"))
    if "accounts" in tables:
        acc_cols = {c["name"] for c in insp.get_columns("accounts")}
        missing_acc_cols = [
            (col, sql_type)
            for col, sql_type in (
                ("totp_rotated_at", "DATETIME"),
                ("totp_recovery_codes_enc", "TEXT"),
            )
            if col not in acc_cols
        ]
        if missing_acc_cols:
            with engine.begin() as conn:
                for col, sql_type in missing_acc_cols:
                    conn.execute(text(f"ALTER TABLE accounts ADD COLUMN {col} {sql_type}"))
        if "login_tasks" in tables or "operation_logs" in tables:
            with engine.begin() as conn:
                if "login_tasks" in tables:
                    lt_cols_now = {c["name"] for c in insp.get_columns("login_tasks")}
                    if {"rotate_2fa", "status", "account_id", "created_at", "finished_at"}.issubset(lt_cols_now):
                        conn.execute(
                            text(
                                """
                                UPDATE accounts
                                SET totp_rotated_at = COALESCE(
                                    (
                                        SELECT MAX(COALESCE(lt.finished_at, lt.created_at))
                                        FROM login_tasks lt
                                        WHERE lt.account_id = accounts.id
                                          AND lt.rotate_2fa = 1
                                          AND lt.status = 'succeeded'
                                    ),
                                    updated_at
                                )
                                WHERE totp_rotated_at IS NULL
                                  AND totp_secret_enc IS NOT NULL
                                  AND EXISTS (
                                      SELECT 1 FROM login_tasks lt
                                      WHERE lt.account_id = accounts.id
                                        AND lt.rotate_2fa = 1
                                        AND lt.status = 'succeeded'
                                  )
                                """
                            )
                        )
                if "operation_logs" in tables:
                    ol_cols_now = {c["name"] for c in insp.get_columns("operation_logs")}
                    if {"target", "message", "created_at"}.issubset(ol_cols_now):
                        conn.execute(
                            text(
                                """
                                UPDATE accounts
                                SET totp_rotated_at = COALESCE(
                                    (
                                        SELECT MAX(ol.created_at)
                                        FROM operation_logs ol
                                        WHERE lower(ol.target) = lower(accounts.email)
                                          AND ol.message LIKE '%2FA 已%'
                                    ),
                                    updated_at
                                )
                                WHERE totp_rotated_at IS NULL
                                  AND totp_secret_enc IS NOT NULL
                                  AND EXISTS (
                                      SELECT 1 FROM operation_logs ol
                                      WHERE lower(ol.target) = lower(accounts.email)
                                        AND ol.message LIKE '%2FA 已%'
                                  )
                                """
                            )
                        )


    if "siwc_pool_accounts" in tables:
        spa_cols = {c["name"] for c in insp.get_columns("siwc_pool_accounts")}
        missing_spa_cols = [
            (col, sql_def)
            for col, sql_def in (
                ("workspace_id", "VARCHAR(128)"),
                ("quota_primary_used_pct", "INTEGER"),
                ("quota_primary_reset_at", "DATETIME"),
                ("quota_secondary_used_pct", "INTEGER"),
                ("quota_secondary_reset_at", "DATETIME"),
                ("quota_limit_reached", "BOOLEAN NOT NULL DEFAULT 0"),
                ("quota_source", "VARCHAR(32)"),
                ("quota_synced_at", "DATETIME"),
                ("upstream_ratelimit_json", "TEXT"),
                ("allow_fast_mode", "BOOLEAN NOT NULL DEFAULT 1"),
                ("request_proxy_mode", "VARCHAR(24) NOT NULL DEFAULT 'warp'"),
                ("assigned_grant_id", "INTEGER"),
                ("total_cached_tokens", "INTEGER NOT NULL DEFAULT 0"),
                ("total_cost_usd_micros", "INTEGER NOT NULL DEFAULT 0"),
            )
            if col not in spa_cols
        ]
        if missing_spa_cols:
            with engine.begin() as conn:
                for col, sql_def in missing_spa_cols:
                    conn.execute(text(f"ALTER TABLE siwc_pool_accounts ADD COLUMN {col} {sql_def}"))

    if "gateway_api_keys" in tables:
        gk_cols = {c["name"] for c in insp.get_columns("gateway_api_keys")}
        missing_gk_cols = [
            (col, sql_def)
            for col, sql_def in (
                ("default_service_tier", "VARCHAR(16) NOT NULL DEFAULT 'auto'"),
                ("expose_fast_models", "BOOLEAN NOT NULL DEFAULT 1"),
                ("grant_id", "INTEGER"),
                ("allowed_models_json", "TEXT"),
                ("tpm_limit", "INTEGER NOT NULL DEFAULT 0"),
                ("daily_token_limit", "INTEGER NOT NULL DEFAULT 0"),
                ("total_token_limit", "INTEGER NOT NULL DEFAULT 0"),
                ("expires_at", "DATETIME"),
                ("total_cached_tokens", "INTEGER NOT NULL DEFAULT 0"),
                ("total_cost_usd_micros", "INTEGER NOT NULL DEFAULT 0"),
            )
            if col not in gk_cols
        ]
        if missing_gk_cols:
            with engine.begin() as conn:
                for col, sql_def in missing_gk_cols:
                    conn.execute(text(f"ALTER TABLE gateway_api_keys ADD COLUMN {col} {sql_def}"))

    if "gateway_request_logs" in tables:
        grl_cols = {c["name"] for c in insp.get_columns("gateway_request_logs")}
        missing_grl_cols = [
            (col, sql_def)
            for col, sql_def in (
                ("service_tier", "VARCHAR(16)"),
                ("ttft_ms", "INTEGER"),
                ("cached_tokens", "INTEGER NOT NULL DEFAULT 0"),
                ("est_cost_usd_micros", "INTEGER NOT NULL DEFAULT 0"),
            )
            if col not in grl_cols
        ]
        if missing_grl_cols:
            with engine.begin() as conn:
                for col, sql_def in missing_grl_cols:
                    conn.execute(text(f"ALTER TABLE gateway_request_logs ADD COLUMN {col} {sql_def}"))

    if "siwc_share_grants" in tables:
        ssg_cols = {c["name"] for c in insp.get_columns("siwc_share_grants")}
        missing_ssg_cols = [
            (col, sql_def)
            for col, sql_def in (
                ("token_enc", "TEXT"),
                ("locked_daily_usd_limit", "REAL NOT NULL DEFAULT 0"),
                ("locked_total_usd_limit", "REAL NOT NULL DEFAULT 0"),
            )
            if col not in ssg_cols
        ]
        if missing_ssg_cols:
            with engine.begin() as conn:
                for col, sql_def in missing_ssg_cols:
                    conn.execute(text(f"ALTER TABLE siwc_share_grants ADD COLUMN {col} {sql_def}"))


def init_db() -> None:
    import backend.models  # noqa: F401

    Base.metadata.create_all(bind=engine)
    _ensure_schema_compat()


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
