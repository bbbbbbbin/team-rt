from __future__ import annotations

import asyncio
import base64
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import secrets
import time
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from curl_cffi import requests as curl_requests
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.crypto import dt_to_iso, get_crypto, utcnow
from backend.database import SessionLocal, get_db
from backend.models import (
    Account,
    BrowserProfile,
    GatewayApiKey,
    GatewayRequestLog,
    SiwcPoolAccount,
    SiwcShareGrant,
    SiwcTask,
    Team,
    TeamMember,
)
from backend.routers.auth import require_admin
from backend.services.gateway_service import (
    VALID_GATEWAY_STRATEGIES,
    VALID_SERVICE_TIERS,
    aggregate_pool_models,
    build_account_log_stats_map,
    calc_tokens_per_sec,
    chat_completions_to_responses_payload,
    compute_account_quota_estimation,
    compute_grant_usage_stats,
    compute_pool_health_report,
    consume_responses_stream_to_object,
    extract_usage_tokens,
    generate_gateway_api_key,
    generate_share_grant_token,
    get_pool_policy,
    open_gateway_responses_stream,
    parse_allowed_models,
    parse_model_aliases,
    record_gateway_outcome,
    resolve_model_and_service_tier,
    save_pool_policy,
    scheduler_state,
)
from backend.services.settings_service import (
    get_runtime_settings,
    normalize_proxy_for_curl,
    open_runtime_proxy,
    write_log,
)
from backend.services.siwc_service import (
    SIWC_DEFAULT_AGENT_NAME,
    VALID_REQUEST_PROXY_MODES,
    SiwcUpstreamError,
    build_siwc_authorize_url,
    ensure_valid_siwc_access_token,
    exchange_siwc_code_sync,
    generate_siwc_pkce,
    parse_cached_models,
    parse_siwc_callback_input,
    probe_pool_account,
    resolve_pool_account_proxy_context,
    resolve_pool_request_proxy_context,
    revoke_siwc_token_sync,
    siwc_browser_manager,
    siwc_task_queue,
    sync_pool_account_quota,
    upsert_siwc_pool_account,
)

router = APIRouter(prefix="/api/pool", tags=["siwc-pool"], dependencies=[Depends(require_admin)])

# In-memory manual SIWC OAuth PKCE sessions (TTL 20 min)
_MANUAL_SIWC_SESSIONS: dict[str, dict[str, Any]] = {}
_MANUAL_SIWC_TTL_SEC = 1200


def _purge_expired_manual_sessions() -> None:
    now = time.time()
    expired = [sid for sid, data in _MANUAL_SIWC_SESSIONS.items() if now - data.get("created_ts", 0) > _MANUAL_SIWC_TTL_SEC]
    for sid in expired:
        _MANUAL_SIWC_SESSIONS.pop(sid, None)


# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------

class ManualSiwcStartRequest(BaseModel):
    account_id: int | None = None
    workspace_name: str | None = None
    group_name: str = "default"
    label: str | None = None
    agent_name_hint: str = SIWC_DEFAULT_AGENT_NAME
    redirect_port: int = Field(default=1455, ge=1024, le=65535)


class ManualSiwcCompleteRequest(BaseModel):
    session_id: str
    callback_url: str
    auto_probe: bool = True


class AutoSiwcStartRequest(BaseModel):
    account_id: int
    workspace_name: str | None = None
    group_name: str = "default"
    label: str | None = None
    agent_name_hint: str = SIWC_DEFAULT_AGENT_NAME


class OssEnableRequest(BaseModel):
    account_id: int
    team_id: int | None = None


class PoolAccountUpdateRequest(BaseModel):
    label: str | None = None
    workspace_name: str | None = None
    group_name: str | None = None
    weight: int | None = Field(default=None, ge=1, le=100)
    priority: int | None = Field(default=None, ge=1, le=1000)
    max_concurrency: int | None = Field(default=None, ge=1, le=50)
    status: str | None = None  # ready | disabled
    request_proxy_mode: str | None = None  # warp | account_711 | custom | direct
    use_proxy: bool | None = None
    proxy_url: str | None = None
    allow_fast_mode: bool | None = None


class ProbeRequest(BaseModel):
    model: str | None = None


class ProbeBatchRequest(BaseModel):
    pool_account_ids: list[int] | None = None
    model: str | None = None


class QuotaBatchRequest(BaseModel):
    pool_account_ids: list[int] | None = None


class PoolAccountBatchRequest(BaseModel):
    action: str  # set_group | enable | disable | reset_cooldown | delete | clean_ineligible
    pool_account_ids: list[int] | None = None
    group_name: str | None = None
    revoke: bool = True


class SiwcTaskItemRequest(BaseModel):
    account_id: int
    team_id: int | None = None
    workspace_name: str | None = None
    group_name: str = "default"
    label: str | None = None


class SiwcTaskEnqueueRequest(BaseModel):
    task_type: str = "siwc_auth"  # oss_enable | siwc_auth | oss_and_siwc
    items: list[SiwcTaskItemRequest] = Field(default_factory=list)
    agent_name_hint: str = SIWC_DEFAULT_AGENT_NAME


class GatewayKeyCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    group_name: str = ""
    strategy: str = "quota_aware"
    sticky_ttl_seconds: int = Field(default=600, ge=0, le=86400)
    use_account_proxy: bool = True
    default_service_tier: str = "auto"  # auto | priority | default
    expose_fast_models: bool = True
    model_aliases: dict[str, str] = Field(default_factory=dict)
    allowed_models: list[str] = Field(default_factory=list)
    rpm_limit: int = Field(default=0, ge=0, le=10000)
    tpm_limit: int = Field(default=0, ge=0, le=100000000)
    daily_token_limit: int = Field(default=0, ge=0, le=1000000000)
    total_token_limit: int = Field(default=0, ge=0, le=2000000000)
    expires_at: str | None = None


class GatewayKeyUpdateRequest(BaseModel):
    name: str | None = None
    group_name: str | None = None
    strategy: str | None = None
    sticky_ttl_seconds: int | None = Field(default=None, ge=0, le=86400)
    use_account_proxy: bool | None = None
    default_service_tier: str | None = None
    expose_fast_models: bool | None = None
    model_aliases: dict[str, str] | None = None
    allowed_models: list[str] | None = None
    rpm_limit: int | None = Field(default=None, ge=0, le=10000)
    tpm_limit: int | None = Field(default=None, ge=0, le=100000000)
    daily_token_limit: int | None = Field(default=None, ge=0, le=1000000000)
    total_token_limit: int | None = Field(default=None, ge=0, le=2000000000)
    expires_at: str | None = None
    enabled: bool | None = None


class PoolPolicyUpdateRequest(BaseModel):
    soft_quota_limit_pct: int | None = Field(default=None, ge=50, le=100)
    circuit_breaker_threshold: int | None = Field(default=None, ge=1, le=20)
    circuit_breaker_cooldown_minutes: int | None = Field(default=None, ge=1, le=180)
    log_retention_days: int | None = Field(default=None, ge=1, le=90)
    auto_quota_sync_minutes: int | None = Field(default=None, ge=0, le=1440)
    auto_relogin_on_quota_fail: bool | None = None
    warp_proxy_url: str | None = None
    price_input_per_m: float | None = Field(default=None, ge=0.0, le=500.0)
    price_cached_per_m: float | None = Field(default=None, ge=0.0, le=500.0)
    price_output_per_m: float | None = Field(default=None, ge=0.0, le=500.0)
    fast_cost_multiplier: float | None = Field(default=None, ge=1.0, le=10.0)


class PoolBackupExportRequest(BaseModel):
    passphrase: str | None = None


class PoolBackupImportRequest(BaseModel):
    encrypted_blob: str
    passphrase: str | None = None
    overwrite_existing: bool = False
    restore_policy: bool = True


class ShareGrantCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    pool_account_ids: list[int] = Field(default_factory=list)
    expires_at: str | None = None
    notes: str | None = None
    locked_strategy: str = "quota_aware"
    locked_service_tier: str = "auto"
    locked_expose_fast_models: bool = True
    locked_use_account_proxy: bool = True
    locked_rpm_limit: int = Field(default=0, ge=0, le=10000)
    locked_tpm_limit: int = Field(default=0, ge=0, le=100000000)
    locked_daily_token_limit: int = Field(default=0, ge=0, le=1000000000)
    locked_total_token_limit: int = Field(default=0, ge=0, le=2000000000)
    locked_daily_usd_limit: float = Field(default=0.0, ge=0.0, le=100000.0)
    locked_total_usd_limit: float = Field(default=0.0, ge=0.0, le=1000000.0)
    locked_allowed_models: list[str] = Field(default_factory=list)
    max_api_keys: int = Field(default=3, ge=1, le=20)


class ShareGrantUpdateRequest(BaseModel):
    name: str | None = None
    enabled: bool | None = None
    pool_account_ids: list[int] | None = None
    expires_at: str | None = None
    notes: str | None = None
    locked_strategy: str | None = None
    locked_service_tier: str | None = None
    locked_expose_fast_models: bool | None = None
    locked_use_account_proxy: bool | None = None
    locked_rpm_limit: int | None = Field(default=None, ge=0, le=10000)
    locked_tpm_limit: int | None = Field(default=None, ge=0, le=100000000)
    locked_daily_token_limit: int | None = Field(default=None, ge=0, le=1000000000)
    locked_total_token_limit: int | None = Field(default=None, ge=0, le=2000000000)
    locked_daily_usd_limit: float | None = Field(default=None, ge=0.0, le=100000.0)
    locked_total_usd_limit: float | None = Field(default=None, ge=0.0, le=1000000.0)
    locked_allowed_models: list[str] | None = None
    max_api_keys: int | None = Field(default=None, ge=1, le=20)


def _parse_iso_dt(raw: str | None) -> datetime | None:
    s = (raw or "").strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"无效的时间格式: {s}") from exc


def _derive_backup_fernet(passphrase: str | None) -> Fernet:
    if passphrase and passphrase.strip():
        digest = hashlib.sha256(f"team-rt-pool-backup:{passphrase.strip()}".encode("utf-8")).digest()
        return Fernet(base64.urlsafe_b64encode(digest))
    return get_crypto()._fernet  # type: ignore[attr-defined]


class PlaygroundRequest(BaseModel):
    model: str
    prompt: str
    system_prompt: str | None = None
    reasoning_effort: str | None = None
    group_name: str = ""
    pool_account_id: int | None = None
    api_mode: str = "responses"  # responses | chat
    fast_mode: bool = False
    service_tier: str | None = None


# ---------------------------------------------------------------------------
# Serializers
# ---------------------------------------------------------------------------

def _serialize_pool_account(
    acc: SiwcPoolAccount,
    *,
    recent_stats: dict[str, Any] | None = None,
    pool_avg_pct_per_req: float = 0.0,
    policy: dict[str, Any] | None = None,
    grant_names: dict[int, str] | None = None,
    linked_auth_map: dict[int, str] | None = None,
) -> dict[str, Any]:
    models = parse_cached_models(acc)
    listed_models = [m["slug"] for m in models if m.get("visibility") == "list"]
    inflight = scheduler_state.get_inflight(acc.id)
    upstream_rl: dict[str, str] = {}
    if acc.upstream_ratelimit_json:
        try:
            parsed_rl = json.loads(acc.upstream_ratelimit_json)
            if isinstance(parsed_rl, dict):
                upstream_rl = parsed_rl
        except Exception:
            pass
    rec = recent_stats or {}
    q_est = compute_account_quota_estimation(acc, rec, pool_avg_pct_per_req=pool_avg_pct_per_req, policy=policy)
    tot_all = (acc.total_requests or 0) + (acc.total_errors or 0)
    sr_total = round((acc.total_requests or 0) * 100.0 / tot_all, 1) if tot_all else 100.0
    tot_in = acc.total_input_tokens or 0
    tot_cached = getattr(acc, "total_cached_tokens", 0) or 0
    cache_hr_total = round(tot_cached * 100.0 / tot_in, 1) if tot_in > 0 else 0.0
    gid = getattr(acc, "assigned_grant_id", None)
    return {
        "id": acc.id,
        "account_id": acc.account_id,
        "linked_auth_status": (linked_auth_map or {}).get(acc.account_id) if acc.account_id else None,
        "assigned_grant_id": gid,
        "assigned_grant_name": (grant_names or {}).get(gid) if gid is not None else None,
        "label": acc.label,
        "siwc_email": acc.siwc_email,
        "workspace_name": acc.workspace_name,
        "workspace_id": acc.workspace_id,
        "subject": acc.subject,
        "group_name": acc.group_name,
        "client_id": acc.client_id,
        "scopes": acc.scopes,
        "has_access_token": bool(acc.access_token_enc),
        "has_refresh_token": bool(acc.refresh_token_enc),
        "at_expires_at": dt_to_iso(acc.at_expires_at),
        "earliest_refresh_at": dt_to_iso(acc.earliest_refresh_at),
        "last_refresh_at": dt_to_iso(acc.last_refresh_at),
        "models_count": len(models),
        "listed_models": listed_models,
        "models": models,
        "models_synced_at": dt_to_iso(acc.models_synced_at),
        "quota_primary_used_pct": acc.quota_primary_used_pct,
        "quota_primary_reset_at": dt_to_iso(acc.quota_primary_reset_at),
        "quota_secondary_used_pct": acc.quota_secondary_used_pct,
        "quota_secondary_reset_at": dt_to_iso(acc.quota_secondary_reset_at),
        "quota_limit_reached": bool(acc.quota_limit_reached),
        "quota_source": acc.quota_source,
        "quota_synced_at": dt_to_iso(acc.quota_synced_at),
        "quota_estimate": q_est,
        "upstream_ratelimit": upstream_rl,
        "request_proxy_mode": ("direct" if not acc.use_proxy else (getattr(acc, "request_proxy_mode", None) or "warp")),
        "use_proxy": bool(acc.use_proxy),
        "proxy_url": acc.proxy_url,
        "allow_fast_mode": bool(getattr(acc, "allow_fast_mode", True)),
        "weight": acc.weight,
        "priority": acc.priority,
        "max_concurrency": acc.max_concurrency,
        "inflight": inflight,
        "status": acc.status,
        "cooldown_until": dt_to_iso(acc.cooldown_until),
        "consecutive_errors": acc.consecutive_errors,
        "last_error_code": acc.last_error_code,
        "last_error": acc.last_error,
        "last_probe_at": dt_to_iso(acc.last_probe_at),
        "last_probe_model": acc.last_probe_model,
        "last_probe_latency_ms": acc.last_probe_latency_ms,
        "total_requests": acc.total_requests,
        "total_errors": acc.total_errors,
        "success_rate_total": sr_total,
        "total_input_tokens": tot_in,
        "total_cached_tokens": tot_cached,
        "cache_hit_rate_total": cache_hr_total,
        "total_output_tokens": acc.total_output_tokens,
        "total_cost_usd": round((getattr(acc, "total_cost_usd_micros", 0) or 0) / 1_000_000.0, 4),
        "recent_24h": {
            "requests": int(rec.get("req_24h") or 0),
            "ok": int(rec.get("ok_24h") or 0),
            "errors": int(rec.get("err_24h") or 0),
            "fast_requests": int(rec.get("fast_req_24h") or 0),
            "tokens": int(rec.get("tok_24h") or 0),
            "cached_tokens": int(rec.get("cached_24h") or 0),
            "cache_hit_rate": rec.get("cache_hit_rate_24h"),
            "est_cost_usd": rec.get("est_cost_usd_24h", 0.0),
            "success_rate": rec.get("success_rate_24h"),
            "avg_latency_ms": rec.get("avg_latency_24h"),
            "avg_ttft_ms": rec.get("avg_ttft_24h"),
        },
        "last_used_at": dt_to_iso(acc.last_used_at),
        "created_at": dt_to_iso(acc.created_at),
        "updated_at": dt_to_iso(acc.updated_at),
    }


def _serialize_siwc_task(task: SiwcTask, email_map: dict[int, str] | None = None) -> dict[str, Any]:
    logs: list[str] = []
    if task.logs_json:
        try:
            parsed = json.loads(task.logs_json)
            if isinstance(parsed, list):
                logs = [str(x) for x in parsed]
        except Exception:
            pass
    return {
        "id": task.id,
        "account_id": task.account_id,
        "email": (email_map or {}).get(task.account_id, f"#{task.account_id}"),
        "team_id": task.team_id,
        "task_type": task.task_type,
        "workspace_name": task.workspace_name,
        "group_name": task.group_name,
        "label": task.label,
        "status": task.status,
        "message": task.message,
        "logs": logs,
        "result_pool_account_id": task.result_pool_account_id,
        "result_summary": task.result_summary,
        "created_at": dt_to_iso(task.created_at),
        "started_at": dt_to_iso(task.started_at),
        "finished_at": dt_to_iso(task.finished_at),
        "updated_at": dt_to_iso(task.updated_at),
    }


def _serialize_gateway_key(gk: GatewayApiKey, grant_names: dict[int, str] | None = None) -> dict[str, Any]:
    gid = getattr(gk, "grant_id", None)
    tot_in = gk.total_input_tokens or 0
    tot_cached = getattr(gk, "total_cached_tokens", 0) or 0
    return {
        "id": gk.id,
        "grant_id": gid,
        "grant_name": (grant_names or {}).get(gid) if gid is not None else None,
        "name": gk.name,
        "key_prefix": gk.key_prefix,
        "group_name": gk.group_name,
        "strategy": gk.strategy,
        "sticky_ttl_seconds": gk.sticky_ttl_seconds,
        "use_account_proxy": bool(gk.use_account_proxy),
        "default_service_tier": getattr(gk, "default_service_tier", "auto") or "auto",
        "expose_fast_models": bool(getattr(gk, "expose_fast_models", True)),
        "model_aliases": parse_model_aliases(gk.model_aliases_json),
        "allowed_models": parse_allowed_models(getattr(gk, "allowed_models_json", None)),
        "rpm_limit": gk.rpm_limit,
        "tpm_limit": getattr(gk, "tpm_limit", 0) or 0,
        "daily_token_limit": getattr(gk, "daily_token_limit", 0) or 0,
        "total_token_limit": getattr(gk, "total_token_limit", 0) or 0,
        "expires_at": dt_to_iso(getattr(gk, "expires_at", None)),
        "enabled": bool(gk.enabled),
        "total_requests": gk.total_requests,
        "total_input_tokens": tot_in,
        "total_cached_tokens": tot_cached,
        "cache_hit_rate": round(tot_cached * 100.0 / tot_in, 1) if tot_in > 0 else 0.0,
        "total_output_tokens": gk.total_output_tokens,
        "total_cost_usd": round((getattr(gk, "total_cost_usd_micros", 0) or 0) / 1_000_000.0, 4),
        "last_used_at": dt_to_iso(gk.last_used_at),
        "created_at": dt_to_iso(gk.created_at),
        "updated_at": dt_to_iso(gk.updated_at),
    }


# ---------------------------------------------------------------------------
# Overview & Pool Accounts CRUD
# ---------------------------------------------------------------------------

@router.get("/overview")
def pool_overview(db: Session = Depends(get_db)) -> dict[str, Any]:
    now = utcnow()
    rows = db.query(SiwcPoolAccount).all()
    counts = {"total": len(rows), "ready": 0, "cooling": 0, "ineligible": 0, "reauth_required": 0, "disabled": 0}
    groups: set[str] = set()
    for r in rows:
        groups.add(r.group_name or "default")
        st = r.status
        if st == "cooling" and r.cooldown_until is not None and r.cooldown_until <= now:
            st = "ready"
        counts[st] = counts.get(st, 0) + 1

    cutoff_24h = now - timedelta(hours=24)
    logs_24h = db.query(GatewayRequestLog).filter(GatewayRequestLog.created_at >= cutoff_24h).all()
    req_24h = len(logs_24h)
    ok_24h = sum(1 for x in logs_24h if 200 <= x.status_code < 300)
    in_24h = sum(x.input_tokens or 0 for x in logs_24h)
    out_24h = sum(x.output_tokens or 0 for x in logs_24h)
    avg_lat = int(sum(x.latency_ms or 0 for x in logs_24h) / req_24h) if req_24h else 0

    keys_total = db.query(func.count(GatewayApiKey.id)).scalar() or 0
    keys_enabled = db.query(func.count(GatewayApiKey.id)).filter(GatewayApiKey.enabled.is_(True)).scalar() or 0
    models = aggregate_pool_models(db, include_all_scopes=True)

    # Quota summary across synced active accounts
    prim_vals = [r.quota_primary_used_pct for r in rows if r.quota_primary_used_pct is not None and r.status in {"ready", "cooling"}]
    sec_vals = [r.quota_secondary_used_pct for r in rows if r.quota_secondary_used_pct is not None and r.status in {"ready", "cooling"}]
    limited_cnt = sum(1 for r in rows if r.quota_limit_reached and r.status in {"ready", "cooling"})

    # Task queue counts
    t_rows = db.query(SiwcTask.status, func.count(SiwcTask.id)).group_by(SiwcTask.status).all()
    t_counts = {"queued": 0, "running": 0, "needs_human": 0, "succeeded": 0, "failed": 0, "cancelled": 0}
    for st_key, cnt in t_rows:
        t_counts[str(st_key)] = int(cnt or 0)
    t_counts["active_total"] = t_counts["queued"] + t_counts["running"] + t_counts["needs_human"]

    health = compute_pool_health_report(db)

    return {
        "counts": counts,
        "groups": sorted(groups) or ["default"],
        "keys_total": int(keys_total),
        "keys_enabled": int(keys_enabled),
        "inflight_total": sum(scheduler_state.snapshot_inflight().values()),
        "models_count": len(models),
        "models": models,
        "quota": {
            "synced_count": len(prim_vals),
            "limited_count": limited_cnt,
            "avg_primary_remaining_pct": round(sum(max(0, 100 - v) for v in prim_vals) / len(prim_vals), 1) if prim_vals else None,
            "avg_secondary_remaining_pct": round(sum(max(0, 100 - v) for v in sec_vals) / len(sec_vals), 1) if sec_vals else None,
            "total_est_remaining_requests": health["headroom"]["total_est_remaining_requests"],
        },
        "tasks": t_counts,
        "health": health,
        "stats_24h": {
            "requests": req_24h,
            "success": ok_24h,
            "success_rate": round(ok_24h * 100.0 / req_24h, 1) if req_24h else 100.0,
            "input_tokens": in_24h,
            "output_tokens": out_24h,
            "avg_latency_ms": avg_lat,
            "avg_ttft_ms": health["performance_24h"]["avg_ttft_ms"],
            "fast_requests": health["performance_24h"]["fast_requests"],
        },
        "browser_job": siwc_browser_manager.get_status(),
    }


@router.get("/health")
def pool_health_monitor(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Dedicated overall pool health & diagnostics snapshot."""
    return compute_pool_health_report(db)


@router.get("/policy")
def get_pool_policy_endpoint(db: Session = Depends(get_db)) -> dict[str, Any]:
    return get_pool_policy(db)


@router.put("/policy")
def update_pool_policy_endpoint(
    payload: PoolPolicyUpdateRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    updated = save_pool_policy(db, payload.model_dump(exclude_none=True))
    try:
        from backend.services.scheduler import refresh_scheduler

        refresh_scheduler.reconfigure()
    except Exception:
        pass
    write_log(
        db,
        "system",
        f"更新 SIWC 号池策略: soft_limit={updated['soft_quota_limit_pct']}%, auto_sync={updated.get('auto_quota_sync_minutes', 30)}m, auto_relogin={updated.get('auto_relogin_on_quota_fail', True)}, warp={updated.get('warp_proxy_url') or 'direct'}, price_in=${updated['price_input_per_m']}/M",
    )
    return updated


@router.get("/accounts")
def list_pool_accounts(
    group_name: str = Query(default=""),
    status: str = Query(default=""),
    quota_filter: str = Query(default=""),
    fast_mode: str = Query(default=""),
    proxy_mode: str = Query(default=""),
    scope: str = Query(default=""),  # "" | public | shared
    search: str = Query(default=""),
    sort_by: str = Query(default="priority"),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    now = utcnow()
    q = db.query(SiwcPoolAccount)
    if group_name.strip():
        q = q.filter(SiwcPoolAccount.group_name == group_name.strip())
    sc = scope.strip().lower()
    if sc == "public":
        q = q.filter(SiwcPoolAccount.assigned_grant_id.is_(None))
    elif sc == "shared":
        q = q.filter(SiwcPoolAccount.assigned_grant_id.isnot(None))
    rows = q.order_by(SiwcPoolAccount.priority.asc(), SiwcPoolAccount.id.desc()).all()

    policy = get_pool_policy(db)
    grant_names = {g.id: g.name for g in db.query(SiwcShareGrant.id, SiwcShareGrant.name).all()}
    linked_ids = [r.account_id for r in rows if r.account_id is not None]
    linked_auth_map = (
        {
            a.id: str(a.auth_status or "")
            for a in db.query(Account.id, Account.auth_status).filter(Account.id.in_(linked_ids)).all()
        }
        if linked_ids
        else {}
    )
    stats_map, pool_avg_pct_per_req = build_account_log_stats_map(db, policy=policy)
    serialized = [
        _serialize_pool_account(
            r,
            recent_stats=stats_map.get(r.id),
            pool_avg_pct_per_req=pool_avg_pct_per_req,
            policy=policy,
            grant_names=grant_names,
            linked_auth_map=linked_auth_map,
        )
        for r in rows
    ]

    # Effective status filtering (recognizes expired cooldown as ready & supports virtual 'tight_quota')
    st_f = status.strip().lower()
    if st_f:
        filtered = []
        for item in serialized:
            eff_st = item["status"]
            if eff_st == "cooling" and item["cooldown_until"]:
                try:
                    from datetime import datetime
                    cd = datetime.fromisoformat(item["cooldown_until"].replace("Z", "+00:00")).replace(tzinfo=None)
                    if cd <= now:
                        eff_st = "ready"
                except Exception:
                    pass
            if st_f == "tight_quota":
                eff_rem = (item.get("quota_estimate") or {}).get("effective_remaining_pct")
                if item.get("quota_limit_reached") or (eff_rem is not None and eff_rem <= 20):
                    filtered.append(item)
            elif eff_st == st_f:
                filtered.append(item)
        serialized = filtered

    # Quota headroom filter
    qf = quota_filter.strip().lower()
    if qf:
        q_out = []
        for item in serialized:
            eff_rem = (item.get("quota_estimate") or {}).get("effective_remaining_pct")
            limited = bool(item.get("quota_limit_reached")) or (eff_rem is not None and eff_rem <= 0)
            if qf == "abundant" and eff_rem is not None and eff_rem > 50 and not limited:
                q_out.append(item)
            elif qf == "moderate" and eff_rem is not None and 20 < eff_rem <= 50 and not limited:
                q_out.append(item)
            elif qf == "tight" and (limited or (eff_rem is not None and eff_rem <= 20)):
                q_out.append(item)
            elif qf == "exhausted" and limited:
                q_out.append(item)
            elif qf == "unsynced" and eff_rem is None:
                q_out.append(item)
        serialized = q_out

    # Fast mode filter
    fm = fast_mode.strip().lower()
    if fm == "on":
        serialized = [x for x in serialized if x.get("allow_fast_mode")]
    elif fm == "off":
        serialized = [x for x in serialized if not x.get("allow_fast_mode")]

    # Request proxy mode filter
    pm = proxy_mode.strip().lower()
    if pm in VALID_REQUEST_PROXY_MODES:
        serialized = [x for x in serialized if (x.get("request_proxy_mode") or "warp") == pm]

    # Rich multi-field search (matches label, email, workspace, group, client_id, error, models)
    kw = search.strip().lower()
    if kw:
        serialized = [
            x
            for x in serialized
            if kw in (x.get("label") or "").lower()
            or kw in (x.get("siwc_email") or "").lower()
            or kw in (x.get("workspace_name") or "").lower()
            or kw in (x.get("group_name") or "").lower()
            or kw in (x.get("client_id") or "").lower()
            or kw in (x.get("last_error_code") or "").lower()
            or kw in (x.get("last_error") or "").lower()
            or kw in str(x.get("id") or "")
            or any(kw in m.lower() for m in (x.get("listed_models") or []))
        ]

    # Flexible sorting
    sb = (sort_by or "priority").strip().lower()
    if sb == "quota_desc":
        serialized.sort(
            key=lambda x: (
                -1 if (x.get("quota_estimate") or {}).get("effective_remaining_pct") is None else (x["quota_estimate"]["effective_remaining_pct"]),
                -(x.get("priority") or 100),
            ),
            reverse=True,
        )
    elif sb == "quota_asc":
        serialized.sort(
            key=lambda x: (
                999 if (x.get("quota_estimate") or {}).get("effective_remaining_pct") is None else (x["quota_estimate"]["effective_remaining_pct"]),
                x.get("priority") or 100,
            )
        )
    elif sb == "requests_desc":
        serialized.sort(key=lambda x: ((x.get("recent_24h") or {}).get("requests", 0), x.get("total_requests", 0)), reverse=True)
    elif sb == "latency_asc":
        serialized.sort(
            key=lambda x: (
                (x.get("recent_24h") or {}).get("avg_latency_ms") or x.get("last_probe_latency_ms") or 999999
            )
        )
    elif sb == "errors_desc":
        serialized.sort(key=lambda x: (x.get("consecutive_errors", 0), x.get("total_errors", 0)), reverse=True)
    else:
        serialized.sort(key=lambda x: (x.get("priority") or 100, -(x.get("id") or 0)))

    return serialized


@router.patch("/accounts/{pool_id}")
def update_pool_account(
    pool_id: int,
    payload: PoolAccountUpdateRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    acc = db.get(SiwcPoolAccount, pool_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="号池账号不存在")
    if payload.label is not None:
        acc.label = payload.label.strip()[:160]
    if payload.workspace_name is not None:
        acc.workspace_name = payload.workspace_name.strip() or None
    if payload.group_name is not None:
        acc.group_name = payload.group_name.strip() or "default"
    if payload.weight is not None:
        acc.weight = payload.weight
    if payload.priority is not None:
        acc.priority = payload.priority
    if payload.max_concurrency is not None:
        acc.max_concurrency = payload.max_concurrency
    if payload.request_proxy_mode is not None:
        pm = payload.request_proxy_mode.strip().lower()
        if pm not in VALID_REQUEST_PROXY_MODES:
            raise HTTPException(status_code=400, detail="不支持的出口代理模式 (warp / account_711 / custom / direct)")
        acc.request_proxy_mode = pm
        acc.use_proxy = pm != "direct"
    elif payload.use_proxy is not None:
        acc.use_proxy = payload.use_proxy
        if not payload.use_proxy:
            acc.request_proxy_mode = "direct"
        elif acc.request_proxy_mode == "direct":
            acc.request_proxy_mode = "warp"
    if payload.proxy_url is not None:
        acc.proxy_url = payload.proxy_url.strip() or None
    if payload.allow_fast_mode is not None:
        acc.allow_fast_mode = payload.allow_fast_mode
    if payload.status is not None:
        if payload.status not in {"ready", "disabled"}:
            raise HTTPException(status_code=400, detail="仅允许手动切换为 ready 或 disabled")
        acc.status = payload.status
        if payload.status == "ready":
            acc.cooldown_until = None
    acc.updated_at = utcnow()
    db.commit()
    db.refresh(acc)
    return _serialize_pool_account(acc)


@router.delete("/accounts/{pool_id}")
async def delete_pool_account(
    pool_id: int,
    revoke: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    acc = db.get(SiwcPoolAccount, pool_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="号池账号不存在")
    revoked = False
    if revoke and acc.refresh_token_enc:
        rt = get_crypto().decrypt(acc.refresh_token_enc)
        if rt:
            runtime = get_runtime_settings(db)
            ov, hint, reg = resolve_pool_account_proxy_context(db, acc)
            try:
                if acc.use_proxy:
                    async with open_runtime_proxy(runtime, account_proxy_url=ov, account_hint=hint, region_override=reg) as (proxy_url, _):
                        revoked = await asyncio.to_thread(
                            revoke_siwc_token_sync,
                            client_id=acc.client_id,
                            token=rt,
                            proxy_url=proxy_url or "",
                            impersonate=runtime.default_impersonate or "chrome131",
                        )
                else:
                    revoked = await asyncio.to_thread(
                        revoke_siwc_token_sync,
                        client_id=acc.client_id,
                        token=rt,
                        proxy_url="",
                        impersonate=runtime.default_impersonate or "chrome131",
                    )
            except Exception:
                revoked = False
    email_label = acc.siwc_email or acc.label
    db.delete(acc)
    db.commit()
    write_log(db, "system", f"SIWC 号池移除 #{pool_id} ({email_label}, revoked={revoked})", target=email_label)
    return {"ok": True, "deleted_id": pool_id, "revoked": revoked}


@router.post("/accounts/{pool_id}/probe")
async def probe_single_pool_account(
    pool_id: int,
    payload: ProbeRequest | None = None,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    acc = db.get(SiwcPoolAccount, pool_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="号池账号不存在")
    res = await probe_pool_account(db, pool_id, model=(payload.model if payload else None))
    acc = db.get(SiwcPoolAccount, pool_id)
    linked_map = {}
    if acc and acc.account_id:
        linked = db.get(Account, acc.account_id)
        if linked is not None:
            linked_map[linked.id] = str(linked.auth_status or "")
    return {**res, "account": _serialize_pool_account(acc, linked_auth_map=linked_map) if acc else None}


@router.post("/accounts/probe-all")
async def probe_batch_pool_accounts(
    payload: ProbeBatchRequest | None = None,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if payload and payload.pool_account_ids:
        ids = list(dict.fromkeys(payload.pool_account_ids))
    else:
        ids = [
            r.id
            for r in db.query(SiwcPoolAccount)
            .filter(SiwcPoolAccount.status != "disabled")
            .all()
        ]
    sem = asyncio.Semaphore(3)

    async def _one(pid: int) -> dict[str, Any]:
        async with sem:
            wdb = SessionLocal()
            try:
                return await probe_pool_account(wdb, pid, model=(payload.model if payload else None))
            except Exception as exc:
                return {"ok": False, "pool_account_id": pid, "error": str(exc)}
            finally:
                wdb.close()

    results = await asyncio.gather(*(_one(pid) for pid in ids))
    ok_cnt = sum(1 for r in results if r.get("ok"))
    return {"total": len(results), "succeeded": ok_cnt, "failed": len(results) - ok_cnt, "results": results}


@router.post("/accounts/{pool_id}/refresh")
async def refresh_single_pool_account(
    pool_id: int,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    acc = db.get(SiwcPoolAccount, pool_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="号池账号不存在")
    try:
        await ensure_valid_siwc_access_token(db, pool_id, force_refresh=True)
    except SiwcUpstreamError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    db.refresh(acc)
    return {"ok": True, "account": _serialize_pool_account(acc)}


@router.post("/accounts/{pool_id}/reset-cooldown")
def reset_pool_account_cooldown(
    pool_id: int,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    acc = db.get(SiwcPoolAccount, pool_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="号池账号不存在")
    acc.cooldown_until = None
    acc.consecutive_errors = 0
    acc.last_error = None
    acc.last_error_code = None
    if acc.status in {"cooling", "ineligible"}:
        acc.status = "ready"
    acc.updated_at = utcnow()
    db.commit()
    db.refresh(acc)
    return {"ok": True, "account": _serialize_pool_account(acc)}


@router.post("/accounts/{pool_id}/sync-quota")
async def sync_single_pool_account_quota(
    pool_id: int,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    acc = db.get(SiwcPoolAccount, pool_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="号池账号不存在")
    res = await sync_pool_account_quota(db, pool_id)
    acc = db.get(SiwcPoolAccount, pool_id)
    linked_map = {}
    if acc and acc.account_id:
        linked = db.get(Account, acc.account_id)
        if linked is not None:
            linked_map[linked.id] = str(linked.auth_status or "")
    return {**res, "account": _serialize_pool_account(acc, linked_auth_map=linked_map) if acc else None}


@router.post("/accounts/sync-quota-all")
async def sync_batch_pool_accounts_quota(
    payload: QuotaBatchRequest | None = None,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if payload and payload.pool_account_ids:
        ids = list(dict.fromkeys(payload.pool_account_ids))
    else:
        ids = [
            r.id
            for r in db.query(SiwcPoolAccount)
            .filter(SiwcPoolAccount.account_id.isnot(None), SiwcPoolAccount.status != "disabled")
            .all()
        ]
    sem = asyncio.Semaphore(3)

    async def _one(pid: int) -> dict[str, Any]:
        async with sem:
            wdb = SessionLocal()
            try:
                return await sync_pool_account_quota(wdb, pid)
            except Exception as exc:
                return {"ok": False, "pool_account_id": pid, "reason": str(exc)}
            finally:
                wdb.close()

    results = await asyncio.gather(*(_one(pid) for pid in ids))
    ok_cnt = sum(1 for r in results if r.get("ok"))
    auto_relogin_cnt = sum(1 for r in results if r.get("auto_relogin_enqueued"))
    banned_cnt = sum(1 for r in results if r.get("banned"))
    return {
        "total": len(results),
        "succeeded": ok_cnt,
        "failed": len(results) - ok_cnt,
        "auto_relogin_count": auto_relogin_cnt,
        "banned_count": banned_cnt,
        "results": results,
    }


@router.post("/accounts/batch")
async def batch_operate_pool_accounts(
    payload: PoolAccountBatchRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    action = (payload.action or "").strip().lower()
    valid_actions = {
        "set_group",
        "enable",
        "disable",
        "reset_cooldown",
        "delete",
        "clean_ineligible",
        "enable_fast",
        "disable_fast",
        "set_proxy_warp",
        "set_proxy_711",
        "set_proxy_direct",
    }
    if action not in valid_actions:
        raise HTTPException(status_code=400, detail=f"不支持的批量操作: {action}")

    if action == "clean_ineligible":
        q = db.query(SiwcPoolAccount).filter(SiwcPoolAccount.status == "ineligible")
        if payload.pool_account_ids:
            q = q.filter(SiwcPoolAccount.id.in_(payload.pool_account_ids))
        targets = q.all()
    else:
        if not payload.pool_account_ids:
            raise HTTPException(status_code=400, detail="请先勾选至少一个号池账号")
        targets = db.query(SiwcPoolAccount).filter(SiwcPoolAccount.id.in_(payload.pool_account_ids)).all()

    now = utcnow()
    affected = 0
    revoked_count = 0

    if action == "set_group":
        grp = (payload.group_name or "").strip() or "default"
        for acc in targets:
            acc.group_name = grp
            acc.updated_at = now
            affected += 1
        db.commit()
    elif action == "enable":
        for acc in targets:
            acc.status = "ready"
            acc.cooldown_until = None
            acc.updated_at = now
            affected += 1
        db.commit()
    elif action == "disable":
        for acc in targets:
            acc.status = "disabled"
            acc.cooldown_until = None
            acc.updated_at = now
            affected += 1
        db.commit()
    elif action == "enable_fast":
        for acc in targets:
            acc.allow_fast_mode = True
            acc.updated_at = now
            affected += 1
        db.commit()
    elif action == "disable_fast":
        for acc in targets:
            acc.allow_fast_mode = False
            acc.updated_at = now
            affected += 1
        db.commit()
    elif action in {"set_proxy_warp", "set_proxy_711", "set_proxy_direct"}:
        target_mode = {"set_proxy_warp": "warp", "set_proxy_711": "account_711", "set_proxy_direct": "direct"}[action]
        for acc in targets:
            acc.request_proxy_mode = target_mode
            acc.use_proxy = target_mode != "direct"
            acc.updated_at = now
            affected += 1
        db.commit()
    elif action == "reset_cooldown":
        for acc in targets:
            acc.cooldown_until = None
            acc.consecutive_errors = 0
            acc.last_error = None
            acc.last_error_code = None
            if acc.status in {"cooling", "ineligible"}:
                acc.status = "ready"
            acc.updated_at = now
            affected += 1
        db.commit()
    elif action in {"delete", "clean_ineligible"}:
        if payload.revoke and targets:
            runtime = get_runtime_settings(db)
            crypto = get_crypto()
            sem = asyncio.Semaphore(3)
            revoke_items: list[tuple[str, str, bool, str | None, str, str | None]] = []
            for acc in targets:
                if acc.refresh_token_enc:
                    rt = crypto.decrypt(acc.refresh_token_enc)
                    if rt:
                        ov, hint, reg = resolve_pool_account_proxy_context(db, acc)
                        revoke_items.append((acc.client_id, rt, bool(acc.use_proxy), ov, hint, reg))

            async def _rev(item: tuple[str, str, bool, str | None, str, str | None]) -> bool:
                cid, rt, use_px, ov, hint, reg = item
                async with sem:
                    try:
                        if use_px:
                            async with open_runtime_proxy(runtime, account_proxy_url=ov, account_hint=hint, region_override=reg) as (proxy_url, _):
                                return await asyncio.to_thread(
                                    revoke_siwc_token_sync,
                                    client_id=cid,
                                    token=rt,
                                    proxy_url=proxy_url or "",
                                    impersonate=runtime.default_impersonate or "chrome131",
                                )
                        return await asyncio.to_thread(
                            revoke_siwc_token_sync,
                            client_id=cid,
                            token=rt,
                            proxy_url="",
                            impersonate=runtime.default_impersonate or "chrome131",
                        )
                    except Exception:
                        return False

            rev_results = await asyncio.gather(*(_rev(it) for it in revoke_items))
            revoked_count = sum(1 for ok in rev_results if ok)

        for acc in targets:
            db.delete(acc)
            affected += 1
        db.commit()
        write_log(db, "system", f"SIWC 号池批量操作 {action}: 影响 {affected} 条 (revoked={revoked_count})")

    return {"ok": True, "action": action, "affected": affected, "revoked": revoked_count}


# ---------------------------------------------------------------------------
# SIWC OAuth Onboarding (Manual & Native CloakBrowser Auto) + OSS Toggle
# ---------------------------------------------------------------------------

@router.post("/oauth/manual/start")
def manual_siwc_start(payload: ManualSiwcStartRequest) -> dict[str, Any]:
    _purge_expired_manual_sessions()
    pkce = generate_siwc_pkce()
    redirect_uri = f"http://127.0.0.1:{payload.redirect_port}/auth/callback"
    authorize_url = build_siwc_authorize_url(
        redirect_uri=redirect_uri,
        state=pkce["state"],
        nonce=pkce["nonce"],
        code_challenge=pkce["code_challenge"],
        agent_name_hint=payload.agent_name_hint or SIWC_DEFAULT_AGENT_NAME,
    )
    sid = secrets.token_urlsafe(18)
    _MANUAL_SIWC_SESSIONS[sid] = {
        "created_ts": time.time(),
        "state": pkce["state"],
        "nonce": pkce["nonce"],
        "code_verifier": pkce["code_verifier"],
        "redirect_uri": redirect_uri,
        "account_id": payload.account_id,
        "workspace_name": (payload.workspace_name or "").strip() or None,
        "group_name": (payload.group_name or "default").strip() or "default",
        "label": (payload.label or "").strip() or None,
    }
    return {
        "session_id": sid,
        "authorize_url": authorize_url,
        "redirect_uri": redirect_uri,
        "expires_in_seconds": _MANUAL_SIWC_TTL_SEC,
    }


@router.post("/oauth/manual/complete")
async def manual_siwc_complete(
    payload: ManualSiwcCompleteRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    _purge_expired_manual_sessions()
    sess = _MANUAL_SIWC_SESSIONS.get(payload.session_id)
    if sess is None:
        raise HTTPException(status_code=400, detail="OAuth 会话不存在或已过期，请重新生成授权链接")

    try:
        qs = parse_siwc_callback_input(payload.callback_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if qs.get("error"):
        raise HTTPException(status_code=400, detail=f"OpenAI 返回授权错误: {qs.get('error')} {qs.get('error_description') or ''}".strip())
    if qs.get("state") and qs["state"] != sess["state"]:
        raise HTTPException(status_code=400, detail="回调 URL 中的 state 与当前会话不匹配")
    code = qs.get("code") or ""
    issued_cid = qs.get("client_id") or ""
    if not code or not issued_cid:
        raise HTTPException(status_code=400, detail="回调链接缺少 code 或动态签发的 client_id，请粘贴完整回调地址")

    runtime = get_runtime_settings(db)
    ov = None
    hint = f"siwc-manual-{sess.get('account_id') or 'ext'}"
    reg = None
    if sess.get("account_id"):
        linked = db.get(Account, sess["account_id"])
        if linked is not None:
            from backend.models import BrowserProfile
            from backend.services.settings_service import resolve_account_proxy_context

            prof = db.query(BrowserProfile).filter(BrowserProfile.account_id == linked.id).first()
            ov, hint, reg = resolve_account_proxy_context(db, linked, prof)

    try:
        async with open_runtime_proxy(runtime, account_proxy_url=ov, account_hint=hint, region_override=reg) as (proxy_url, _):
            token_data = await asyncio.to_thread(
                exchange_siwc_code_sync,
                client_id=issued_cid,
                code=code,
                code_verifier=sess["code_verifier"],
                redirect_uri=sess["redirect_uri"],
                proxy_url=proxy_url or "",
                impersonate=runtime.default_impersonate or "chrome131",
            )
    except SiwcUpstreamError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    _MANUAL_SIWC_SESSIONS.pop(payload.session_id, None)
    pool_acc = upsert_siwc_pool_account(
        db,
        token_data=token_data,
        issued_client_id=issued_cid,
        account_id=sess.get("account_id"),
        workspace_name=sess.get("workspace_name"),
        group_name=sess.get("group_name") or "default",
        label=sess.get("label"),
    )

    probe_res: dict[str, Any] | None = None
    if payload.auto_probe:
        probe_res = await probe_pool_account(db, pool_acc.id)
        db.refresh(pool_acc)

    write_log(
        db,
        "system",
        f"SIWC 手动接入 #{pool_acc.id} ({pool_acc.label}): status={pool_acc.status}",
        target=pool_acc.siwc_email or pool_acc.label,
    )
    return {
        "ok": True,
        "account": _serialize_pool_account(pool_acc),
        "probe": probe_res,
    }


@router.post("/oauth/auto/start")
async def auto_siwc_start(
    payload: AutoSiwcStartRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        task, created = siwc_task_queue.enqueue(
            db,
            account_id=payload.account_id,
            task_type="siwc_auth",
            workspace_name=payload.workspace_name,
            group_name=payload.group_name,
            label=payload.label,
            agent_name_hint=payload.agent_name_hint,
        )
        acc = db.get(Account, payload.account_id)
        emap = {acc.id: acc.email} if acc else {}
        return {
            "ok": True,
            "created": created,
            "task": _serialize_siwc_task(task, emap),
            "browser_job": siwc_browser_manager.get_status(),
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/oss/enable")
async def enable_team_oss(
    payload: OssEnableRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        task, created = siwc_task_queue.enqueue(
            db,
            account_id=payload.account_id,
            task_type="oss_enable",
            team_id=payload.team_id,
        )
        acc = db.get(Account, payload.account_id)
        emap = {acc.id: acc.email} if acc else {}
        return {
            "ok": True,
            "created": created,
            "task": _serialize_siwc_task(task, emap),
            "browser_job": siwc_browser_manager.get_status(),
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/tasks")
def list_siwc_tasks(
    status: str = Query(default=""),
    limit: int = Query(default=100, ge=1, le=300),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    t_rows = db.query(SiwcTask.status, func.count(SiwcTask.id)).group_by(SiwcTask.status).all()
    counts = {"queued": 0, "running": 0, "needs_human": 0, "succeeded": 0, "failed": 0, "cancelled": 0}
    for st_key, cnt in t_rows:
        counts[str(st_key)] = int(cnt or 0)
    counts["active_total"] = counts["queued"] + counts["running"] + counts["needs_human"]

    q = db.query(SiwcTask)
    st_f = status.strip()
    if st_f == "active":
        q = q.filter(SiwcTask.status.in_(["queued", "running", "needs_human"]))
    elif st_f:
        q = q.filter(SiwcTask.status == st_f)
    rows = q.order_by(SiwcTask.id.desc()).limit(limit).all()

    acc_ids = {r.account_id for r in rows}
    email_map = (
        {a.id: a.email for a in db.query(Account.id, Account.email).filter(Account.id.in_(acc_ids)).all()}
        if acc_ids
        else {}
    )
    return {
        "counts": counts,
        "items": [_serialize_siwc_task(r, email_map) for r in rows],
        "browser_job": siwc_browser_manager.get_status(),
    }


@router.post("/tasks/enqueue")
def enqueue_siwc_tasks(
    payload: SiwcTaskEnqueueRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if payload.task_type not in {"oss_enable", "siwc_auth", "oss_and_siwc"}:
        raise HTTPException(status_code=400, detail=f"不支持的任务类型: {payload.task_type}")
    if not payload.items:
        raise HTTPException(status_code=400, detail="请至少选择一个账号加入队列")

    created_cnt = 0
    dedup_cnt = 0
    errors: list[str] = []
    tasks: list[SiwcTask] = []
    for item in payload.items:
        try:
            task, created = siwc_task_queue.enqueue(
                db,
                account_id=item.account_id,
                task_type=payload.task_type,
                team_id=item.team_id,
                workspace_name=item.workspace_name,
                group_name=item.group_name,
                label=item.label,
                agent_name_hint=payload.agent_name_hint,
            )
            tasks.append(task)
            if created:
                created_cnt += 1
            else:
                dedup_cnt += 1
        except ValueError as exc:
            errors.append(str(exc))

    acc_ids = {t.account_id for t in tasks}
    email_map = (
        {a.id: a.email for a in db.query(Account.id, Account.email).filter(Account.id.in_(acc_ids)).all()}
        if acc_ids
        else {}
    )
    return {
        "ok": True,
        "enqueued": created_cnt,
        "deduped": dedup_cnt,
        "errors": errors,
        "tasks": [_serialize_siwc_task(t, email_map) for t in tasks],
    }


@router.post("/tasks/{task_id}/cancel")
async def cancel_siwc_task(task_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        task = await siwc_task_queue.cancel_task(db, task_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    acc = db.get(Account, task.account_id)
    return {"ok": True, "task": _serialize_siwc_task(task, {acc.id: acc.email} if acc else {})}


@router.post("/tasks/{task_id}/retry")
def retry_siwc_task(task_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        task = siwc_task_queue.retry_task(db, task_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    acc = db.get(Account, task.account_id)
    return {"ok": True, "task": _serialize_siwc_task(task, {acc.id: acc.email} if acc else {})}


@router.post("/tasks/cancel-queued")
def cancel_all_queued_siwc_tasks(db: Session = Depends(get_db)) -> dict[str, Any]:
    now = utcnow()
    rows = db.query(SiwcTask).filter(SiwcTask.status == "queued").all()
    for r in rows:
        r.status = "cancelled"
        r.message = "批量取消排队任务"
        r.finished_at = now
        r.updated_at = now
    db.commit()
    return {"ok": True, "cancelled": len(rows)}


@router.delete("/tasks/finished")
def clear_finished_siwc_tasks(db: Session = Depends(get_db)) -> dict[str, Any]:
    deleted = (
        db.query(SiwcTask)
        .filter(SiwcTask.status.in_(["succeeded", "failed", "cancelled"]))
        .delete(synchronize_session=False)
    )
    db.commit()
    return {"ok": True, "deleted": int(deleted or 0)}


@router.get("/browser-job")
def get_siwc_browser_job() -> dict[str, Any]:
    return siwc_browser_manager.get_status()


@router.post("/browser-job/cancel")
async def cancel_siwc_browser_job() -> dict[str, Any]:
    return await siwc_browser_manager.cancel_active()


@router.get("/eligible-team-accounts")
def list_eligible_team_accounts(
    search: str = Query(default=""),
    role: str = Query(default=""),
    limit: int = Query(default=60, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Searchable list of existing team-rt accounts & teams for 1-click OSS enable / SIWC auth."""
    kw = search.strip().lower()
    teams_q = db.query(Team).order_by(Team.id.desc()).all()
    team_by_owner: dict[int, list[dict[str, Any]]] = {}
    team_by_id: dict[int, Team] = {}
    for t in teams_q:
        team_by_id[t.id] = t
        team_by_owner.setdefault(t.owner_account_id, []).append(
            {
                "team_id": t.id,
                "name": t.name,
                "seats": f"{t.seats_in_use}/{t.seats_entitled}",
                "siwc_oss_enabled": t.siwc_oss_enabled,
                "siwc_oss_updated_at": dt_to_iso(t.siwc_oss_updated_at),
            }
        )

    members_by_email: dict[str, list[dict[str, Any]]] = {}
    for m in db.query(TeamMember).all():
        t = team_by_id.get(m.team_id)
        if t:
            members_by_email.setdefault(m.email.lower(), []).append(
                {
                    "team_id": t.id,
                    "name": t.name,
                    "role": m.role,
                    "siwc_oss_enabled": t.siwc_oss_enabled,
                }
            )

    pooled_acc_ids = {
        r.account_id
        for r in db.query(SiwcPoolAccount.account_id).filter(SiwcPoolAccount.account_id.isnot(None)).all()
    }

    acc_q = db.query(Account)
    if role.strip() in {"owner", "member"}:
        acc_q = acc_q.filter(Account.role == role.strip())
    accs = acc_q.order_by(Account.id.asc()).all()

    items: list[dict[str, Any]] = []
    for a in accs:
        owned = team_by_owner.get(a.id) or []
        joined = members_by_email.get(a.email.lower()) or []
        ws_names = [x["name"] for x in owned] + [x["name"] for x in joined if x["name"] not in {y["name"] for y in owned}]
        if kw:
            hay = " ".join([a.email, a.label or "", str(a.id), *ws_names]).lower()
            if kw not in hay:
                continue
        items.append(
            {
                "id": a.id,
                "email": a.email,
                "role": a.role,
                "label": a.label,
                "plan_type": a.plan_type,
                "auth_status": a.auth_status,
                "has_password": bool(a.password_enc),
                "has_totp": bool(a.totp_secret_enc),
                "in_pool": a.id in pooled_acc_ids,
                "owned_teams": owned,
                "member_teams": joined[:8],
                "workspace_options": ws_names,
                "default_workspace": ws_names[0] if ws_names else None,
            }
        )
        if len(items) >= limit:
            break
    return {"items": items, "total_returned": len(items)}


# ---------------------------------------------------------------------------
# Gateway API Keys CRUD
# ---------------------------------------------------------------------------

@router.get("/keys")
def list_gateway_keys(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    grant_names = {g.id: g.name for g in db.query(SiwcShareGrant.id, SiwcShareGrant.name).all()}
    rows = db.query(GatewayApiKey).order_by(GatewayApiKey.id.desc()).all()
    return [_serialize_gateway_key(r, grant_names) for r in rows]


@router.post("/keys")
def create_gateway_key(
    payload: GatewayKeyCreateRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if payload.strategy not in VALID_GATEWAY_STRATEGIES:
        raise HTTPException(status_code=400, detail="不支持的调度策略")
    stier = (payload.default_service_tier or "auto").strip().lower()
    if stier == "fast":
        stier = "priority"
    if stier not in VALID_SERVICE_TIERS:
        raise HTTPException(status_code=400, detail="不支持的服务档位 (auto / priority / default)")
    exp_dt = _parse_iso_dt(payload.expires_at)
    allowed_clean = [m.strip() for m in (payload.allowed_models or []) if m.strip()]
    raw_key, prefix, key_hash = generate_gateway_api_key()
    gk = GatewayApiKey(
        name=payload.name.strip(),
        key_prefix=prefix,
        key_hash=key_hash,
        group_name=payload.group_name.strip(),
        strategy=payload.strategy,
        sticky_ttl_seconds=payload.sticky_ttl_seconds,
        use_account_proxy=payload.use_account_proxy,
        default_service_tier=stier,
        expose_fast_models=payload.expose_fast_models,
        model_aliases_json=json.dumps(payload.model_aliases, ensure_ascii=False) if payload.model_aliases else None,
        allowed_models_json=json.dumps(allowed_clean, ensure_ascii=False) if allowed_clean else None,
        rpm_limit=payload.rpm_limit,
        tpm_limit=payload.tpm_limit,
        daily_token_limit=payload.daily_token_limit,
        total_token_limit=payload.total_token_limit,
        expires_at=exp_dt,
        enabled=True,
    )
    db.add(gk)
    db.commit()
    db.refresh(gk)
    write_log(db, "system", f"创建 SIWC 网关 API Key: {gk.name} ({gk.key_prefix})")
    return {
        "api_key": raw_key,  # Returned ONLY once at creation
        "key": _serialize_gateway_key(gk),
    }


@router.patch("/keys/{key_id}")
def update_gateway_key(
    key_id: int,
    payload: GatewayKeyUpdateRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    gk = db.get(GatewayApiKey, key_id)
    if gk is None:
        raise HTTPException(status_code=404, detail="API Key 不存在")
    if payload.name is not None:
        gk.name = payload.name.strip() or gk.name
    if payload.group_name is not None:
        gk.group_name = payload.group_name.strip()
    if payload.strategy is not None:
        if payload.strategy not in VALID_GATEWAY_STRATEGIES:
            raise HTTPException(status_code=400, detail="不支持的调度策略")
        gk.strategy = payload.strategy
    if payload.sticky_ttl_seconds is not None:
        gk.sticky_ttl_seconds = payload.sticky_ttl_seconds
    if payload.use_account_proxy is not None:
        gk.use_account_proxy = payload.use_account_proxy
    if payload.default_service_tier is not None:
        stier = payload.default_service_tier.strip().lower()
        if stier == "fast":
            stier = "priority"
        if stier not in VALID_SERVICE_TIERS:
            raise HTTPException(status_code=400, detail="不支持的服务档位 (auto / priority / default)")
        gk.default_service_tier = stier
    if payload.expose_fast_models is not None:
        gk.expose_fast_models = payload.expose_fast_models
    if payload.model_aliases is not None:
        gk.model_aliases_json = json.dumps(payload.model_aliases, ensure_ascii=False) if payload.model_aliases else None
    if payload.allowed_models is not None:
        allowed_clean = [m.strip() for m in payload.allowed_models if m.strip()]
        gk.allowed_models_json = json.dumps(allowed_clean, ensure_ascii=False) if allowed_clean else None
    if payload.rpm_limit is not None:
        gk.rpm_limit = payload.rpm_limit
    if payload.tpm_limit is not None:
        gk.tpm_limit = payload.tpm_limit
    if payload.daily_token_limit is not None:
        gk.daily_token_limit = payload.daily_token_limit
    if payload.total_token_limit is not None:
        gk.total_token_limit = payload.total_token_limit
    if payload.expires_at is not None:
        gk.expires_at = _parse_iso_dt(payload.expires_at)
    if payload.enabled is not None:
        gk.enabled = payload.enabled
    gk.updated_at = utcnow()
    db.commit()
    db.refresh(gk)
    grant_names = {g.id: g.name for g in db.query(SiwcShareGrant.id, SiwcShareGrant.name).all()}
    return _serialize_gateway_key(gk, grant_names)


@router.delete("/keys/{key_id}")
def delete_gateway_key(key_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    gk = db.get(GatewayApiKey, key_id)
    if gk is None:
        raise HTTPException(status_code=404, detail="API Key 不存在")
    name = gk.name
    db.delete(gk)
    db.commit()
    write_log(db, "system", f"删除 SIWC 网关 API Key: {name}")
    return {"ok": True, "deleted_id": key_id}


# ---------------------------------------------------------------------------
# Admin Playground & Logs
# ---------------------------------------------------------------------------

@router.post("/playground")
async def pool_playground(
    payload: PlaygroundRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    t0 = time.perf_counter()
    model = payload.model.strip()
    prompt = payload.prompt.strip()
    if not model or not prompt:
        raise HTTPException(status_code=400, detail="模型和提示词不能为空")

    messages: list[dict[str, Any]] = []
    if payload.system_prompt and payload.system_prompt.strip():
        messages.append({"role": "system", "content": payload.system_prompt.strip()})
    messages.append({"role": "user", "content": prompt})

    req_body: dict[str, Any] = {"model": model, "messages": messages}
    if payload.reasoning_effort and payload.reasoning_effort.strip():
        req_body["reasoning_effort"] = payload.reasoning_effort.strip()
    req_tier = payload.service_tier or ("priority" if payload.fast_mode else None)
    upstream_model, eff_tier, _is_fast = resolve_model_and_service_tier(model, {}, request_service_tier=req_tier)
    upstream_payload = chat_completions_to_responses_payload(req_body, upstream_model, service_tier=eff_tier)

    try:
        stream_handle = await open_gateway_responses_stream(
            payload=upstream_payload,
            group_name=payload.group_name,
            strategy="least_inflight",
            use_account_proxy=True,
            forced_pool_account_id=payload.pool_account_id,
        )
        agg = await consume_responses_stream_to_object(stream_handle)
    except SiwcUpstreamError as exc:
        el = int((time.perf_counter() - t0) * 1000)
        record_gateway_outcome(
            api_key_id=None,
            pool_account_id=payload.pool_account_id,
            endpoint=f"/playground/{payload.api_mode}",
            requested_model=model,
            upstream_model=upstream_model,
            service_tier=eff_tier or "default",
            stream=False,
            status_code=exc.status_code,
            latency_ms=el,
            error_code=exc.code or exc.category,
            error_message=str(exc),
        )
        raise HTTPException(status_code=exc.status_code, detail=f"[{exc.code or exc.category}] {exc}") from exc

    el = int((time.perf_counter() - t0) * 1000)
    record_gateway_outcome(
        api_key_id=None,
        pool_account_id=stream_handle.pool_account_id,
        endpoint=f"/playground/{payload.api_mode}",
        requested_model=model,
        upstream_model=upstream_model,
        service_tier=stream_handle.effective_service_tier,
        stream=False,
        status_code=200,
        latency_ms=el,
        input_tokens=agg["input_tokens"],
        cached_tokens=agg.get("cached_tokens", 0),
        output_tokens=agg["output_tokens"],
        failover_attempts=stream_handle.failover_attempts,
        ratelimit_headers=stream_handle.ratelimit_headers,
    )
    return {
        "ok": True,
        "pool_account_id": stream_handle.pool_account_id,
        "pool_label": stream_handle.pool_label,
        "model": upstream_model,
        "service_tier": stream_handle.effective_service_tier,
        "latency_ms": el,
        "tokens_per_sec": calc_tokens_per_sec(agg["output_tokens"], el, None, stream=False),
        "failover_attempts": stream_handle.failover_attempts,
        "reply": agg["text"],
        "input_tokens": agg["input_tokens"],
        "cached_tokens": agg.get("cached_tokens", 0),
        "output_tokens": agg["output_tokens"],
    }


@router.post("/playground/stream")
async def pool_playground_stream(payload: PlaygroundRequest):
    """Streaming SSE playground for live token preview in /pool."""
    t0 = time.perf_counter()
    model = payload.model.strip()
    prompt = payload.prompt.strip()
    if not model or not prompt:
        raise HTTPException(status_code=400, detail="模型和提示词不能为空")

    messages: list[dict[str, Any]] = []
    if payload.system_prompt and payload.system_prompt.strip():
        messages.append({"role": "system", "content": payload.system_prompt.strip()})
    messages.append({"role": "user", "content": prompt})

    req_body: dict[str, Any] = {"model": model, "messages": messages}
    if payload.reasoning_effort and payload.reasoning_effort.strip():
        req_body["reasoning_effort"] = payload.reasoning_effort.strip()
    req_tier = payload.service_tier or ("priority" if payload.fast_mode else None)
    upstream_model, eff_tier, _is_fast = resolve_model_and_service_tier(model, {}, request_service_tier=req_tier)
    upstream_payload = chat_completions_to_responses_payload(req_body, upstream_model, service_tier=eff_tier)

    try:
        stream_handle = await open_gateway_responses_stream(
            payload=upstream_payload,
            group_name=payload.group_name,
            strategy="least_inflight",
            use_account_proxy=True,
            forced_pool_account_id=payload.pool_account_id,
        )
    except SiwcUpstreamError as exc:
        el = int((time.perf_counter() - t0) * 1000)
        record_gateway_outcome(
            api_key_id=None,
            pool_account_id=payload.pool_account_id,
            endpoint=f"/playground/{payload.api_mode}",
            requested_model=model,
            upstream_model=upstream_model,
            service_tier=eff_tier or "default",
            stream=True,
            status_code=exc.status_code,
            latency_ms=el,
            error_code=exc.code or exc.category,
            error_message=str(exc),
        )
        raise HTTPException(status_code=exc.status_code, detail=f"[{exc.code or exc.category}] {exc}") from exc

    async def _sse():
        in_tok = 0
        cached_tok = 0
        out_tok = 0
        ttft_ms: int | None = None
        status_code = 200
        err_code = None
        err_msg = None
        try:
            meta = {
                "pool_account_id": stream_handle.pool_account_id,
                "pool_label": stream_handle.pool_label,
                "model": upstream_model,
                "service_tier": stream_handle.effective_service_tier,
                "api_mode": payload.api_mode,
                "failover_attempts": stream_handle.failover_attempts,
            }
            yield f"event: meta\ndata: {json.dumps(meta, ensure_ascii=False)}\n\n".encode("utf-8")

            async for line in stream_handle.line_iter:
                if not line.startswith("data: "):
                    continue
                raw = line[6:].strip()
                if not raw or raw == "[DONE]":
                    continue
                try:
                    ev = json.loads(raw)
                except Exception:
                    continue
                etype = ev.get("type")
                if etype == "response.output_text.delta":
                    delta = str(ev.get("delta") or "")
                    if delta:
                        if ttft_ms is None:
                            ttft_ms = int((time.perf_counter() - t0) * 1000)
                        yield f"event: delta\ndata: {json.dumps({'text': delta}, ensure_ascii=False)}\n\n".encode("utf-8")
                elif etype == "response.reasoning_summary_text.delta":
                    rdelta = str(ev.get("delta") or "")
                    if rdelta:
                        if ttft_ms is None:
                            ttft_ms = int((time.perf_counter() - t0) * 1000)
                        yield f"event: reasoning\ndata: {json.dumps({'text': rdelta}, ensure_ascii=False)}\n\n".encode("utf-8")
                elif etype == "response.completed":
                    in_tok, cached_tok, out_tok = extract_usage_tokens((ev.get("response") or {}).get("usage"))
                elif etype in {"error", "response.failed"}:
                    err = ev.get("error") or (ev.get("response") or {}).get("error") or {}
                    status_code = 502
                    err_code = str(err.get("code") or "stream_error")
                    err_msg = str(err.get("message") or "Upstream stream error")
                    yield f"event: error\ndata: {json.dumps({'code': err_code, 'message': err_msg}, ensure_ascii=False)}\n\n".encode("utf-8")

            el = int((time.perf_counter() - t0) * 1000)
            tps = round(out_tok / max(0.05, (el - (ttft_ms or 0)) / 1000.0), 1) if out_tok > 0 else None
            done_obj = {
                "latency_ms": el,
                "ttft_ms": ttft_ms,
                "tokens_per_sec": tps,
                "service_tier": stream_handle.effective_service_tier,
                "input_tokens": in_tok,
                "cached_tokens": cached_tok,
                "output_tokens": out_tok,
                "pool_account_id": stream_handle.pool_account_id,
                "pool_label": stream_handle.pool_label,
                "failover_attempts": stream_handle.failover_attempts,
            }
            yield f"event: done\ndata: {json.dumps(done_obj, ensure_ascii=False)}\n\n".encode("utf-8")
        except Exception as exc:
            status_code = 502
            err_code = "stream_interrupted"
            err_msg = str(exc)
            yield f"event: error\ndata: {json.dumps({'code': err_code, 'message': err_msg}, ensure_ascii=False)}\n\n".encode("utf-8")
        finally:
            await stream_handle.close()
            el = int((time.perf_counter() - t0) * 1000)
            record_gateway_outcome(
                api_key_id=None,
                pool_account_id=stream_handle.pool_account_id,
                endpoint=f"/playground/{payload.api_mode}",
                requested_model=model,
                upstream_model=upstream_model,
                service_tier=stream_handle.effective_service_tier,
                stream=True,
                status_code=status_code,
                latency_ms=el,
                ttft_ms=ttft_ms,
                input_tokens=in_tok,
                cached_tokens=cached_tok,
                output_tokens=out_tok,
                failover_attempts=stream_handle.failover_attempts,
                error_code=err_code,
                error_message=err_msg,
                ratelimit_headers=stream_handle.ratelimit_headers,
            )

    return StreamingResponse(
        _sse(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Content-Encoding": "identity",
            "X-Accel-Buffering": "no",
        },
    )


def _resolve_log_grant_meta(
    r: GatewayRequestLog,
    key_grant_map: dict[int, int | None],
    acc_grant_map: dict[int, int | None],
    grant_names: dict[int, str],
) -> tuple[int | None, str | None, str]:
    """Return (grant_id, grant_name, scope) for a gateway log row."""
    gid: int | None = None
    if r.api_key_id is not None:
        gid = key_grant_map.get(r.api_key_id)
    if gid is None and r.pool_account_id is not None:
        gid = acc_grant_map.get(r.pool_account_id)
    if gid is not None:
        return gid, grant_names.get(gid) or f"分发#{gid}", "shared"
    if r.endpoint == "/share/playground":
        return None, "专属分发", "shared"
    return None, None, "public"


def _query_filtered_logs(
    db: Session,
    *,
    status_filter: str = "",
    pool_account_id: int | None = None,
    api_key_id: int | None = None,
    grant_id: int | None = None,
    scope: str = "",
    model: str = "",
    service_tier: str = "",
    search: str = "",
    limit: int = 80,
    offset: int = 0,
) -> tuple[list[GatewayRequestLog], int, dict[int, GatewayApiKey], dict[int, SiwcPoolAccount], dict[int, str]]:
    q = db.query(GatewayRequestLog)
    if status_filter == "ok":
        q = q.filter(GatewayRequestLog.status_code >= 200, GatewayRequestLog.status_code < 300)
    elif status_filter == "error":
        q = q.filter(GatewayRequestLog.status_code >= 400)
    if pool_account_id is not None:
        q = q.filter(GatewayRequestLog.pool_account_id == pool_account_id)
    if api_key_id is not None:
        q = q.filter(GatewayRequestLog.api_key_id == api_key_id)
    if service_tier.strip():
        q = q.filter(GatewayRequestLog.service_tier == service_tier.strip().lower())

    sc = scope.strip().lower()
    needs_post_filter = bool(model.strip() or search.strip() or sc in {"public", "shared"} or grant_id is not None)

    keys_by_id = {k.id: k for k in db.query(GatewayApiKey).all()}
    accs_by_id = {a.id: a for a in db.query(SiwcPoolAccount).all()}
    grant_names = {g.id: g.name for g in db.query(SiwcShareGrant.id, SiwcShareGrant.name).all()}
    key_grant_map = {kid: getattr(k, "grant_id", None) for kid, k in keys_by_id.items()}
    acc_grant_map = {aid: getattr(a, "assigned_grant_id", None) for aid, a in accs_by_id.items()}

    if not needs_post_filter:
        total_cnt = q.count()
        rows = q.order_by(GatewayRequestLog.id.desc()).offset(offset).limit(limit).all()
        return rows, int(total_cnt), keys_by_id, accs_by_id, grant_names

    rows = q.order_by(GatewayRequestLog.id.desc()).limit(5000).all()

    if sc in {"public", "shared"} or grant_id is not None:
        filtered_scope: list[GatewayRequestLog] = []
        for r in rows:
            gid, _gname, r_scope = _resolve_log_grant_meta(r, key_grant_map, acc_grant_map, grant_names)
            if grant_id is not None and gid != grant_id:
                continue
            if sc == "public" and r_scope != "public":
                continue
            if sc == "shared" and r_scope != "shared":
                continue
            filtered_scope.append(r)
        rows = filtered_scope

    mkw = model.strip().lower()
    skw = search.strip().lower()
    if mkw:
        rows = [r for r in rows if mkw in (r.requested_model or "").lower() or mkw in (r.upstream_model or "").lower()]
    if skw:
        matched: list[GatewayRequestLog] = []
        for r in rows:
            _gid, gname, _r_scope = _resolve_log_grant_meta(r, key_grant_map, acc_grant_map, grant_names)
            kobj = keys_by_id.get(r.api_key_id) if r.api_key_id is not None else None
            aobj = accs_by_id.get(r.pool_account_id) if r.pool_account_id is not None else None
            hay = " ".join(
                [
                    r.requested_model or "",
                    r.upstream_model or "",
                    r.error_code or "",
                    r.error_message or "",
                    r.endpoint or "",
                    gname or "",
                    kobj.name if kobj else "",
                    (aobj.label or aobj.siwc_email or "") if aobj else "",
                ]
            ).lower()
            if skw in hay:
                matched.append(r)
        rows = matched
    total_cnt = len(rows)
    return rows[offset : offset + limit], total_cnt, keys_by_id, accs_by_id, grant_names


@router.get("/logs")
def list_gateway_logs(
    response: Response,
    limit: int = Query(default=80, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=50000),
    status_filter: str = Query(default=""),
    pool_account_id: int | None = Query(default=None),
    api_key_id: int | None = Query(default=None),
    grant_id: int | None = Query(default=None),
    scope: str = Query(default=""),
    model: str = Query(default=""),
    service_tier: str = Query(default=""),
    search: str = Query(default=""),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows, total_cnt, keys_by_id, accs_by_id, grant_names = _query_filtered_logs(
        db,
        status_filter=status_filter,
        pool_account_id=pool_account_id,
        api_key_id=api_key_id,
        grant_id=grant_id,
        scope=scope,
        model=model,
        service_tier=service_tier,
        search=search,
        limit=limit,
        offset=offset,
    )
    response.headers["X-Total-Count"] = str(total_cnt)
    key_grant_map = {kid: getattr(k, "grant_id", None) for kid, k in keys_by_id.items()}
    acc_grant_map = {aid: getattr(a, "assigned_grant_id", None) for aid, a in accs_by_id.items()}

    out: list[dict[str, Any]] = []
    for r in rows:
        gid, gname, r_scope = _resolve_log_grant_meta(r, key_grant_map, acc_grant_map, grant_names)
        kobj = keys_by_id.get(r.api_key_id) if r.api_key_id is not None else None
        aobj = accs_by_id.get(r.pool_account_id) if r.pool_account_id is not None else None
        if r.api_key_id is None:
            key_label = "专属测试台" if r.endpoint == "/share/playground" else "管理员测试台"
        else:
            key_label = kobj.name if kobj else f"Key #{r.api_key_id}"
        acc_label = (aobj.label or aobj.siwc_email or f"#{aobj.id}") if aobj else (f"#{r.pool_account_id}" if r.pool_account_id else "-")
        out.append(
            {
                "id": r.id,
                "api_key_id": r.api_key_id,
                "api_key_name": key_label,
                "pool_account_id": r.pool_account_id,
                "pool_label": acc_label,
                "grant_id": gid,
                "grant_name": gname,
                "scope": r_scope,
                "endpoint": r.endpoint,
                "requested_model": r.requested_model,
                "upstream_model": r.upstream_model,
                "service_tier": r.service_tier or "default",
                "stream": bool(r.stream),
                "status_code": r.status_code,
                "error_code": r.error_code,
                "error_message": r.error_message,
                "failover_attempts": r.failover_attempts,
                "latency_ms": r.latency_ms,
                "ttft_ms": r.ttft_ms,
                "tokens_per_sec": calc_tokens_per_sec(r.output_tokens, r.latency_ms, r.ttft_ms, stream=bool(r.stream)),
                "input_tokens": r.input_tokens,
                "cached_tokens": getattr(r, "cached_tokens", 0) or 0,
                "output_tokens": r.output_tokens,
                "est_cost_usd": round((getattr(r, "est_cost_usd_micros", 0) or 0) / 1_000_000.0, 5),
                "created_at": dt_to_iso(r.created_at),
            }
        )
    return out


@router.delete("/logs")
def clear_gateway_logs(
    mode: str = Query(default="errors"),  # errors | older_than_days | all
    days: int = Query(default=7, ge=1, le=90),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    m = (mode or "errors").strip().lower()
    if m == "errors":
        deleted = db.query(GatewayRequestLog).filter(GatewayRequestLog.status_code >= 400).delete(synchronize_session=False)
        label = "全部失败日志 (4xx/5xx)"
    elif m == "older_than_days":
        cutoff = utcnow() - timedelta(days=days)
        deleted = db.query(GatewayRequestLog).filter(GatewayRequestLog.created_at < cutoff).delete(synchronize_session=False)
        label = f"{days} 天前旧日志"
    elif m == "all":
        deleted = db.query(GatewayRequestLog).delete(synchronize_session=False)
        label = "全部网关调用日志"
    else:
        raise HTTPException(status_code=400, detail=f"不支持的清理模式: {mode}")
    db.commit()
    write_log(db, "system", f"清理 SIWC 网关日志 ({label}): 共删除 {deleted} 条")
    return {"ok": True, "mode": m, "deleted": int(deleted or 0)}


@router.get("/logs/export.csv")
def export_gateway_logs_csv(
    limit: int = Query(default=1000, ge=1, le=5000),
    status_filter: str = Query(default=""),
    pool_account_id: int | None = Query(default=None),
    api_key_id: int | None = Query(default=None),
    grant_id: int | None = Query(default=None),
    scope: str = Query(default=""),
    model: str = Query(default=""),
    service_tier: str = Query(default=""),
    search: str = Query(default=""),
    db: Session = Depends(get_db),
):
    rows, _total_cnt, keys_by_id, accs_by_id, grant_names = _query_filtered_logs(
        db,
        status_filter=status_filter,
        pool_account_id=pool_account_id,
        api_key_id=api_key_id,
        grant_id=grant_id,
        scope=scope,
        model=model,
        service_tier=service_tier,
        search=search,
        limit=limit,
    )
    key_grant_map = {kid: getattr(k, "grant_id", None) for kid, k in keys_by_id.items()}
    acc_grant_map = {aid: getattr(a, "assigned_grant_id", None) for aid, a in accs_by_id.items()}

    buf = io.StringIO()
    buf.write("\ufeff")
    w = csv.writer(buf)
    w.writerow([
        "id", "created_at", "scope", "grant_name", "api_key", "pool_account", "endpoint", "requested_model",
        "upstream_model", "service_tier", "stream", "status_code", "failover_attempts",
        "ttft_ms", "latency_ms", "tokens_per_sec", "input_tokens", "cached_tokens", "output_tokens",
        "est_cost_usd", "error_code", "error_message",
    ])
    for r in rows:
        _gid, gname, r_scope = _resolve_log_grant_meta(r, key_grant_map, acc_grant_map, grant_names)
        kobj = keys_by_id.get(r.api_key_id) if r.api_key_id is not None else None
        aobj = accs_by_id.get(r.pool_account_id) if r.pool_account_id is not None else None
        if r.api_key_id is None:
            key_label = "专属测试台" if r.endpoint == "/share/playground" else "管理员测试台"
        else:
            key_label = kobj.name if kobj else f"Key #{r.api_key_id}"
        acc_label = (aobj.label or aobj.siwc_email or f"#{aobj.id}") if aobj else (f"#{r.pool_account_id}" if r.pool_account_id else "-")
        tps = calc_tokens_per_sec(r.output_tokens, r.latency_ms, r.ttft_ms, stream=bool(r.stream))
        w.writerow([
            r.id,
            dt_to_iso(r.created_at),
            r_scope,
            gname or "公共池",
            key_label,
            acc_label,
            r.endpoint,
            r.requested_model or "",
            r.upstream_model or "",
            r.service_tier or "default",
            bool(r.stream),
            r.status_code,
            r.failover_attempts,
            r.ttft_ms or "",
            r.latency_ms,
            tps if tps is not None else "",
            r.input_tokens,
            getattr(r, "cached_tokens", 0) or 0,
            r.output_tokens,
            round((getattr(r, "est_cost_usd_micros", 0) or 0) / 1_000_000.0, 5),
            r.error_code or "",
            (r.error_message or "").replace("\n", " "),
        ])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue().encode("utf-8")]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="siwc-gateway-logs.csv"'},
    )


# ---------------------------------------------------------------------------
# Exit IP Check & 711 Session Rotate (#6)
# ---------------------------------------------------------------------------

def _probe_exit_ip_sync(proxy_url: str, impersonate: str = "chrome131") -> dict[str, Any]:
    proxies = normalize_proxy_for_curl(proxy_url) if proxy_url else None
    t0 = time.perf_counter()
    r = curl_requests.get("https://ipinfo.io/json", proxies=proxies, impersonate=impersonate or "chrome131", timeout=12)
    el = int((time.perf_counter() - t0) * 1000)
    if r.status_code == 200:
        d = r.json()
        return {
            "ok": True,
            "ip": d.get("ip"),
            "country": d.get("country"),
            "region": d.get("region"),
            "city": d.get("city"),
            "org": d.get("org"),
            "latency_ms": el,
        }
    return {"ok": False, "error": f"HTTP {r.status_code}", "latency_ms": el}


@router.get("/accounts/{pool_id}/check-ip")
async def check_pool_account_exit_ip(pool_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    acc = db.get(SiwcPoolAccount, pool_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="号池账号不存在")
    runtime = get_runtime_settings(db)
    policy = get_pool_policy(db)
    prof = db.query(BrowserProfile).filter(BrowserProfile.account_id == acc.account_id).first() if acc.account_id else None
    nonce = int(getattr(prof, "proxy_session_nonce", 0) or 0) if prof else 0
    region = getattr(prof, "exit_region", None) if prof else None

    use_px, ov, hint, reg, eff_mode = resolve_pool_request_proxy_context(
        db, acc, warp_proxy_url=policy.get("warp_proxy_url")
    )
    try:
        if use_px:
            async with open_runtime_proxy(runtime, account_proxy_url=ov, account_hint=hint, region_override=reg) as (proxy_url, _):
                info = await asyncio.to_thread(_probe_exit_ip_sync, proxy_url or "", runtime.default_impersonate or "chrome131")
        else:
            info = await asyncio.to_thread(_probe_exit_ip_sync, "", runtime.default_impersonate or "chrome131")
    except Exception as exc:
        info = {"ok": False, "error": str(exc)}
    return {
        **info,
        "pool_account_id": pool_id,
        "request_proxy_mode": eff_mode,
        "use_proxy": bool(use_px),
        "session_nonce": nonce,
        "exit_region": region,
    }


@router.post("/accounts/{pool_id}/rotate-ip")
def rotate_pool_account_exit_ip(pool_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    acc = db.get(SiwcPoolAccount, pool_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="号池账号不存在")
    if not acc.account_id:
        raise HTTPException(status_code=400, detail="手动导入的外部号未关联主库账号，请在配置中直接修改自定义代理")
    prof = db.query(BrowserProfile).filter(BrowserProfile.account_id == acc.account_id).first()
    if prof is None:
        prof = BrowserProfile(account_id=acc.account_id, proxy_session_nonce=1)
        db.add(prof)
        new_nonce = 1
    else:
        new_nonce = int(prof.proxy_session_nonce or 0) + 1
        prof.proxy_session_nonce = new_nonce
        prof.updated_at = utcnow()
    db.commit()
    write_log(db, "system", f"SIWC 号池 #{pool_id} 轮换代理 Session Nonce -> {new_nonce}", target=acc.siwc_email or acc.label)
    return {"ok": True, "pool_account_id": pool_id, "session_nonce": new_nonce}


# ---------------------------------------------------------------------------
# Encrypted Pool Backup Export / Import (#10)
# ---------------------------------------------------------------------------

@router.post("/backup/export")
def export_pool_backup(
    payload: PoolBackupExportRequest | None = None,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    crypto = get_crypto()
    accs = db.query(SiwcPoolAccount).order_by(SiwcPoolAccount.id.asc()).all()
    items = []
    for a in accs:
        items.append({
            "label": a.label,
            "siwc_email": a.siwc_email,
            "workspace_name": a.workspace_name,
            "workspace_id": a.workspace_id,
            "subject": a.subject,
            "group_name": a.group_name,
            "client_id": a.client_id,
            "scopes": a.scopes,
            "access_token": crypto.decrypt(a.access_token_enc) if a.access_token_enc else None,
            "refresh_token": crypto.decrypt(a.refresh_token_enc) if a.refresh_token_enc else None,
            "id_token": crypto.decrypt(a.id_token_enc) if a.id_token_enc else None,
            "request_proxy_mode": getattr(a, "request_proxy_mode", None) or "warp",
            "use_proxy": bool(a.use_proxy),
            "proxy_url": a.proxy_url,
            "allow_fast_mode": bool(getattr(a, "allow_fast_mode", True)),
            "weight": a.weight,
            "priority": a.priority,
            "max_concurrency": a.max_concurrency,
            "status": a.status,
            "cached_models_json": a.cached_models_json,
        })
    raw_bundle = json.dumps(
        {
            "format": "team-rt-siwc-pool-v1",
            "exported_at": dt_to_iso(utcnow()),
            "policy": get_pool_policy(db),
            "accounts": items,
        },
        ensure_ascii=False,
    ).encode("utf-8")
    f = _derive_backup_fernet(payload.passphrase if payload else None)
    encrypted_blob = f.encrypt(raw_bundle).decode("ascii")
    write_log(db, "system", f"导出 SIWC 号池加密备份 ({len(items)} 个账号)")
    return {
        "ok": True,
        "format": "team-rt-siwc-pool-v1",
        "accounts_count": len(items),
        "custom_passphrase": bool(payload and payload.passphrase and payload.passphrase.strip()),
        "encrypted_blob": encrypted_blob,
    }


@router.post("/backup/import")
def import_pool_backup(
    payload: PoolBackupImportRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    f = _derive_backup_fernet(payload.passphrase)
    try:
        raw = f.decrypt(payload.encrypted_blob.strip().encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
    except (InvalidToken, Exception) as exc:
        raise HTTPException(status_code=400, detail="备份解密失败：请检查密文完整性或解密口令") from exc

    if not isinstance(data, dict) or data.get("format") != "team-rt-siwc-pool-v1":
        raise HTTPException(status_code=400, detail="不支持的备份格式")

    crypto = get_crypto()
    created = 0
    updated = 0
    skipped = 0
    for it in data.get("accounts") or []:
        cid = str(it.get("client_id") or "").strip()
        if not cid:
            continue
        existing = db.query(SiwcPoolAccount).filter(SiwcPoolAccount.client_id == cid).first()
        if existing is not None and not payload.overwrite_existing:
            skipped += 1
            continue
        target = existing or SiwcPoolAccount(client_id=cid)
        target.label = str(it.get("label") or "")[:160]
        target.siwc_email = str(it.get("siwc_email") or "").lower()
        target.workspace_name = it.get("workspace_name")
        target.workspace_id = it.get("workspace_id")
        target.subject = it.get("subject")
        target.group_name = str(it.get("group_name") or "default")
        target.scopes = it.get("scopes")
        if it.get("access_token"):
            target.access_token_enc = crypto.encrypt(str(it["access_token"]))
        if it.get("refresh_token"):
            target.refresh_token_enc = crypto.encrypt(str(it["refresh_token"]))
        if it.get("id_token"):
            target.id_token_enc = crypto.encrypt(str(it["id_token"]))
        target.request_proxy_mode = str(it.get("request_proxy_mode") or "warp")
        target.use_proxy = bool(it.get("use_proxy", target.request_proxy_mode != "direct"))
        target.proxy_url = it.get("proxy_url")
        target.allow_fast_mode = bool(it.get("allow_fast_mode", True))
        target.weight = int(it.get("weight") or 1)
        target.priority = int(it.get("priority") or 100)
        target.max_concurrency = int(it.get("max_concurrency") or 3)
        target.status = str(it.get("status") or "ready")
        if it.get("cached_models_json"):
            target.cached_models_json = it["cached_models_json"]
        target.updated_at = utcnow()
        if existing is None:
            db.add(target)
            created += 1
        else:
            updated += 1

    if payload.restore_policy and isinstance(data.get("policy"), dict):
        save_pool_policy(db, data["policy"])
    db.commit()
    write_log(db, "system", f"导入 SIWC 号池备份：新增 {created}、覆盖 {updated}、跳过 {skipped}")
    return {"ok": True, "created": created, "updated": updated, "skipped": skipped}


# ---------------------------------------------------------------------------
# Dedicated Share Grants Management (专属个人分发门户管理)
# ---------------------------------------------------------------------------

def _serialize_admin_grant(
    grant: SiwcShareGrant,
    *,
    assigned_accounts: list[SiwcPoolAccount],
    keys_count: int,
    policy: dict[str, Any],
    stats_map: dict[int, dict[str, Any]] | None = None,
    usage: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ready_cnt = sum(1 for a in assigned_accounts if a.status == "ready")
    usd_5h_spent = 0.0
    usd_7d_spent = 0.0
    total_spent = 0.0
    for a in assigned_accounts:
        est = compute_account_quota_estimation(a, (stats_map or {}).get(a.id), policy=policy)
        usd_5h_spent += est["usd_5h_spent"]
        usd_7d_spent += est["usd_7d_spent"]
        total_spent += est["actual_spent_usd"]
    raw_tok = get_crypto().decrypt(grant.token_enc) if getattr(grant, "token_enc", None) else None
    u = usage or {"req_today": 0, "ok_today": 0, "req_7d": 0, "usd_today": 0.0, "usd_7d": 0.0, "usd_total": 0.0}
    return {
        "id": grant.id,
        "name": grant.name,
        "token_prefix": grant.token_prefix,
        "share_token": raw_tok,
        "share_path": f"/share?token={raw_tok}" if raw_tok else None,
        "enabled": bool(grant.enabled),
        "expires_at": dt_to_iso(grant.expires_at),
        "notes": grant.notes,
        "max_api_keys": grant.max_api_keys,
        "keys_count": keys_count,
        "assigned_account_ids": [a.id for a in assigned_accounts],
        "assigned_accounts": [
            {
                "id": a.id,
                "label": a.label or a.siwc_email or f"#{a.id}",
                "siwc_email": a.siwc_email,
                "status": a.status,
                "quota_primary_used_pct": a.quota_primary_used_pct,
                "quota_secondary_used_pct": a.quota_secondary_used_pct,
            }
            for a in assigned_accounts
        ],
        "assigned_ready_count": ready_cnt,
        "usd_5h_spent": round(usd_5h_spent, 3),
        "usd_7d_spent": round(usd_7d_spent, 3),
        "total_spent_usd": round(total_spent, 3),
        "total_saved_usd": round(total_spent, 3),
        "usage": u,
        "locked_strategy": grant.locked_strategy,
        "locked_service_tier": grant.locked_service_tier,
        "locked_expose_fast_models": bool(grant.locked_expose_fast_models),
        "locked_use_account_proxy": bool(grant.locked_use_account_proxy),
        "locked_rpm_limit": grant.locked_rpm_limit,
        "locked_tpm_limit": grant.locked_tpm_limit,
        "locked_daily_token_limit": grant.locked_daily_token_limit,
        "locked_total_token_limit": grant.locked_total_token_limit,
        "locked_daily_usd_limit": float(getattr(grant, "locked_daily_usd_limit", 0.0) or 0.0),
        "locked_total_usd_limit": float(getattr(grant, "locked_total_usd_limit", 0.0) or 0.0),
        "locked_allowed_models": parse_allowed_models(grant.locked_allowed_models_json),
        "last_accessed_at": dt_to_iso(grant.last_accessed_at),
        "created_at": dt_to_iso(grant.created_at),
        "updated_at": dt_to_iso(grant.updated_at),
    }


def _sync_grant_locked_policy_to_keys(db: Session, grant: SiwcShareGrant) -> None:
    """Propagate admin-locked grant guardrails onto all personal API keys created under this grant."""
    keys = db.query(GatewayApiKey).filter(GatewayApiKey.grant_id == grant.id).all()
    for k in keys:
        k.strategy = grant.locked_strategy
        k.default_service_tier = grant.locked_service_tier
        k.expose_fast_models = bool(grant.locked_expose_fast_models)
        k.use_account_proxy = bool(grant.locked_use_account_proxy)
        k.rpm_limit = grant.locked_rpm_limit
        k.tpm_limit = grant.locked_tpm_limit
        k.daily_token_limit = grant.locked_daily_token_limit
        k.total_token_limit = grant.locked_total_token_limit
        k.allowed_models_json = grant.locked_allowed_models_json
        k.expires_at = grant.expires_at
        k.updated_at = utcnow()


@router.get("/grants")
def list_share_grants(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    policy = get_pool_policy(db)
    stats_map, _ = build_account_log_stats_map(db, policy=policy)
    grants = db.query(SiwcShareGrant).order_by(SiwcShareGrant.id.desc()).all()
    accs_by_gid: dict[int, list[SiwcPoolAccount]] = {}
    for a in db.query(SiwcPoolAccount).filter(SiwcPoolAccount.assigned_grant_id.isnot(None)).all():
        accs_by_gid.setdefault(int(a.assigned_grant_id), []).append(a)
    keys_cnt_rows = (
        db.query(GatewayApiKey.grant_id, func.count(GatewayApiKey.id))
        .filter(GatewayApiKey.grant_id.isnot(None))
        .group_by(GatewayApiKey.grant_id)
        .all()
    )
    keys_cnt_map = {int(gid): int(cnt) for gid, cnt in keys_cnt_rows}
    return [
        _serialize_admin_grant(
            g,
            assigned_accounts=accs_by_gid.get(g.id, []),
            keys_count=keys_cnt_map.get(g.id, 0),
            policy=policy,
            stats_map=stats_map,
            usage=compute_grant_usage_stats(db, g.id),
        )
        for g in grants
    ]


@router.post("/grants")
def create_share_grant(
    payload: ShareGrantCreateRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if payload.locked_strategy not in VALID_GATEWAY_STRATEGIES:
        raise HTTPException(status_code=400, detail="不支持的调度策略")
    stier = (payload.locked_service_tier or "auto").strip().lower()
    if stier == "fast":
        stier = "priority"
    if stier not in VALID_SERVICE_TIERS:
        raise HTTPException(status_code=400, detail="不支持的 Fast 档位")

    raw_tok, prefix, tok_hash = generate_share_grant_token()
    allowed_clean = [m.strip() for m in (payload.locked_allowed_models or []) if m.strip()]
    grant = SiwcShareGrant(
        name=payload.name.strip()[:128],
        token_prefix=prefix,
        token_hash=tok_hash,
        token_enc=get_crypto().encrypt(raw_tok),
        enabled=True,
        expires_at=_parse_iso_dt(payload.expires_at),
        notes=(payload.notes or "").strip() or None,
        locked_strategy=payload.locked_strategy,
        locked_service_tier=stier,
        locked_expose_fast_models=payload.locked_expose_fast_models,
        locked_use_account_proxy=payload.locked_use_account_proxy,
        locked_rpm_limit=payload.locked_rpm_limit,
        locked_tpm_limit=payload.locked_tpm_limit,
        locked_daily_token_limit=payload.locked_daily_token_limit,
        locked_total_token_limit=payload.locked_total_token_limit,
        locked_daily_usd_limit=payload.locked_daily_usd_limit,
        locked_total_usd_limit=payload.locked_total_usd_limit,
        locked_allowed_models_json=json.dumps(allowed_clean, ensure_ascii=False) if allowed_clean else None,
        max_api_keys=payload.max_api_keys,
    )
    db.add(grant)
    db.flush()

    assigned: list[SiwcPoolAccount] = []
    if payload.pool_account_ids:
        targets = db.query(SiwcPoolAccount).filter(SiwcPoolAccount.id.in_(payload.pool_account_ids)).all()
        for acc in targets:
            acc.assigned_grant_id = grant.id
            acc.updated_at = utcnow()
            assigned.append(acc)

    db.commit()
    db.refresh(grant)
    write_log(db, "system", f"创建专属分发令牌「{grant.name}」，独立分配 {len(assigned)} 个号池账号（已移出公共池）")
    return {
        "share_token": raw_tok,
        "share_path": f"/share?token={raw_tok}",
        "grant": _serialize_admin_grant(grant, assigned_accounts=assigned, keys_count=0, policy=get_pool_policy(db)),
    }


@router.patch("/grants/{grant_id}")
def update_share_grant(
    grant_id: int,
    payload: ShareGrantUpdateRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    grant = db.get(SiwcShareGrant, grant_id)
    if grant is None:
        raise HTTPException(status_code=404, detail="分发令牌不存在")

    if payload.name is not None:
        grant.name = payload.name.strip()[:128] or grant.name
    if payload.enabled is not None:
        grant.enabled = payload.enabled
    if payload.expires_at is not None:
        grant.expires_at = _parse_iso_dt(payload.expires_at)
    if payload.notes is not None:
        grant.notes = payload.notes.strip() or None
    if payload.locked_strategy is not None:
        if payload.locked_strategy not in VALID_GATEWAY_STRATEGIES:
            raise HTTPException(status_code=400, detail="不支持的调度策略")
        grant.locked_strategy = payload.locked_strategy
    if payload.locked_service_tier is not None:
        stier = payload.locked_service_tier.strip().lower()
        if stier == "fast":
            stier = "priority"
        if stier not in VALID_SERVICE_TIERS:
            raise HTTPException(status_code=400, detail="不支持的 Fast 档位")
        grant.locked_service_tier = stier
    if payload.locked_expose_fast_models is not None:
        grant.locked_expose_fast_models = payload.locked_expose_fast_models
    if payload.locked_use_account_proxy is not None:
        grant.locked_use_account_proxy = payload.locked_use_account_proxy
    if payload.locked_rpm_limit is not None:
        grant.locked_rpm_limit = payload.locked_rpm_limit
    if payload.locked_tpm_limit is not None:
        grant.locked_tpm_limit = payload.locked_tpm_limit
    if payload.locked_daily_token_limit is not None:
        grant.locked_daily_token_limit = payload.locked_daily_token_limit
    if payload.locked_total_token_limit is not None:
        grant.locked_total_token_limit = payload.locked_total_token_limit
    if payload.locked_daily_usd_limit is not None:
        grant.locked_daily_usd_limit = payload.locked_daily_usd_limit
    if payload.locked_total_usd_limit is not None:
        grant.locked_total_usd_limit = payload.locked_total_usd_limit
    if payload.locked_allowed_models is not None:
        allowed_clean = [m.strip() for m in payload.locked_allowed_models if m.strip()]
        grant.locked_allowed_models_json = json.dumps(allowed_clean, ensure_ascii=False) if allowed_clean else None
    if payload.max_api_keys is not None:
        grant.max_api_keys = payload.max_api_keys

    if payload.pool_account_ids is not None:
        desired = set(payload.pool_account_ids)
        # Release accounts removed from this grant back to public pool
        prev_accs = db.query(SiwcPoolAccount).filter(SiwcPoolAccount.assigned_grant_id == grant.id).all()
        for a in prev_accs:
            if a.id not in desired:
                a.assigned_grant_id = None
                a.updated_at = utcnow()
        # Assign newly selected accounts to this grant
        if desired:
            for a in db.query(SiwcPoolAccount).filter(SiwcPoolAccount.id.in_(list(desired))).all():
                a.assigned_grant_id = grant.id
                a.updated_at = utcnow()

    grant.updated_at = utcnow()
    _sync_grant_locked_policy_to_keys(db, grant)
    db.commit()
    db.refresh(grant)
    assigned = db.query(SiwcPoolAccount).filter(SiwcPoolAccount.assigned_grant_id == grant.id).all()
    kcnt = db.query(GatewayApiKey).filter(GatewayApiKey.grant_id == grant.id).count()
    return _serialize_admin_grant(grant, assigned_accounts=assigned, keys_count=kcnt, policy=get_pool_policy(db))


@router.post("/grants/{grant_id}/reset-token")
def reset_share_grant_token(grant_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    grant = db.get(SiwcShareGrant, grant_id)
    if grant is None:
        raise HTTPException(status_code=404, detail="分发令牌不存在")
    raw_tok, prefix, tok_hash = generate_share_grant_token()
    grant.token_prefix = prefix
    grant.token_hash = tok_hash
    grant.token_enc = get_crypto().encrypt(raw_tok)
    grant.updated_at = utcnow()
    db.commit()
    db.refresh(grant)
    assigned = db.query(SiwcPoolAccount).filter(SiwcPoolAccount.assigned_grant_id == grant.id).all()
    kcnt = db.query(GatewayApiKey).filter(GatewayApiKey.grant_id == grant.id).count()
    write_log(db, "system", f"重置专属分发令牌「{grant.name}」")
    return {
        "share_token": raw_tok,
        "share_path": f"/share?token={raw_tok}",
        "grant": _serialize_admin_grant(grant, assigned_accounts=assigned, keys_count=kcnt, policy=get_pool_policy(db)),
    }


@router.delete("/grants/{grant_id}")
def delete_share_grant(grant_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    grant = db.get(SiwcShareGrant, grant_id)
    if grant is None:
        raise HTTPException(status_code=404, detail="分发令牌不存在")
    name = grant.name
    # Release assigned accounts cleanly back to public pool
    released = 0
    for a in db.query(SiwcPoolAccount).filter(SiwcPoolAccount.assigned_grant_id == grant.id).all():
        a.assigned_grant_id = None
        a.updated_at = utcnow()
        released += 1
    db.query(GatewayApiKey).filter(GatewayApiKey.grant_id == grant.id).delete(synchronize_session=False)
    db.delete(grant)
    db.commit()
    write_log(db, "system", f"删除专属分发「{name}」，已释放 {released} 个账号回公共号池")
    return {"ok": True, "deleted_id": grant_id, "released_accounts": released}
