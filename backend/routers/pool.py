from __future__ import annotations

import asyncio
from datetime import timedelta
import json
import secrets
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.crypto import dt_to_iso, get_crypto, utcnow
from backend.database import SessionLocal, get_db
from backend.models import Account, GatewayApiKey, GatewayRequestLog, SiwcPoolAccount, SiwcTask, Team, TeamMember
from backend.routers.auth import require_admin
from backend.services.gateway_service import (
    VALID_GATEWAY_STRATEGIES,
    VALID_SERVICE_TIERS,
    aggregate_pool_models,
    build_account_log_stats_map,
    chat_completions_to_responses_payload,
    compute_account_quota_estimation,
    compute_pool_health_report,
    consume_responses_stream_to_object,
    generate_gateway_api_key,
    open_gateway_responses_stream,
    parse_model_aliases,
    record_gateway_outcome,
    resolve_model_and_service_tier,
    scheduler_state,
)
from backend.services.settings_service import get_runtime_settings, open_runtime_proxy, write_log
from backend.services.siwc_service import (
    SIWC_DEFAULT_AGENT_NAME,
    SiwcUpstreamError,
    build_siwc_authorize_url,
    ensure_valid_siwc_access_token,
    exchange_siwc_code_sync,
    generate_siwc_pkce,
    parse_cached_models,
    parse_siwc_callback_input,
    probe_pool_account,
    resolve_pool_account_proxy_context,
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
    strategy: str = "least_inflight"
    sticky_ttl_seconds: int = Field(default=600, ge=0, le=86400)
    use_account_proxy: bool = True
    default_service_tier: str = "auto"  # auto | priority | default
    expose_fast_models: bool = True
    model_aliases: dict[str, str] = Field(default_factory=dict)
    rpm_limit: int = Field(default=0, ge=0, le=10000)


class GatewayKeyUpdateRequest(BaseModel):
    name: str | None = None
    group_name: str | None = None
    strategy: str | None = None
    sticky_ttl_seconds: int | None = Field(default=None, ge=0, le=86400)
    use_account_proxy: bool | None = None
    default_service_tier: str | None = None
    expose_fast_models: bool | None = None
    model_aliases: dict[str, str] | None = None
    rpm_limit: int | None = Field(default=None, ge=0, le=10000)
    enabled: bool | None = None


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
    q_est = compute_account_quota_estimation(acc, rec, pool_avg_pct_per_req=pool_avg_pct_per_req)
    tot_all = (acc.total_requests or 0) + (acc.total_errors or 0)
    sr_total = round((acc.total_requests or 0) * 100.0 / tot_all, 1) if tot_all else 100.0
    return {
        "id": acc.id,
        "account_id": acc.account_id,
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
        "total_input_tokens": acc.total_input_tokens,
        "total_output_tokens": acc.total_output_tokens,
        "recent_24h": {
            "requests": int(rec.get("req_24h") or 0),
            "ok": int(rec.get("ok_24h") or 0),
            "errors": int(rec.get("err_24h") or 0),
            "fast_requests": int(rec.get("fast_req_24h") or 0),
            "tokens": int(rec.get("tok_24h") or 0),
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


def _serialize_gateway_key(gk: GatewayApiKey) -> dict[str, Any]:
    return {
        "id": gk.id,
        "name": gk.name,
        "key_prefix": gk.key_prefix,
        "group_name": gk.group_name,
        "strategy": gk.strategy,
        "sticky_ttl_seconds": gk.sticky_ttl_seconds,
        "use_account_proxy": bool(gk.use_account_proxy),
        "default_service_tier": getattr(gk, "default_service_tier", "auto") or "auto",
        "expose_fast_models": bool(getattr(gk, "expose_fast_models", True)),
        "model_aliases": parse_model_aliases(gk.model_aliases_json),
        "rpm_limit": gk.rpm_limit,
        "enabled": bool(gk.enabled),
        "total_requests": gk.total_requests,
        "total_input_tokens": gk.total_input_tokens,
        "total_output_tokens": gk.total_output_tokens,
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
    models = aggregate_pool_models(db)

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


@router.get("/accounts")
def list_pool_accounts(
    group_name: str = Query(default=""),
    status: str = Query(default=""),
    quota_filter: str = Query(default=""),
    fast_mode: str = Query(default=""),
    search: str = Query(default=""),
    sort_by: str = Query(default="priority"),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    now = utcnow()
    q = db.query(SiwcPoolAccount)
    if group_name.strip():
        q = q.filter(SiwcPoolAccount.group_name == group_name.strip())
    rows = q.order_by(SiwcPoolAccount.priority.asc(), SiwcPoolAccount.id.desc()).all()

    stats_map, pool_avg_pct_per_req = build_account_log_stats_map(db)
    serialized = [
        _serialize_pool_account(r, recent_stats=stats_map.get(r.id), pool_avg_pct_per_req=pool_avg_pct_per_req)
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
    if payload.use_proxy is not None:
        acc.use_proxy = payload.use_proxy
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
    return {**res, "account": _serialize_pool_account(acc) if acc else None}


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
    return {**res, "account": _serialize_pool_account(acc) if acc else None}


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
    return {"total": len(results), "succeeded": ok_cnt, "failed": len(results) - ok_cnt, "results": results}


@router.post("/accounts/batch")
async def batch_operate_pool_accounts(
    payload: PoolAccountBatchRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    action = (payload.action or "").strip().lower()
    valid_actions = {"set_group", "enable", "disable", "reset_cooldown", "delete", "clean_ineligible", "enable_fast", "disable_fast"}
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
    rows = db.query(GatewayApiKey).order_by(GatewayApiKey.id.desc()).all()
    return [_serialize_gateway_key(r) for r in rows]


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
        rpm_limit=payload.rpm_limit,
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
    if payload.rpm_limit is not None:
        gk.rpm_limit = payload.rpm_limit
    if payload.enabled is not None:
        gk.enabled = payload.enabled
    gk.updated_at = utcnow()
    db.commit()
    db.refresh(gk)
    return _serialize_gateway_key(gk)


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
        "failover_attempts": stream_handle.failover_attempts,
        "reply": agg["text"],
        "input_tokens": agg["input_tokens"],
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
                    u = (ev.get("response") or {}).get("usage") or {}
                    in_tok = int(u.get("input_tokens") or 0)
                    out_tok = int(u.get("output_tokens") or 0)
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


@router.get("/logs")
def list_gateway_logs(
    limit: int = Query(default=60, ge=1, le=300),
    status_filter: str = Query(default=""),
    pool_account_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    q = db.query(GatewayRequestLog)
    if status_filter == "ok":
        q = q.filter(GatewayRequestLog.status_code >= 200, GatewayRequestLog.status_code < 300)
    elif status_filter == "error":
        q = q.filter(GatewayRequestLog.status_code >= 400)
    if pool_account_id is not None:
        q = q.filter(GatewayRequestLog.pool_account_id == pool_account_id)
    rows = q.order_by(GatewayRequestLog.id.desc()).limit(limit).all()

    key_names = {k.id: k.name for k in db.query(GatewayApiKey).all()}
    acc_labels = {a.id: (a.label or a.siwc_email or f"#{a.id}") for a in db.query(SiwcPoolAccount).all()}

    return [
        {
            "id": r.id,
            "api_key_id": r.api_key_id,
            "api_key_name": key_names.get(r.api_key_id, "测试台" if r.api_key_id is None else f"Key #{r.api_key_id}"),
            "pool_account_id": r.pool_account_id,
            "pool_label": acc_labels.get(r.pool_account_id, f"#{r.pool_account_id}" if r.pool_account_id else "-"),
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
            "input_tokens": r.input_tokens,
            "output_tokens": r.output_tokens,
            "created_at": dt_to_iso(r.created_at),
        }
        for r in rows
    ]
