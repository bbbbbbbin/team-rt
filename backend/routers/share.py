from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from fastapi import APIRouter, Cookie, Depends, Header, HTTPException, Query, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

from backend.crypto import dt_to_iso, utcnow
from backend.database import SessionLocal, get_db
from backend.models import GatewayApiKey, GatewayRequestLog, SiwcPoolAccount, SiwcShareGrant
from backend.services.gateway_service import (
    aggregate_pool_models,
    build_account_log_stats_map,
    calc_tokens_per_sec,
    chat_completions_to_responses_payload,
    check_share_grant_usd_budget,
    compute_account_quota_estimation,
    compute_grant_usage_stats,
    compute_pool_health_report,
    extract_usage_tokens,
    generate_gateway_api_key,
    get_pool_policy,
    hash_gateway_api_key,
    open_gateway_responses_stream,
    parse_allowed_models,
    parse_model_aliases,
    record_gateway_outcome,
    resolve_model_and_service_tier,
    scheduler_state,
)
from backend.services.siwc_service import SiwcUpstreamError, parse_cached_models, sync_pool_account_quota

router = APIRouter(prefix="/api/share", tags=["share-portal"])

SHARE_COOKIE_NAME = "team_rt_share_token"
SHARE_QUOTA_SYNC_COOLDOWN_SEC = 60
_SHARE_QUOTA_SYNC_LAST_TS: dict[int, float] = {}


def _mask_email(email: str | None) -> str:
    s = (email or "").strip()
    if "@" not in s:
        return s[:3] + "***" if len(s) > 3 else s
    local, dom = s.split("@", 1)
    head = local[:2] if len(local) >= 2 else local[:1]
    return f"{head}***@{dom}"


def _extract_raw_share_token(
    x_share_token: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    cookie_token: str | None = Cookie(default=None, alias=SHARE_COOKIE_NAME),
) -> str:
    if x_share_token and x_share_token.strip():
        return x_share_token.strip()
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    if cookie_token and cookie_token.strip():
        return cookie_token.strip()
    return ""


def _resolve_active_grant(db: Session, raw_token: str) -> SiwcShareGrant:
    if not raw_token:
        raise HTTPException(status_code=401, detail="缺少专属分发令牌")
    tok_hash = hash_gateway_api_key(raw_token)
    grant = db.query(SiwcShareGrant).filter(SiwcShareGrant.token_hash == tok_hash).first()
    if grant is None:
        raise HTTPException(status_code=401, detail="分发令牌无效或已被管理员重置")
    if not grant.enabled:
        raise HTTPException(status_code=403, detail="该分发令牌已被管理员停用")
    if grant.expires_at is not None and grant.expires_at <= utcnow():
        raise HTTPException(status_code=403, detail="该分发令牌已过期")
    return grant


def require_share_grant(
    raw_token: str = Depends(_extract_raw_share_token),
    db: Session = Depends(get_db),
) -> SiwcShareGrant:
    return _resolve_active_grant(db, raw_token)


class ShareAuthRequest(BaseModel):
    token: str = Field(..., min_length=6)


class ShareKeyCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    sticky_ttl_seconds: int = Field(default=600, ge=0, le=3600)
    model_aliases: dict[str, str] = Field(default_factory=dict)


class ShareKeyUpdateRequest(BaseModel):
    name: str | None = None
    enabled: bool | None = None
    model_aliases: dict[str, str] | None = None


class SharePlaygroundRequest(BaseModel):
    model: str
    prompt: str
    system_prompt: str | None = None
    reasoning_effort: str | None = None
    pool_account_id: int | None = None
    fast_mode: bool = False


def _serialize_share_grant_public(grant: SiwcShareGrant) -> dict[str, Any]:
    return {
        "id": grant.id,
        "name": grant.name,
        "token_prefix": grant.token_prefix,
        "enabled": bool(grant.enabled),
        "expires_at": dt_to_iso(grant.expires_at),
        "notes": grant.notes,
        "max_api_keys": grant.max_api_keys,
        "locked_policy": {
            "strategy": grant.locked_strategy,
            "service_tier": grant.locked_service_tier,
            "expose_fast_models": bool(grant.locked_expose_fast_models),
            "use_account_proxy": bool(grant.locked_use_account_proxy),
            "rpm_limit": grant.locked_rpm_limit,
            "tpm_limit": grant.locked_tpm_limit,
            "daily_token_limit": grant.locked_daily_token_limit,
            "total_token_limit": grant.locked_total_token_limit,
            "daily_usd_limit": float(getattr(grant, "locked_daily_usd_limit", 0.0) or 0.0),
            "total_usd_limit": float(getattr(grant, "locked_total_usd_limit", 0.0) or 0.0),
            "allowed_models": parse_allowed_models(grant.locked_allowed_models_json),
        },
        "created_at": dt_to_iso(grant.created_at),
    }


def _serialize_share_account_redacted(
    acc: SiwcPoolAccount,
    *,
    recent_stats: dict[str, Any] | None = None,
    pool_avg_pct_per_req: float = 0.0,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Strictly redacted read-only pool account view for a dedicated share recipient."""
    models = parse_cached_models(acc)
    listed = [m["slug"] for m in models if m.get("visibility") == "list"]
    rec = recent_stats or {}
    est = compute_account_quota_estimation(acc, rec, pool_avg_pct_per_req=pool_avg_pct_per_req, policy=policy)
    tot_in = acc.total_input_tokens or 0
    tot_cached = getattr(acc, "total_cached_tokens", 0) or 0
    return {
        "id": acc.id,
        "label": acc.label or f"专属账号 #{acc.id}",
        "masked_email": _mask_email(acc.siwc_email),
        "workspace_name": acc.workspace_name,
        "status": acc.status,
        "cooldown_until": dt_to_iso(acc.cooldown_until),
        "allow_fast_mode": bool(getattr(acc, "allow_fast_mode", True)),
        "inflight": scheduler_state.get_inflight(acc.id),
        "max_concurrency": acc.max_concurrency,
        "models_count": len(models),
        "listed_models": listed,
        "quota_primary_used_pct": acc.quota_primary_used_pct,
        "quota_primary_reset_at": dt_to_iso(acc.quota_primary_reset_at),
        "quota_secondary_used_pct": acc.quota_secondary_used_pct,
        "quota_secondary_reset_at": dt_to_iso(acc.quota_secondary_reset_at),
        "quota_limit_reached": bool(acc.quota_limit_reached),
        "quota_synced_at": dt_to_iso(acc.quota_synced_at),
        "quota_estimate": est,
        "total_requests": acc.total_requests,
        "total_input_tokens": tot_in,
        "total_cached_tokens": tot_cached,
        "cache_hit_rate_total": round(tot_cached * 100.0 / tot_in, 1) if tot_in > 0 else 0.0,
        "total_output_tokens": acc.total_output_tokens,
        "total_cost_usd": round((getattr(acc, "total_cost_usd_micros", 0) or 0) / 1_000_000.0, 3),
        "recent_24h": {
            "requests": int(rec.get("req_24h") or 0),
            "success_rate": rec.get("success_rate_24h"),
            "avg_latency_ms": rec.get("avg_latency_24h"),
            "avg_ttft_ms": rec.get("avg_ttft_24h"),
            "cache_hit_rate": rec.get("cache_hit_rate_24h"),
            "est_cost_usd": rec.get("est_cost_usd_24h", 0.0),
        },
        "last_probe_latency_ms": acc.last_probe_latency_ms,
        "last_used_at": dt_to_iso(acc.last_used_at),
    }


def _serialize_share_key(gk: GatewayApiKey) -> dict[str, Any]:
    tot_in = gk.total_input_tokens or 0
    tot_cached = getattr(gk, "total_cached_tokens", 0) or 0
    return {
        "id": gk.id,
        "name": gk.name,
        "key_prefix": gk.key_prefix,
        "enabled": bool(gk.enabled),
        "sticky_ttl_seconds": gk.sticky_ttl_seconds,
        "model_aliases": parse_model_aliases(gk.model_aliases_json),
        "total_requests": gk.total_requests,
        "total_input_tokens": tot_in,
        "total_cached_tokens": tot_cached,
        "cache_hit_rate": round(tot_cached * 100.0 / tot_in, 1) if tot_in > 0 else 0.0,
        "total_output_tokens": gk.total_output_tokens,
        "total_cost_usd": round((getattr(gk, "total_cost_usd_micros", 0) or 0) / 1_000_000.0, 3),
        "last_used_at": dt_to_iso(gk.last_used_at),
        "created_at": dt_to_iso(gk.created_at),
    }


@router.post("/auth")
def share_portal_login(
    payload: ShareAuthRequest,
    response: Response,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    raw = payload.token.strip()
    grant = _resolve_active_grant(db, raw)
    grant.last_accessed_at = utcnow()
    db.commit()
    response.set_cookie(
        key=SHARE_COOKIE_NAME,
        value=raw,
        httponly=True,
        samesite="lax",
        max_age=30 * 86400,
    )
    return {"ok": True, "grant": _serialize_share_grant_public(grant)}


@router.post("/logout")
def share_portal_logout(response: Response) -> dict[str, Any]:
    response.delete_cookie(SHARE_COOKIE_NAME)
    return {"ok": True}


@router.get("/me")
def share_portal_overview(
    grant: SiwcShareGrant = Depends(require_share_grant),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = get_pool_policy(db)
    stats_map, pool_avg_pct = build_account_log_stats_map(db, policy=policy)
    accs = (
        db.query(SiwcPoolAccount)
        .filter(SiwcPoolAccount.assigned_grant_id == grant.id)
        .order_by(SiwcPoolAccount.priority.asc(), SiwcPoolAccount.id.asc())
        .all()
    )
    health = compute_pool_health_report(db, grant_id=grant.id)
    models = aggregate_pool_models(
        db,
        grant_id=grant.id,
        expose_fast_models=bool(grant.locked_expose_fast_models),
        allowed_models=parse_allowed_models(grant.locked_allowed_models_json),
    )
    keys = (
        db.query(GatewayApiKey)
        .filter(GatewayApiKey.grant_id == grant.id)
        .order_by(GatewayApiKey.id.desc())
        .all()
    )
    usage = compute_grant_usage_stats(db, grant.id)
    last_sync_ts = _SHARE_QUOTA_SYNC_LAST_TS.get(grant.id, 0.0)
    sync_cd_rem = max(0, int(SHARE_QUOTA_SYNC_COOLDOWN_SEC - (time.monotonic() - last_sync_ts)))
    return {
        "grant": _serialize_share_grant_public(grant),
        "health": health,
        "usage": usage,
        "quota_sync_cooldown_remaining": sync_cd_rem,
        "accounts": [
            _serialize_share_account_redacted(
                a, recent_stats=stats_map.get(a.id), pool_avg_pct_per_req=pool_avg_pct, policy=policy
            )
            for a in accs
        ],
        "models": models,
        "keys": [_serialize_share_key(k) for k in keys],
    }


@router.post("/sync-quota")
async def share_sync_quota(
    grant: SiwcShareGrant = Depends(require_share_grant),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Rate-limited (60s per grant) real-time 5h/7d wham quota sync strictly scoped to this grant's accounts."""
    now_m = time.monotonic()
    last_m = _SHARE_QUOTA_SYNC_LAST_TS.get(grant.id, 0.0)
    elapsed = now_m - last_m
    if elapsed < SHARE_QUOTA_SYNC_COOLDOWN_SEC:
        wait_s = max(1, int(SHARE_QUOTA_SYNC_COOLDOWN_SEC - elapsed))
        raise HTTPException(status_code=429, detail=f"额度刷新过于频繁，请 {wait_s} 秒后再试")

    _SHARE_QUOTA_SYNC_LAST_TS[grant.id] = now_m
    ids = [
        a.id
        for a in db.query(SiwcPoolAccount)
        .filter(
            SiwcPoolAccount.assigned_grant_id == grant.id,
            SiwcPoolAccount.account_id.isnot(None),
            SiwcPoolAccount.status != "disabled",
        )
        .all()
    ]
    if not ids:
        return {"ok": True, "total": 0, "succeeded": 0, "cooldown_seconds": SHARE_QUOTA_SYNC_COOLDOWN_SEC}

    sem = asyncio.Semaphore(2)

    async def _one(pid: int) -> bool:
        async with sem:
            wdb = SessionLocal()
            try:
                r = await sync_pool_account_quota(wdb, pid)
                return bool(r.get("ok"))
            except Exception:
                return False
            finally:
                wdb.close()

    res = await asyncio.gather(*(_one(pid) for pid in ids))
    ok_cnt = sum(1 for x in res if x)
    return {
        "ok": True,
        "total": len(ids),
        "succeeded": ok_cnt,
        "cooldown_seconds": SHARE_QUOTA_SYNC_COOLDOWN_SEC,
    }


@router.get("/keys")
def share_list_keys(
    grant: SiwcShareGrant = Depends(require_share_grant),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    rows = (
        db.query(GatewayApiKey)
        .filter(GatewayApiKey.grant_id == grant.id)
        .order_by(GatewayApiKey.id.desc())
        .all()
    )
    return [_serialize_share_key(k) for k in rows]


@router.post("/keys")
def share_create_key(
    payload: ShareKeyCreateRequest,
    grant: SiwcShareGrant = Depends(require_share_grant),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    existing_cnt = db.query(GatewayApiKey).filter(GatewayApiKey.grant_id == grant.id).count()
    if existing_cnt >= max(1, grant.max_api_keys or 3):
        raise HTTPException(status_code=400, detail=f"已达到管理员限制的最大 API Key 数量上限 ({grant.max_api_keys})")

    raw_key, prefix, key_hash = generate_gateway_api_key()
    gk = GatewayApiKey(
        grant_id=grant.id,
        name=payload.name.strip()[:128],
        key_prefix=prefix,
        key_hash=key_hash,
        # Strictly locked to admin ShareGrant policy (cannot be tampered by user)
        group_name="",
        strategy=grant.locked_strategy,
        sticky_ttl_seconds=payload.sticky_ttl_seconds,
        use_account_proxy=bool(grant.locked_use_account_proxy),
        default_service_tier=grant.locked_service_tier,
        expose_fast_models=bool(grant.locked_expose_fast_models),
        allowed_models_json=grant.locked_allowed_models_json,
        rpm_limit=grant.locked_rpm_limit,
        tpm_limit=grant.locked_tpm_limit,
        daily_token_limit=grant.locked_daily_token_limit,
        total_token_limit=grant.locked_total_token_limit,
        expires_at=grant.expires_at,
        model_aliases_json=json.dumps(payload.model_aliases, ensure_ascii=False) if payload.model_aliases else None,
        enabled=True,
    )
    db.add(gk)
    db.commit()
    db.refresh(gk)
    return {"api_key": raw_key, "key": _serialize_share_key(gk)}


@router.patch("/keys/{key_id}")
def share_update_key(
    key_id: int,
    payload: ShareKeyUpdateRequest,
    grant: SiwcShareGrant = Depends(require_share_grant),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    gk = db.get(GatewayApiKey, key_id)
    if gk is None or gk.grant_id != grant.id:
        raise HTTPException(status_code=404, detail="API Key 不存在")
    if payload.name is not None:
        gk.name = payload.name.strip()[:128] or gk.name
    if payload.enabled is not None:
        gk.enabled = payload.enabled
    if payload.model_aliases is not None:
        gk.model_aliases_json = json.dumps(payload.model_aliases, ensure_ascii=False) if payload.model_aliases else None
    gk.updated_at = utcnow()
    db.commit()
    db.refresh(gk)
    return _serialize_share_key(gk)


@router.delete("/keys/{key_id}")
def share_delete_key(
    key_id: int,
    grant: SiwcShareGrant = Depends(require_share_grant),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    gk = db.get(GatewayApiKey, key_id)
    if gk is None or gk.grant_id != grant.id:
        raise HTTPException(status_code=404, detail="API Key 不存在")
    db.delete(gk)
    db.commit()
    return {"ok": True, "deleted_id": key_id}


@router.post("/playground/stream")
async def share_playground_stream(
    payload: SharePlaygroundRequest,
    grant: SiwcShareGrant = Depends(require_share_grant),
    db: Session = Depends(get_db),
):
    """Streaming SSE playground strictly isolated to this ShareGrant's assigned accounts & locked policies."""
    model = payload.model.strip()
    prompt = payload.prompt.strip()
    if not model or not prompt:
        raise HTTPException(status_code=400, detail="模型和提示词不能为空")

    # Enforce admin-locked daily & total USD budget caps on personal playground too
    usd_block = check_share_grant_usd_budget(db, grant)
    if usd_block is not None:
        raise HTTPException(status_code=usd_block[0], detail=usd_block[2])

    # Enforce admin-locked allowed models whitelist
    allowed = parse_allowed_models(grant.locked_allowed_models_json)
    req_tier = "priority" if payload.fast_mode else None
    upstream_model, eff_tier, _is_fast = resolve_model_and_service_tier(
        model,
        {},
        request_service_tier=req_tier,
        key_default_service_tier=grant.locked_service_tier or "auto",
    )
    if allowed:
        al_set = {m.strip().lower() for m in allowed}
        if model.lower() not in al_set and upstream_model.lower() not in al_set:
            raise HTTPException(status_code=403, detail=f"管理员已锁定允许模型范围，当前不可调用 '{model}'")

    # If recipient picked a specific assigned account, verify it belongs to THIS grant
    forced_id = payload.pool_account_id
    if forced_id is not None:
        target = db.get(SiwcPoolAccount, forced_id)
        if target is None or target.assigned_grant_id != grant.id:
            raise HTTPException(status_code=403, detail="无权指定非本人分配的号池账号")

    messages: list[dict[str, Any]] = []
    if payload.system_prompt and payload.system_prompt.strip():
        messages.append({"role": "system", "content": payload.system_prompt.strip()})
    messages.append({"role": "user", "content": prompt})

    req_body: dict[str, Any] = {"model": model, "messages": messages}
    if payload.reasoning_effort and payload.reasoning_effort.strip():
        req_body["reasoning_effort"] = payload.reasoning_effort.strip()
    upstream_payload = chat_completions_to_responses_payload(req_body, upstream_model, service_tier=eff_tier)

    t0 = time.perf_counter()
    try:
        stream_handle = await open_gateway_responses_stream(
            payload=upstream_payload,
            strategy=grant.locked_strategy or "quota_aware",
            use_account_proxy=bool(grant.locked_use_account_proxy),
            forced_pool_account_id=forced_id,
            grant_id=grant.id,
        )
    except SiwcUpstreamError as exc:
        el = int((time.perf_counter() - t0) * 1000)
        record_gateway_outcome(
            api_key_id=None,
            pool_account_id=forced_id,
            endpoint="/share/playground",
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

    async def _sse_gen():
        in_tok = 0
        cached_tok = 0
        out_tok = 0
        ttft_ms: int | None = None
        err_code: str | None = None
        err_msg: str | None = None
        status_code = 200
        try:
            meta = {
                "pool_account_id": stream_handle.pool_account_id,
                "pool_label": stream_handle.pool_label,
                "model": upstream_model,
                "service_tier": stream_handle.effective_service_tier,
                "failover_attempts": stream_handle.failover_attempts,
            }
            yield f"event: meta\ndata: {json.dumps(meta, ensure_ascii=False)}\n\n"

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
                        yield f"event: delta\ndata: {json.dumps({'text': delta}, ensure_ascii=False)}\n\n"
                elif etype in {"response.reasoning_summary_text.delta", "response.reasoning_text.delta"}:
                    delta = str(ev.get("delta") or "")
                    if delta:
                        if ttft_ms is None:
                            ttft_ms = int((time.perf_counter() - t0) * 1000)
                        yield f"event: reasoning\ndata: {json.dumps({'text': delta}, ensure_ascii=False)}\n\n"
                elif etype == "response.completed":
                    resp_obj = ev.get("response") or {}
                    in_tok, cached_tok, out_tok = extract_usage_tokens(resp_obj.get("usage"))
                elif etype in {"error", "response.failed"}:
                    err = ev.get("error") or (ev.get("response") or {}).get("error") or {}
                    status_code = 400
                    err_code = str(err.get("code") or "upstream_error")
                    err_msg = str(err.get("message") or "上游返回错误")
                    yield f"event: error\ndata: {json.dumps({'code': err_code, 'message': err_msg}, ensure_ascii=False)}\n\n"

            el = int((time.perf_counter() - t0) * 1000)
            gen_sec = max(0.05, (el - (ttft_ms or 0)) / 1000.0) if out_tok > 0 else 0.0
            tps = round(out_tok / gen_sec, 1) if gen_sec > 0 and out_tok > 0 else 0.0
            done_payload = {
                "pool_account_id": stream_handle.pool_account_id,
                "pool_label": stream_handle.pool_label,
                "service_tier": stream_handle.effective_service_tier,
                "latency_ms": el,
                "ttft_ms": ttft_ms,
                "tokens_per_sec": tps,
                "input_tokens": in_tok,
                "cached_tokens": cached_tok,
                "output_tokens": out_tok,
            }
            yield f"event: done\ndata: {json.dumps(done_payload, ensure_ascii=False)}\n\n"
        finally:
            await stream_handle.close()
            el = int((time.perf_counter() - t0) * 1000)
            record_gateway_outcome(
                api_key_id=None,
                pool_account_id=stream_handle.pool_account_id,
                endpoint="/share/playground",
                requested_model=model,
                upstream_model=upstream_model,
                service_tier=stream_handle.effective_service_tier,
                stream=True,
                status_code=status_code,
                latency_ms=el,
                ttft_ms=ttft_ms,
                failover_attempts=stream_handle.failover_attempts,
                input_tokens=in_tok,
                cached_tokens=cached_tok,
                output_tokens=out_tok,
                error_code=err_code,
                error_message=err_msg,
                ratelimit_headers=stream_handle.ratelimit_headers,
            )

    return StreamingResponse(
        _sse_gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Content-Encoding": "identity",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/logs")
def share_list_logs(
    limit: int = Query(default=60, ge=1, le=200),
    grant: SiwcShareGrant = Depends(require_share_grant),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    keys = db.query(GatewayApiKey).filter(GatewayApiKey.grant_id == grant.id).all()
    key_map = {k.id: k.name for k in keys}
    assigned_accs = db.query(SiwcPoolAccount).filter(SiwcPoolAccount.assigned_grant_id == grant.id).all()
    acc_labels = {a.id: (a.label or f"专属账号 #{a.id}") for a in assigned_accs}

    conds = []
    if key_map:
        conds.append(GatewayRequestLog.api_key_id.in_(list(key_map.keys())))
    if acc_labels:
        conds.append(
            (GatewayRequestLog.api_key_id.is_(None))
            & (GatewayRequestLog.endpoint == "/share/playground")
            & (GatewayRequestLog.pool_account_id.in_(list(acc_labels.keys())))
        )
    if not conds:
        return []
    rows = (
        db.query(GatewayRequestLog)
        .filter(or_(*conds))
        .order_by(GatewayRequestLog.id.desc())
        .limit(limit)
        .all()
    )
    return [
        {
            "id": r.id,
            "api_key_name": key_map.get(r.api_key_id, "专属测试台" if r.api_key_id is None else "-"),
            "pool_label": acc_labels.get(r.pool_account_id, "-"),
            "endpoint": r.endpoint,
            "requested_model": r.requested_model,
            "upstream_model": r.upstream_model,
            "service_tier": r.service_tier or "default",
            "stream": bool(r.stream),
            "status_code": r.status_code,
            "latency_ms": r.latency_ms,
            "ttft_ms": r.ttft_ms,
            "tokens_per_sec": calc_tokens_per_sec(r.output_tokens, r.latency_ms, r.ttft_ms, stream=bool(r.stream)),
            "input_tokens": r.input_tokens,
            "cached_tokens": getattr(r, "cached_tokens", 0) or 0,
            "output_tokens": r.output_tokens,
            "est_cost_usd": round((getattr(r, "est_cost_usd_micros", 0) or 0) / 1_000_000.0, 4),
            "error_code": r.error_code,
            "error_message": (r.error_message or "")[:240] if r.error_message else None,
            "created_at": dt_to_iso(r.created_at),
        }
        for r in rows
    ]
