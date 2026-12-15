from __future__ import annotations

import json
import secrets
import time
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import GatewayApiKey, SiwcShareGrant
from backend.services.gateway_service import (
    aggregate_pool_models,
    anthropic_messages_to_responses_payload,
    build_anthropic_message_from_response_obj,
    build_chat_completion_from_response_obj,
    chat_completions_to_responses_payload,
    check_api_key_guardrails,
    consume_responses_stream_to_object,
    extract_usage_tokens,
    hash_gateway_api_key,
    normalize_responses_payload,
    open_gateway_responses_stream,
    parse_allowed_models,
    parse_model_aliases,
    record_gateway_outcome,
    resolve_model_and_service_tier,
    scheduler_state,
)
from backend.services.siwc_service import SiwcUpstreamError

router = APIRouter(prefix="/v1", tags=["gateway"])


def _infer_stream_error_status(err_code: str | None) -> int:
    c = (err_code or "").lower()
    if any(k in c for k in ("usage_limit", "rate_limit", "quota", "too_many_requests")):
        return 429
    if any(k in c for k in ("not_eligible", "ineligible", "forbidden", "entitlement")):
        return 403
    if any(k in c for k in ("unauthorized", "invalid_token", "token_revoked", "invalid_grant")):
        return 401
    if any(k in c for k in ("unsupported", "invalid_request", "bad_request", "context_length")):
        return 400
    return 502


def _openai_error_response(status_code: int, message: str, code: str = "gateway_error", err_type: str = "api_error") -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "message": message,
                "type": err_type,
                "param": None,
                "code": code,
            }
        },
    )


def _anthropic_error_response(status_code: int, message: str, err_type: str = "api_error") -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"type": "error", "error": {"type": err_type, "message": message}},
    )


def _resolve_effective_key_policy(db: Session, gk: GatewayApiKey) -> dict[str, Any]:
    """Return effective routing settings for a GatewayApiKey, enforcing admin-locked ShareGrant policy if linked."""
    eff = {
        "grant_id": getattr(gk, "grant_id", None),
        "group_name": gk.group_name,
        "strategy": gk.strategy,
        "default_service_tier": getattr(gk, "default_service_tier", "auto") or "auto",
        "expose_fast_models": bool(getattr(gk, "expose_fast_models", True)),
        "use_account_proxy": bool(gk.use_account_proxy),
        "rpm_limit": gk.rpm_limit or 0,
        "allowed_models": parse_allowed_models(getattr(gk, "allowed_models_json", None)),
    }
    if eff["grant_id"] is not None:
        grant = db.get(SiwcShareGrant, eff["grant_id"])
        if grant is not None:
            eff["group_name"] = ""
            eff["strategy"] = grant.locked_strategy
            eff["default_service_tier"] = grant.locked_service_tier
            eff["expose_fast_models"] = bool(grant.locked_expose_fast_models)
            eff["use_account_proxy"] = bool(grant.locked_use_account_proxy)
            if grant.locked_rpm_limit > 0:
                eff["rpm_limit"] = grant.locked_rpm_limit
            locked_m = parse_allowed_models(grant.locked_allowed_models_json)
            if locked_m:
                eff["allowed_models"] = locked_m
    return eff


def require_gateway_api_key(
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> GatewayApiKey:
    raw = ""
    if authorization and authorization.lower().startswith("bearer "):
        raw = authorization[7:].strip()
    elif x_api_key:
        raw = x_api_key.strip()
    if not raw:
        raise HTTPException(
            status_code=401,
            detail={"error": {"message": "Missing Authorization: Bearer sk-tr-... or x-api-key", "type": "invalid_request_error", "code": "missing_api_key"}},
        )
    key_hash = hash_gateway_api_key(raw)
    gk = db.query(GatewayApiKey).filter(GatewayApiKey.key_hash == key_hash).first()
    if gk is None or not gk.enabled:
        raise HTTPException(
            status_code=401,
            detail={"error": {"message": "Invalid or disabled gateway API key", "type": "invalid_request_error", "code": "invalid_api_key"}},
        )
    eff = _resolve_effective_key_policy(db, gk)
    if not scheduler_state.check_rpm(gk.id, eff["rpm_limit"]):
        raise HTTPException(
            status_code=429,
            detail={"error": {"message": f"Gateway API key RPM limit ({eff['rpm_limit']}/min) exceeded", "type": "rate_limit_error", "code": "rate_limit_exceeded"}},
        )
    blocked = check_api_key_guardrails(db, gk)
    if blocked is not None:
        st_code, err_code, msg = blocked
        raise HTTPException(
            status_code=st_code,
            detail={"error": {"message": msg, "type": "rate_limit_error" if st_code == 429 else "permission_error", "code": err_code}},
        )
    return gk


def _extract_sticky_key(body: dict[str, Any], request: Request, api_key_id: int) -> str | None:
    prev_id = body.get("previous_response_id")
    if isinstance(prev_id, str) and prev_id.strip():
        return f"k{api_key_id}:prev:{prev_id.strip()}"
    cache_key = body.get("prompt_cache_key")
    if isinstance(cache_key, str) and cache_key.strip():
        return f"k{api_key_id}:pc:{cache_key.strip()}"
    sess = request.headers.get("x-session-id") or request.headers.get("x-conversation-id")
    if sess and sess.strip():
        return f"k{api_key_id}:sess:{sess.strip()}"
    return None


@router.get("/models")
def gateway_list_models(
    gk: GatewayApiKey = Depends(require_gateway_api_key),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    aliases = parse_model_aliases(gk.model_aliases_json)
    eff = _resolve_effective_key_policy(db, gk)
    models = aggregate_pool_models(
        db,
        group_name=eff["group_name"],
        aliases=aliases,
        expose_fast_models=eff["expose_fast_models"],
        grant_id=eff["grant_id"],
        allowed_models=eff["allowed_models"],
    )
    return {"object": "list", "data": models}


@router.post("/responses")
async def gateway_responses(
    request: Request,
    gk: GatewayApiKey = Depends(require_gateway_api_key),
    db: Session = Depends(get_db),
):
    t0 = time.perf_counter()
    try:
        body = await request.json()
    except Exception:
        return _openai_error_response(400, "Invalid JSON request body", code="invalid_json", err_type="invalid_request_error")
    if not isinstance(body, dict):
        return _openai_error_response(400, "Request body must be a JSON object", code="invalid_body", err_type="invalid_request_error")

    requested_model = str(body.get("model") or "").strip()
    if not requested_model:
        return _openai_error_response(400, "Missing required field: model", code="missing_model", err_type="invalid_request_error")

    eff = _resolve_effective_key_policy(db, gk)
    aliases = parse_model_aliases(gk.model_aliases_json)
    upstream_model, eff_service_tier, _is_fast = resolve_model_and_service_tier(
        requested_model,
        aliases,
        request_service_tier=body.get("service_tier"),
        key_default_service_tier=eff["default_service_tier"],
    )
    blocked = check_api_key_guardrails(db, gk, requested_model=requested_model, upstream_model=upstream_model)
    if blocked is not None:
        return _openai_error_response(blocked[0], blocked[2], code=blocked[1], err_type="permission_error")

    client_wants_stream = bool(body.get("stream", False))
    payload = normalize_responses_payload(body, upstream_model, service_tier=eff_service_tier)
    sticky_key = _extract_sticky_key(body, request, gk.id)

    try:
        stream_handle = await open_gateway_responses_stream(
            payload=payload,
            group_name=eff["group_name"],
            strategy=eff["strategy"],
            sticky_key=sticky_key,
            sticky_ttl_seconds=gk.sticky_ttl_seconds,
            use_account_proxy=eff["use_account_proxy"],
            grant_id=eff["grant_id"],
        )
    except SiwcUpstreamError as exc:
        el = int((time.perf_counter() - t0) * 1000)
        record_gateway_outcome(
            api_key_id=gk.id,
            pool_account_id=None,
            endpoint="/v1/responses",
            requested_model=requested_model,
            upstream_model=upstream_model,
            stream=client_wants_stream,
            status_code=exc.status_code,
            latency_ms=el,
            error_code=exc.code or exc.category,
            error_message=str(exc),
        )
        return _openai_error_response(exc.status_code, str(exc), code=exc.code or exc.category)

    if client_wants_stream:
        async def _passthrough_sse():
            in_tok = 0
            cached_tok = 0
            out_tok = 0
            ttft_ms: int | None = None
            status_code = 200
            err_code = None
            err_msg = None
            try:
                async for line in stream_handle.line_iter:
                    if line.startswith("data: "):
                        raw = line[6:].strip()
                        if raw and raw != "[DONE]":
                            try:
                                ev = json.loads(raw)
                                etype = ev.get("type")
                                if etype in {"response.output_text.delta", "response.reasoning_summary_text.delta"} and ttft_ms is None:
                                    ttft_ms = int((time.perf_counter() - t0) * 1000)
                                elif etype == "response.completed":
                                    in_tok, cached_tok, out_tok = extract_usage_tokens((ev.get("response") or {}).get("usage"))
                                    resp_id = (ev.get("response") or {}).get("id")
                                    if resp_id:
                                        scheduler_state.set_sticky(
                                            f"k{gk.id}:prev:{resp_id}",
                                            stream_handle.pool_account_id,
                                            gk.sticky_ttl_seconds,
                                        )
                                elif etype in {"error", "response.failed"}:
                                    err = ev.get("error") or (ev.get("response") or {}).get("error") or {}
                                    err_code = str(err.get("code") or "stream_error")
                                    err_msg = str(err.get("message") or "")
                                    status_code = _infer_stream_error_status(err_code)
                            except Exception:
                                pass
                    yield f"{line}\n".encode("utf-8")
            except Exception as exc:
                status_code = 502
                err_code = "stream_interrupted"
                err_msg = str(exc)
            finally:
                await stream_handle.close()
                el = int((time.perf_counter() - t0) * 1000)
                record_gateway_outcome(
                    api_key_id=gk.id,
                    pool_account_id=stream_handle.pool_account_id,
                    endpoint="/v1/responses",
                    requested_model=requested_model,
                    upstream_model=upstream_model,
                    stream=True,
                    status_code=status_code,
                    latency_ms=el,
                    ttft_ms=ttft_ms,
                    service_tier=stream_handle.effective_service_tier,
                    input_tokens=in_tok,
                    cached_tokens=cached_tok,
                    output_tokens=out_tok,
                    failover_attempts=stream_handle.failover_attempts,
                    error_code=err_code,
                    error_message=err_msg,
                    ratelimit_headers=stream_handle.ratelimit_headers,
                )

        return StreamingResponse(
            _passthrough_sse(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Content-Encoding": "identity",
                "X-Accel-Buffering": "no",
                "X-Pool-Account-Id": str(stream_handle.pool_account_id),
                "X-Service-Tier": stream_handle.effective_service_tier,
            },
        )

    # Non-streaming /v1/responses: consume upstream SSE stream and return completed Response JSON
    try:
        agg = await consume_responses_stream_to_object(stream_handle)
    except SiwcUpstreamError as exc:
        el = int((time.perf_counter() - t0) * 1000)
        record_gateway_outcome(
            api_key_id=gk.id,
            pool_account_id=stream_handle.pool_account_id,
            endpoint="/v1/responses",
            requested_model=requested_model,
            upstream_model=upstream_model,
            stream=False,
            status_code=exc.status_code,
            latency_ms=el,
            failover_attempts=stream_handle.failover_attempts,
            error_code=exc.code or exc.category,
            error_message=str(exc),
        )
        return _openai_error_response(exc.status_code, str(exc), code=exc.code or exc.category)

    el = int((time.perf_counter() - t0) * 1000)
    resp_obj = agg["response"] or {
        "id": f"resp_{secrets.token_hex(12)}",
        "object": "response",
        "status": "completed",
        "model": upstream_model,
        "output": [{"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": agg["text"]}]}],
        "usage": {"input_tokens": agg["input_tokens"], "output_tokens": agg["output_tokens"], "total_tokens": agg["input_tokens"] + agg["output_tokens"]},
    }
    if resp_obj.get("id"):
        scheduler_state.set_sticky(
            f"k{gk.id}:prev:{resp_obj['id']}",
            stream_handle.pool_account_id,
            gk.sticky_ttl_seconds,
        )
    record_gateway_outcome(
        api_key_id=gk.id,
        pool_account_id=stream_handle.pool_account_id,
        endpoint="/v1/responses",
        requested_model=requested_model,
        upstream_model=upstream_model,
        stream=False,
        status_code=200,
        latency_ms=el,
        service_tier=stream_handle.effective_service_tier,
        input_tokens=agg["input_tokens"],
        cached_tokens=agg.get("cached_tokens", 0),
        output_tokens=agg["output_tokens"],
        failover_attempts=stream_handle.failover_attempts,
        ratelimit_headers=stream_handle.ratelimit_headers,
    )
    return JSONResponse(
        content=resp_obj,
        headers={
            "X-Pool-Account-Id": str(stream_handle.pool_account_id),
            "X-Service-Tier": stream_handle.effective_service_tier,
        },
    )


@router.post("/chat/completions")
async def gateway_chat_completions(
    request: Request,
    gk: GatewayApiKey = Depends(require_gateway_api_key),
    db: Session = Depends(get_db),
):
    t0 = time.perf_counter()
    try:
        body = await request.json()
    except Exception:
        return _openai_error_response(400, "Invalid JSON request body", code="invalid_json", err_type="invalid_request_error")
    if not isinstance(body, dict):
        return _openai_error_response(400, "Request body must be a JSON object", code="invalid_body", err_type="invalid_request_error")

    requested_model = str(body.get("model") or "").strip()
    if not requested_model:
        return _openai_error_response(400, "Missing required field: model", code="missing_model", err_type="invalid_request_error")

    eff = _resolve_effective_key_policy(db, gk)
    aliases = parse_model_aliases(gk.model_aliases_json)
    upstream_model, eff_service_tier, _is_fast = resolve_model_and_service_tier(
        requested_model,
        aliases,
        request_service_tier=body.get("service_tier"),
        key_default_service_tier=eff["default_service_tier"],
    )
    blocked = check_api_key_guardrails(db, gk, requested_model=requested_model, upstream_model=upstream_model)
    if blocked is not None:
        return _openai_error_response(blocked[0], blocked[2], code=blocked[1], err_type="permission_error")

    client_wants_stream = bool(body.get("stream", False))
    include_usage = bool((body.get("stream_options") or {}).get("include_usage", False)) if isinstance(body.get("stream_options"), dict) else False
    payload = chat_completions_to_responses_payload(body, upstream_model, service_tier=eff_service_tier)
    sticky_key = _extract_sticky_key(body, request, gk.id)

    try:
        stream_handle = await open_gateway_responses_stream(
            payload=payload,
            group_name=eff["group_name"],
            strategy=eff["strategy"],
            sticky_key=sticky_key,
            sticky_ttl_seconds=gk.sticky_ttl_seconds,
            use_account_proxy=eff["use_account_proxy"],
            grant_id=eff["grant_id"],
        )
    except SiwcUpstreamError as exc:
        el = int((time.perf_counter() - t0) * 1000)
        record_gateway_outcome(
            api_key_id=gk.id,
            pool_account_id=None,
            endpoint="/v1/chat/completions",
            requested_model=requested_model,
            upstream_model=upstream_model,
            stream=client_wants_stream,
            status_code=exc.status_code,
            latency_ms=el,
            error_code=exc.code or exc.category,
            error_message=str(exc),
        )
        return _openai_error_response(exc.status_code, str(exc), code=exc.code or exc.category)

    if client_wants_stream:
        async def _translated_chat_sse():
            cmpl_id = f"chatcmpl-{secrets.token_hex(12)}"
            created = int(time.time())
            sent_role = False
            in_tok = 0
            cached_tok = 0
            out_tok = 0
            ttft_ms: int | None = None
            status_code = 200
            err_code = None
            err_msg = None
            tool_indices: dict[str, int] = {}
            saw_tool_call = False

            def _make_chunk(delta: dict[str, Any], finish_reason: str | None = None, usage: dict[str, Any] | None = None) -> bytes:
                obj: dict[str, Any] = {
                    "id": cmpl_id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": requested_model,
                    "choices": [{"index": 0, "delta": delta, "finish_reason": finish_reason}],
                }
                if usage is not None:
                    obj["usage"] = usage
                return f"data: {json.dumps(obj, ensure_ascii=False)}\n\n".encode("utf-8")

            try:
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
                    if etype == "response.created":
                        rid = (ev.get("response") or {}).get("id")
                        if rid:
                            cmpl_id = f"chatcmpl-{rid}"
                    elif etype == "response.output_text.delta":
                        delta_txt = str(ev.get("delta") or "")
                        if delta_txt:
                            if ttft_ms is None:
                                ttft_ms = int((time.perf_counter() - t0) * 1000)
                            d: dict[str, Any] = {"content": delta_txt}
                            if not sent_role:
                                d["role"] = "assistant"
                                sent_role = True
                            yield _make_chunk(d)
                    elif etype == "response.reasoning_summary_text.delta":
                        r_txt = str(ev.get("delta") or "")
                        if r_txt:
                            if ttft_ms is None:
                                ttft_ms = int((time.perf_counter() - t0) * 1000)
                            d = {"reasoning_content": r_txt}
                            if not sent_role:
                                d["role"] = "assistant"
                                sent_role = True
                            yield _make_chunk(d)
                    elif etype == "response.output_item.added":
                        item = ev.get("item") or {}
                        if item.get("type") == "function_call":
                            saw_tool_call = True
                            iid = str(item.get("id") or item.get("call_id") or f"call_{len(tool_indices)}")
                            idx = len(tool_indices)
                            tool_indices[iid] = idx
                            d = {
                                "tool_calls": [
                                    {
                                        "index": idx,
                                        "id": str(item.get("call_id") or iid),
                                        "type": "function",
                                        "function": {"name": str(item.get("name") or ""), "arguments": str(item.get("arguments") or "")},
                                    }
                                ]
                            }
                            if not sent_role:
                                d["role"] = "assistant"
                                sent_role = True
                            yield _make_chunk(d)
                    elif etype == "response.function_call_arguments.delta":
                        iid = str(ev.get("item_id") or "")
                        if iid in tool_indices:
                            yield _make_chunk(
                                {
                                    "tool_calls": [
                                        {
                                            "index": tool_indices[iid],
                                            "function": {"arguments": str(ev.get("delta") or "")},
                                        }
                                    ]
                                }
                            )
                    elif etype == "response.completed":
                        resp_obj = ev.get("response") or {}
                        in_tok, cached_tok, out_tok = extract_usage_tokens(resp_obj.get("usage"))
                        fin = "tool_calls" if saw_tool_call else ("length" if resp_obj.get("status") == "incomplete" else "stop")
                        yield _make_chunk({}, finish_reason=fin)
                        if include_usage:
                            usage_chunk = {
                                "id": cmpl_id,
                                "object": "chat.completion.chunk",
                                "created": created,
                                "model": requested_model,
                                "choices": [],
                                "usage": {
                                    "prompt_tokens": in_tok,
                                    "completion_tokens": out_tok,
                                    "total_tokens": in_tok + out_tok,
                                    "prompt_tokens_details": {"cached_tokens": cached_tok},
                                },
                            }
                            yield f"data: {json.dumps(usage_chunk, ensure_ascii=False)}\n\n".encode("utf-8")
                    elif etype in {"error", "response.failed"}:
                        err = ev.get("error") or (ev.get("response") or {}).get("error") or {}
                        err_code = str(err.get("code") or "stream_error")
                        err_msg = str(err.get("message") or "Upstream error")
                        status_code = _infer_stream_error_status(err_code)
                        yield f"data: {json.dumps({'error': {'message': err_msg, 'code': err_code}}, ensure_ascii=False)}\n\n".encode("utf-8")
                yield b"data: [DONE]\n\n"
            except Exception as exc:
                status_code = 502
                err_code = "stream_interrupted"
                err_msg = str(exc)
            finally:
                await stream_handle.close()
                el = int((time.perf_counter() - t0) * 1000)
                record_gateway_outcome(
                    api_key_id=gk.id,
                    pool_account_id=stream_handle.pool_account_id,
                    endpoint="/v1/chat/completions",
                    requested_model=requested_model,
                    upstream_model=upstream_model,
                    stream=True,
                    status_code=status_code,
                    latency_ms=el,
                    ttft_ms=ttft_ms,
                    service_tier=stream_handle.effective_service_tier,
                    input_tokens=in_tok,
                    cached_tokens=cached_tok,
                    output_tokens=out_tok,
                    failover_attempts=stream_handle.failover_attempts,
                    error_code=err_code,
                    error_message=err_msg,
                    ratelimit_headers=stream_handle.ratelimit_headers,
                )

        return StreamingResponse(
            _translated_chat_sse(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Content-Encoding": "identity",
                "X-Accel-Buffering": "no",
                "X-Pool-Account-Id": str(stream_handle.pool_account_id),
                "X-Service-Tier": stream_handle.effective_service_tier,
            },
        )

    # Non-streaming /v1/chat/completions
    try:
        agg = await consume_responses_stream_to_object(stream_handle)
    except SiwcUpstreamError as exc:
        el = int((time.perf_counter() - t0) * 1000)
        record_gateway_outcome(
            api_key_id=gk.id,
            pool_account_id=stream_handle.pool_account_id,
            endpoint="/v1/chat/completions",
            requested_model=requested_model,
            upstream_model=upstream_model,
            stream=False,
            status_code=exc.status_code,
            latency_ms=el,
            failover_attempts=stream_handle.failover_attempts,
            error_code=exc.code or exc.category,
            error_message=str(exc),
        )
        return _openai_error_response(exc.status_code, str(exc), code=exc.code or exc.category)

    el = int((time.perf_counter() - t0) * 1000)
    chat_json = build_chat_completion_from_response_obj(
        agg["response"],
        requested_model=requested_model,
        collected_text=agg["text"],
        collected_tool_calls=agg["tool_calls"],
    )
    record_gateway_outcome(
        api_key_id=gk.id,
        pool_account_id=stream_handle.pool_account_id,
        endpoint="/v1/chat/completions",
        requested_model=requested_model,
        upstream_model=upstream_model,
        stream=False,
        status_code=200,
        latency_ms=el,
        service_tier=stream_handle.effective_service_tier,
        input_tokens=agg["input_tokens"],
        cached_tokens=agg.get("cached_tokens", 0),
        output_tokens=agg["output_tokens"],
        failover_attempts=stream_handle.failover_attempts,
        ratelimit_headers=stream_handle.ratelimit_headers,
    )
    return JSONResponse(
        content=chat_json,
        headers={
            "X-Pool-Account-Id": str(stream_handle.pool_account_id),
            "X-Service-Tier": stream_handle.effective_service_tier,
        },
    )


# ---------------------------------------------------------------------------
# Anthropic Messages API Compatibility (/v1/messages & /v1/messages/count_tokens)
# Enables direct Claude Code / Anthropic SDK usage backed by SIWC Pool!
# ---------------------------------------------------------------------------

@router.post("/messages/count_tokens")
async def gateway_anthropic_count_tokens(
    request: Request,
    _gk: GatewayApiKey = Depends(require_gateway_api_key),
):
    try:
        body = await request.json()
    except Exception:
        return _anthropic_error_response(400, "Invalid JSON request body", err_type="invalid_request_error")
    raw_len = len(json.dumps(body, ensure_ascii=False))
    return {"input_tokens": max(1, raw_len // 4)}


@router.post("/messages")
async def gateway_anthropic_messages(
    request: Request,
    gk: GatewayApiKey = Depends(require_gateway_api_key),
    db: Session = Depends(get_db),
):
    t0 = time.perf_counter()
    try:
        body = await request.json()
    except Exception:
        return _anthropic_error_response(400, "Invalid JSON request body", err_type="invalid_request_error")
    if not isinstance(body, dict):
        return _anthropic_error_response(400, "Request body must be a JSON object", err_type="invalid_request_error")

    requested_model = str(body.get("model") or "").strip()
    if not requested_model:
        return _anthropic_error_response(400, "Missing required field: model", err_type="invalid_request_error")

    eff = _resolve_effective_key_policy(db, gk)
    aliases = parse_model_aliases(gk.model_aliases_json)
    upstream_model, eff_service_tier, _is_fast = resolve_model_and_service_tier(
        requested_model,
        aliases,
        request_service_tier=body.get("service_tier"),
        key_default_service_tier=eff["default_service_tier"],
    )
    blocked = check_api_key_guardrails(db, gk, requested_model=requested_model, upstream_model=upstream_model)
    if blocked is not None:
        return _anthropic_error_response(blocked[0], blocked[2], err_type="permission_error")

    client_wants_stream = bool(body.get("stream", False))
    payload = anthropic_messages_to_responses_payload(body, upstream_model, service_tier=eff_service_tier)
    sticky_key = _extract_sticky_key(body, request, gk.id)

    try:
        stream_handle = await open_gateway_responses_stream(
            payload=payload,
            group_name=eff["group_name"],
            strategy=eff["strategy"],
            sticky_key=sticky_key,
            sticky_ttl_seconds=gk.sticky_ttl_seconds,
            use_account_proxy=eff["use_account_proxy"],
            grant_id=eff["grant_id"],
        )
    except SiwcUpstreamError as exc:
        el = int((time.perf_counter() - t0) * 1000)
        record_gateway_outcome(
            api_key_id=gk.id,
            pool_account_id=None,
            endpoint="/v1/messages",
            requested_model=requested_model,
            upstream_model=upstream_model,
            service_tier=eff_service_tier or "default",
            stream=client_wants_stream,
            status_code=exc.status_code,
            latency_ms=el,
            error_code=exc.code or exc.category,
            error_message=str(exc),
        )
        return _anthropic_error_response(exc.status_code, str(exc))

    if client_wants_stream:
        async def _translated_anthropic_sse():
            msg_id = f"msg_{secrets.token_hex(12)}"
            in_tok = 0
            cached_tok = 0
            out_tok = 0
            ttft_ms: int | None = None
            status_code = 200
            err_code = None
            err_msg = None
            next_block_idx = 0
            open_block_type: str | None = None
            open_block_idx: int | None = None
            tool_block_indices: dict[str, int] = {}
            saw_tool = False

            def _sse_ev(event_name: str, data_obj: dict[str, Any]) -> bytes:
                return f"event: {event_name}\ndata: {json.dumps(data_obj, ensure_ascii=False)}\n\n".encode("utf-8")

            def _close_open_block() -> list[bytes]:
                nonlocal open_block_type, open_block_idx
                if open_block_idx is not None:
                    idx = open_block_idx
                    open_block_type = None
                    open_block_idx = None
                    return [_sse_ev("content_block_stop", {"type": "content_block_stop", "index": idx})]
                return []

            try:
                yield _sse_ev(
                    "message_start",
                    {
                        "type": "message_start",
                        "message": {
                            "id": msg_id,
                            "type": "message",
                            "role": "assistant",
                            "model": requested_model,
                            "content": [],
                            "stop_reason": None,
                            "stop_sequence": None,
                            "usage": {"input_tokens": 0, "output_tokens": 0},
                        },
                    },
                )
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
                    if etype == "response.reasoning_summary_text.delta":
                        r_txt = str(ev.get("delta") or "")
                        if r_txt:
                            if ttft_ms is None:
                                ttft_ms = int((time.perf_counter() - t0) * 1000)
                            if open_block_type != "thinking":
                                for b in _close_open_block():
                                    yield b
                                open_block_idx = next_block_idx
                                next_block_idx += 1
                                open_block_type = "thinking"
                                yield _sse_ev(
                                    "content_block_start",
                                    {"type": "content_block_start", "index": open_block_idx, "content_block": {"type": "thinking", "thinking": ""}},
                                )
                            yield _sse_ev(
                                "content_block_delta",
                                {"type": "content_block_delta", "index": open_block_idx, "delta": {"type": "thinking_delta", "thinking": r_txt}},
                            )
                    elif etype == "response.output_text.delta":
                        t_txt = str(ev.get("delta") or "")
                        if t_txt:
                            if ttft_ms is None:
                                ttft_ms = int((time.perf_counter() - t0) * 1000)
                            if open_block_type != "text":
                                for b in _close_open_block():
                                    yield b
                                open_block_idx = next_block_idx
                                next_block_idx += 1
                                open_block_type = "text"
                                yield _sse_ev(
                                    "content_block_start",
                                    {"type": "content_block_start", "index": open_block_idx, "content_block": {"type": "text", "text": ""}},
                                )
                            yield _sse_ev(
                                "content_block_delta",
                                {"type": "content_block_delta", "index": open_block_idx, "delta": {"type": "text_delta", "text": t_txt}},
                            )
                    elif etype == "response.output_item.added":
                        item = ev.get("item") or {}
                        if item.get("type") == "function_call":
                            saw_tool = True
                            for b in _close_open_block():
                                yield b
                            iid = str(item.get("id") or item.get("call_id") or f"toolu_{next_block_idx}")
                            idx = next_block_idx
                            next_block_idx += 1
                            tool_block_indices[iid] = idx
                            open_block_idx = idx
                            open_block_type = f"tool:{iid}"
                            yield _sse_ev(
                                "content_block_start",
                                {
                                    "type": "content_block_start",
                                    "index": idx,
                                    "content_block": {
                                        "type": "tool_use",
                                        "id": str(item.get("call_id") or iid),
                                        "name": str(item.get("name") or ""),
                                        "input": {},
                                    },
                                },
                            )
                            init_args = str(item.get("arguments") or "")
                            if init_args:
                                yield _sse_ev(
                                    "content_block_delta",
                                    {"type": "content_block_delta", "index": idx, "delta": {"type": "input_json_delta", "partial_json": init_args}},
                                )
                    elif etype == "response.function_call_arguments.delta":
                        iid = str(ev.get("item_id") or "")
                        if iid in tool_block_indices:
                            yield _sse_ev(
                                "content_block_delta",
                                {"type": "content_block_delta", "index": tool_block_indices[iid], "delta": {"type": "input_json_delta", "partial_json": str(ev.get("delta") or "")}},
                            )
                    elif etype == "response.completed":
                        resp_obj = ev.get("response") or {}
                        in_tok, cached_tok, out_tok = extract_usage_tokens(resp_obj.get("usage"))
                        for b in _close_open_block():
                            yield b
                        stop_reason = "tool_use" if saw_tool else ("max_tokens" if resp_obj.get("status") == "incomplete" else "end_turn")
                        yield _sse_ev(
                            "message_delta",
                            {
                                "type": "message_delta",
                                "delta": {"stop_reason": stop_reason, "stop_sequence": None},
                                "usage": {
                                    "input_tokens": max(0, in_tok - cached_tok),
                                    "cache_read_input_tokens": cached_tok,
                                    "output_tokens": out_tok,
                                },
                            },
                        )
                        yield _sse_ev("message_stop", {"type": "message_stop"})
                    elif etype in {"error", "response.failed"}:
                        err = ev.get("error") or (ev.get("response") or {}).get("error") or {}
                        err_code = str(err.get("code") or "stream_error")
                        err_msg = str(err.get("message") or "Upstream error")
                        status_code = _infer_stream_error_status(err_code)
                        yield _sse_ev("error", {"type": "error", "error": {"type": "api_error", "message": err_msg}})
            except Exception as exc:
                status_code = 502
                err_code = "stream_interrupted"
                err_msg = str(exc)
            finally:
                await stream_handle.close()
                el = int((time.perf_counter() - t0) * 1000)
                record_gateway_outcome(
                    api_key_id=gk.id,
                    pool_account_id=stream_handle.pool_account_id,
                    endpoint="/v1/messages",
                    requested_model=requested_model,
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
            _translated_anthropic_sse(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Content-Encoding": "identity",
                "X-Accel-Buffering": "no",
                "X-Pool-Account-Id": str(stream_handle.pool_account_id),
                "X-Service-Tier": stream_handle.effective_service_tier,
            },
        )

    # Non-streaming /v1/messages
    try:
        agg = await consume_responses_stream_to_object(stream_handle)
    except SiwcUpstreamError as exc:
        el = int((time.perf_counter() - t0) * 1000)
        record_gateway_outcome(
            api_key_id=gk.id,
            pool_account_id=stream_handle.pool_account_id,
            endpoint="/v1/messages",
            requested_model=requested_model,
            upstream_model=upstream_model,
            service_tier=stream_handle.effective_service_tier,
            stream=False,
            status_code=exc.status_code,
            latency_ms=el,
            failover_attempts=stream_handle.failover_attempts,
            error_code=exc.code or exc.category,
            error_message=str(exc),
        )
        return _anthropic_error_response(exc.status_code, str(exc))

    el = int((time.perf_counter() - t0) * 1000)
    anth_json = build_anthropic_message_from_response_obj(
        agg["response"],
        requested_model=requested_model,
        collected_text=agg["text"],
        collected_reasoning=agg.get("reasoning", ""),
        collected_tool_calls=agg["tool_calls"],
    )
    record_gateway_outcome(
        api_key_id=gk.id,
        pool_account_id=stream_handle.pool_account_id,
        endpoint="/v1/messages",
        requested_model=requested_model,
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
    return JSONResponse(
        content=anth_json,
        headers={
            "X-Pool-Account-Id": str(stream_handle.pool_account_id),
            "X-Service-Tier": stream_handle.effective_service_tier,
        },
    )
