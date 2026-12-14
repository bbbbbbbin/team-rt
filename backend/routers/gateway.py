from __future__ import annotations

import json
import secrets
import time
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import GatewayApiKey
from backend.services.gateway_service import (
    aggregate_pool_models,
    build_chat_completion_from_response_obj,
    chat_completions_to_responses_payload,
    consume_responses_stream_to_object,
    hash_gateway_api_key,
    normalize_responses_payload,
    open_gateway_responses_stream,
    parse_model_aliases,
    record_gateway_outcome,
    resolve_model_and_service_tier,
    scheduler_state,
)
from backend.services.siwc_service import SiwcUpstreamError

router = APIRouter(prefix="/v1", tags=["gateway"])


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
            detail={"error": {"message": "Missing Authorization: Bearer sk-tr-... API key", "type": "invalid_request_error", "code": "missing_api_key"}},
        )
    key_hash = hash_gateway_api_key(raw)
    gk = db.query(GatewayApiKey).filter(GatewayApiKey.key_hash == key_hash).first()
    if gk is None or not gk.enabled:
        raise HTTPException(
            status_code=401,
            detail={"error": {"message": "Invalid or disabled gateway API key", "type": "invalid_request_error", "code": "invalid_api_key"}},
        )
    if not scheduler_state.check_rpm(gk.id, gk.rpm_limit or 0):
        raise HTTPException(
            status_code=429,
            detail={"error": {"message": f"Gateway API key RPM limit ({gk.rpm_limit}/min) exceeded", "type": "rate_limit_error", "code": "rate_limit_exceeded"}},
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
    models = aggregate_pool_models(
        db,
        group_name=gk.group_name,
        aliases=aliases,
        expose_fast_models=bool(getattr(gk, "expose_fast_models", True)),
    )
    return {"object": "list", "data": models}


@router.post("/responses")
async def gateway_responses(
    request: Request,
    gk: GatewayApiKey = Depends(require_gateway_api_key),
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

    aliases = parse_model_aliases(gk.model_aliases_json)
    upstream_model, eff_service_tier, _is_fast = resolve_model_and_service_tier(
        requested_model,
        aliases,
        request_service_tier=body.get("service_tier"),
        key_default_service_tier=getattr(gk, "default_service_tier", "auto") or "auto",
    )
    client_wants_stream = bool(body.get("stream", False))
    payload = normalize_responses_payload(body, upstream_model, service_tier=eff_service_tier)
    sticky_key = _extract_sticky_key(body, request, gk.id)

    try:
        stream_handle = await open_gateway_responses_stream(
            payload=payload,
            group_name=gk.group_name,
            strategy=gk.strategy,
            sticky_key=sticky_key,
            sticky_ttl_seconds=gk.sticky_ttl_seconds,
            use_account_proxy=gk.use_account_proxy,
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
                                    u = (ev.get("response") or {}).get("usage") or {}
                                    in_tok = int(u.get("input_tokens") or 0)
                                    out_tok = int(u.get("output_tokens") or 0)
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

    aliases = parse_model_aliases(gk.model_aliases_json)
    upstream_model, eff_service_tier, _is_fast = resolve_model_and_service_tier(
        requested_model,
        aliases,
        request_service_tier=body.get("service_tier"),
        key_default_service_tier=getattr(gk, "default_service_tier", "auto") or "auto",
    )
    client_wants_stream = bool(body.get("stream", False))
    include_usage = bool((body.get("stream_options") or {}).get("include_usage", False)) if isinstance(body.get("stream_options"), dict) else False
    payload = chat_completions_to_responses_payload(body, upstream_model, service_tier=eff_service_tier)
    sticky_key = _extract_sticky_key(body, request, gk.id)

    try:
        stream_handle = await open_gateway_responses_stream(
            payload=payload,
            group_name=gk.group_name,
            strategy=gk.strategy,
            sticky_key=sticky_key,
            sticky_ttl_seconds=gk.sticky_ttl_seconds,
            use_account_proxy=gk.use_account_proxy,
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
                        u = resp_obj.get("usage") or {}
                        in_tok = int(u.get("input_tokens") or 0)
                        out_tok = int(u.get("output_tokens") or 0)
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
                                },
                            }
                            yield f"data: {json.dumps(usage_chunk, ensure_ascii=False)}\n\n".encode("utf-8")
                    elif etype in {"error", "response.failed"}:
                        err = ev.get("error") or (ev.get("response") or {}).get("error") or {}
                        err_code = str(err.get("code") or "stream_error")
                        err_msg = str(err.get("message") or "Upstream error")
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
