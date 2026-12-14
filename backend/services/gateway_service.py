from __future__ import annotations

import asyncio
from collections import defaultdict, deque
from collections.abc import AsyncIterator
from datetime import timedelta
import hashlib
import json
import logging
import secrets
import time
from typing import Any

from curl_cffi.requests import AsyncSession
from sqlalchemy.orm import Session

from backend.crypto import utcnow
from backend.database import SessionLocal
from backend.models import GatewayApiKey, GatewayRequestLog, SiwcPoolAccount
from backend.services.settings_service import (
    get_runtime_settings,
    normalize_proxy_for_curl,
    open_runtime_proxy,
)
from backend.services.siwc_service import (
    SIWC_RESPONSES_URL,
    SiwcUpstreamError,
    classify_siwc_error,
    ensure_valid_siwc_access_token,
    extract_ratelimit_headers,
    parse_cached_models,
    resolve_pool_account_proxy_context,
)

logger = logging.getLogger(__name__)

MAX_FAILOVER_ATTEMPTS = 3


def generate_gateway_api_key() -> tuple[str, str, str]:
    """Return (raw_key, masked_prefix, sha256_hash)."""
    raw = f"sk-tr-{secrets.token_urlsafe(30)}"
    prefix = f"{raw[:12]}...{raw[-4:]}"
    key_hash = hash_gateway_api_key(raw)
    return raw, prefix, key_hash


def hash_gateway_api_key(raw_key: str) -> str:
    return hashlib.sha256((raw_key or "").strip().encode("utf-8")).hexdigest()


def parse_model_aliases(raw_json: str | None) -> dict[str, str]:
    if not raw_json or not raw_json.strip():
        return {}
    try:
        parsed = json.loads(raw_json)
        if isinstance(parsed, dict):
            return {str(k).strip(): str(v).strip() for k, v in parsed.items() if str(k).strip() and str(v).strip()}
    except Exception:
        pass
    return {}


def resolve_upstream_model(requested_model: str, aliases: dict[str, str]) -> str:
    req = (requested_model or "").strip()
    if req in aliases:
        return aliases[req]
    if "*" in aliases and not req:
        return aliases["*"]
    return req


class PoolSchedulerState:
    """In-memory concurrency tracker, round-robin cursor, sticky affinity cache & RPM window."""

    def __init__(self) -> None:
        self._inflight: dict[int, int] = defaultdict(int)
        self._rr_cursor: dict[str, int] = defaultdict(int)
        # sticky_key -> (pool_account_id, expires_monotonic)
        self._sticky: dict[str, tuple[int, float]] = {}
        # api_key_id -> deque[monotonic_ts]
        self._rpm_windows: dict[int, deque[float]] = defaultdict(deque)

    def reset(self) -> None:
        self._inflight.clear()
        self._rr_cursor.clear()
        self._sticky.clear()
        self._rpm_windows.clear()

    def get_inflight(self, pool_account_id: int) -> int:
        return max(0, self._inflight.get(pool_account_id, 0))

    def snapshot_inflight(self) -> dict[int, int]:
        return {pid: cnt for pid, cnt in self._inflight.items() if cnt > 0}

    def acquire(self, pool_account_id: int) -> None:
        self._inflight[pool_account_id] = self._inflight.get(pool_account_id, 0) + 1

    def release(self, pool_account_id: int) -> None:
        cur = self._inflight.get(pool_account_id, 0)
        if cur <= 1:
            self._inflight.pop(pool_account_id, None)
        else:
            self._inflight[pool_account_id] = cur - 1

    def check_rpm(self, api_key_id: int, rpm_limit: int) -> bool:
        if not rpm_limit or rpm_limit <= 0:
            return True
        now = time.monotonic()
        win = self._rpm_windows[api_key_id]
        cutoff = now - 60.0
        while win and win[0] < cutoff:
            win.popleft()
        if len(win) >= rpm_limit:
            return False
        win.append(now)
        return True

    def get_sticky(self, sticky_key: str | None) -> int | None:
        if not sticky_key:
            return None
        entry = self._sticky.get(sticky_key)
        if not entry:
            return None
        pid, exp = entry
        if time.monotonic() > exp:
            self._sticky.pop(sticky_key, None)
            return None
        return pid

    def set_sticky(self, sticky_key: str | None, pool_account_id: int, ttl_seconds: int) -> None:
        if not sticky_key or ttl_seconds <= 0:
            return
        if len(self._sticky) > 4096:
            now = time.monotonic()
            expired = [k for k, (_, exp) in self._sticky.items() if exp <= now]
            for k in expired:
                self._sticky.pop(k, None)
        self._sticky[sticky_key] = (pool_account_id, time.monotonic() + ttl_seconds)

    def select_candidates(
        self,
        db: Session,
        *,
        group_name: str = "",
        strategy: str = "least_inflight",
        sticky_key: str | None = None,
        forced_pool_account_id: int | None = None,
        exclude_ids: set[int] | None = None,
    ) -> list[SiwcPoolAccount]:
        """Return ordered candidate pool accounts ready to serve a request."""
        now = utcnow()
        excl = exclude_ids or set()

        if forced_pool_account_id is not None:
            acc = db.get(SiwcPoolAccount, forced_pool_account_id)
            if acc is None or acc.id in excl or acc.status == "disabled":
                return []
            return [acc]

        q = db.query(SiwcPoolAccount)
        grp = (group_name or "").strip()
        if grp and grp != "*":
            q = q.filter(SiwcPoolAccount.group_name == grp)

        rows = q.all()
        eligible: list[SiwcPoolAccount] = []
        recovered_any = False

        for acc in rows:
            if acc.id in excl:
                continue
            if acc.status == "cooling" and acc.cooldown_until is not None and acc.cooldown_until <= now:
                acc.status = "ready"
                acc.cooldown_until = None
                recovered_any = True
            if acc.status != "ready":
                continue
            if not (acc.access_token_enc or acc.refresh_token_enc):
                continue
            if self.get_inflight(acc.id) >= max(1, acc.max_concurrency or 1):
                continue
            eligible.append(acc)

        if recovered_any:
            try:
                db.commit()
            except Exception:
                db.rollback()

        if not eligible:
            return []

        strat = (strategy or "least_inflight").strip().lower()
        if strat == "priority":
            eligible.sort(
                key=lambda a: (
                    a.priority,
                    self.get_inflight(a.id) / max(1, a.weight or 1),
                    a.last_used_at or utcnow().replace(year=2000),
                    a.id,
                )
            )
        elif strat == "round_robin":
            eligible.sort(key=lambda a: a.id)
            rr_key = grp or "*"
            idx = self._rr_cursor[rr_key] % len(eligible)
            self._rr_cursor[rr_key] = (idx + 1) % max(1, len(eligible))
            eligible = eligible[idx:] + eligible[:idx]
        else:
            # Weighted least-inflight (default)
            eligible.sort(
                key=lambda a: (
                    self.get_inflight(a.id) / max(1, a.weight or 1),
                    a.priority,
                    a.last_used_at or utcnow().replace(year=2000),
                    a.id,
                )
            )

        sticky_pid = self.get_sticky(sticky_key)
        if sticky_pid is not None:
            for i, acc in enumerate(eligible):
                if acc.id == sticky_pid:
                    if i > 0:
                        eligible.insert(0, eligible.pop(i))
                    break

        return eligible


scheduler_state = PoolSchedulerState()


def aggregate_pool_models(
    db: Session,
    *,
    group_name: str = "",
    aliases: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Aggregate deduplicated OpenAI-format model objects from active pool accounts + aliases."""
    q = db.query(SiwcPoolAccount).filter(SiwcPoolAccount.status.in_(["ready", "cooling"]))
    grp = (group_name or "").strip()
    if grp and grp != "*":
        q = q.filter(SiwcPoolAccount.group_name == grp)

    by_slug: dict[str, dict[str, Any]] = {}
    for acc in q.all():
        for m in parse_cached_models(acc):
            slug = str(m.get("slug") or "").strip()
            if not slug:
                continue
            if slug not in by_slug:
                by_slug[slug] = {
                    "id": slug,
                    "object": "model",
                    "created": int(time.time()),
                    "owned_by": "openai",
                    "display_name": m.get("display_name") or slug,
                    "visibility": m.get("visibility") or "list",
                    "context_window": m.get("context_window"),
                    "input_modalities": m.get("input_modalities") or ["text"],
                    "supported_reasoning_levels": m.get("supported_reasoning_levels") or [],
                }

    for alias_name, target_slug in (aliases or {}).items():
        if alias_name == "*" or alias_name in by_slug:
            continue
        base = by_slug.get(target_slug) or {}
        by_slug[alias_name] = {
            "id": alias_name,
            "object": "model",
            "created": int(time.time()),
            "owned_by": "openai",
            "display_name": f"{alias_name} -> {target_slug}",
            "visibility": "list",
            "context_window": base.get("context_window"),
            "input_modalities": base.get("input_modalities") or ["text"],
            "supported_reasoning_levels": base.get("supported_reasoning_levels") or [],
        }

    # Listed models first, then hidden models
    return sorted(by_slug.values(), key=lambda x: (0 if x.get("visibility") == "list" else 1, x["id"]))


# ---------------------------------------------------------------------------
# Chat Completions <-> OpenAI Responses API Translators
# ---------------------------------------------------------------------------

def chat_completions_to_responses_payload(body: dict[str, Any], upstream_model: str) -> dict[str, Any]:
    """Translate OpenAI /v1/chat/completions request body into SIWC /v1/responses payload."""
    messages = body.get("messages") or []
    instructions_parts: list[str] = []
    input_items: list[dict[str, Any]] = []

    for msg in messages:
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role") or "user").strip().lower()
        content = msg.get("content")

        if role in {"system", "developer"}:
            if isinstance(content, str) and content.strip():
                instructions_parts.append(content)
            elif isinstance(content, list):
                txt = "\n".join(
                    str(p.get("text") or "")
                    for p in content
                    if isinstance(p, dict) and p.get("type") in {"text", "input_text"}
                ).strip()
                if txt:
                    instructions_parts.append(txt)
            continue

        if role == "tool":
            call_id = str(msg.get("tool_call_id") or "")
            output_str = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False)
            input_items.append(
                {
                    "type": "function_call_output",
                    "call_id": call_id,
                    "output": output_str,
                }
            )
            continue

        if role == "assistant":
            # Emit assistant message text first if present
            if isinstance(content, str) and content:
                input_items.append({"role": "assistant", "content": content})
            elif isinstance(content, list):
                parts = []
                for part in content:
                    if isinstance(part, dict) and part.get("type") in {"text", "output_text"}:
                        parts.append({"type": "output_text", "text": str(part.get("text") or "")})
                if parts:
                    input_items.append({"role": "assistant", "content": parts})
            # Emit tool calls as function_call items
            for tc in msg.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                fn = tc.get("function") or {}
                input_items.append(
                    {
                        "type": "function_call",
                        "call_id": str(tc.get("id") or f"call_{secrets.token_hex(6)}"),
                        "name": str(fn.get("name") or ""),
                        "arguments": str(fn.get("arguments") or "{}"),
                    }
                )
            continue

        # Standard user message (string or multimodal list)
        if isinstance(content, str):
            input_items.append({"role": "user", "content": content})
        elif isinstance(content, list):
            parts = []
            for part in content:
                if not isinstance(part, dict):
                    continue
                ptype = part.get("type")
                if ptype in {"text", "input_text"}:
                    parts.append({"type": "input_text", "text": str(part.get("text") or "")})
                elif ptype == "image_url":
                    img = part.get("image_url")
                    url = img.get("url") if isinstance(img, dict) else (img if isinstance(img, str) else None)
                    if url:
                        parts.append({"type": "input_image", "image_url": url})
                elif ptype == "input_image" and part.get("image_url"):
                    parts.append({"type": "input_image", "image_url": part["image_url"]})
            input_items.append({"role": "user", "content": parts or ""})
        else:
            input_items.append({"role": "user", "content": ""})

    payload: dict[str, Any] = {
        "model": upstream_model,
        "input": input_items,
        "store": False,
        "stream": True,
    }
    if instructions_parts:
        payload["instructions"] = "\n\n".join(instructions_parts)

    max_tok = body.get("max_completion_tokens") or body.get("max_tokens")
    if isinstance(max_tok, int) and max_tok > 0:
        payload["max_output_tokens"] = max_tok
    if body.get("temperature") is not None:
        payload["temperature"] = body["temperature"]
    if body.get("top_p") is not None:
        payload["top_p"] = body["top_p"]
    if body.get("reasoning_effort"):
        payload["reasoning"] = {"effort": str(body["reasoning_effort"])}
    elif isinstance(body.get("reasoning"), dict):
        payload["reasoning"] = body["reasoning"]

    # Translate OpenAI chat tools -> Responses function tools
    raw_tools = body.get("tools")
    if isinstance(raw_tools, list) and raw_tools:
        r_tools = []
        for t in raw_tools:
            if not isinstance(t, dict):
                continue
            if t.get("type") == "function" and isinstance(t.get("function"), dict):
                fn = t["function"]
                r_tools.append(
                    {
                        "type": "function",
                        "name": fn.get("name"),
                        "description": fn.get("description", ""),
                        "parameters": fn.get("parameters") or {"type": "object", "properties": {}},
                    }
                )
            else:
                r_tools.append(t)
        if r_tools:
            payload["tools"] = r_tools
    if body.get("tool_choice") is not None:
        tc = body["tool_choice"]
        if isinstance(tc, dict) and tc.get("type") == "function" and isinstance(tc.get("function"), dict):
            payload["tool_choice"] = {"type": "function", "name": tc["function"].get("name")}
        else:
            payload["tool_choice"] = tc

    if isinstance(body.get("response_format"), dict):
        rf = body["response_format"]
        rft = rf.get("type")
        if rft == "json_object":
            payload["text"] = {"format": {"type": "json_object"}}
        elif rft == "json_schema" and isinstance(rf.get("json_schema"), dict):
            js = rf["json_schema"]
            payload["text"] = {
                "format": {
                    "type": "json_schema",
                    "name": js.get("name", "schema"),
                    "schema": js.get("schema") or {},
                    "strict": bool(js.get("strict", True)),
                }
            }

    return payload


def normalize_responses_payload(body: dict[str, Any], upstream_model: str) -> dict[str, Any]:
    """Sanitize a /v1/responses request for official SIWC upstream (always store=False, stream=True)."""
    payload = dict(body)
    payload["model"] = upstream_model
    payload["store"] = False
    payload["stream"] = True
    return payload


def build_chat_completion_from_response_obj(
    response_obj: dict[str, Any],
    *,
    requested_model: str,
    collected_text: str,
    collected_tool_calls: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build standard OpenAI /v1/chat/completions non-streaming JSON from Responses completion."""
    resp_id = str(response_obj.get("id") or f"chatcmpl-{secrets.token_hex(12)}")
    if not resp_id.startswith("chatcmpl-"):
        resp_id = f"chatcmpl-{resp_id}"
    created = int(response_obj.get("created_at") or time.time())
    usage = response_obj.get("usage") or {}
    in_tok = int(usage.get("input_tokens") or 0)
    out_tok = int(usage.get("output_tokens") or 0)
    tot_tok = int(usage.get("total_tokens") or (in_tok + out_tok))

    # Extract final output items if collected buffers are empty
    text_out = collected_text
    tool_calls = list(collected_tool_calls)
    if not text_out and not tool_calls:
        text_parts: list[str] = []
        for item in response_obj.get("output") or []:
            if not isinstance(item, dict):
                continue
            itype = item.get("type")
            if itype == "message":
                for c in item.get("content") or []:
                    if isinstance(c, dict) and c.get("type") in {"output_text", "text"}:
                        text_parts.append(str(c.get("text") or ""))
            elif itype == "function_call":
                tool_calls.append(
                    {
                        "id": str(item.get("call_id") or item.get("id") or f"call_{secrets.token_hex(6)}"),
                        "type": "function",
                        "function": {
                            "name": str(item.get("name") or ""),
                            "arguments": str(item.get("arguments") or "{}"),
                        },
                    }
                )
        text_out = "".join(text_parts)

    msg: dict[str, Any] = {"role": "assistant", "content": text_out if (text_out or not tool_calls) else None}
    if tool_calls:
        msg["tool_calls"] = tool_calls

    finish_reason = "tool_calls" if tool_calls else "stop"
    if response_obj.get("status") == "incomplete":
        finish_reason = "length"

    return {
        "id": resp_id,
        "object": "chat.completion",
        "created": created,
        "model": requested_model,
        "choices": [
            {
                "index": 0,
                "message": msg,
                "finish_reason": finish_reason,
            }
        ],
        "usage": {
            "prompt_tokens": in_tok,
            "completion_tokens": out_tok,
            "total_tokens": tot_tok,
        },
    }


# ---------------------------------------------------------------------------
# Upstream Streaming Execution + Account Health / Failover / Audit Logging
# ---------------------------------------------------------------------------

async def _open_upstream_responses_stream(
    *,
    access_token: str,
    payload: dict[str, Any],
    proxy_url: str = "",
    impersonate: str = "chrome131",
) -> tuple[int, dict[str, str], AsyncIterator[str], Any]:
    """Open an async streaming POST to https://api.openai.com/v1/responses.

    Returns (status_code, headers_lower, sse_line_iterator, close_coro_owner).
    Monkeypatchable in unit tests.
    """
    proxies = normalize_proxy_for_curl(proxy_url)
    session = AsyncSession(impersonate=impersonate or "chrome131", proxies=proxies, timeout=120)
    try:
        resp = await session.post(
            SIWC_RESPONSES_URL,
            json=payload,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/json",
                "Accept": "text/event-stream",
            },
            stream=True,
        )
    except Exception as exc:
        await session.close()
        raise SiwcUpstreamError(f"上游连接失败: {exc}", status_code=502, category="retryable") from exc

    hdrs = {k.lower(): v for k, v in resp.headers.items()}
    if resp.status_code != 200:
        try:
            body_bytes = await resp.acontent()
            body_text = body_bytes.decode("utf-8", errors="replace")
        except Exception:
            body_text = ""
        finally:
            await session.close()
        raise classify_siwc_error(resp.status_code, body_text, hdrs.get("retry-after"))

    async def _iter_lines() -> AsyncIterator[str]:
        buf = ""
        try:
            async for chunk in resp.aiter_content():
                if not chunk:
                    continue
                buf += chunk.decode("utf-8", errors="replace")
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    yield line.rstrip("\r")
            if buf:
                yield buf.rstrip("\r")
        finally:
            await session.close()

    return resp.status_code, hdrs, _iter_lines(), session


def _apply_account_failure(pool_account_id: int, exc: SiwcUpstreamError) -> None:
    """Persist account health transition after an upstream error (isolated DB session)."""
    db = SessionLocal()
    try:
        acc = db.get(SiwcPoolAccount, pool_account_id)
        if acc is None:
            return
        now = utcnow()
        acc.total_errors = (acc.total_errors or 0) + 1
        acc.last_error_code = exc.code or exc.category
        acc.last_error = str(exc)[:500]
        if exc.category == "ineligible":
            acc.status = "ineligible"
            acc.cooldown_until = None
            acc.consecutive_errors = (acc.consecutive_errors or 0) + 1
        elif exc.category == "reauth":
            acc.status = "reauth_required"
            acc.cooldown_until = None
            acc.consecutive_errors = (acc.consecutive_errors or 0) + 1
        elif exc.category == "rate_limit":
            acc.consecutive_errors = (acc.consecutive_errors or 0) + 1
            # Exponential cooldown: 5m -> 15m -> 30m (or Retry-After)
            backoff = exc.retry_after_seconds or min(1800, 300 * (2 ** min(2, acc.consecutive_errors - 1)))
            acc.status = "cooling"
            acc.cooldown_until = now + timedelta(seconds=backoff)
        elif exc.category == "retryable":
            acc.consecutive_errors = (acc.consecutive_errors or 0) + 1
            acc.status = "cooling"
            acc.cooldown_until = now + timedelta(seconds=exc.retry_after_seconds or 60)
        # Note: bad_request does NOT change account status or cooldown
        acc.updated_at = now
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()


def _record_success_and_log(
    *,
    api_key_id: int | None,
    pool_account_id: int | None,
    endpoint: str,
    requested_model: str,
    upstream_model: str,
    stream: bool,
    status_code: int,
    latency_ms: int,
    input_tokens: int = 0,
    output_tokens: int = 0,
    failover_attempts: int = 1,
    error_code: str | None = None,
    error_message: str | None = None,
    ratelimit_headers: dict[str, str] | None = None,
) -> None:
    db = SessionLocal()
    try:
        now = utcnow()
        if pool_account_id is not None and status_code == 200:
            acc = db.get(SiwcPoolAccount, pool_account_id)
            if acc is not None:
                acc.total_requests = (acc.total_requests or 0) + 1
                acc.total_input_tokens = (acc.total_input_tokens or 0) + input_tokens
                acc.total_output_tokens = (acc.total_output_tokens or 0) + output_tokens
                acc.consecutive_errors = 0
                acc.last_used_at = now
                if ratelimit_headers:
                    acc.upstream_ratelimit_json = json.dumps(ratelimit_headers, ensure_ascii=False)
                if acc.status == "cooling":
                    acc.status = "ready"
                    acc.cooldown_until = None
                acc.updated_at = now
        if api_key_id is not None:
            gk = db.get(GatewayApiKey, api_key_id)
            if gk is not None:
                gk.total_requests = (gk.total_requests or 0) + 1
                gk.total_input_tokens = (gk.total_input_tokens or 0) + input_tokens
                gk.total_output_tokens = (gk.total_output_tokens or 0) + output_tokens
                gk.last_used_at = now
                gk.updated_at = now

        log_row = GatewayRequestLog(
            api_key_id=api_key_id,
            pool_account_id=pool_account_id,
            endpoint=endpoint,
            requested_model=requested_model,
            upstream_model=upstream_model,
            stream=stream,
            status_code=status_code,
            error_code=error_code,
            error_message=(error_message or "")[:500] or None,
            failover_attempts=failover_attempts,
            latency_ms=latency_ms,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            created_at=now,
        )
        db.add(log_row)
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()


class OpenedGatewayStream:
    """Holds an active upstream SIWC SSE stream + metadata + guaranteed cleanup of inflight & proxy relay."""

    def __init__(
        self,
        *,
        pool_account_id: int,
        pool_label: str,
        line_iter: AsyncIterator[str],
        failover_attempts: int,
        proxy_cm: Any | None,
        sticky_key: str | None,
        sticky_ttl_seconds: int,
        ratelimit_headers: dict[str, str] | None = None,
    ) -> None:
        self.pool_account_id = pool_account_id
        self.pool_label = pool_label
        self.line_iter = line_iter
        self.failover_attempts = failover_attempts
        self.ratelimit_headers = ratelimit_headers or {}
        self._proxy_cm = proxy_cm
        self._sticky_key = sticky_key
        self._sticky_ttl_seconds = sticky_ttl_seconds
        self._closed = False

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        scheduler_state.release(self.pool_account_id)
        if self._proxy_cm is not None:
            try:
                await self._proxy_cm.__aexit__(None, None, None)
            except Exception:
                pass


async def open_gateway_responses_stream(
    *,
    payload: dict[str, Any],
    group_name: str = "",
    strategy: str = "least_inflight",
    sticky_key: str | None = None,
    sticky_ttl_seconds: int = 600,
    use_account_proxy: bool = True,
    forced_pool_account_id: int | None = None,
) -> OpenedGatewayStream:
    """Select an eligible SIWC account, open upstream /v1/responses SSE stream, with transparent failover."""
    tried_ids: set[int] = set()
    last_error: SiwcUpstreamError | None = None
    attempts = 0
    max_attempts = 1 if forced_pool_account_id is not None else MAX_FAILOVER_ATTEMPTS

    while attempts < max_attempts:
        db = SessionLocal()
        try:
            runtime = get_runtime_settings(db)
            candidates = scheduler_state.select_candidates(
                db,
                group_name=group_name,
                strategy=strategy,
                sticky_key=sticky_key,
                forced_pool_account_id=forced_pool_account_id,
                exclude_ids=tried_ids,
            )
            if not candidates:
                break
            chosen = candidates[0]
            pid = chosen.id
            plabel = chosen.label or chosen.siwc_email or f"#{pid}"
            use_px = bool(use_account_proxy and chosen.use_proxy)
            ov, hint, reg = resolve_pool_account_proxy_context(db, chosen) if use_px else (None, "", None)
            impersonate = runtime.default_impersonate or "chrome131"
        finally:
            db.close()

        tried_ids.add(pid)
        attempts += 1
        scheduler_state.acquire(pid)
        proxy_cm = None

        try:
            # 1. Obtain valid SIWC access token (locked per-account refresh if needed)
            token_db = SessionLocal()
            try:
                at, _ = await ensure_valid_siwc_access_token(
                    token_db, pid, force_refresh=False, use_proxy_override=use_px
                )
            finally:
                token_db.close()

            # 2. Open optional per-account proxy relay
            proxy_url = ""
            if use_px:
                proxy_cm = open_runtime_proxy(
                    runtime,
                    account_proxy_url=ov,
                    account_hint=hint,
                    region_override=reg,
                )
                proxy_url, _ = await proxy_cm.__aenter__()

            # 3. Open upstream /v1/responses SSE stream (retry once with forced refresh on 401)
            try:
                _st, _hdrs, line_iter, _sess = await _open_upstream_responses_stream(
                    access_token=at,
                    payload=payload,
                    proxy_url=proxy_url or "",
                    impersonate=impersonate,
                )
            except SiwcUpstreamError as first_err:
                if first_err.category == "reauth":
                    ref_db = SessionLocal()
                    try:
                        at, _ = await ensure_valid_siwc_access_token(
                            ref_db, pid, force_refresh=True, use_proxy_override=use_px
                        )
                    finally:
                        ref_db.close()
                    _st, _hdrs, line_iter, _sess = await _open_upstream_responses_stream(
                        access_token=at,
                        payload=payload,
                        proxy_url=proxy_url or "",
                        impersonate=impersonate,
                    )
                else:
                    raise

            scheduler_state.set_sticky(sticky_key, pid, sticky_ttl_seconds)
            rl_headers = extract_ratelimit_headers(_hdrs or {})
            return OpenedGatewayStream(
                pool_account_id=pid,
                pool_label=plabel,
                line_iter=line_iter,
                failover_attempts=attempts,
                proxy_cm=proxy_cm,
                sticky_key=sticky_key,
                sticky_ttl_seconds=sticky_ttl_seconds,
                ratelimit_headers=rl_headers,
            )

        except SiwcUpstreamError as exc:
            last_error = exc
            scheduler_state.release(pid)
            if proxy_cm is not None:
                try:
                    await proxy_cm.__aexit__(None, None, None)
                except Exception:
                    pass
            _apply_account_failure(pid, exc)
            # Never fail over on client bad_request (400/404/422)
            if exc.category == "bad_request":
                raise exc
            continue
        except Exception as exc:
            last_error = SiwcUpstreamError(str(exc), status_code=502, category="retryable")
            scheduler_state.release(pid)
            if proxy_cm is not None:
                try:
                    await proxy_cm.__aexit__(None, None, None)
                except Exception:
                    pass
            _apply_account_failure(pid, last_error)
            continue

    if last_error is not None:
        raise last_error
    raise SiwcUpstreamError(
        "当前分组内暂无可用的就绪 SIWC 号池账号（请先授权入池并确保探活为 ready，或等待冷却恢复）",
        status_code=503,
        code="no_ready_pool_accounts",
        category="retryable",
    )


async def consume_responses_stream_to_object(
    stream_handle: OpenedGatewayStream,
) -> dict[str, Any]:
    """Consume an OpenedGatewayStream completely into {response, text, tool_calls, input_tokens, output_tokens}."""
    completed_obj: dict[str, Any] = {}
    text_chunks: list[str] = []
    tool_calls_map: dict[str, dict[str, Any]] = {}
    tool_calls_order: list[str] = []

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
            if etype == "response.output_text.delta":
                text_chunks.append(str(ev.get("delta") or ""))
            elif etype == "response.output_item.added":
                item = ev.get("item") or {}
                if item.get("type") == "function_call":
                    iid = str(item.get("id") or item.get("call_id") or f"call_{len(tool_calls_order)}")
                    call_id = str(item.get("call_id") or iid)
                    tool_calls_map[iid] = {
                        "id": call_id,
                        "type": "function",
                        "function": {"name": str(item.get("name") or ""), "arguments": str(item.get("arguments") or "")},
                    }
                    tool_calls_order.append(iid)
            elif etype == "response.function_call_arguments.delta":
                iid = str(ev.get("item_id") or "")
                if iid in tool_calls_map:
                    tool_calls_map[iid]["function"]["arguments"] += str(ev.get("delta") or "")
            elif etype == "response.completed":
                completed_obj = ev.get("response") or {}
            elif etype in {"error", "response.failed"}:
                err = ev.get("error") or (ev.get("response") or {}).get("error") or {}
                raise classify_siwc_error(502, json.dumps({"error": err}))
    finally:
        await stream_handle.close()

    usage = completed_obj.get("usage") or {}
    return {
        "response": completed_obj,
        "text": "".join(text_chunks),
        "tool_calls": [tool_calls_map[k] for k in tool_calls_order],
        "input_tokens": int(usage.get("input_tokens") or 0),
        "output_tokens": int(usage.get("output_tokens") or 0),
    }


def record_gateway_outcome(**kwargs: Any) -> None:
    _record_success_and_log(**kwargs)
