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


VALID_GATEWAY_STRATEGIES = {"least_inflight", "round_robin", "priority", "quota_aware", "soonest_reset"}
VALID_SERVICE_TIERS = {"auto", "default", "priority"}


def normalize_service_tier(raw: str | None) -> str | None:
    """Normalize client/config service_tier into OpenAI canonical value ('priority' for Fast mode)."""
    val = (raw or "").strip().lower()
    if not val or val == "auto":
        return None
    if val in {"fast", "priority"}:
        return "priority"
    if val in {"default", "standard", "normal"}:
        return "default"
    if val == "flex":
        return "flex"
    return val


def resolve_upstream_model(requested_model: str, aliases: dict[str, str]) -> str:
    req = (requested_model or "").strip()
    if req in aliases:
        return aliases[req]
    if "*" in aliases and not req:
        return aliases["*"]
    return req


def resolve_model_and_service_tier(
    requested_model: str,
    aliases: dict[str, str],
    *,
    request_service_tier: str | None = None,
    key_default_service_tier: str = "auto",
) -> tuple[str, str | None, bool]:
    """Resolve (upstream_model, effective_service_tier, is_fast_mode).

    Supports:
      1) Explicit request `service_tier: "fast" | "priority"`
      2) Model suffix `<slug>-fast` or `<slug>:fast` (strips suffix and enables `priority`)
      3) Key-level `default_service_tier: "priority"`
    """
    raw = (requested_model or "").strip()
    suffix_fast = False

    # First check direct alias match (user might explicitly alias 'fast-code' -> 'gpt-6.2-sol-fast')
    resolved = resolve_upstream_model(raw, aliases)

    lower = resolved.lower()
    if lower.endswith("-fast") and len(resolved) > 5:
        resolved = resolved[:-5].strip()
        suffix_fast = True
    elif lower.endswith(":fast") and len(resolved) > 5:
        resolved = resolved[:-5].strip()
        suffix_fast = True

    # Re-check alias after stripping -fast in case alias maps base name
    resolved = resolve_upstream_model(resolved, aliases)

    req_tier = normalize_service_tier(request_service_tier)
    key_tier = normalize_service_tier(key_default_service_tier)
    if suffix_fast:
        eff_tier: str | None = "priority"
    elif req_tier is not None:
        eff_tier = req_tier
    else:
        eff_tier = key_tier

    return resolved, eff_tier, eff_tier == "priority"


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
        prefer_fast: bool = False,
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

        def _eff_used(a: SiwcPoolAccount) -> int:
            vals = [v for v in (a.quota_primary_used_pct, a.quota_secondary_used_pct) if v is not None]
            return max(vals) if vals else 30  # neutral assumption for unsynced accounts

        far_future = now + timedelta(days=365)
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
        elif strat == "quota_aware":
            # Route to account with most remaining quota headroom first
            eligible.sort(
                key=lambda a: (
                    _eff_used(a),
                    self.get_inflight(a.id) / max(1, a.weight or 1),
                    a.priority,
                    a.last_used_at or utcnow().replace(year=2000),
                    a.id,
                )
            )
        elif strat == "soonest_reset":
            # codex-lb Fill-First style: drain accounts whose 5h window resets soonest first
            eligible.sort(
                key=lambda a: (
                    1 if _eff_used(a) >= 95 else 0,
                    a.quota_primary_reset_at if (a.quota_primary_reset_at and a.quota_primary_reset_at > now) else far_future,
                    self.get_inflight(a.id) / max(1, a.weight or 1),
                    a.priority,
                    a.id,
                )
            )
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

        # If Fast mode was requested, prefer accounts that explicitly allow Fast mode
        if prefer_fast:
            fast_ok = [a for a in eligible if getattr(a, "allow_fast_mode", True)]
            if fast_ok:
                rest = [a for a in eligible if not getattr(a, "allow_fast_mode", True)]
                eligible = fast_ok + rest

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
    expose_fast_models: bool = True,
) -> list[dict[str, Any]]:
    """Aggregate deduplicated OpenAI-format model objects from active pool accounts + aliases + optional -fast variants."""
    q = db.query(SiwcPoolAccount).filter(SiwcPoolAccount.status.in_(["ready", "cooling"]))
    grp = (group_name or "").strip()
    if grp and grp != "*":
        q = q.filter(SiwcPoolAccount.group_name == grp)

    by_slug: dict[str, dict[str, Any]] = {}
    any_fast_allowed = False
    for acc in q.all():
        if getattr(acc, "allow_fast_mode", True):
            any_fast_allowed = True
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
                    "is_fast": False,
                }

    if expose_fast_models and any_fast_allowed:
        base_listed = [m for m in by_slug.values() if m.get("visibility") == "list" and not m["id"].lower().endswith("-fast")]
        for base in base_listed:
            fast_id = f"{base['id']}-fast"
            if fast_id not in by_slug:
                by_slug[fast_id] = {
                    "id": fast_id,
                    "object": "model",
                    "created": int(time.time()),
                    "owned_by": "openai",
                    "display_name": f"{base.get('display_name') or base['id']} ⚡ Fast",
                    "visibility": "list",
                    "context_window": base.get("context_window"),
                    "input_modalities": base.get("input_modalities") or ["text"],
                    "supported_reasoning_levels": base.get("supported_reasoning_levels") or [],
                    "is_fast": True,
                    "base_model": base["id"],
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
            "is_fast": alias_name.lower().endswith("-fast") or target_slug.lower().endswith("-fast"),
        }

    # Listed non-fast first, then listed fast, then hidden models
    return sorted(
        by_slug.values(),
        key=lambda x: (0 if x.get("visibility") == "list" else 2, 1 if x.get("is_fast") else 0, x["id"]),
    )


# ---------------------------------------------------------------------------
# Chat Completions <-> OpenAI Responses API Translators
# ---------------------------------------------------------------------------

def chat_completions_to_responses_payload(
    body: dict[str, Any],
    upstream_model: str,
    *,
    service_tier: str | None = None,
) -> dict[str, Any]:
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

    if service_tier in {"priority", "default", "flex"}:
        payload["service_tier"] = service_tier

    return payload


def normalize_responses_payload(
    body: dict[str, Any],
    upstream_model: str,
    *,
    service_tier: str | None = None,
) -> dict[str, Any]:
    """Sanitize a /v1/responses request for official SIWC upstream (always store=False, stream=True)."""
    payload = dict(body)
    payload["model"] = upstream_model
    payload["store"] = False
    payload["stream"] = True
    if service_tier in {"priority", "default", "flex"}:
        payload["service_tier"] = service_tier
    elif "service_tier" in payload:
        norm = normalize_service_tier(str(payload.get("service_tier") or ""))
        if norm in {"priority", "default", "flex"}:
            payload["service_tier"] = norm
        else:
            payload.pop("service_tier", None)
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
    ttft_ms: int | None = None,
    service_tier: str | None = None,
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
            service_tier=service_tier or "default",
            stream=stream,
            status_code=status_code,
            error_code=error_code,
            error_message=(error_message or "")[:500] or None,
            failover_attempts=failover_attempts,
            latency_ms=latency_ms,
            ttft_ms=ttft_ms,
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
        effective_service_tier: str = "default",
    ) -> None:
        self.pool_account_id = pool_account_id
        self.pool_label = pool_label
        self.line_iter = line_iter
        self.failover_attempts = failover_attempts
        self.ratelimit_headers = ratelimit_headers or {}
        self.effective_service_tier = effective_service_tier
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
        wants_fast = str(payload.get("service_tier") or "").lower() in {"priority", "fast"}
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
                prefer_fast=wants_fast,
            )
            if not candidates:
                break
            chosen = candidates[0]
            pid = chosen.id
            plabel = chosen.label or chosen.siwc_email or f"#{pid}"
            use_px = bool(use_account_proxy and chosen.use_proxy)
            allow_fast = bool(getattr(chosen, "allow_fast_mode", True))
            ov, hint, reg = resolve_pool_account_proxy_context(db, chosen) if use_px else (None, "", None)
            impersonate = runtime.default_impersonate or "chrome131"
        finally:
            db.close()

        # Respect per-account allow_fast_mode guard
        req_payload = dict(payload)
        eff_tier = str(req_payload.get("service_tier") or "default")
        if wants_fast and not allow_fast:
            req_payload.pop("service_tier", None)
            eff_tier = "default"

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

            # 3. Open upstream /v1/responses SSE stream (retry once with forced refresh on 401,
            #    or graceful fallback without service_tier if model/plan rejects priority tier)
            try:
                _st, _hdrs, line_iter, _sess = await _open_upstream_responses_stream(
                    access_token=at,
                    payload=req_payload,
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
                        payload=req_payload,
                        proxy_url=proxy_url or "",
                        impersonate=impersonate,
                    )
                elif (
                    first_err.category == "bad_request"
                    and req_payload.get("service_tier") == "priority"
                    and any(k in str(first_err).lower() for k in ("service_tier", "priority", "fast", "tier"))
                ):
                    # Graceful downgrade to standard tier instead of failing client request
                    fallback_payload = dict(req_payload)
                    fallback_payload.pop("service_tier", None)
                    eff_tier = "default"
                    _st, _hdrs, line_iter, _sess = await _open_upstream_responses_stream(
                        access_token=at,
                        payload=fallback_payload,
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
                effective_service_tier=eff_tier,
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


# ---------------------------------------------------------------------------
# Quota Burn-Rate Estimation & Overall Pool Health Monitor Engine
# ---------------------------------------------------------------------------

def build_account_log_stats_map(db: Session) -> tuple[dict[int, dict[str, Any]], float]:
    """Aggregate recent 5h & 24h GatewayRequestLog metrics per pool_account_id + pool avg pct/req."""
    now = utcnow()
    cutoff_24h = now - timedelta(hours=24)
    cutoff_5h = now - timedelta(hours=5)

    logs = db.query(GatewayRequestLog).filter(GatewayRequestLog.created_at >= cutoff_24h).all()
    stats: dict[int, dict[str, Any]] = {}
    for lg in logs:
        pid = lg.pool_account_id
        if pid is None:
            continue
        st = stats.setdefault(
            pid,
            {
                "req_5h": 0,
                "req_24h": 0,
                "ok_24h": 0,
                "err_24h": 0,
                "fast_req_24h": 0,
                "tok_24h": 0,
                "lat_sum": 0,
                "lat_cnt": 0,
                "ttft_sum": 0,
                "ttft_cnt": 0,
            },
        )
        st["req_24h"] += 1
        if 200 <= lg.status_code < 300:
            st["ok_24h"] += 1
            if lg.created_at >= cutoff_5h:
                st["req_5h"] += 1
        else:
            st["err_24h"] += 1
        if (lg.service_tier or "").lower() == "priority":
            st["fast_req_24h"] += 1
        st["tok_24h"] += (lg.input_tokens or 0) + (lg.output_tokens or 0)
        if lg.latency_ms and lg.latency_ms > 0:
            st["lat_sum"] += lg.latency_ms
            st["lat_cnt"] += 1
        if lg.ttft_ms and lg.ttft_ms > 0:
            st["ttft_sum"] += lg.ttft_ms
            st["ttft_cnt"] += 1

    for st in stats.values():
        st["success_rate_24h"] = round(st["ok_24h"] * 100.0 / st["req_24h"], 1) if st["req_24h"] else None
        st["avg_latency_24h"] = int(st["lat_sum"] / st["lat_cnt"]) if st["lat_cnt"] else None
        st["avg_ttft_24h"] = int(st["ttft_sum"] / st["ttft_cnt"]) if st["ttft_cnt"] else None

    # Estimate pool-wide average primary % consumed per successful 5h request (when data exists)
    pct_sum = 0.0
    req_sum = 0
    for acc in db.query(SiwcPoolAccount).filter(SiwcPoolAccount.quota_primary_used_pct.isnot(None)).all():
        r5 = stats.get(acc.id, {}).get("req_5h", 0)
        u5 = acc.quota_primary_used_pct or 0
        if r5 >= 2 and 1 <= u5 < 100:
            pct_sum += u5
            req_sum += r5
    pool_avg_pct_per_req = (pct_sum / req_sum) if req_sum >= 3 else 0.0
    return stats, pool_avg_pct_per_req


def compute_account_quota_estimation(
    acc: SiwcPoolAccount,
    recent: dict[str, Any] | None = None,
    *,
    pool_avg_pct_per_req: float = 0.0,
) -> dict[str, Any]:
    """Compute remaining quota headroom, hourly burn-rate, exhaustion forecast & est remaining calls."""
    now = utcnow()
    rec = recent or {}
    p_used = acc.quota_primary_used_pct
    s_used = acc.quota_secondary_used_pct
    p_rem = max(0, 100 - p_used) if p_used is not None else None
    s_rem = max(0, 100 - s_used) if s_used is not None else None

    rems = [x for x in (p_rem, s_rem) if x is not None]
    eff_rem = min(rems) if rems else None

    hours_to_p_reset: float | None = None
    if acc.quota_primary_reset_at is not None:
        hours_to_p_reset = max(0.0, (acc.quota_primary_reset_at - now).total_seconds() / 3600.0)

    burn_rate_pct_per_hr: float | None = None
    hours_to_exhaust: float | None = None
    will_exhaust_before_reset = False

    if p_used is not None and p_used > 0 and p_rem is not None and p_rem > 0 and hours_to_p_reset is not None:
        elapsed_hr = max(0.25, 5.0 - min(5.0, hours_to_p_reset))
        burn_rate_pct_per_hr = round(p_used / elapsed_hr, 1)
        if burn_rate_pct_per_hr > 0.1:
            hours_to_exhaust = round(p_rem / burn_rate_pct_per_hr, 1)
            will_exhaust_before_reset = hours_to_exhaust < hours_to_p_reset

    req_5h = int(rec.get("req_5h") or 0)
    est_remaining_requests: int | None = None
    est_basis = "unknown"

    if acc.quota_limit_reached or (eff_rem is not None and eff_rem <= 0):
        est_remaining_requests = 0
        est_basis = "exhausted"
    elif eff_rem is not None:
        if req_5h >= 1 and p_used is not None and 0 < p_used < 100 and p_rem is not None:
            est_remaining_requests = max(1, int(round(req_5h * (p_rem / float(p_used)))))
            est_basis = "actual_5h"
        elif pool_avg_pct_per_req > 0.05:
            est_remaining_requests = max(1, int(round(eff_rem / pool_avg_pct_per_req)))
            est_basis = "pool_avg"
        else:
            # Typical ChatGPT Business/Plus ~120 standard calls per 5h rolling window (~0.83%/call)
            est_remaining_requests = max(1, int(round(eff_rem * 1.2)))
            est_basis = "baseline"

    if acc.quota_limit_reached or (eff_rem is not None and eff_rem <= 0):
        risk_level = "exhausted"
        summary_text = "已触达窗口上限，冷却待重置"
    elif eff_rem is None:
        risk_level = "unknown"
        summary_text = "未同步 5h/7d 窗口（按实际调用统计）" if not acc.account_id else "点击「刷额度」获取 5h/7d 预估"
    elif eff_rem <= 10 or (will_exhaust_before_reset and (hours_to_exhaust or 99) <= 0.8):
        risk_level = "critical"
        summary_text = f"紧张：预估约剩 {est_remaining_requests} 次" + (
            f" · ~{hours_to_exhaust}h 耗尽" if hours_to_exhaust is not None else ""
        )
    elif eff_rem <= 30 or will_exhaust_before_reset:
        risk_level = "warning"
        summary_text = f"偏高：预估约剩 {est_remaining_requests} 次" + (
            f" · 按速率 ~{hours_to_exhaust}h 耗尽" if hours_to_exhaust is not None else ""
        )
    else:
        risk_level = "healthy"
        basis_hint = "" if est_basis == "actual_5h" else " (估算)"
        summary_text = f"充裕：预估约剩 {est_remaining_requests} 次{basis_hint}" + (
            f" · {burn_rate_pct_per_hr}%/h" if burn_rate_pct_per_hr else " · 重置前安全"
        )

    return {
        "primary_remaining_pct": p_rem,
        "secondary_remaining_pct": s_rem,
        "effective_remaining_pct": eff_rem,
        "burn_rate_pct_per_hr": burn_rate_pct_per_hr,
        "hours_to_exhaust_5h": hours_to_exhaust,
        "will_exhaust_before_reset": will_exhaust_before_reset,
        "est_remaining_requests": est_remaining_requests,
        "est_basis": est_basis,
        "risk_level": risk_level,
        "summary_text": summary_text,
    }


def compute_pool_health_report(db: Session) -> dict[str, Any]:
    """Comprehensive pool health score, diagnostics, alerts, 24h hourly trend & per-group health."""
    from backend.crypto import dt_to_iso

    now = utcnow()
    rows = db.query(SiwcPoolAccount).all()
    stats_map, pool_avg_pct_per_req = build_account_log_stats_map(db)

    dist = {
        "total": len(rows),
        "ready": 0,
        "cooling": 0,
        "quota_limited": 0,
        "ineligible": 0,
        "reauth_required": 0,
        "disabled": 0,
    }

    prim_rems: list[int] = []
    sec_rems: list[int] = []
    total_est_reqs = 0
    est_accounts = 0
    fast_enabled_count = 0
    stale_quota_count = 0
    expired_cooldown_count = 0
    high_usage_count = 0
    soonest_reset_at = None
    soonest_cooldown_end_at = None

    group_buckets: dict[str, dict[str, Any]] = {}
    inflight_snap = scheduler_state.snapshot_inflight()

    for r in rows:
        st = r.status
        if st == "cooling" and r.cooldown_until is not None and r.cooldown_until <= now:
            expired_cooldown_count += 1
            st = "ready"
        dist[st] = dist.get(st, 0) + 1
        if r.quota_limit_reached and st in {"ready", "cooling"}:
            dist["quota_limited"] += 1
        if getattr(r, "allow_fast_mode", True) and st != "disabled":
            fast_enabled_count += 1

        if st == "cooling" and r.cooldown_until and r.cooldown_until > now:
            if soonest_cooldown_end_at is None or r.cooldown_until < soonest_cooldown_end_at:
                soonest_cooldown_end_at = r.cooldown_until

        if r.quota_primary_reset_at and r.quota_primary_reset_at > now and st in {"ready", "cooling"}:
            if soonest_reset_at is None or r.quota_primary_reset_at < soonest_reset_at:
                soonest_reset_at = r.quota_primary_reset_at

        if r.account_id and st in {"ready", "cooling"}:
            if r.quota_synced_at is None or (now - r.quota_synced_at) > timedelta(minutes=30):
                stale_quota_count += 1

        est = compute_account_quota_estimation(r, stats_map.get(r.id), pool_avg_pct_per_req=pool_avg_pct_per_req)
        if st in {"ready", "cooling"}:
            if est["primary_remaining_pct"] is not None:
                prim_rems.append(est["primary_remaining_pct"])
                if est["primary_remaining_pct"] <= 20:
                    high_usage_count += 1
            if est["secondary_remaining_pct"] is not None:
                sec_rems.append(est["secondary_remaining_pct"])
            if est["est_remaining_requests"] is not None:
                total_est_reqs += est["est_remaining_requests"]
                est_accounts += 1

        g = r.group_name or "default"
        gb = group_buckets.setdefault(
            g,
            {
                "group_name": g,
                "total": 0,
                "ready": 0,
                "cooling": 0,
                "ineligible": 0,
                "reauth_required": 0,
                "inflight": 0,
                "prim_rems": [],
                "req_24h": 0,
                "ok_24h": 0,
                "est_reqs": 0,
            },
        )
        gb["total"] += 1
        if st in gb:
            gb[st] += 1
        gb["inflight"] += inflight_snap.get(r.id, 0)
        if st in {"ready", "cooling"} and est["primary_remaining_pct"] is not None:
            gb["prim_rems"].append(est["primary_remaining_pct"])
        if st in {"ready", "cooling"} and est["est_remaining_requests"] is not None:
            gb["est_reqs"] += est["est_remaining_requests"]
        rec = stats_map.get(r.id)
        if rec:
            gb["req_24h"] += rec["req_24h"]
            gb["ok_24h"] += rec["ok_24h"]

    # 24h logs analysis: hourly trend, error breakdown, model breakdown, TTFT & Fast share
    cutoff_24h = now - timedelta(hours=24)
    logs_24h = db.query(GatewayRequestLog).filter(GatewayRequestLog.created_at >= cutoff_24h).all()

    req_24h = len(logs_24h)
    ok_24h = sum(1 for x in logs_24h if 200 <= x.status_code < 300)
    err_24h = req_24h - ok_24h
    fast_24h = sum(1 for x in logs_24h if (x.service_tier or "").lower() == "priority")
    in_24h = sum(x.input_tokens or 0 for x in logs_24h)
    out_24h = sum(x.output_tokens or 0 for x in logs_24h)
    lat_vals = [x.latency_ms for x in logs_24h if x.latency_ms and x.latency_ms > 0]
    ttft_vals = [x.ttft_ms for x in logs_24h if x.ttft_ms and x.ttft_ms > 0]
    avg_lat = int(sum(lat_vals) / len(lat_vals)) if lat_vals else 0
    avg_ttft = int(sum(ttft_vals) / len(ttft_vals)) if ttft_vals else 0
    success_rate_24h = round(ok_24h * 100.0 / req_24h, 1) if req_24h else 100.0

    # Hourly buckets (last 24h, oldest -> newest)
    base_hour = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=23)
    hourly_buckets = [
        {"hour_label": (base_hour + timedelta(hours=i)).strftime("%H:00"), "ok": 0, "err": 0, "lat_sum": 0, "cnt": 0}
        for i in range(24)
    ]
    err_codes: dict[str, int] = defaultdict(int)
    model_map: dict[str, dict[str, Any]] = {}

    for lg in logs_24h:
        h_idx = int((lg.created_at - base_hour).total_seconds() // 3600)
        if 0 <= h_idx < 24:
            b = hourly_buckets[h_idx]
            if 200 <= lg.status_code < 300:
                b["ok"] += 1
            else:
                b["err"] += 1
            if lg.latency_ms and lg.latency_ms > 0:
                b["lat_sum"] += lg.latency_ms
                b["cnt"] += 1
        if lg.status_code >= 400:
            err_codes[lg.error_code or f"http_{lg.status_code}"] += 1
        mkey = lg.upstream_model or lg.requested_model or "unknown"
        mb = model_map.setdefault(
            mkey,
            {"model": mkey, "requests": 0, "ok": 0, "fast_requests": 0, "tokens": 0, "lat_sum": 0, "lat_cnt": 0},
        )
        mb["requests"] += 1
        if 200 <= lg.status_code < 300:
            mb["ok"] += 1
        if (lg.service_tier or "").lower() == "priority":
            mb["fast_requests"] += 1
        mb["tokens"] += (lg.input_tokens or 0) + (lg.output_tokens or 0)
        if lg.latency_ms and lg.latency_ms > 0:
            mb["lat_sum"] += lg.latency_ms
            mb["lat_cnt"] += 1

    hourly_trend = [
        {
            "hour_label": b["hour_label"],
            "ok": b["ok"],
            "err": b["err"],
            "avg_latency_ms": int(b["lat_sum"] / b["cnt"]) if b["cnt"] else 0,
        }
        for b in hourly_buckets
    ]

    error_breakdown = [
        {"code": k, "count": v}
        for k, v in sorted(err_codes.items(), key=lambda kv: -kv[1])[:8]
    ]
    model_breakdown = [
        {
            "model": m["model"],
            "requests": m["requests"],
            "success_rate": round(m["ok"] * 100.0 / m["requests"], 1) if m["requests"] else 100.0,
            "fast_requests": m["fast_requests"],
            "tokens": m["tokens"],
            "avg_latency_ms": int(m["lat_sum"] / m["lat_cnt"]) if m["lat_cnt"] else 0,
        }
        for m in sorted(model_map.values(), key=lambda x: -x["requests"])[:10]
    ]

    # Composite Health Score (0 - 100)
    active_pool = max(0, dist["total"] - dist["disabled"])
    if active_pool == 0:
        avail_score = 0
    else:
        avail_score = int(round((dist["ready"] / active_pool) * 100))

    avg_5h_rem = round(sum(prim_rems) / len(prim_rems), 1) if prim_rems else None
    avg_7d_rem = round(sum(sec_rems) / len(sec_rems), 1) if sec_rems else None
    if avg_5h_rem is not None and avg_7d_rem is not None:
        quota_score = int(round(avg_5h_rem * 0.65 + avg_7d_rem * 0.35))
    elif avg_5h_rem is not None:
        quota_score = int(round(avg_5h_rem))
    else:
        quota_score = 80 if dist["ready"] > 0 else 0

    reliability_score = int(round(success_rate_24h))
    if active_pool == 0:
        freshness_score = 0
    else:
        unhealthy_creds = dist["reauth_required"] + dist["ineligible"]
        freshness_score = max(0, int(round(100 - (unhealthy_creds / active_pool) * 100)))

    if dist["total"] == 0:
        score = 0
    elif dist["ready"] == 0:
        score = min(35, int(round(quota_score * 0.3 + reliability_score * 0.2)))
    else:
        score = int(
            round(
                avail_score * 0.35
                + quota_score * 0.30
                + reliability_score * 0.25
                + freshness_score * 0.10
            )
        )
    score = max(0, min(100, score))

    if dist["total"] == 0:
        grade, grade_label = "empty", "未接入"
    elif score >= 88:
        grade, grade_label = "excellent", "优秀"
    elif score >= 72:
        grade, grade_label = "good", "良好"
    elif score >= 52:
        grade, grade_label = "degraded", "亚健康"
    elif score >= 30:
        grade, grade_label = "warning", "告警"
    else:
        grade, grade_label = "critical", "危险"

    # Actionable Diagnostic Alerts
    alerts: list[dict[str, Any]] = []
    if dist["total"] == 0:
        alerts.append({
            "severity": "info",
            "code": "pool_empty",
            "title": "号池暂无账号",
            "detail": "请前往「SIWC 授权 & OSS 开关」批量入队或手动授权接入首个账号。",
            "action_key": "jump_onboard",
            "action_label": "去接入账号",
        })
    elif dist["ready"] == 0:
        alerts.append({
            "severity": "critical",
            "code": "no_ready_accounts",
            "title": "无可用就绪账号 (ready = 0)",
            "detail": f"当前总计 {dist['total']} 个号池账号，冷却 {dist['cooling']}、待重登 {dist['reauth_required']}、无资格 {dist['ineligible']}。",
            "action_key": "probe_all",
            "action_label": "批量探活恢复",
        })
    if dist["reauth_required"] > 0:
        alerts.append({
            "severity": "critical",
            "code": "reauth_needed",
            "title": f"{dist['reauth_required']} 个账号令牌失效待重登",
            "detail": "SIWC Refresh Token 已失效或被吊销，建议立即筛选查看并重新授权入池。",
            "action_key": "filter_reauth",
            "action_label": "筛选待重登",
        })
    if dist["ineligible"] > 0:
        alerts.append({
            "severity": "warning",
            "code": "ineligible_present",
            "title": f"{dist['ineligible']} 个账号无订阅共享资格 (ineligible)",
            "detail": "此类账号会被路由自动跳过，可一键吊销并清理以保持号池整洁。",
            "action_key": "clean_ineligible",
            "action_label": "一键清理无资格",
        })
    if high_usage_count > 0:
        alerts.append({
            "severity": "warning",
            "code": "high_quota_usage",
            "title": f"{high_usage_count} 个账号 5h 额度已用 ≥ 80%",
            "detail": "建议在 API Key 路由启用「额度优先 (quota_aware)」或关闭高耗号的 Fast 模式。",
            "action_key": "filter_tight_quota",
            "action_label": "查看紧张账号",
        })
    if req_24h >= 5 and success_rate_24h < 90.0:
        top_err = error_breakdown[0]["code"] if error_breakdown else "unknown"
        alerts.append({
            "severity": "warning",
            "code": "low_success_rate",
            "title": f"近 24h 成功率偏低 ({success_rate_24h}%)",
            "detail": f"24h 共 {err_24h} 次失败，最常见错误码：{top_err}。",
            "action_key": "jump_logs",
            "action_label": "查看失败日志",
        })
    if stale_quota_count > 0:
        alerts.append({
            "severity": "info",
            "code": "stale_quota",
            "title": f"{stale_quota_count} 个主库关联账号额度超过 30 分钟未刷新",
            "detail": "点击立即批量拉取最新 5h / 7d 窗口余量与重置倒计时。",
            "action_key": "sync_quota_all",
            "action_label": "立即刷新额度",
        })

    group_health = []
    for gname in sorted(group_buckets.keys()):
        gb = group_buckets[gname]
        g_avg_5h = round(sum(gb["prim_rems"]) / len(gb["prim_rems"]), 1) if gb["prim_rems"] else None
        g_sr = round(gb["ok_24h"] * 100.0 / gb["req_24h"], 1) if gb["req_24h"] else 100.0
        group_health.append({
            "group_name": gname,
            "total": gb["total"],
            "ready": gb["ready"],
            "cooling": gb["cooling"],
            "ineligible": gb["ineligible"],
            "reauth_required": gb["reauth_required"],
            "inflight": gb["inflight"],
            "avg_5h_remaining_pct": g_avg_5h,
            "est_remaining_requests": gb["est_reqs"],
            "requests_24h": gb["req_24h"],
            "success_rate_24h": g_sr,
        })

    return {
        "score": score,
        "grade": grade,
        "grade_label": grade_label,
        "dimensions": {
            "availability": avail_score,
            "quota": quota_score,
            "reliability": reliability_score,
            "freshness": freshness_score,
        },
        "status_distribution": dist,
        "headroom": {
            "avg_5h_remaining_pct": avg_5h_rem,
            "avg_7d_remaining_pct": avg_7d_rem,
            "total_est_remaining_requests": total_est_reqs if est_accounts > 0 else None,
            "est_accounts": est_accounts,
            "fast_enabled_count": fast_enabled_count,
            "soonest_reset_at": dt_to_iso(soonest_reset_at),
            "soonest_cooldown_end_at": dt_to_iso(soonest_cooldown_end_at),
        },
        "performance_24h": {
            "requests": req_24h,
            "success": ok_24h,
            "errors": err_24h,
            "success_rate": success_rate_24h,
            "avg_latency_ms": avg_lat,
            "avg_ttft_ms": avg_ttft,
            "fast_requests": fast_24h,
            "fast_share_pct": round(fast_24h * 100.0 / req_24h, 1) if req_24h else 0.0,
            "input_tokens": in_24h,
            "output_tokens": out_24h,
        },
        "hourly_trend_24h": hourly_trend,
        "error_breakdown_24h": error_breakdown,
        "model_breakdown_24h": model_breakdown,
        "group_health": group_health,
        "alerts": alerts,
    }
