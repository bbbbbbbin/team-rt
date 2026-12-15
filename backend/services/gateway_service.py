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
from backend.models import Account, AppSetting, GatewayApiKey, GatewayRequestLog, SiwcPoolAccount, SiwcShareGrant
from backend.services.ban_detection import detect_account_banned_reason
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
    resolve_pool_request_proxy_context,
)

logger = logging.getLogger(__name__)

MAX_FAILOVER_ATTEMPTS = 3


def generate_gateway_api_key() -> tuple[str, str, str]:
    """Return (raw_key, masked_prefix, sha256_hash)."""
    raw = f"sk-tr-{secrets.token_urlsafe(30)}"
    prefix = f"{raw[:12]}...{raw[-4:]}"
    key_hash = hash_gateway_api_key(raw)
    return raw, prefix, key_hash


def generate_share_grant_token() -> tuple[str, str, str]:
    """Return (raw_share_token, masked_prefix, sha256_hash)."""
    raw = f"sh-tr-{secrets.token_urlsafe(28)}"
    prefix = f"{raw[:12]}...{raw[-4:]}"
    tok_hash = hash_gateway_api_key(raw)
    return raw, prefix, tok_hash


def hash_gateway_api_key(raw_key: str) -> str:
    return hashlib.sha256((raw_key or "").strip().encode("utf-8")).hexdigest()


def parse_allowed_models(raw_json: str | None) -> list[str]:
    if not raw_json or not raw_json.strip():
        return []
    try:
        parsed = json.loads(raw_json)
        if isinstance(parsed, list):
            return [str(x).strip() for x in parsed if str(x).strip()]
    except Exception:
        pass
    return []


def calc_tokens_per_sec(
    output_tokens: int,
    latency_ms: int,
    ttft_ms: int | None = None,
    *,
    stream: bool = True,
) -> float | None:
    """Compute output generation speed (tokens/sec). For streaming logs with valid TTFT, uses pure decode time."""
    out_n = int(output_tokens or 0)
    lat_n = int(latency_ms or 0)
    if out_n <= 0 or lat_n <= 0:
        return None
    if stream and ttft_ms is not None and lat_n > int(ttft_ms):
        gen_sec = max(0.05, (lat_n - int(ttft_ms)) / 1000.0)
    else:
        gen_sec = max(0.05, lat_n / 1000.0)
    return round(out_n / gen_sec, 1)


# ---------------------------------------------------------------------------
# Unified Pool Policy (Soft Quota Guard, Circuit Breaker, USD Equivalence)
# ---------------------------------------------------------------------------

POOL_POLICY_SETTING_KEY = "siwc_pool_policy"

DEFAULT_POOL_POLICY: dict[str, Any] = {
    "soft_quota_limit_pct": 90,
    "circuit_breaker_threshold": 3,
    "circuit_breaker_cooldown_minutes": 15,
    "log_retention_days": 14,
    "auto_quota_sync_minutes": 30,
    # When quota sync fails because the linked web AT/ST is revoked/expired, auto-enqueue web relogin (6h cooldown/account, skips banned)
    "auto_relogin_on_quota_fail": True,
    # Default API request egress proxy (WARP SOCKS5 on host; Docker rewrites 127.0.0.1 -> host.docker.internal)
    "warp_proxy_url": "socks5h://127.0.0.1:40000",
    # Unified token pricing yardstick across ALL accounts (actual USD computed from tokens + cache + fast tier)
    "price_input_per_m": 2.5,
    "price_cached_per_m": 0.25,
    "price_output_per_m": 15.0,
    "fast_cost_multiplier": 2.0,
}


def _coerce_policy_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val.strip().lower() in {"1", "true", "yes", "on"}
    return bool(val)


def get_pool_policy(db: Session) -> dict[str, Any]:
    policy = dict(DEFAULT_POOL_POLICY)
    row = db.get(AppSetting, POOL_POLICY_SETTING_KEY)
    if row and row.value:
        try:
            saved = json.loads(row.value)
            if isinstance(saved, dict):
                for k, default_v in DEFAULT_POOL_POLICY.items():
                    if k in saved and saved[k] is not None:
                        if isinstance(default_v, bool):
                            policy[k] = _coerce_policy_bool(saved[k])
                        elif isinstance(default_v, int):
                            policy[k] = max(0, int(saved[k]))
                        elif isinstance(default_v, float):
                            policy[k] = max(0.0, float(saved[k]))
                        elif isinstance(default_v, str):
                            policy[k] = str(saved[k]).strip()
        except Exception:
            pass
    policy["soft_quota_limit_pct"] = max(50, min(100, int(policy["soft_quota_limit_pct"])))
    policy["circuit_breaker_threshold"] = max(1, min(20, int(policy["circuit_breaker_threshold"])))
    policy["circuit_breaker_cooldown_minutes"] = max(1, min(180, int(policy["circuit_breaker_cooldown_minutes"])))
    policy["log_retention_days"] = max(1, min(90, int(policy["log_retention_days"])))
    policy["auto_quota_sync_minutes"] = max(0, min(1440, int(policy.get("auto_quota_sync_minutes", 30))))
    policy["auto_relogin_on_quota_fail"] = bool(policy.get("auto_relogin_on_quota_fail", True))
    return policy


def save_pool_policy(db: Session, updates: dict[str, Any]) -> dict[str, Any]:
    cur = get_pool_policy(db)
    for k, default_v in DEFAULT_POOL_POLICY.items():
        if k in updates and updates[k] is not None:
            if isinstance(default_v, bool):
                cur[k] = _coerce_policy_bool(updates[k])
            elif isinstance(default_v, int):
                cur[k] = int(updates[k])
            elif isinstance(default_v, float):
                cur[k] = round(float(updates[k]), 4)
            elif isinstance(default_v, str):
                cur[k] = str(updates[k]).strip()
    cur["soft_quota_limit_pct"] = max(50, min(100, int(cur["soft_quota_limit_pct"])))
    cur["circuit_breaker_threshold"] = max(1, min(20, int(cur["circuit_breaker_threshold"])))
    cur["circuit_breaker_cooldown_minutes"] = max(1, min(180, int(cur["circuit_breaker_cooldown_minutes"])))
    cur["log_retention_days"] = max(1, min(90, int(cur["log_retention_days"])))
    cur["auto_quota_sync_minutes"] = max(0, min(1440, int(cur.get("auto_quota_sync_minutes", 30))))
    cur["auto_relogin_on_quota_fail"] = bool(cur.get("auto_relogin_on_quota_fail", True))

    row = db.get(AppSetting, POOL_POLICY_SETTING_KEY)
    encoded = json.dumps(cur, ensure_ascii=False)
    now = utcnow()
    if row is None:
        db.add(AppSetting(key=POOL_POLICY_SETTING_KEY, value=encoded, updated_at=now))
    else:
        row.value = encoded
        row.updated_at = now
    db.commit()
    return cur


def extract_usage_tokens(usage: dict[str, Any] | None) -> tuple[int, int, int]:
    """Return (input_tokens, cached_tokens, output_tokens) from OpenAI Responses/Chat usage dict."""
    u = usage or {}
    in_tok = int(u.get("input_tokens") or u.get("prompt_tokens") or 0)
    out_tok = int(u.get("output_tokens") or u.get("completion_tokens") or 0)
    details = u.get("input_tokens_details") or u.get("prompt_tokens_details") or {}
    cached_tok = int(details.get("cached_tokens") or u.get("cache_read_input_tokens") or 0) if isinstance(details, dict) else 0
    cached_tok = max(0, min(in_tok, cached_tok))
    return in_tok, cached_tok, out_tok


def estimate_request_cost_usd_micros(
    input_tokens: int,
    cached_tokens: int,
    output_tokens: int,
    service_tier: str | None = None,
    policy: dict[str, Any] | None = None,
) -> int:
    """Compute unified API-equivalent cost in micro-USD ($1.00 = 1_000_000)."""
    pol = policy or DEFAULT_POOL_POLICY
    in_t = max(0, int(input_tokens or 0))
    c_t = max(0, min(in_t, int(cached_tokens or 0)))
    uncached_in = in_t - c_t
    out_t = max(0, int(output_tokens or 0))
    usd = (
        (uncached_in / 1_000_000.0) * float(pol["price_input_per_m"])
        + (c_t / 1_000_000.0) * float(pol["price_cached_per_m"])
        + (out_t / 1_000_000.0) * float(pol["price_output_per_m"])
    )
    if (service_tier or "").lower() == "priority":
        usd *= float(pol.get("fast_cost_multiplier", 2.0))
    return max(0, int(round(usd * 1_000_000)))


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
    if key_tier == "default":
        # Admin/key explicitly locked to standard speed only — block Fast escalation
        eff_tier: str | None = None
    elif suffix_fast:
        eff_tier = "priority"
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
        # api_key_id -> deque[(monotonic_ts, tokens)]
        self._tpm_windows: dict[int, deque[tuple[float, int]]] = defaultdict(deque)

    def reset(self) -> None:
        self._inflight.clear()
        self._rr_cursor.clear()
        self._sticky.clear()
        self._rpm_windows.clear()
        self._tpm_windows.clear()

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

    def check_tpm(self, api_key_id: int, tpm_limit: int) -> bool:
        if not tpm_limit or tpm_limit <= 0:
            return True
        now = time.monotonic()
        win = self._tpm_windows[api_key_id]
        cutoff = now - 60.0
        while win and win[0][0] < cutoff:
            win.popleft()
        used = sum(tok for _, tok in win)
        return used < tpm_limit

    def record_tpm(self, api_key_id: int, tokens: int) -> None:
        if tokens <= 0:
            return
        now = time.monotonic()
        win = self._tpm_windows[api_key_id]
        cutoff = now - 60.0
        while win and win[0][0] < cutoff:
            win.popleft()
        win.append((now, int(tokens)))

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
        grant_id: int | None = None,
        soft_quota_limit_pct: int = 90,
    ) -> list[SiwcPoolAccount]:
        """Return ordered candidate pool accounts ready to serve a request.

        Isolation rule:
          - grant_id is None  -> Public pool ONLY (`assigned_grant_id IS NULL`).
          - grant_id is int   -> Dedicated personal pool ONLY (`assigned_grant_id == grant_id`).
        """
        now = utcnow()
        excl = exclude_ids or set()

        if forced_pool_account_id is not None:
            acc = db.get(SiwcPoolAccount, forced_pool_account_id)
            if acc is None or acc.id in excl or acc.status == "disabled":
                return []
            if grant_id is not None and acc.assigned_grant_id != grant_id:
                return []
            return [acc]

        q = db.query(SiwcPoolAccount)
        if grant_id is not None:
            q = q.filter(SiwcPoolAccount.assigned_grant_id == grant_id)
        else:
            q = q.filter(SiwcPoolAccount.assigned_grant_id.is_(None))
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
            rr_key = f"g{grant_id}" if grant_id is not None else ((group_name or "").strip() or "*")
            idx = self._rr_cursor[rr_key] % len(eligible)
            self._rr_cursor[rr_key] = (idx + 1) % max(1, len(eligible))
            eligible = eligible[idx:] + eligible[:idx]
        elif strat == "quota_aware":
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
            eligible.sort(
                key=lambda a: (
                    self.get_inflight(a.id) / max(1, a.weight or 1),
                    a.priority,
                    a.last_used_at or utcnow().replace(year=2000),
                    a.id,
                )
            )

        # Soft quota protection: prefer accounts below soft_quota_limit_pct first
        if 50 <= soft_quota_limit_pct < 100:
            under_soft = [a for a in eligible if _eff_used(a) < soft_quota_limit_pct]
            over_soft = [a for a in eligible if _eff_used(a) >= soft_quota_limit_pct]
            if under_soft:
                eligible = under_soft + over_soft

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
    grant_id: int | None = None,
    include_all_scopes: bool = False,
    allowed_models: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Aggregate deduplicated OpenAI-format model objects from active pool accounts + aliases + optional -fast variants."""
    q = db.query(SiwcPoolAccount).filter(SiwcPoolAccount.status.in_(["ready", "cooling"]))
    if not include_all_scopes:
        if grant_id is not None:
            q = q.filter(SiwcPoolAccount.assigned_grant_id == grant_id)
        else:
            q = q.filter(SiwcPoolAccount.assigned_grant_id.is_(None))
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

    items = list(by_slug.values())
    if allowed_models:
        allow_set = {m.strip().lower() for m in allowed_models if m.strip()}
        if allow_set and "*" not in allow_set:
            items = [
                m for m in items
                if m["id"].lower() in allow_set or str(m.get("base_model") or "").lower() in allow_set
            ]

    return sorted(
        items,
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

    return sanitize_siwc_tools_payload(payload)


SIWC_ALLOWED_TOOL_TYPES = {
    "function",
    "custom",
    "web_search",
    "namespace",
    "programmatic_tool_calling",
}


def _sanitize_siwc_tool_item(tool: dict[str, Any], *, strip_defer_loading: bool = False) -> dict[str, Any] | None:
    """Filter/normalize a single Responses tool entry to OpenAI SIWC's supported tool subset."""
    if not isinstance(tool, dict):
        return None
    ttype = str(tool.get("type") or "").strip().lower()
    if not ttype:
        return None

    # Normalize web_search_preview* -> web_search (SIWC supports 'web_search')
    if ttype.startswith("web_search"):
        cleaned = dict(tool)
        cleaned["type"] = "web_search"
        return cleaned

    if ttype not in SIWC_ALLOWED_TOOL_TYPES:
        return None

    cleaned = dict(tool)
    if strip_defer_loading:
        cleaned.pop("defer_loading", None)

    if ttype == "namespace" and isinstance(cleaned.get("tools"), list):
        nested = []
        for nt in cleaned["tools"]:
            snt = _sanitize_siwc_tool_item(nt, strip_defer_loading=strip_defer_loading)
            if snt is not None:
                nested.append(snt)
        if not nested:
            return None
        cleaned["tools"] = nested

    return cleaned


def sanitize_siwc_tools_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Strip unsupported server-side tools (e.g. tool_search, file_search, code_interpreter, mcp)
    rejected by OpenAI User Subscription Sharing (SIWC), while preserving function/custom/web_search/namespace.
    """
    raw_tools = payload.get("tools")
    if isinstance(raw_tools, list):
        had_tool_search = any(
            isinstance(t, dict) and str(t.get("type") or "").strip().lower().startswith("tool_search")
            for t in raw_tools
        )
        # Always strip defer_loading because SIWC does not support tool_search
        sanitized: list[dict[str, Any]] = []
        dropped_types: set[str] = set()
        for t in raw_tools:
            if not isinstance(t, dict):
                continue
            orig_type = str(t.get("type") or "").strip().lower()
            s = _sanitize_siwc_tool_item(t, strip_defer_loading=True)
            if s is not None:
                sanitized.append(s)
            elif orig_type:
                dropped_types.add(orig_type)

        if dropped_types or had_tool_search:
            logger.debug("SIWC tool sanitizer stripped unsupported tool types: %s", sorted(dropped_types))

        if sanitized:
            payload["tools"] = sanitized
        else:
            payload.pop("tools", None)

    # Also sanitize tool_choice if it targets a stripped tool type or if no tools remain
    tc = payload.get("tool_choice")
    if tc is not None:
        if "tools" not in payload:
            if tc != "none":
                payload.pop("tool_choice", None)
        elif isinstance(tc, dict):
            tc_type = str(tc.get("type") or "").strip().lower()
            if tc_type.startswith("web_search"):
                tc_copy = dict(tc)
                tc_copy["type"] = "web_search"
                payload["tool_choice"] = tc_copy
            elif tc_type and tc_type not in SIWC_ALLOWED_TOOL_TYPES and tc_type not in {"allowed_tools"}:
                payload["tool_choice"] = "auto"

    # Strip any historical tool_search_call / tool_search_output items from resumed Responses sessions
    raw_input = payload.get("input")
    if isinstance(raw_input, list):
        filtered_input = [
            it
            for it in raw_input
            if not (
                isinstance(it, dict)
                and str(it.get("type") or "").strip().lower() in {"tool_search_call", "tool_search_output"}
            )
        ]
        if len(filtered_input) != len(raw_input):
            payload["input"] = filtered_input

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
    return sanitize_siwc_tools_payload(payload)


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


def anthropic_messages_to_responses_payload(
    body: dict[str, Any],
    upstream_model: str,
    *,
    service_tier: str | None = None,
) -> dict[str, Any]:
    """Translate Anthropic /v1/messages request body into official OpenAI SIWC /v1/responses payload."""
    instructions_parts: list[str] = []
    sys_raw = body.get("system")
    if isinstance(sys_raw, str) and sys_raw.strip():
        instructions_parts.append(sys_raw)
    elif isinstance(sys_raw, list):
        for blk in sys_raw:
            if isinstance(blk, dict) and blk.get("type") == "text" and blk.get("text"):
                instructions_parts.append(str(blk["text"]))
            elif isinstance(blk, str) and blk.strip():
                instructions_parts.append(blk)

    input_items: list[dict[str, Any]] = []
    for msg in body.get("messages") or []:
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role") or "user").strip().lower()
        content = msg.get("content")

        if isinstance(content, str):
            input_items.append({"role": role, "content": content})
            continue
        if not isinstance(content, list):
            input_items.append({"role": role, "content": ""})
            continue

        if role == "assistant":
            text_parts: list[dict[str, Any]] = []
            for blk in content:
                if not isinstance(blk, dict):
                    continue
                btype = blk.get("type")
                if btype == "text":
                    text_parts.append({"type": "output_text", "text": str(blk.get("text") or "")})
                elif btype == "tool_use":
                    if text_parts:
                        input_items.append({"role": "assistant", "content": text_parts})
                        text_parts = []
                    args_obj = blk.get("input")
                    args_str = args_obj if isinstance(args_obj, str) else json.dumps(args_obj or {}, ensure_ascii=False)
                    input_items.append(
                        {
                            "type": "function_call",
                            "call_id": str(blk.get("id") or f"toolu_{secrets.token_hex(6)}"),
                            "name": str(blk.get("name") or ""),
                            "arguments": args_str,
                        }
                    )
            if text_parts:
                input_items.append({"role": "assistant", "content": text_parts})
        else:
            user_parts: list[dict[str, Any]] = []
            for blk in content:
                if not isinstance(blk, dict):
                    continue
                btype = blk.get("type")
                if btype == "text":
                    user_parts.append({"type": "input_text", "text": str(blk.get("text") or "")})
                elif btype == "image":
                    src = blk.get("source") or {}
                    if isinstance(src, dict):
                        if src.get("type") == "base64" and src.get("data"):
                            mt = src.get("media_type") or "image/png"
                            user_parts.append({"type": "input_image", "image_url": f"data:{mt};base64,{src['data']}"})
                        elif src.get("type") == "url" and src.get("url"):
                            user_parts.append({"type": "input_image", "image_url": src["url"]})
                elif btype == "tool_result":
                    if user_parts:
                        input_items.append({"role": "user", "content": user_parts})
                        user_parts = []
                    raw_out = blk.get("content")
                    if isinstance(raw_out, str):
                        out_str = raw_out
                    elif isinstance(raw_out, list):
                        out_str = "\n".join(
                            str(x.get("text") or "") if isinstance(x, dict) else str(x) for x in raw_out
                        )
                    else:
                        out_str = json.dumps(raw_out or "", ensure_ascii=False)
                    input_items.append(
                        {
                            "type": "function_call_output",
                            "call_id": str(blk.get("tool_use_id") or ""),
                            "output": out_str,
                        }
                    )
            if user_parts:
                input_items.append({"role": "user", "content": user_parts})

    payload: dict[str, Any] = {
        "model": upstream_model,
        "input": input_items,
        "store": False,
        "stream": True,
    }
    if instructions_parts:
        payload["instructions"] = "\n\n".join(instructions_parts)
    max_tok = body.get("max_tokens")
    if isinstance(max_tok, int) and max_tok > 0:
        payload["max_output_tokens"] = max_tok
    if body.get("temperature") is not None:
        payload["temperature"] = body["temperature"]
    if body.get("top_p") is not None:
        payload["top_p"] = body["top_p"]

    thinking = body.get("thinking")
    if isinstance(thinking, dict) and thinking.get("type") == "enabled":
        budget = int(thinking.get("budget_tokens") or 0)
        effort = "high" if budget >= 8192 else ("medium" if budget >= 2048 else "low")
        payload["reasoning"] = {"effort": effort}

    raw_tools = body.get("tools")
    if isinstance(raw_tools, list) and raw_tools:
        r_tools = []
        for t in raw_tools:
            if not isinstance(t, dict):
                continue
            ttype = str(t.get("type") or "").strip().lower()
            # Map Anthropic server web_search_* to SIWC web_search; drop server tool_search_* / bash_* / computer_*
            if ttype.startswith("web_search"):
                r_tools.append({"type": "web_search"})
                continue
            if ttype and ttype not in {"custom", "function"}:
                # Server-side Anthropic built-in tool (e.g. tool_search_tool_regex_*, code_execution_*)
                if not t.get("input_schema"):
                    continue
            if not t.get("name"):
                continue
            r_tools.append(
                {
                    "type": "function",
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "parameters": t.get("input_schema") or {"type": "object", "properties": {}},
                }
            )
        if r_tools:
            payload["tools"] = r_tools

    tc = body.get("tool_choice")
    if isinstance(tc, dict):
        tct = tc.get("type")
        if tct == "auto":
            payload["tool_choice"] = "auto"
        elif tct == "any":
            payload["tool_choice"] = "required"
        elif tct == "tool" and tc.get("name"):
            payload["tool_choice"] = {"type": "function", "name": tc["name"]}

    if service_tier in {"priority", "default", "flex"}:
        payload["service_tier"] = service_tier
    return sanitize_siwc_tools_payload(payload)


def build_anthropic_message_from_response_obj(
    response_obj: dict[str, Any],
    *,
    requested_model: str,
    collected_text: str,
    collected_reasoning: str,
    collected_tool_calls: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build standard Anthropic /v1/messages non-streaming JSON from Responses completion."""
    msg_id = str(response_obj.get("id") or f"msg_{secrets.token_hex(12)}")
    if not msg_id.startswith("msg_"):
        msg_id = f"msg_{msg_id}"
    in_tok, cached_tok, out_tok = extract_usage_tokens(response_obj.get("usage"))

    blocks: list[dict[str, Any]] = []
    if collected_reasoning:
        blocks.append({"type": "thinking", "thinking": collected_reasoning})
    if collected_text:
        blocks.append({"type": "text", "text": collected_text})
    for tc in collected_tool_calls:
        fn = tc.get("function") or {}
        raw_args = fn.get("arguments") or "{}"
        try:
            parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
        except Exception:
            parsed_args = {"raw": str(raw_args)}
        blocks.append(
            {
                "type": "tool_use",
                "id": str(tc.get("id") or f"toolu_{secrets.token_hex(6)}"),
                "name": str(fn.get("name") or ""),
                "input": parsed_args if isinstance(parsed_args, dict) else {"value": parsed_args},
            }
        )
    if not blocks:
        blocks.append({"type": "text", "text": ""})

    stop_reason = "tool_use" if collected_tool_calls else ("max_tokens" if response_obj.get("status") == "incomplete" else "end_turn")
    return {
        "id": msg_id,
        "type": "message",
        "role": "assistant",
        "model": requested_model,
        "content": blocks,
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {
            "input_tokens": max(0, in_tok - cached_tok),
            "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": cached_tok,
            "output_tokens": out_tok,
        },
    }


_RATE_LIMIT_QUOTA_SYNC_DEBOUNCE_SEC = 300
_RATE_LIMIT_QUOTA_SYNC_LAST_TS: dict[int, float] = {}


def _schedule_debounced_quota_sync_on_429(pool_account_id: int) -> bool:
    """Trigger a non-blocking, per-account 5-minute debounced quota sync right after a 429 rate_limit error."""
    now_mono = time.monotonic()
    last_ts = _RATE_LIMIT_QUOTA_SYNC_LAST_TS.get(pool_account_id, 0.0)
    if last_ts > 0.0 and (now_mono - last_ts) < _RATE_LIMIT_QUOTA_SYNC_DEBOUNCE_SEC:
        return False
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return False

    _RATE_LIMIT_QUOTA_SYNC_LAST_TS[pool_account_id] = now_mono

    async def _run() -> None:
        from backend.services.siwc_service import sync_pool_account_quota

        wdb = SessionLocal()
        try:
            res = await sync_pool_account_quota(wdb, pool_account_id, auto_relogin=None)
            logger.info(
                "429 debounced quota sync pool_acc=%s ok=%s limit_reached=%s auto_relogin=%s banned=%s",
                pool_account_id,
                res.get("ok"),
                res.get("limit_reached"),
                res.get("auto_relogin_enqueued"),
                res.get("banned"),
            )
        except Exception as exc:
            logger.debug("429 debounced quota sync failed pool_acc=%s: %s", pool_account_id, exc)
        finally:
            wdb.close()

    loop.create_task(_run(), name=f"siwc-429-quota-sync-{pool_account_id}")
    return True


def _apply_account_failure(pool_account_id: int, exc: SiwcUpstreamError) -> None:
    """Persist account health transition after an upstream error (isolated DB session)."""
    should_sync_quota_429 = False
    db = SessionLocal()
    try:
        acc = db.get(SiwcPoolAccount, pool_account_id)
        if acc is None:
            return
        now = utcnow()
        acc.total_errors = (acc.total_errors or 0) + 1
        acc.last_error_code = exc.code or exc.category
        acc.last_error = str(exc)[:500]
        ban_hit = detect_account_banned_reason(f"{exc.code} {exc} {exc.raw_body}")
        if exc.code == "account_banned" or ban_hit:
            acc.status = "ineligible"
            acc.cooldown_until = None
            acc.consecutive_errors = (acc.consecutive_errors or 0) + 1
            acc.last_error_code = "account_banned"
            acc.last_error = f"🚫 账号已被 OpenAI 封禁/停用：{ban_hit or exc}"[:500]
            if acc.account_id:
                linked = db.get(Account, acc.account_id)
                if linked is not None:
                    linked.auth_status = "banned"
                    linked.last_error = acc.last_error
        elif exc.category == "ineligible":
            acc.status = "ineligible"
            acc.cooldown_until = None
            acc.consecutive_errors = (acc.consecutive_errors or 0) + 1
        elif exc.category == "reauth":
            acc.status = "reauth_required"
            acc.cooldown_until = None
            acc.consecutive_errors = (acc.consecutive_errors or 0) + 1
        elif exc.category == "rate_limit":
            pol = get_pool_policy(db)
            acc.consecutive_errors = (acc.consecutive_errors or 0) + 1
            base_cd = max(60, int(pol["circuit_breaker_cooldown_minutes"]) * 60)
            if exc.retry_after_seconds:
                cooldown_target = now + timedelta(seconds=exc.retry_after_seconds)
            elif (
                acc.quota_primary_reset_at is not None
                and acc.quota_primary_reset_at > now
                and (acc.quota_limit_reached or (acc.quota_primary_used_pct is not None and acc.quota_primary_used_pct >= 98))
            ):
                # 5h window confirmed exhausted: cool until reset (capped at 6h)
                cooldown_target = min(acc.quota_primary_reset_at, now + timedelta(hours=6))
            elif (exc.code or "") == "subscription_sharing_usage_limit_exceeded":
                backoff = min(3600, max(900, base_cd * (2 ** min(1, acc.consecutive_errors - 1))))
                cooldown_target = now + timedelta(seconds=backoff)
            else:
                backoff = min(3600, base_cd * (2 ** min(2, acc.consecutive_errors - 1)))
                cooldown_target = now + timedelta(seconds=backoff)
            acc.status = "cooling"
            acc.cooldown_until = cooldown_target
            if acc.account_id is not None:
                should_sync_quota_429 = True
        elif exc.category == "retryable":
            pol = get_pool_policy(db)
            acc.consecutive_errors = (acc.consecutive_errors or 0) + 1
            if acc.consecutive_errors >= int(pol["circuit_breaker_threshold"]):
                backoff = max(60, int(pol["circuit_breaker_cooldown_minutes"]) * 60)
            else:
                backoff = exc.retry_after_seconds or 60
            acc.status = "cooling"
            acc.cooldown_until = now + timedelta(seconds=backoff)
        # Note: bad_request does NOT change account status or cooldown
        acc.updated_at = now
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()

    if should_sync_quota_429:
        _schedule_debounced_quota_sync_on_429(pool_account_id)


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
    cached_tokens: int = 0,
    output_tokens: int = 0,
    failover_attempts: int = 1,
    error_code: str | None = None,
    error_message: str | None = None,
    ratelimit_headers: dict[str, str] | None = None,
) -> None:
    db = SessionLocal()
    try:
        now = utcnow()
        pol = get_pool_policy(db)
        eff_tier = service_tier or "default"
        cost_micros = (
            estimate_request_cost_usd_micros(input_tokens, cached_tokens, output_tokens, eff_tier, pol)
            if status_code == 200
            else 0
        )
        if pool_account_id is not None and status_code == 200:
            acc = db.get(SiwcPoolAccount, pool_account_id)
            if acc is not None:
                acc.total_requests = (acc.total_requests or 0) + 1
                acc.total_input_tokens = (acc.total_input_tokens or 0) + input_tokens
                acc.total_cached_tokens = (acc.total_cached_tokens or 0) + cached_tokens
                acc.total_output_tokens = (acc.total_output_tokens or 0) + output_tokens
                acc.total_cost_usd_micros = (acc.total_cost_usd_micros or 0) + cost_micros
                acc.consecutive_errors = 0
                acc.last_used_at = now
                if ratelimit_headers:
                    acc.upstream_ratelimit_json = json.dumps(ratelimit_headers, ensure_ascii=False)
                if acc.status == "cooling":
                    acc.status = "ready"
                    acc.cooldown_until = None
                acc.updated_at = now
        if api_key_id is not None:
            scheduler_state.record_tpm(api_key_id, input_tokens + output_tokens)
            gk = db.get(GatewayApiKey, api_key_id)
            if gk is not None:
                gk.total_requests = (gk.total_requests or 0) + 1
                gk.total_input_tokens = (gk.total_input_tokens or 0) + input_tokens
                gk.total_cached_tokens = (gk.total_cached_tokens or 0) + cached_tokens
                gk.total_output_tokens = (gk.total_output_tokens or 0) + output_tokens
                gk.total_cost_usd_micros = (gk.total_cost_usd_micros or 0) + cost_micros
                gk.last_used_at = now
                gk.updated_at = now

        log_row = GatewayRequestLog(
            api_key_id=api_key_id,
            pool_account_id=pool_account_id,
            endpoint=endpoint,
            requested_model=requested_model,
            upstream_model=upstream_model,
            service_tier=eff_tier,
            stream=stream,
            status_code=status_code,
            error_code=error_code,
            error_message=(error_message or "")[:500] or None,
            failover_attempts=failover_attempts,
            latency_ms=latency_ms,
            ttft_ms=ttft_ms,
            input_tokens=input_tokens,
            cached_tokens=cached_tokens,
            output_tokens=output_tokens,
            est_cost_usd_micros=cost_micros,
            created_at=now,
        )
        db.add(log_row)
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()

    # Apply cooldown / reauth / ineligible transitions when an inline SSE stream fails mid-stream
    if pool_account_id is not None and status_code >= 400 and error_code:
        try:
            inferred_exc = classify_siwc_error(
                status_code,
                json.dumps({"error": {"code": error_code, "message": error_message or ""}}),
            )
            if inferred_exc.category in {"rate_limit", "reauth", "ineligible"}:
                _apply_account_failure(pool_account_id, inferred_exc)
        except Exception:
            pass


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
    grant_id: int | None = None,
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
            policy = get_pool_policy(db)
            candidates = scheduler_state.select_candidates(
                db,
                group_name=group_name,
                strategy=strategy,
                sticky_key=sticky_key,
                forced_pool_account_id=forced_pool_account_id,
                exclude_ids=tried_ids,
                prefer_fast=wants_fast,
                grant_id=grant_id,
                soft_quota_limit_pct=int(policy["soft_quota_limit_pct"]),
            )
            if not candidates:
                break
            chosen = candidates[0]
            pid = chosen.id
            plabel = chosen.label or chosen.siwc_email or f"#{pid}"
            allow_fast = bool(getattr(chosen, "allow_fast_mode", True))
            if use_account_proxy:
                use_px, ov, hint, reg, _eff_pmode = resolve_pool_request_proxy_context(
                    db, chosen, warp_proxy_url=policy.get("warp_proxy_url")
                )
            else:
                use_px, ov, hint, reg = False, None, "", None
            impersonate = runtime.default_impersonate or "chrome131"
        finally:
            db.close()

        # Respect per-account allow_fast_mode guard & SIWC tool compatibility
        req_payload = sanitize_siwc_tools_payload(dict(payload))
        eff_tier = str(req_payload.get("service_tier") or "default")
        if wants_fast and not allow_fast:
            req_payload.pop("service_tier", None)
            eff_tier = "default"

        tried_ids.add(pid)
        attempts += 1
        scheduler_state.acquire(pid)
        proxy_cm = None

        try:
            # 1. Obtain valid SIWC access token (token refresh keeps account's 711 auth proxy, separate from API WARP egress)
            token_db = SessionLocal()
            try:
                at, _ = await ensure_valid_siwc_access_token(
                    token_db,
                    pid,
                    force_refresh=False,
                    use_proxy_override=None if use_account_proxy else False,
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
    """Consume an OpenedGatewayStream completely into {response, text, reasoning, tool_calls, input_tokens, cached_tokens, output_tokens}."""
    completed_obj: dict[str, Any] = {}
    text_chunks: list[str] = []
    reasoning_chunks: list[str] = []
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
            elif etype == "response.reasoning_summary_text.delta":
                reasoning_chunks.append(str(ev.get("delta") or ""))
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

    in_tok, cached_tok, out_tok = extract_usage_tokens(completed_obj.get("usage"))
    return {
        "response": completed_obj,
        "text": "".join(text_chunks),
        "reasoning": "".join(reasoning_chunks),
        "tool_calls": [tool_calls_map[k] for k in tool_calls_order],
        "input_tokens": in_tok,
        "cached_tokens": cached_tok,
        "output_tokens": out_tok,
    }


def record_gateway_outcome(**kwargs: Any) -> None:
    _record_success_and_log(**kwargs)


# ---------------------------------------------------------------------------
# Quota Burn-Rate Estimation & Overall Pool Health Monitor Engine
# ---------------------------------------------------------------------------

def compute_grant_usage_stats(db: Session, grant_id: int) -> dict[str, Any]:
    """Compute per-grant request counts and USD spend (today, 7d, total) across grant keys + /share/playground."""
    from sqlalchemy import or_

    now = utcnow()
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    cutoff_7d = now - timedelta(days=7)

    keys = db.query(GatewayApiKey).filter(GatewayApiKey.grant_id == grant_id).all()
    key_ids = [k.id for k in keys]
    acc_ids = [
        a.id for a in db.query(SiwcPoolAccount.id).filter(SiwcPoolAccount.assigned_grant_id == grant_id).all()
    ]
    conds = []
    if key_ids:
        conds.append(GatewayRequestLog.api_key_id.in_(key_ids))
    if acc_ids:
        conds.append(
            (GatewayRequestLog.api_key_id.is_(None))
            & (GatewayRequestLog.endpoint == "/share/playground")
            & (GatewayRequestLog.pool_account_id.in_(acc_ids))
        )

    req_today = 0
    req_7d = 0
    ok_today = 0
    micros_today = 0
    micros_7d = 0
    micros_playground_all = 0

    if conds:
        recent_rows = (
            db.query(GatewayRequestLog)
            .filter(or_(*conds), GatewayRequestLog.created_at >= cutoff_7d)
            .all()
        )
        for lg in recent_rows:
            req_7d += 1
            m = int(getattr(lg, "est_cost_usd_micros", 0) or 0)
            micros_7d += m
            if lg.created_at >= day_start:
                req_today += 1
                if 200 <= lg.status_code < 300:
                    ok_today += 1
                micros_today += m

    # Total USD = sum of key lifetime totals + any /share/playground lifetime logs
    micros_keys_all = sum(int(getattr(k, "total_cost_usd_micros", 0) or 0) for k in keys)
    if acc_ids:
        from sqlalchemy import func

        pg_sum = (
            db.query(func.coalesce(func.sum(GatewayRequestLog.est_cost_usd_micros), 0))
            .filter(
                GatewayRequestLog.api_key_id.is_(None),
                GatewayRequestLog.endpoint == "/share/playground",
                GatewayRequestLog.pool_account_id.in_(acc_ids),
            )
            .scalar()
        )
        micros_playground_all = int(pg_sum or 0)

    total_micros = max(micros_7d, micros_keys_all + micros_playground_all)
    return {
        "req_today": req_today,
        "ok_today": ok_today,
        "req_7d": req_7d,
        "usd_today": round(micros_today / 1_000_000.0, 4),
        "usd_7d": round(micros_7d / 1_000_000.0, 4),
        "usd_total": round(total_micros / 1_000_000.0, 4),
    }


def check_share_grant_usd_budget(db: Session, grant: SiwcShareGrant) -> tuple[int, str, str] | None:
    """Enforce admin-locked daily & total USD budget caps on a ShareGrant."""
    daily_lim = float(getattr(grant, "locked_daily_usd_limit", 0.0) or 0.0)
    total_lim = float(getattr(grant, "locked_total_usd_limit", 0.0) or 0.0)
    if daily_lim <= 0 and total_lim <= 0:
        return None
    usage = compute_grant_usage_stats(db, grant.id)
    if daily_lim > 0 and usage["usd_today"] >= daily_lim:
        return (
            429,
            "grant_daily_usd_limit_exceeded",
            f"Daily USD budget (${daily_lim:.2f}) for this share grant has been exhausted (used ${usage['usd_today']:.2f})",
        )
    if total_lim > 0 and usage["usd_total"] >= total_lim:
        return (
            429,
            "grant_total_usd_limit_exceeded",
            f"Total USD budget (${total_lim:.2f}) for this share grant has been exhausted (used ${usage['usd_total']:.2f})",
        )
    return None


def check_api_key_guardrails(
    db: Session,
    gk: GatewayApiKey,
    *,
    requested_model: str = "",
    upstream_model: str = "",
) -> tuple[int, str, str] | None:
    """Enforce key expiry, parent grant expiry/enabled, allowed models, TPM, daily & total token limits.

    Returns None if allowed, or (http_status, error_code, message) if blocked.
    """
    now = utcnow()
    if gk.expires_at is not None and gk.expires_at <= now:
        return 401, "api_key_expired", "API key has expired"

    # If this key belongs to a dedicated Share Grant, enforce parent grant status & locked limits
    eff_rpm = gk.rpm_limit or 0
    eff_tpm = getattr(gk, "tpm_limit", 0) or 0
    eff_daily = getattr(gk, "daily_token_limit", 0) or 0
    eff_total = getattr(gk, "total_token_limit", 0) or 0
    allowed_models = parse_allowed_models(getattr(gk, "allowed_models_json", None))

    if getattr(gk, "grant_id", None) is not None:
        grant = db.get(SiwcShareGrant, gk.grant_id)
        if grant is None or not grant.enabled:
            return 403, "share_grant_disabled", "Allocated share grant has been disabled by administrator"
        if grant.expires_at is not None and grant.expires_at <= now:
            return 403, "share_grant_expired", "Allocated share grant has expired"
        # Enforce admin-locked guardrails (strictly overrides any key value)
        if grant.locked_rpm_limit > 0:
            eff_rpm = grant.locked_rpm_limit
        if grant.locked_tpm_limit > 0:
            eff_tpm = grant.locked_tpm_limit
        if grant.locked_daily_token_limit > 0:
            eff_daily = grant.locked_daily_token_limit
        if grant.locked_total_token_limit > 0:
            eff_total = grant.locked_total_token_limit
        locked_m = parse_allowed_models(grant.locked_allowed_models_json)
        if locked_m:
            allowed_models = locked_m
        usd_block = check_share_grant_usd_budget(db, grant)
        if usd_block is not None:
            return usd_block

    if allowed_models and (requested_model or upstream_model):
        allow_set = {m.lower() for m in allowed_models}
        if "*" not in allow_set:
            req_l = (requested_model or "").strip().lower()
            up_l = (upstream_model or "").strip().lower()
            base_req = req_l[:-5] if (req_l.endswith("-fast") or req_l.endswith(":fast")) else req_l
            if req_l not in allow_set and up_l not in allow_set and base_req not in allow_set:
                return 403, "model_not_allowed", f"Model '{requested_model or upstream_model}' is not permitted for this API key"

    if eff_tpm > 0 and not scheduler_state.check_tpm(gk.id, eff_tpm):
        return 429, "tpm_limit_exceeded", f"API key TPM limit ({eff_tpm} tokens/min) exceeded"

    if eff_total > 0:
        used_tot = (gk.total_input_tokens or 0) + (gk.total_output_tokens or 0)
        if used_tot >= eff_total:
            return 429, "total_token_limit_exceeded", f"API key total token budget ({eff_total}) exhausted"

    if eff_daily > 0:
        from sqlalchemy import func

        day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        day_in, day_out = (
            db.query(
                func.coalesce(func.sum(GatewayRequestLog.input_tokens), 0),
                func.coalesce(func.sum(GatewayRequestLog.output_tokens), 0),
            )
            .filter(
                GatewayRequestLog.api_key_id == gk.id,
                GatewayRequestLog.created_at >= day_start,
                GatewayRequestLog.status_code >= 200,
                GatewayRequestLog.status_code < 300,
            )
            .first()
            or (0, 0)
        )
        if int(day_in or 0) + int(day_out or 0) >= eff_daily:
            return 429, "daily_token_limit_exceeded", f"API key daily token budget ({eff_daily}) exhausted"

    return None


def build_account_log_stats_map(
    db: Session,
    policy: dict[str, Any] | None = None,
) -> tuple[dict[int, dict[str, Any]], float]:
    """Aggregate real 5h, 24h & 7d GatewayRequestLog spend/usage per pool_account_id under unified pricing."""
    now = utcnow()
    pol = policy or get_pool_policy(db)
    cutoff_7d_default = now - timedelta(days=7)
    cutoff_24h = now - timedelta(hours=24)
    cutoff_5h_default = now - timedelta(hours=5)

    # Compute exact active 5h & 7d window start per account when wham reset_at is known
    acc_rows = db.query(SiwcPoolAccount).all()
    win_5h_start: dict[int, Any] = {}
    win_7d_start: dict[int, Any] = {}
    for acc in acc_rows:
        if acc.quota_primary_reset_at is not None and acc.quota_primary_reset_at > now:
            win_5h_start[acc.id] = acc.quota_primary_reset_at - timedelta(hours=5)
        else:
            win_5h_start[acc.id] = cutoff_5h_default
        if acc.quota_secondary_reset_at is not None and acc.quota_secondary_reset_at > now:
            win_7d_start[acc.id] = acc.quota_secondary_reset_at - timedelta(days=7)
        else:
            win_7d_start[acc.id] = cutoff_7d_default

    logs = db.query(GatewayRequestLog).filter(GatewayRequestLog.created_at >= cutoff_7d_default).all()
    stats: dict[int, dict[str, Any]] = {}
    for lg in logs:
        pid = lg.pool_account_id
        if pid is None:
            continue
        st = stats.setdefault(
            pid,
            {
                "req_5h": 0,
                "req_7d": 0,
                "req_24h": 0,
                "ok_24h": 0,
                "err_24h": 0,
                "fast_req_24h": 0,
                "in_24h": 0,
                "cached_24h": 0,
                "out_24h": 0,
                "tok_24h": 0,
                "cost_micros_5h": 0,
                "cost_micros_7d": 0,
                "cost_micros_24h": 0,
                "in_5h": 0,
                "cached_5h": 0,
                "out_5h": 0,
                "in_7d": 0,
                "cached_7d": 0,
                "out_7d": 0,
                "lat_sum": 0,
                "lat_cnt": 0,
                "ttft_sum": 0,
                "ttft_cnt": 0,
            },
        )
        in_t = lg.input_tokens or 0
        c_t = getattr(lg, "cached_tokens", 0) or 0
        out_t = lg.output_tokens or 0
        # Re-price dynamically using the unified pool pricing yardstick so price edits apply uniformly
        log_cost_micros = estimate_request_cost_usd_micros(in_t, c_t, out_t, lg.service_tier, policy=pol)
        is_ok = 200 <= lg.status_code < 300

        if is_ok:
            if lg.created_at >= win_7d_start.get(pid, cutoff_7d_default):
                st["req_7d"] += 1
                st["in_7d"] += in_t
                st["cached_7d"] += c_t
                st["out_7d"] += out_t
                st["cost_micros_7d"] += log_cost_micros
            if lg.created_at >= win_5h_start.get(pid, cutoff_5h_default):
                st["req_5h"] += 1
                st["in_5h"] += in_t
                st["cached_5h"] += c_t
                st["out_5h"] += out_t
                st["cost_micros_5h"] += log_cost_micros

        if lg.created_at >= cutoff_24h:
            st["req_24h"] += 1
            if is_ok:
                st["ok_24h"] += 1
            else:
                st["err_24h"] += 1
            if (lg.service_tier or "").lower() == "priority":
                st["fast_req_24h"] += 1
            st["in_24h"] += in_t
            st["cached_24h"] += c_t
            st["out_24h"] += out_t
            st["tok_24h"] += in_t + out_t
            st["cost_micros_24h"] += log_cost_micros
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
        st["cache_hit_rate_24h"] = round(st["cached_24h"] * 100.0 / st["in_24h"], 1) if st["in_24h"] > 0 else None
        st["spent_5h_usd"] = round(st["cost_micros_5h"] / 1_000_000.0, 4)
        st["spent_7d_usd"] = round(st["cost_micros_7d"] / 1_000_000.0, 4)
        st["est_cost_usd_24h"] = round(st["cost_micros_24h"] / 1_000_000.0, 4)

    pct_sum = 0.0
    req_sum = 0
    for acc in acc_rows:
        if acc.quota_primary_used_pct is None:
            continue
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
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute real spend-based USD metrics (0 when no requests) & empirically inferred per-account capacity."""
    now = utcnow()
    rec = recent or {}
    pol = policy or DEFAULT_POOL_POLICY

    p_used = acc.quota_primary_used_pct
    s_used = acc.quota_secondary_used_pct
    p_rem = max(0, 100 - p_used) if p_used is not None else None
    s_rem = max(0, 100 - s_used) if s_used is not None else None

    rems = [x for x in (p_rem, s_rem) if x is not None]
    eff_rem = min(rems) if rems else None

    # Actual USD consumed under the unified token pricing yardstick (strictly 0.0 when no requests!)
    usd_5h_spent = round(float(rec.get("spent_5h_usd") or 0.0), 4)
    usd_7d_spent = round(float(rec.get("spent_7d_usd") or 0.0), 4)

    # Lifetime total USD spent (recomputed from totals if micros=0, or exact recorded micros)
    stored_micros = getattr(acc, "total_cost_usd_micros", 0) or 0
    if stored_micros > 0:
        actual_spent_usd = round(stored_micros / 1_000_000.0, 4)
    elif (acc.total_input_tokens or 0) > 0 or (acc.total_output_tokens or 0) > 0:
        recomp = estimate_request_cost_usd_micros(
            acc.total_input_tokens or 0,
            getattr(acc, "total_cached_tokens", 0) or 0,
            acc.total_output_tokens or 0,
            None,
            policy=pol,
        )
        actual_spent_usd = round(recomp / 1_000_000.0, 4)
    else:
        actual_spent_usd = 0.0
    actual_spent_usd = max(actual_spent_usd, usd_7d_spent, usd_5h_spent)

    # Dynamically infer THIS account's full-window capacity ONLY when both real spend > 0 and used_pct > 0
    usd_5h_inferred_total: float | None = None
    usd_5h_inferred_rem: float | None = None
    if usd_5h_spent > 0 and p_used is not None and p_used > 0:
        usd_5h_inferred_total = round(usd_5h_spent / (p_used / 100.0), 2)
        usd_5h_inferred_rem = round(max(0.0, usd_5h_inferred_total - usd_5h_spent), 2)

    usd_7d_inferred_total: float | None = None
    usd_7d_inferred_rem: float | None = None
    if usd_7d_spent > 0 and s_used is not None and s_used > 0:
        usd_7d_inferred_total = round(usd_7d_spent / (s_used / 100.0), 2)
        usd_7d_inferred_rem = round(max(0.0, usd_7d_inferred_total - usd_7d_spent), 2)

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
            est_remaining_requests = max(1, int(round(eff_rem * 1.2)))
            est_basis = "baseline"

    # Honest summary: show actual USD spent (0.00 if no requests) + empirically inferred capacity when observed
    if usd_5h_inferred_total is not None:
        usd_hint = f" · 5h耗 ${usd_5h_spent:.2f}/估满 ~${usd_5h_inferred_total:.1f}"
    elif usd_5h_spent > 0:
        usd_hint = f" · 5h已耗 ${usd_5h_spent:.2f}"
    else:
        usd_hint = " · 5h已耗 $0.00"

    if acc.quota_limit_reached or (eff_rem is not None and eff_rem <= 0):
        risk_level = "exhausted"
        summary_text = f"已触达上限{usd_hint}，冷却待重置"
    elif eff_rem is None:
        risk_level = "unknown"
        summary_text = f"未同步窗口 · 累计已耗 ${actual_spent_usd:.2f}"
    elif eff_rem <= 10 or (will_exhaust_before_reset and (hours_to_exhaust or 99) <= 0.8):
        risk_level = "critical"
        summary_text = f"紧张(余{eff_rem}%){usd_hint}" + (
            f" · ~{hours_to_exhaust}h耗尽" if hours_to_exhaust is not None else ""
        )
    elif eff_rem <= 30 or will_exhaust_before_reset:
        risk_level = "warning"
        summary_text = f"偏高(余{eff_rem}%){usd_hint}" + (
            f" · ~{hours_to_exhaust}h耗尽" if hours_to_exhaust is not None else ""
        )
    else:
        risk_level = "healthy"
        summary_text = f"充裕(余{eff_rem}%){usd_hint}" + (
            f" · {burn_rate_pct_per_hr}%/h" if burn_rate_pct_per_hr else ""
        )

    return {
        "primary_remaining_pct": p_rem,
        "secondary_remaining_pct": s_rem,
        "effective_remaining_pct": eff_rem,
        "usd_5h_spent": round(usd_5h_spent, 3),
        "usd_7d_spent": round(usd_7d_spent, 3),
        "usd_5h_inferred_total": usd_5h_inferred_total,
        "usd_5h_inferred_remaining": usd_5h_inferred_rem,
        "usd_7d_inferred_total": usd_7d_inferred_total,
        "usd_7d_inferred_remaining": usd_7d_inferred_rem,
        "actual_spent_usd": round(actual_spent_usd, 3),
        "actual_saved_usd": round(actual_spent_usd, 3),
        "burn_rate_pct_per_hr": burn_rate_pct_per_hr,
        "hours_to_exhaust_5h": hours_to_exhaust,
        "will_exhaust_before_reset": will_exhaust_before_reset,
        "est_remaining_requests": est_remaining_requests,
        "est_basis": est_basis,
        "risk_level": risk_level,
        "summary_text": summary_text,
    }


def compute_pool_health_report(
    db: Session,
    *,
    grant_id: int | None = None,
    public_only: bool = False,
) -> dict[str, Any]:
    """Comprehensive pool health score, USD headroom, Prompt Cache stats, 24h & 7d trends & group health."""
    from backend.crypto import dt_to_iso

    now = utcnow()
    policy = get_pool_policy(db)
    q_acc = db.query(SiwcPoolAccount)
    if grant_id is not None:
        q_acc = q_acc.filter(SiwcPoolAccount.assigned_grant_id == grant_id)
    elif public_only:
        q_acc = q_acc.filter(SiwcPoolAccount.assigned_grant_id.is_(None))
    rows = q_acc.all()
    row_ids = {r.id for r in rows}

    stats_map, pool_avg_pct_per_req = build_account_log_stats_map(db, policy=policy)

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
    usd_5h_spent_total = 0.0
    usd_7d_spent_total = 0.0
    total_spent_usd = 0.0
    usd_5h_inferred_cap_sum = 0.0
    usd_5h_inferred_cnt = 0
    usd_7d_inferred_cap_sum = 0.0
    usd_7d_inferred_cnt = 0
    proxy_mode_counts = {"warp": 0, "account_711": 0, "custom": 0, "direct": 0}
    public_accounts_count = 0
    shared_accounts_count = 0
    fast_enabled_count = 0
    stale_quota_count = 0
    high_usage_count = 0
    soonest_reset_at = None
    soonest_cooldown_end_at = None

    group_buckets: dict[str, dict[str, Any]] = {}
    inflight_snap = scheduler_state.snapshot_inflight()

    for r in rows:
        if getattr(r, "assigned_grant_id", None) is None:
            public_accounts_count += 1
        else:
            shared_accounts_count += 1
        pm = (getattr(r, "request_proxy_mode", None) or "warp").strip().lower()
        if not r.use_proxy:
            pm = "direct"
        if pm in proxy_mode_counts:
            proxy_mode_counts[pm] += 1

        st = r.status
        if st == "cooling" and r.cooldown_until is not None and r.cooldown_until <= now:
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

        est = compute_account_quota_estimation(
            r,
            stats_map.get(r.id),
            pool_avg_pct_per_req=pool_avg_pct_per_req,
            policy=policy,
        )
        usd_5h_spent_total += est["usd_5h_spent"]
        usd_7d_spent_total += est["usd_7d_spent"]
        total_spent_usd += est["actual_spent_usd"]
        if est["usd_5h_inferred_total"] is not None:
            usd_5h_inferred_cap_sum += est["usd_5h_inferred_total"]
            usd_5h_inferred_cnt += 1
        if est["usd_7d_inferred_total"] is not None:
            usd_7d_inferred_cap_sum += est["usd_7d_inferred_total"]
            usd_7d_inferred_cnt += 1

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
                "usd_5h_spent": 0.0,
            },
        )
        gb["total"] += 1
        if st in gb:
            gb[st] += 1
        gb["inflight"] += inflight_snap.get(r.id, 0)
        gb["usd_5h_spent"] += est["usd_5h_spent"]
        if st in {"ready", "cooling"} and est["primary_remaining_pct"] is not None:
            gb["prim_rems"].append(est["primary_remaining_pct"])
        if st in {"ready", "cooling"} and est["est_remaining_requests"] is not None:
            gb["est_reqs"] += est["est_remaining_requests"]
        rec = stats_map.get(r.id)
        if rec:
            gb["req_24h"] += rec["req_24h"]
            gb["ok_24h"] += rec["ok_24h"]

    # 7d logs query (covers both 24h & 7d daily trend in one DB pass)
    cutoff_7d = now.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=6)
    cutoff_24h = now - timedelta(hours=24)
    q_logs = db.query(GatewayRequestLog).filter(GatewayRequestLog.created_at >= cutoff_7d)
    if grant_id is not None:
        grant_key_ids = [
            k.id for k in db.query(GatewayApiKey.id).filter(GatewayApiKey.grant_id == grant_id).all()
        ]
        if grant_key_ids or row_ids:
            from sqlalchemy import or_

            conds = []
            if grant_key_ids:
                conds.append(GatewayRequestLog.api_key_id.in_(grant_key_ids))
            if row_ids:
                conds.append(GatewayRequestLog.pool_account_id.in_(row_ids))
            q_logs = q_logs.filter(or_(*conds))
        else:
            q_logs = q_logs.filter(GatewayRequestLog.id == -1)

    logs_7d = q_logs.all()
    logs_24h = [x for x in logs_7d if x.created_at >= cutoff_24h]

    req_24h = len(logs_24h)
    ok_24h = sum(1 for x in logs_24h if 200 <= x.status_code < 300)
    err_24h = req_24h - ok_24h
    fast_24h = sum(1 for x in logs_24h if (x.service_tier or "").lower() == "priority")
    in_24h = sum(x.input_tokens or 0 for x in logs_24h)
    cached_24h = sum(getattr(x, "cached_tokens", 0) or 0 for x in logs_24h)
    out_24h = sum(x.output_tokens or 0 for x in logs_24h)
    cost_micros_24h = sum(getattr(x, "est_cost_usd_micros", 0) or 0 for x in logs_24h)
    lat_vals = [x.latency_ms for x in logs_24h if x.latency_ms and x.latency_ms > 0]
    ttft_vals = [x.ttft_ms for x in logs_24h if x.ttft_ms and x.ttft_ms > 0]
    avg_lat = int(sum(lat_vals) / len(lat_vals)) if lat_vals else 0
    avg_ttft = int(sum(ttft_vals) / len(ttft_vals)) if ttft_vals else 0
    success_rate_24h = round(ok_24h * 100.0 / req_24h, 1) if req_24h else 100.0
    cache_hit_rate_24h = round(cached_24h * 100.0 / in_24h, 1) if in_24h > 0 else 0.0

    # Hourly buckets (last 24h)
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
            {"model": mkey, "requests": 0, "ok": 0, "fast_requests": 0, "tokens": 0, "cached": 0, "in_tok": 0, "cost_micros": 0, "lat_sum": 0, "lat_cnt": 0},
        )
        mb["requests"] += 1
        if 200 <= lg.status_code < 300:
            mb["ok"] += 1
        if (lg.service_tier or "").lower() == "priority":
            mb["fast_requests"] += 1
        mb["in_tok"] += lg.input_tokens or 0
        mb["cached"] += getattr(lg, "cached_tokens", 0) or 0
        mb["tokens"] += (lg.input_tokens or 0) + (lg.output_tokens or 0)
        mb["cost_micros"] += getattr(lg, "est_cost_usd_micros", 0) or 0
        if lg.latency_ms and lg.latency_ms > 0:
            mb["lat_sum"] += lg.latency_ms
            mb["lat_cnt"] += 1

    # 7-day daily trend buckets
    daily_buckets = [
        {
            "date_label": (cutoff_7d + timedelta(days=i)).strftime("%m-%d"),
            "requests": 0,
            "ok": 0,
            "errors": 0,
            "tokens": 0,
            "in_tok": 0,
            "cached": 0,
            "cost_micros": 0,
        }
        for i in range(7)
    ]
    for lg in logs_7d:
        d_idx = (lg.created_at.replace(hour=0, minute=0, second=0, microsecond=0) - cutoff_7d).days
        if 0 <= d_idx < 7:
            dbk = daily_buckets[d_idx]
            dbk["requests"] += 1
            if 200 <= lg.status_code < 300:
                dbk["ok"] += 1
            else:
                dbk["errors"] += 1
            dbk["in_tok"] += lg.input_tokens or 0
            dbk["cached"] += getattr(lg, "cached_tokens", 0) or 0
            dbk["tokens"] += (lg.input_tokens or 0) + (lg.output_tokens or 0)
            dbk["cost_micros"] += getattr(lg, "est_cost_usd_micros", 0) or 0

    daily_trend_7d = [
        {
            "date_label": d["date_label"],
            "requests": d["requests"],
            "ok": d["ok"],
            "errors": d["errors"],
            "tokens": d["tokens"],
            "cached_tokens": d["cached"],
            "cache_hit_rate": round(d["cached"] * 100.0 / d["in_tok"], 1) if d["in_tok"] > 0 else 0.0,
            "est_cost_usd": round(d["cost_micros"] / 1_000_000.0, 3),
        }
        for d in daily_buckets
    ]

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
            "cache_hit_rate": round(m["cached"] * 100.0 / m["in_tok"], 1) if m["in_tok"] > 0 else 0.0,
            "est_cost_usd": round(m["cost_micros"] / 1_000_000.0, 3),
            "avg_latency_ms": int(m["lat_sum"] / m["lat_cnt"]) if m["lat_cnt"] else 0,
        }
        for m in sorted(model_map.values(), key=lambda x: -x["requests"])[:10]
    ]

    active_pool = max(0, dist["total"] - dist["disabled"])
    avail_score = 0 if active_pool == 0 else int(round((dist["ready"] / active_pool) * 100))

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
            "detail": f"当前软保护阈值为 {policy['soft_quota_limit_pct']}%，超过后将自动优先绕开。",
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
            "detail": "点击立即批量拉取最新 5h / 7d 窗口余量与美元折算。",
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
            "usd_5h_spent": round(gb["usd_5h_spent"], 3),
            "est_remaining_requests": gb["est_reqs"],
            "requests_24h": gb["req_24h"],
            "success_rate_24h": g_sr,
        })

    return {
        "score": score,
        "grade": grade,
        "grade_label": grade_label,
        "policy": policy,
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
            "usd_5h_spent_total": round(usd_5h_spent_total, 3),
            "usd_7d_spent_total": round(usd_7d_spent_total, 3),
            "total_spent_usd": round(total_spent_usd, 3),
            "total_saved_usd": round(total_spent_usd, 3),
            "usd_5h_inferred_capacity_total": round(usd_5h_inferred_cap_sum, 2) if usd_5h_inferred_cnt > 0 else None,
            "usd_7d_inferred_capacity_total": round(usd_7d_inferred_cap_sum, 2) if usd_7d_inferred_cnt > 0 else None,
            "proxy_mode_counts": proxy_mode_counts,
            "public_accounts_count": public_accounts_count,
            "shared_accounts_count": shared_accounts_count,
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
            "cached_tokens": cached_24h,
            "cache_hit_rate_pct": cache_hit_rate_24h,
            "output_tokens": out_24h,
            "est_cost_usd_24h": round(cost_micros_24h / 1_000_000.0, 3),
        },
        "hourly_trend_24h": hourly_trend,
        "daily_trend_7d": daily_trend_7d,
        "error_breakdown_24h": error_breakdown,
        "model_breakdown_24h": model_breakdown,
        "group_health": group_health,
        "alerts": alerts,
    }
