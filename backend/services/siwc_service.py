from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import http.server
import json
import logging
import os
from pathlib import Path
import secrets
import shutil
import socket
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse
from weakref import WeakKeyDictionary

from curl_cffi import requests as curl_requests
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.crypto import dt_to_iso, generate_totp, get_crypto, utcnow
from backend.database import SessionLocal
from backend.models import Account, BrowserProfile, LoginTask, SiwcPoolAccount, SiwcTask, Team, TeamMember
from backend.services.ban_detection import detect_account_banned_reason
from backend.services.browser_engine import cloak_spawn_args, ensure_cloak_binary, use_cloak_browser
from backend.services.profile_service import (
    SLIM_BROWSER_ARGS,
    clean_singleton_locks,
    detect_chrome_executable,
    detect_chromium_executable,
    get_or_create_profile,
    profile_browser_manager,
)
from backend.services.proxy_chain import LocalProxyChainRelay
from backend.services.settings_service import (
    build_proxy_hops,
    get_runtime_settings,
    normalize_proxy_for_curl,
    open_runtime_proxy,
    resolve_account_proxy_context,
    write_log,
)

logger = logging.getLogger(__name__)

# Official OpenAI Sign-in-with-ChatGPT (SIWC) endpoints & parameters
SIWC_ISSUER = "https://auth.openai.com"
SIWC_AUTHORIZE_URL = "https://auth.openai.com/api/accounts/authorize"
SIWC_TOKEN_URL = "https://auth.openai.com/api/accounts/oauth/token"
SIWC_REVOKE_URL = "https://auth.openai.com/api/accounts/oauth/revoke"
SIWC_MODELS_URL = "https://api.openai.com/v1/models"
SIWC_RESPONSES_URL = "https://api.openai.com/v1/responses"
CHATGPT_WHAM_USAGE_URL = "https://chatgpt.com/backend-api/wham/usage"
SIWC_RESOURCE = "https://api.openai.com/v1"
SIWC_SCOPES = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
SIWC_DYNAMIC_CLIENT_ID = "dynamic_agent_client"
SIWC_DEFAULT_AGENT_NAME = "Team-RT Pool"

# Per-event-loop, per-pool-account lock to serialize RT rotation and avoid refresh_token_reused
_POOL_LOCKS: WeakKeyDictionary[asyncio.AbstractEventLoop, dict[int, asyncio.Lock]] = WeakKeyDictionary()


def get_pool_account_lock(pool_account_id: int) -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    locks = _POOL_LOCKS.setdefault(loop, {})
    lock = locks.get(pool_account_id)
    if lock is None:
        lock = asyncio.Lock()
        locks[pool_account_id] = lock
    return lock


class SiwcUpstreamError(RuntimeError):
    """Structured error from OpenAI SIWC OAuth / Responses / Models endpoints."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 500,
        code: str | None = None,
        category: str = "retryable",
        retry_after_seconds: int | None = None,
        raw_body: str = "",
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code or ""
        self.category = category  # ineligible | rate_limit | reauth | retryable | bad_request
        self.retry_after_seconds = retry_after_seconds
        self.raw_body = raw_body


def classify_siwc_error(
    status_code: int,
    body_text: str,
    retry_after_header: str | None = None,
) -> SiwcUpstreamError:
    """Classify OpenAI SIWC HTTP error payload into actionable pool categories."""
    code = ""
    message = (body_text or "").strip()[:400]
    try:
        parsed = json.loads(body_text or "{}")
        if isinstance(parsed, dict):
            err = parsed.get("error")
            if isinstance(err, dict):
                code = str(err.get("code") or err.get("type") or "").strip()
                message = str(err.get("message") or message)
            elif isinstance(err, str):
                code = err.strip()
                message = str(parsed.get("error_description") or err)
    except Exception:
        pass

    retry_after: int | None = None
    if retry_after_header:
        try:
            retry_after = max(5, int(float(retry_after_header)))
        except Exception:
            retry_after = None

    code_l = code.lower()
    msg_l = message.lower()

    if (
        code_l in {"account_deactivated", "account_suspended", "user_deactivated", "workspace_deactivated", "account_banned"}
        or any(k in msg_l for k in ("account has been deactivated", "account was deactivated", "account is suspended", "user is deactivated", "banned"))
    ):
        return SiwcUpstreamError(
            message or "账号已被 OpenAI 封禁或停用",
            status_code=status_code or 403,
            code="account_banned",
            category="ineligible",
            raw_body=body_text[:600],
        )

    if code_l == "subscription_sharing_user_not_eligible" or "not eligible for subscription sharing" in msg_l:
        return SiwcUpstreamError(
            message or "该账号无 SIWC 订阅共享资格 (subscription_sharing_user_not_eligible)",
            status_code=status_code or 403,
            code="subscription_sharing_user_not_eligible",
            category="ineligible",
            raw_body=body_text[:600],
        )

    if (
        status_code == 429
        or code_l in {"subscription_sharing_usage_limit_exceeded", "rate_limit_exceeded", "insufficient_quota"}
        or "usage_limit_exceeded" in code_l
    ):
        return SiwcUpstreamError(
            message or f"触发限流/额度上限 (HTTP {status_code})",
            status_code=status_code or 429,
            code=code or "rate_limit_exceeded",
            category="rate_limit",
            retry_after_seconds=retry_after,
            raw_body=body_text[:600],
        )

    if (
        status_code == 401
        or code_l in {"invalid_grant", "refresh_token_expired", "refresh_token_reused", "token_revoked", "invalid_token"}
        or "refresh_token" in code_l
    ):
        return SiwcUpstreamError(
            message or f"SIWC 凭证失效需重新授权 ({code or status_code})",
            status_code=status_code or 401,
            code=code or "unauthorized",
            category="reauth",
            raw_body=body_text[:600],
        )

    if status_code >= 500 or code_l in {"subscription_sharing_usage_unavailable", "server_error", "overloaded"}:
        return SiwcUpstreamError(
            message or f"OpenAI 上游暂时不可用 (HTTP {status_code})",
            status_code=status_code or 503,
            code=code or "upstream_unavailable",
            category="retryable",
            retry_after_seconds=retry_after or 60,
            raw_body=body_text[:600],
        )

    return SiwcUpstreamError(
        message or f"请求错误 (HTTP {status_code})",
        status_code=status_code or 400,
        code=code or "bad_request",
        category="bad_request",
        raw_body=body_text[:600],
    )


def generate_siwc_pkce() -> dict[str, str]:
    """Generate RFC 7636 PKCE verifier/challenge + OIDC state & nonce."""
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    return {
        "code_verifier": verifier,
        "code_challenge": challenge,
        "state": secrets.token_urlsafe(32),
        "nonce": secrets.token_urlsafe(32),
    }


def build_siwc_authorize_url(
    *,
    redirect_uri: str,
    state: str,
    nonce: str,
    code_challenge: str,
    client_id: str = SIWC_DYNAMIC_CLIENT_ID,
    agent_name_hint: str = SIWC_DEFAULT_AGENT_NAME,
    ext_agent_host_id: str | None = None,
) -> str:
    params: dict[str, str] = {
        "client_id": (client_id or SIWC_DYNAMIC_CLIENT_ID).strip(),
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "scope": SIWC_SCOPES,
        "resource": SIWC_RESOURCE,
        "state": state,
        "nonce": nonce,
        "code_challenge_method": "S256",
        "code_challenge": code_challenge,
    }
    if agent_name_hint and agent_name_hint.strip():
        params["agent_name_hint"] = agent_name_hint.strip()[:64]
    if ext_agent_host_id and ext_agent_host_id.strip():
        params["ext_agent_host_id"] = ext_agent_host_id.strip()
    return f"{SIWC_AUTHORIZE_URL}?{urlencode(params)}"


def parse_siwc_callback_input(raw_input: str) -> dict[str, str]:
    """Extract code, state, client_id, scope, error from a pasted callback URL or query string."""
    text = (raw_input or "").strip()
    if not text:
        raise ValueError("回调链接不能为空")
    if "://" in text:
        parsed = urlparse(text)
        qs = parse_qs(parsed.query)
    elif "?" in text:
        qs = parse_qs(text.split("?", 1)[1])
    elif "=" in text:
        qs = parse_qs(text)
    else:
        return {"code": text}
    return {k: v[0] for k, v in qs.items() if v}


def decode_jwt_payload_unverified(token: str | None) -> dict[str, Any]:
    if not token or token.count(".") != 2:
        return {}
    try:
        seg = token.split(".")[1]
        seg += "=" * (-len(seg) % 4)
        data = json.loads(base64.urlsafe_b64decode(seg).decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _epoch_to_naive_utc(val: Any) -> datetime | None:
    if val is None:
        return None
    try:
        ts = float(val)
        if ts <= 0:
            return None
        return datetime.fromtimestamp(ts, tz=timezone.utc).replace(tzinfo=None)
    except Exception:
        return None


def exchange_siwc_code_sync(
    *,
    client_id: str,
    code: str,
    code_verifier: str,
    redirect_uri: str,
    proxy_url: str = "",
    impersonate: str = "chrome131",
) -> dict[str, Any]:
    proxies = normalize_proxy_for_curl(proxy_url)
    try:
        resp = curl_requests.post(
            SIWC_TOKEN_URL,
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "code": code,
                "code_verifier": code_verifier,
                "redirect_uri": redirect_uri,
                "resource": SIWC_RESOURCE,
            },
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            proxies=proxies,
            impersonate=impersonate or "chrome131",
            timeout=30,
        )
    except Exception as exc:
        raise SiwcUpstreamError(f"SIWC 换取 Token 网络失败: {exc}", status_code=502, category="retryable") from exc

    if resp.status_code != 200:
        raise classify_siwc_error(resp.status_code, resp.text, resp.headers.get("retry-after"))
    data = resp.json()
    if not isinstance(data, dict) or not data.get("access_token"):
        raise SiwcUpstreamError("SIWC Token 响应缺少 access_token", status_code=502, category="retryable")
    return data


def refresh_siwc_token_sync(
    *,
    client_id: str,
    refresh_token: str,
    proxy_url: str = "",
    impersonate: str = "chrome131",
) -> dict[str, Any]:
    proxies = normalize_proxy_for_curl(proxy_url)
    try:
        resp = curl_requests.post(
            SIWC_TOKEN_URL,
            data={
                "grant_type": "refresh_token",
                "client_id": client_id,
                "refresh_token": refresh_token,
                "resource": SIWC_RESOURCE,
            },
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            proxies=proxies,
            impersonate=impersonate or "chrome131",
            timeout=30,
        )
    except Exception as exc:
        raise SiwcUpstreamError(f"SIWC 刷新 Token 网络失败: {exc}", status_code=502, category="retryable") from exc

    if resp.status_code != 200:
        raise classify_siwc_error(resp.status_code, resp.text, resp.headers.get("retry-after"))
    data = resp.json()
    if not isinstance(data, dict) or not data.get("access_token"):
        raise SiwcUpstreamError("SIWC 刷新响应缺少 access_token", status_code=502, category="retryable")
    return data


def revoke_siwc_token_sync(
    *,
    client_id: str,
    token: str,
    token_type_hint: str = "refresh_token",
    proxy_url: str = "",
    impersonate: str = "chrome131",
) -> bool:
    proxies = normalize_proxy_for_curl(proxy_url)
    try:
        resp = curl_requests.post(
            SIWC_REVOKE_URL,
            data={
                "token": token,
                "token_type_hint": token_type_hint,
                "client_id": client_id,
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            proxies=proxies,
            impersonate=impersonate or "chrome131",
            timeout=20,
        )
        return resp.status_code in (200, 204)
    except Exception:
        return False


def list_siwc_models_sync(
    *,
    access_token: str,
    proxy_url: str = "",
    impersonate: str = "chrome131",
) -> list[dict[str, Any]]:
    proxies = normalize_proxy_for_curl(proxy_url)
    try:
        resp = curl_requests.get(
            SIWC_MODELS_URL,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json",
            },
            proxies=proxies,
            impersonate=impersonate or "chrome131",
            timeout=25,
        )
    except Exception as exc:
        raise SiwcUpstreamError(f"拉取 /v1/models 网络失败: {exc}", status_code=502, category="retryable") from exc

    if resp.status_code != 200:
        raise classify_siwc_error(resp.status_code, resp.text, resp.headers.get("retry-after"))

    raw = resp.json()
    items = raw.get("models") if isinstance(raw, dict) else None
    if items is None and isinstance(raw, dict):
        items = raw.get("data")
    models: list[dict[str, Any]] = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        slug = str(item.get("slug") or item.get("id") or "").strip()
        if not slug:
            continue
        efforts = []
        for lv in item.get("supported_reasoning_levels") or []:
            if isinstance(lv, dict) and lv.get("effort"):
                efforts.append(str(lv["effort"]))
            elif isinstance(lv, str):
                efforts.append(lv)
        models.append(
            {
                "slug": slug,
                "display_name": str(item.get("display_name") or slug),
                "visibility": str(item.get("visibility") or "list"),
                "context_window": item.get("context_window"),
                "input_modalities": list(item.get("input_modalities") or ["text"]),
                "supported_reasoning_levels": efforts,
            }
        )
    return models


def probe_siwc_responses_sync(
    *,
    access_token: str,
    model: str,
    proxy_url: str = "",
    impersonate: str = "chrome131",
) -> dict[str, Any]:
    """Send a minimal real POST /v1/responses (store=false, stream=true) probe to verify eligibility."""
    proxies = normalize_proxy_for_curl(proxy_url)
    t0 = time.perf_counter()
    try:
        resp = curl_requests.post(
            SIWC_RESPONSES_URL,
            json={
                "model": model,
                "input": [{"role": "user", "content": "Reply with OK"}],
                "store": False,
                "stream": True,
            },
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/json",
                "Accept": "text/event-stream",
            },
            proxies=proxies,
            impersonate=impersonate or "chrome131",
            timeout=40,
        )
    except Exception as exc:
        raise SiwcUpstreamError(f"探活 /v1/responses 网络失败: {exc}", status_code=502, category="retryable") from exc

    latency_ms = int((time.perf_counter() - t0) * 1000)
    if resp.status_code != 200:
        raise classify_siwc_error(resp.status_code, resp.text, resp.headers.get("retry-after"))

    reply_chunks: list[str] = []
    usage: dict[str, Any] = {}
    completed = False
    for line in resp.text.splitlines():
        if not line.startswith("data: "):
            continue
        payload_str = line[6:].strip()
        if not payload_str or payload_str == "[DONE]":
            continue
        try:
            ev = json.loads(payload_str)
        except Exception:
            continue
        etype = ev.get("type")
        if etype == "response.output_text.delta":
            reply_chunks.append(str(ev.get("delta") or ""))
        elif etype == "response.completed":
            completed = True
            usage = (ev.get("response") or {}).get("usage") or {}
        elif etype in {"error", "response.failed"}:
            err = ev.get("error") or (ev.get("response") or {}).get("error") or {}
            raise classify_siwc_error(400, json.dumps({"error": err}))

    return {
        "ok": True,
        "model": model,
        "latency_ms": latency_ms,
        "completed": completed,
        "reply": "".join(reply_chunks).strip()[:120],
        "input_tokens": int(usage.get("input_tokens") or 0),
        "output_tokens": int(usage.get("output_tokens") or 0),
        "ratelimit_headers": extract_ratelimit_headers(dict(resp.headers)),
    }


def extract_ratelimit_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    """Capture any upstream OpenAI rate-limit / quota / usage response headers."""
    if not headers:
        return {}
    out: dict[str, str] = {}
    for k, v in headers.items():
        kl = str(k).lower()
        if any(tok in kl for tok in ("ratelimit", "quota", "usage", "retry-after", "x-codex", "chatgpt-")):
            out[kl] = str(v)
    return out


def fetch_wham_usage_sync(
    *,
    chatgpt_access_token: str,
    workspace_id: str | None = None,
    proxy_url: str = "",
    impersonate: str = "chrome131",
) -> dict[str, Any]:
    """Fetch 5h primary & 7d secondary ChatGPT plan usage windows from /backend-api/wham/usage."""
    proxies = normalize_proxy_for_curl(proxy_url)
    hdrs = {
        "Authorization": f"Bearer {chatgpt_access_token}",
        "Accept": "application/json",
    }
    if workspace_id and workspace_id.strip():
        hdrs["ChatGPT-Account-Id"] = workspace_id.strip()
    try:
        resp = curl_requests.get(
            CHATGPT_WHAM_USAGE_URL,
            headers=hdrs,
            proxies=proxies,
            impersonate=impersonate or "chrome131",
            timeout=25,
        )
    except Exception as exc:
        raise SiwcUpstreamError(f"拉取额度 wham/usage 网络失败: {exc}", status_code=502, category="retryable") from exc
    if resp.status_code != 200:
        raise classify_siwc_error(resp.status_code, resp.text, resp.headers.get("retry-after"))
    data = resp.json()
    if not isinstance(data, dict):
        raise SiwcUpstreamError("wham/usage 返回格式异常", status_code=502, category="retryable")
    rl = data.get("rate_limit") or {}
    pw = rl.get("primary_window") or {}
    sw = rl.get("secondary_window") or {}
    return {
        "allowed": bool(rl.get("allowed", True)),
        "limit_reached": bool(rl.get("limit_reached", False)),
        "primary_used_pct": int(pw["used_percent"]) if pw.get("used_percent") is not None else None,
        "primary_reset_at": _epoch_to_naive_utc(pw.get("reset_at")),
        "secondary_used_pct": int(sw["used_percent"]) if sw.get("used_percent") is not None else None,
        "secondary_reset_at": _epoch_to_naive_utc(sw.get("reset_at")),
        "plan_type": data.get("plan_type"),
        "workspace_id": data.get("account_id") or workspace_id,
    }


def resolve_pool_workspace_id(db: Session, pool_acc: SiwcPoolAccount) -> str | None:
    if pool_acc.workspace_id and pool_acc.workspace_id.strip():
        return pool_acc.workspace_id.strip()
    if pool_acc.workspace_name:
        t = db.query(Team).filter(Team.name == pool_acc.workspace_name).first()
        if t and t.account_id:
            return t.account_id
    if pool_acc.account_id:
        own = db.query(Team).filter(Team.owner_account_id == pool_acc.account_id).first()
        if own and own.account_id:
            return own.account_id
        linked = db.get(Account, pool_acc.account_id)
        if linked and linked.chatgpt_account_id:
            return linked.chatgpt_account_id
    return None


_AUTO_RELOGIN_COOLDOWN_SEC = 6 * 3600  # Max 1 auto-relogin per account every 6 hours
_AUTO_RELOGIN_LAST_TS: dict[int, float] = {}


def _mark_linked_account_and_pool_banned(
    db: Session,
    linked: Account,
    pool_acc: SiwcPoolAccount,
    reason: str,
) -> None:
    now = utcnow()
    clean_reason = (reason or "账号已被 OpenAI 封禁/停用")[:400]
    linked.auth_status = "banned"
    linked.last_error = f"账号已被封禁/停用：{clean_reason}"
    linked.updated_at = now
    for p in db.query(SiwcPoolAccount).filter(SiwcPoolAccount.account_id == linked.id).all():
        p.status = "ineligible"
        p.last_error_code = "account_banned"
        p.last_error = f"🚫 账号已被 OpenAI 封禁/停用：{clean_reason}"
        p.cooldown_until = None
        p.updated_at = now
    db.commit()


def _maybe_enqueue_auto_relogin(
    db: Session,
    linked: Account,
    *,
    trigger_reason: str,
) -> tuple[bool, str]:
    """Safely enqueue a web session re-login for a linked main account with ban & 6h anti-loop guards."""
    from backend.models import LoginTask
    from backend.services.token_service import detect_account_banned_reason

    if linked.auth_status == "banned" or detect_account_banned_reason(linked.last_error or ""):
        return False, "账号已标记封禁，已跳过自动重登"
    if not linked.password_enc:
        return False, "关联主号未保存登录密码，无法自动重登"

    # Skip if already queued / running / waiting human
    active_task = (
        db.query(LoginTask)
        .filter(
            LoginTask.account_id == linked.id,
            LoginTask.status.in_(["queued", "running", "needs_human"]),
        )
        .first()
    )
    if active_task is not None:
        return True, f"主号 #{linked.id} 已在登录队列中 (#{active_task.id})，完成后将自动同步额度"

    # Strict 6-hour cooldown (memory + DB check) to prevent infinite login loops
    now_m = time.monotonic()
    last_m = _AUTO_RELOGIN_LAST_TS.get(linked.id, 0.0)
    if last_m > 0 and (now_m - last_m) < _AUTO_RELOGIN_COOLDOWN_SEC:
        return False, "6 小时内已自动尝试重登过该主号，已跳过防循环（可手动点「🔑 重登主号」）"

    cutoff_6h = utcnow() - timedelta(hours=6)
    recent_task = (
        db.query(LoginTask)
        .filter(
            LoginTask.account_id == linked.id,
            LoginTask.created_at >= cutoff_6h,
            LoginTask.message.like("%自动触发网页重登%"),
        )
        .first()
    )
    if recent_task is not None:
        _AUTO_RELOGIN_LAST_TS[linked.id] = now_m
        return False, "6 小时内已自动尝试重登过该主号，已跳过防循环（可手动点「🔑 重登主号」）"

    task = LoginTask(
        account_id=linked.id,
        mode="session_only",
        force_relogin=True,
        status="queued",
        step="queued",
        message=f"SIWC 号池额度同步失效，自动触发网页重登（{trigger_reason[:80]}）",
    )
    db.add(task)
    db.commit()
    db.refresh(task)
    _AUTO_RELOGIN_LAST_TS[linked.id] = now_m
    try:
        from backend.services.login_worker import login_queue

        login_queue.notify()
    except Exception:
        pass
    write_log(
        db,
        "auth",
        f"SIWC 号池额度同步发现主号 #{linked.id} ({linked.email}) 会话失效，已自动加入网页重登队列 (Task #{task.id})",
        target=linked.email,
    )
    return True, f"主号 #{linked.id} 网页会话失效，已自动加入重登队列 (Task #{task.id})，登录成功后将自动刷新额度"


async def sync_pool_account_quota(
    db: Session,
    pool_account_id: int,
    *,
    auto_relogin: bool | None = None,
) -> dict[str, Any]:
    """Refresh 5h/7d ChatGPT plan quota windows for a SIWC pool account via linked ChatGPT AT."""
    from backend.services.gateway_service import get_pool_policy
    from backend.services.token_service import detect_account_banned_reason

    pool_acc = db.get(SiwcPoolAccount, pool_account_id)
    if pool_acc is None:
        return {"ok": False, "reason": "not_found"}

    ws_id = resolve_pool_workspace_id(db, pool_acc)
    if ws_id and not pool_acc.workspace_id:
        pool_acc.workspace_id = ws_id

    if not pool_acc.account_id:
        return {
            "ok": False,
            "supported": False,
            "reason": "独立手动接入账号未关联主库 ChatGPT Token，仅展示网关实时消费与上游限流头",
        }

    linked = db.get(Account, pool_acc.account_id)
    if linked is None:
        return {"ok": False, "supported": False, "reason": "关联的主库账号已不存在"}

    if auto_relogin is None:
        auto_relogin = bool(get_pool_policy(db).get("auto_relogin_on_quota_fail", True))

    # Immediate short-circuit if account is already known banned
    ban_why = (
        (linked.last_error or "账号已封禁")
        if linked.auth_status == "banned"
        else detect_account_banned_reason(linked.last_error or "")
    )
    if ban_why:
        _mark_linked_account_and_pool_banned(db, linked, pool_acc, str(ban_why))
        return {
            "ok": False,
            "banned": True,
            "reason": f"🚫 账号已被 OpenAI 封禁/停用：{ban_why}",
        }

    crypto = get_crypto()
    now = utcnow()
    chatgpt_at = crypto.decrypt(linked.access_token_enc) if linked.access_token_enc else None
    refresh_err_text = ""
    if (not chatgpt_at or (linked.at_expires_at and linked.at_expires_at <= now + timedelta(minutes=2))) and (
        linked.refresh_token_enc or linked.session_token_enc
    ):
        try:
            from backend.services.token_service import refresh_account_token

            await refresh_account_token(db, linked.id, prefer="auto", force=False)
            db.refresh(linked)
            chatgpt_at = crypto.decrypt(linked.access_token_enc) if linked.access_token_enc else None
        except Exception as exc:
            refresh_err_text = str(exc)
            logger.debug("sync_pool_account_quota refresh linked acc=%s failed: %s", linked.id, exc)
            ban_hit = detect_account_banned_reason(refresh_err_text)
            if ban_hit:
                _mark_linked_account_and_pool_banned(db, linked, pool_acc, ban_hit)
                return {"ok": False, "banned": True, "reason": f"🚫 账号已被 OpenAI 封禁/停用：{ban_hit}"}

    if not chatgpt_at:
        if auto_relogin:
            enq_ok, enq_msg = _maybe_enqueue_auto_relogin(db, linked, trigger_reason=refresh_err_text or "缺少有效网页 AT")
            return {
                "ok": False,
                "supported": True,
                "auto_relogin_enqueued": enq_ok,
                "reason": enq_msg,
            }
        return {"ok": False, "supported": False, "reason": "关联主库账号暂无有效 ChatGPT AT（需先在主控台或点「🔑 重登主号」获取 AT）"}

    runtime = get_runtime_settings(db)
    use_px = pool_acc.use_proxy
    ov, hint, reg = resolve_pool_account_proxy_context(db, pool_acc) if use_px else (None, "", None)

    try:
        if use_px:
            async with open_runtime_proxy(runtime, account_proxy_url=ov, account_hint=hint, region_override=reg) as (proxy_url, _):
                qdata = await asyncio.to_thread(
                    fetch_wham_usage_sync,
                    chatgpt_access_token=chatgpt_at,
                    workspace_id=ws_id,
                    proxy_url=proxy_url or "",
                    impersonate=runtime.default_impersonate or "chrome131",
                )
        else:
            qdata = await asyncio.to_thread(
                fetch_wham_usage_sync,
                chatgpt_access_token=chatgpt_at,
                workspace_id=ws_id,
                proxy_url="",
                impersonate=runtime.default_impersonate or "chrome131",
            )
    except SiwcUpstreamError as exc:
        ban_hit = detect_account_banned_reason(f"{exc.code} {exc} {exc.raw_body}")
        if ban_hit or exc.code == "account_banned":
            _mark_linked_account_and_pool_banned(db, linked, pool_acc, ban_hit or str(exc))
            return {"ok": False, "banned": True, "reason": f"🚫 账号已被 OpenAI 封禁/停用：{ban_hit or exc}"}

        # One fallback attempt if linked AT was revoked but linked account still has RT/ST
        if exc.category == "reauth" and (linked.refresh_token_enc or linked.session_token_enc):
            try:
                from backend.services.token_service import refresh_account_token

                await refresh_account_token(db, linked.id, prefer="auto", force=True)
                db.refresh(linked)
                new_at = crypto.decrypt(linked.access_token_enc) if linked.access_token_enc else None
                if new_at:
                    async with open_runtime_proxy(runtime, account_proxy_url=ov, account_hint=hint, region_override=reg) as (proxy_url, _):
                        qdata = await asyncio.to_thread(
                            fetch_wham_usage_sync,
                            chatgpt_access_token=new_at,
                            workspace_id=ws_id,
                            proxy_url=(proxy_url or "") if use_px else "",
                            impersonate=runtime.default_impersonate or "chrome131",
                        )
                else:
                    if auto_relogin:
                        enq_ok, enq_msg = _maybe_enqueue_auto_relogin(db, linked, trigger_reason=str(exc))
                        return {"ok": False, "auto_relogin_enqueued": enq_ok, "reason": enq_msg}
                    return {"ok": False, "reason": str(exc)}
            except Exception as exc2:
                ban_hit2 = detect_account_banned_reason(str(exc2))
                if ban_hit2:
                    _mark_linked_account_and_pool_banned(db, linked, pool_acc, ban_hit2)
                    return {"ok": False, "banned": True, "reason": f"🚫 账号已被 OpenAI 封禁/停用：{ban_hit2}"}
                if auto_relogin:
                    enq_ok, enq_msg = _maybe_enqueue_auto_relogin(db, linked, trigger_reason=str(exc2))
                    return {"ok": False, "auto_relogin_enqueued": enq_ok, "reason": enq_msg}
                return {"ok": False, "reason": str(exc2)}
        elif exc.category == "reauth" and auto_relogin:
            enq_ok, enq_msg = _maybe_enqueue_auto_relogin(db, linked, trigger_reason=str(exc))
            return {"ok": False, "auto_relogin_enqueued": enq_ok, "reason": enq_msg}
        else:
            return {"ok": False, "reason": str(exc)}

    now = utcnow()
    pool_acc = db.get(SiwcPoolAccount, pool_account_id)
    if pool_acc is None:
        return {"ok": False, "reason": "not_found"}

    if qdata.get("workspace_id"):
        pool_acc.workspace_id = str(qdata["workspace_id"])
    pool_acc.quota_primary_used_pct = qdata["primary_used_pct"]
    pool_acc.quota_primary_reset_at = qdata["primary_reset_at"]
    pool_acc.quota_secondary_used_pct = qdata["secondary_used_pct"]
    pool_acc.quota_secondary_reset_at = qdata["secondary_reset_at"]
    limit_reached = bool(
        qdata["limit_reached"]
        or (qdata["primary_used_pct"] is not None and qdata["primary_used_pct"] >= 100)
        or (qdata["secondary_used_pct"] is not None and qdata["secondary_used_pct"] >= 100)
    )
    pool_acc.quota_limit_reached = limit_reached
    pool_acc.quota_source = "wham"
    pool_acc.quota_synced_at = now

    if limit_reached and pool_acc.status in {"ready", "cooling"}:
        reset_target = qdata["primary_reset_at"] or qdata["secondary_reset_at"] or (now + timedelta(minutes=30))
        if reset_target > now:
            pool_acc.status = "cooling"
            pool_acc.cooldown_until = reset_target
            pool_acc.last_error_code = "quota_limit_reached"
            pool_acc.last_error = "5h/7d 套餐额度窗口已满，自动冷却至重置时间"
    elif (not limit_reached) and pool_acc.status == "cooling" and pool_acc.last_error_code == "quota_limit_reached":
        pool_acc.status = "ready"
        pool_acc.cooldown_until = None
        pool_acc.last_error_code = None
        pool_acc.last_error = None

    pool_acc.updated_at = now
    db.commit()
    return {
        "ok": True,
        "pool_account_id": pool_account_id,
        "primary_used_pct": pool_acc.quota_primary_used_pct,
        "primary_reset_at": dt_to_iso(pool_acc.quota_primary_reset_at),
        "secondary_used_pct": pool_acc.quota_secondary_used_pct,
        "secondary_reset_at": dt_to_iso(pool_acc.quota_secondary_reset_at),
        "limit_reached": pool_acc.quota_limit_reached,
    }


VALID_REQUEST_PROXY_MODES = {"warp", "account_711", "custom", "direct"}


def resolve_pool_account_proxy_context(
    db: Session,
    pool_acc: SiwcPoolAccount,
) -> tuple[str | None, str, str | None]:
    """Resolve 711 / login-auth proxy context (proxy_override, sticky_hint, exit_region) for a SIWC pool account.

    Used for OAuth token refresh, revocation, wham/usage sync, and browser auth (always prefers 711).
    """
    if not pool_acc.use_proxy:
        return None, "", None
    if pool_acc.proxy_url and pool_acc.proxy_url.strip():
        return pool_acc.proxy_url.strip(), f"siwc-{pool_acc.id}", None
    if pool_acc.account_id:
        linked = db.get(Account, pool_acc.account_id)
        if linked is not None:
            prof = db.query(BrowserProfile).filter(BrowserProfile.account_id == linked.id).first()
            return resolve_account_proxy_context(db, linked, prof)
    return None, f"siwc-{pool_acc.siwc_email or pool_acc.id}", None


def resolve_pool_request_proxy_context(
    db: Session,
    pool_acc: SiwcPoolAccount,
    *,
    warp_proxy_url: str | None = None,
) -> tuple[bool, str | None, str, str | None, str]:
    """Resolve API request egress proxy for a SIWC pool account.

    Returns ``(use_proxy, proxy_override, sticky_hint, exit_region, effective_mode)``.
      - ``warp`` (default): routes API calls via configured WARP proxy (falls back to direct if unset).
      - ``account_711``: routes API calls via the account's 711 residential proxy.
      - ``custom``: routes API calls via ``pool_acc.proxy_url`` (e.g. dedicated static ISP proxy).
      - ``direct``: direct VPS egress with no proxy.
    """
    mode = (getattr(pool_acc, "request_proxy_mode", None) or "warp").strip().lower()
    if mode not in VALID_REQUEST_PROXY_MODES:
        mode = "warp"
    if not pool_acc.use_proxy or mode == "direct":
        return False, None, "", None, "direct"
    if mode == "warp":
        wurl = (warp_proxy_url or "").strip()
        if not wurl:
            # Lazy lookup from pool_policy if caller didn't pass it
            from backend.services.gateway_service import get_pool_policy

            wurl = str(get_pool_policy(db).get("warp_proxy_url") or "").strip()
        if wurl:
            return True, wurl, f"warp-{pool_acc.id}", None, "warp"
        return False, None, "", None, "direct"
    if mode == "custom":
        if pool_acc.proxy_url and pool_acc.proxy_url.strip():
            return True, pool_acc.proxy_url.strip(), f"custom-{pool_acc.id}", None, "custom"
        return False, None, "", None, "direct"
    # account_711: strictly use linked account's 711 residential proxy (ignoring custom proxy_url)
    if pool_acc.account_id:
        linked = db.get(Account, pool_acc.account_id)
        if linked is not None:
            prof = db.query(BrowserProfile).filter(BrowserProfile.account_id == linked.id).first()
            ov, hint, reg = resolve_account_proxy_context(db, linked, prof)
            return True, ov, hint, reg, "account_711"
    return True, None, f"siwc-{pool_acc.siwc_email or pool_acc.id}", None, "account_711"


def apply_siwc_token_bundle(
    pool_acc: SiwcPoolAccount,
    token_data: dict[str, Any],
    *,
    issued_client_id: str | None = None,
) -> None:
    """Persist encrypted SIWC AT/RT/ID token bundle & metadata onto SiwcPoolAccount."""
    crypto = get_crypto()
    now = utcnow()
    at = str(token_data.get("access_token") or "").strip()
    rt = str(token_data.get("refresh_token") or "").strip()
    idt = str(token_data.get("id_token") or "").strip()

    if issued_client_id:
        pool_acc.client_id = issued_client_id.strip()
    if at:
        pool_acc.access_token_enc = crypto.encrypt(at)
    if rt:
        pool_acc.refresh_token_enc = crypto.encrypt(rt)
    if idt:
        pool_acc.id_token_enc = crypto.encrypt(idt)
    if token_data.get("scope"):
        pool_acc.scopes = str(token_data["scope"]).strip()

    at_claims = decode_jwt_payload_unverified(at)
    id_claims = decode_jwt_payload_unverified(idt)

    sub = str(id_claims.get("sub") or at_claims.get("sub") or "").strip()
    if sub:
        pool_acc.subject = sub
    email = str(id_claims.get("email") or "").strip().lower()
    if email:
        pool_acc.siwc_email = email
    if not pool_acc.client_id and at_claims.get("client_id"):
        pool_acc.client_id = str(at_claims["client_id"]).strip()

    exp_dt = _epoch_to_naive_utc(at_claims.get("exp"))
    if exp_dt is None and token_data.get("expires_in"):
        try:
            exp_dt = now + timedelta(seconds=int(token_data["expires_in"]))
        except Exception:
            exp_dt = now + timedelta(seconds=3600)
    pool_acc.at_expires_at = exp_dt

    earliest_dt = _epoch_to_naive_utc(token_data.get("earliest_refresh_at"))
    if earliest_dt is None and exp_dt is not None:
        earliest_dt = exp_dt - timedelta(minutes=6)
    pool_acc.earliest_refresh_at = earliest_dt
    pool_acc.last_refresh_at = now
    pool_acc.updated_at = now


def parse_cached_models(pool_acc: SiwcPoolAccount) -> list[dict[str, Any]]:
    if not pool_acc.cached_models_json:
        return []
    try:
        data = json.loads(pool_acc.cached_models_json)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def pick_probe_model(models: list[dict[str, Any]], requested: str | None = None) -> str:
    if requested and requested.strip():
        return requested.strip()
    listed = [m["slug"] for m in models if isinstance(m, dict) and m.get("slug") and m.get("visibility") == "list"]
    for pref in ("gpt-6.2-sol", "gpt-6-luna", "gpt-5.6-luna", "gpt-6.3-astra"):
        if pref in listed:
            return pref
    if listed:
        return listed[0]
    all_slugs = [m["slug"] for m in models if isinstance(m, dict) and m.get("slug")]
    return all_slugs[0] if all_slugs else "gpt-6.2-sol"


async def ensure_valid_siwc_access_token(
    db: Session,
    pool_account_id: int,
    *,
    force_refresh: bool = False,
    use_proxy_override: bool | None = None,
) -> tuple[str, str]:
    """Return (valid_access_token, effective_proxy_url) with serialized RT refresh locking."""
    lock = get_pool_account_lock(pool_account_id)
    async with lock:
        pool_acc = db.get(SiwcPoolAccount, pool_account_id)
        if pool_acc is None:
            raise SiwcUpstreamError(f"号池账号 #{pool_account_id} 不存在", status_code=404, category="bad_request")

        crypto = get_crypto()
        now = utcnow()
        at = crypto.decrypt(pool_acc.access_token_enc) if pool_acc.access_token_enc else None
        rt = crypto.decrypt(pool_acc.refresh_token_enc) if pool_acc.refresh_token_enc else None

        runtime = get_runtime_settings(db)
        use_px = pool_acc.use_proxy if use_proxy_override is None else (use_proxy_override and pool_acc.use_proxy)
        ov, hint, reg = resolve_pool_account_proxy_context(db, pool_acc) if use_px else (None, "", None)

        needs_refresh = force_refresh or not at
        if not needs_refresh and pool_acc.at_expires_at is not None:
            # Refresh proactively once we pass earliest_refresh_at (or within 2 minutes of expiry)
            refresh_gate = pool_acc.earliest_refresh_at or (pool_acc.at_expires_at - timedelta(minutes=5))
            if now >= refresh_gate or pool_acc.at_expires_at <= now + timedelta(seconds=120):
                needs_refresh = True

        # Respect OpenAI earliest_refresh_at unless forced by 401 or AT already expired/missing
        if (
            needs_refresh
            and not force_refresh
            and at
            and pool_acc.at_expires_at is not None
            and pool_acc.at_expires_at > now + timedelta(seconds=30)
            and pool_acc.earliest_refresh_at is not None
            and now < pool_acc.earliest_refresh_at
        ):
            needs_refresh = False

        if not needs_refresh and at:
            return at, ""

        if not rt:
            pool_acc.status = "reauth_required"
            pool_acc.last_error_code = "missing_refresh_token"
            pool_acc.last_error = "缺少 SIWC Refresh Token，需要重新授权"
            pool_acc.updated_at = utcnow()
            db.commit()
            raise SiwcUpstreamError("缺少 SIWC Refresh Token", status_code=401, code="missing_refresh_token", category="reauth")

        try:
            if use_px:
                async with open_runtime_proxy(runtime, account_proxy_url=ov, account_hint=hint, region_override=reg) as (proxy_url, _):
                    data = await asyncio.to_thread(
                        refresh_siwc_token_sync,
                        client_id=pool_acc.client_id,
                        refresh_token=rt,
                        proxy_url=proxy_url or "",
                        impersonate=runtime.default_impersonate or "chrome131",
                    )
            else:
                data = await asyncio.to_thread(
                    refresh_siwc_token_sync,
                    client_id=pool_acc.client_id,
                    refresh_token=rt,
                    proxy_url="",
                    impersonate=runtime.default_impersonate or "chrome131",
                )
        except SiwcUpstreamError as exc:
            if exc.category == "reauth":
                pool_acc.status = "reauth_required"
                pool_acc.last_error_code = exc.code or "invalid_grant"
                pool_acc.last_error = str(exc)
                pool_acc.updated_at = utcnow()
                db.commit()
            raise

        apply_siwc_token_bundle(pool_acc, data)
        if pool_acc.status == "reauth_required":
            pool_acc.status = "ready"
            pool_acc.last_error = None
            pool_acc.last_error_code = None
        db.commit()
        return str(data["access_token"]), ""


async def probe_pool_account(
    db: Session,
    pool_account_id: int,
    *,
    model: str | None = None,
) -> dict[str, Any]:
    """Sync live /v1/models and run a genuine minimal POST /v1/responses eligibility probe."""
    pool_acc = db.get(SiwcPoolAccount, pool_account_id)
    if pool_acc is None:
        raise ValueError(f"号池账号 #{pool_account_id} 不存在")

    runtime = get_runtime_settings(db)
    use_px, ov, hint, reg, _eff_mode = resolve_pool_request_proxy_context(db, pool_acc)

    async def _do_probe(force_refresh: bool) -> dict[str, Any]:
        at, _ = await ensure_valid_siwc_access_token(db, pool_account_id, force_refresh=force_refresh)
        if use_px:
            async with open_runtime_proxy(runtime, account_proxy_url=ov, account_hint=hint, region_override=reg) as (proxy_url, _):
                models = await asyncio.to_thread(
                    list_siwc_models_sync,
                    access_token=at,
                    proxy_url=proxy_url or "",
                    impersonate=runtime.default_impersonate or "chrome131",
                )
                chosen = pick_probe_model(models, model)
                probe_res = await asyncio.to_thread(
                    probe_siwc_responses_sync,
                    access_token=at,
                    model=chosen,
                    proxy_url=proxy_url or "",
                    impersonate=runtime.default_impersonate or "chrome131",
                )
                return {"models": models, "probe": probe_res}
        models = await asyncio.to_thread(
            list_siwc_models_sync,
            access_token=at,
            proxy_url="",
            impersonate=runtime.default_impersonate or "chrome131",
        )
        chosen = pick_probe_model(models, model)
        probe_res = await asyncio.to_thread(
            probe_siwc_responses_sync,
            access_token=at,
            model=chosen,
            proxy_url="",
            impersonate=runtime.default_impersonate or "chrome131",
        )
        return {"models": models, "probe": probe_res}

    try:
        try:
            outcome = await _do_probe(force_refresh=False)
        except SiwcUpstreamError as first_err:
            if first_err.category == "reauth":
                outcome = await _do_probe(force_refresh=True)
            else:
                raise
    except SiwcUpstreamError as exc:
        pool_acc = db.get(SiwcPoolAccount, pool_account_id)
        if pool_acc is not None:
            now = utcnow()
            pool_acc.last_probe_at = now
            pool_acc.last_error_code = exc.code or exc.category
            pool_acc.last_error = str(exc)
            pool_acc.consecutive_errors = (pool_acc.consecutive_errors or 0) + 1
            ban_hit = detect_account_banned_reason(f"{exc.code} {exc} {exc.raw_body}")
            if exc.code == "account_banned" or ban_hit:
                linked = db.get(Account, pool_acc.account_id) if pool_acc.account_id else None
                if linked is not None:
                    _mark_linked_account_and_pool_banned(db, linked, pool_acc, ban_hit or str(exc))
                else:
                    pool_acc.status = "ineligible"
                    pool_acc.cooldown_until = None
                    pool_acc.last_error_code = "account_banned"
                    pool_acc.last_error = f"🚫 账号已被 OpenAI 封禁/停用：{ban_hit or exc}"
                    pool_acc.updated_at = now
                    db.commit()
            else:
                if exc.category == "ineligible":
                    pool_acc.status = "ineligible"
                    pool_acc.cooldown_until = None
                elif exc.category == "rate_limit":
                    pool_acc.status = "cooling"
                    pool_acc.cooldown_until = now + timedelta(seconds=exc.retry_after_seconds or 300)
                elif exc.category == "reauth":
                    pool_acc.status = "reauth_required"
                    pool_acc.cooldown_until = None
                pool_acc.updated_at = now
                db.commit()
        return {
            "ok": False,
            "pool_account_id": pool_account_id,
            "status": pool_acc.status if pool_acc else "error",
            "banned": bool(pool_acc and pool_acc.last_error_code == "account_banned"),
            "error_code": (pool_acc.last_error_code if pool_acc else None) or exc.code,
            "error": (pool_acc.last_error if pool_acc else None) or str(exc),
        }

    pool_acc = db.get(SiwcPoolAccount, pool_account_id)
    now = utcnow()
    models = outcome["models"]
    probe = outcome["probe"]
    if pool_acc is not None:
        pool_acc.cached_models_json = json.dumps(models, ensure_ascii=False)
        pool_acc.models_synced_at = now
        pool_acc.last_probe_at = now
        pool_acc.last_probe_model = probe["model"]
        pool_acc.last_probe_latency_ms = probe["latency_ms"]
        if probe.get("ratelimit_headers"):
            pool_acc.upstream_ratelimit_json = json.dumps(probe["ratelimit_headers"], ensure_ascii=False)
        pool_acc.consecutive_errors = 0
        pool_acc.last_error = None
        pool_acc.last_error_code = None
        pool_acc.cooldown_until = None
        if pool_acc.status != "disabled":
            pool_acc.status = "ready"
        pool_acc.updated_at = now
        db.commit()

    # Best-effort quota sync after probe succeeds
    quota_res: dict[str, Any] | None = None
    try:
        quota_res = await sync_pool_account_quota(db, pool_account_id)
    except Exception:
        quota_res = None

    return {
        "ok": True,
        "pool_account_id": pool_account_id,
        "status": pool_acc.status if pool_acc else "ready",
        "models_count": len(models),
        "probe_model": probe["model"],
        "latency_ms": probe["latency_ms"],
        "reply": probe["reply"],
        "quota": quota_res,
    }


def upsert_siwc_pool_account(
    db: Session,
    *,
    token_data: dict[str, Any],
    issued_client_id: str,
    account_id: int | None = None,
    workspace_name: str | None = None,
    workspace_id: str | None = None,
    group_name: str = "default",
    label: str | None = None,
    ext_agent_host_id: str | None = None,
) -> SiwcPoolAccount:
    """Create or update a SiwcPoolAccount matching by (account_id, workspace_name) or (siwc_email, workspace_name)."""
    id_claims = decode_jwt_payload_unverified(token_data.get("id_token"))
    at_claims = decode_jwt_payload_unverified(token_data.get("access_token"))
    email = str(id_claims.get("email") or "").strip().lower()
    sub = str(id_claims.get("sub") or at_claims.get("sub") or "").strip()

    linked_acc: Account | None = db.get(Account, account_id) if account_id else None
    if linked_acc and not email:
        email = linked_acc.email.lower()
    ws_clean = (workspace_name or "").strip() or None

    existing: SiwcPoolAccount | None = None
    if account_id:
        q = db.query(SiwcPoolAccount).filter(SiwcPoolAccount.account_id == account_id)
        if ws_clean:
            existing = q.filter(SiwcPoolAccount.workspace_name == ws_clean).first()
        else:
            existing = q.first()
    if existing is None and email:
        q = db.query(SiwcPoolAccount).filter(SiwcPoolAccount.siwc_email == email)
        if ws_clean:
            existing = q.filter(SiwcPoolAccount.workspace_name == ws_clean).first()
        elif sub:
            existing = q.filter(SiwcPoolAccount.subject == sub).first()

    if existing is None:
        default_label = (label or "").strip()
        if not default_label:
            if ws_clean and email:
                default_label = f"{ws_clean} · {email.split('@')[0]}"
            else:
                default_label = email or f"SIWC #{account_id or secrets.token_hex(3)}"
        existing = SiwcPoolAccount(
            account_id=account_id,
            label=default_label[:160],
            siwc_email=email,
            workspace_name=ws_clean,
            subject=sub or None,
            group_name=(group_name or "default").strip() or "default",
            client_id=issued_client_id.strip(),
            ext_agent_host_id=(ext_agent_host_id or "").strip() or None,
            status="ready",
        )
        db.add(existing)
    else:
        if label and label.strip():
            existing.label = label.strip()[:160]
        if group_name and group_name.strip():
            existing.group_name = group_name.strip()
        if ws_clean:
            existing.workspace_name = ws_clean
        if account_id and not existing.account_id:
            existing.account_id = account_id
        if ext_agent_host_id:
            existing.ext_agent_host_id = ext_agent_host_id.strip()

    apply_siwc_token_bundle(existing, token_data, issued_client_id=issued_client_id)
    if workspace_id and workspace_id.strip():
        existing.workspace_id = workspace_id.strip()
    elif not existing.workspace_id:
        ws_resolved = resolve_pool_workspace_id(db, existing)
        if ws_resolved:
            existing.workspace_id = ws_resolved
    existing.last_error = None
    existing.last_error_code = None
    existing.cooldown_until = None
    db.commit()
    db.refresh(existing)
    return existing


# ---------------------------------------------------------------------------
# Native CloakBrowser automation manager for SIWC OAuth & Admin OSS toggle
# (ZERO Playwright launch_persistent_context -> ZERO automation yellow banner!)
# ---------------------------------------------------------------------------

def _find_free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class SiwcBrowserJobManager:
    """Runs one native CloakBrowser job at a time (auto-first, noVNC needs_human fallback)."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._task: asyncio.Task[Any] | None = None
        self._cancel_event: asyncio.Event | None = None
        self._state: dict[str, Any] | None = None

    def get_status(self) -> dict[str, Any]:
        if self._state is None:
            return {"active": False, "job": None}
        active = self._task is not None and not self._task.done()
        return {"active": active, "job": dict(self._state)}

    def _append_log(self, msg: str) -> None:
        if self._state is None:
            return
        logs: list[str] = self._state.setdefault("logs", [])
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        logs.append(f"[{ts}] {msg}")
        if len(logs) > 60:
            del logs[:-60]
        self._state["updated_at"] = dt_to_iso(utcnow())

    async def cancel_active(self) -> dict[str, Any]:
        if self._cancel_event is not None:
            self._cancel_event.set()
        if self._task is not None and not self._task.done():
            self._task.cancel()
            try:
                await asyncio.wait_for(self._task, timeout=6)
            except Exception:
                pass
        if self._state is not None and self._state.get("status") in {"running", "needs_human"}:
            self._state["status"] = "cancelled"
            self._append_log("任务已手动取消并关闭浏览器")
        return self.get_status()

    async def _check_browser_slot_free(self, db: Session) -> None:
        if self._task is not None and not self._task.done():
            raise ValueError("当前已有正在进行的 SIWC / OSS 浏览器任务，请等待完成或先取消")
        running_login = (
            db.query(LoginTask)
            .filter(LoginTask.status.in_(["running", "needs_human"]))
            .count()
        )
        if running_login:
            raise ValueError("主面板自动登录队列正在占用浏览器，请稍后再试")
        if profile_browser_manager.get_active() is not None:
            await profile_browser_manager.close_active()

    async def _spawn_native_browser(
        self,
        db: Session,
        account: Account,
        start_url: str,
    ) -> tuple[asyncio.subprocess.Process, LocalProxyChainRelay | None, str | None, Path, int]:
        """Launch native CloakBrowser (or native Chrome fallback) with --remote-debugging-port, NEVER --enable-automation."""
        runtime = get_runtime_settings(db)
        profile = get_or_create_profile(db, account, commit=True)
        ov, hint, reg = resolve_account_proxy_context(db, account, profile)
        hops = await build_proxy_hops(runtime, account_proxy_url=ov, account_hint=hint, region_override=reg)

        relay: LocalProxyChainRelay | None = None
        proxy_arg: str | None = None
        if hops:
            relay = LocalProxyChainRelay(hops)
            proxy_arg = await relay.start()

        use_cloak = use_cloak_browser()
        if use_cloak:
            exe = await ensure_cloak_binary()
        else:
            exe = detect_chrome_executable() or detect_chromium_executable()
            if not exe:
                if relay:
                    await relay.stop()
                raise RuntimeError("服务器未检测到可用的 CloakBrowser / Chrome 可执行文件")

        src_dir = Path(get_settings().data_dir) / "profiles" / f"acc_{account.id}"
        tmp_dir = Path(f"/tmp/siwc_native_{account.id}_{secrets.token_hex(4)}")
        if src_dir.is_dir():
            shutil.copytree(
                src_dir,
                tmp_dir,
                ignore=shutil.ignore_patterns("Singleton*", "lockfile", "Cache*", "Code Cache*", "GPUCache*"),
            )
        else:
            tmp_dir.mkdir(parents=True, exist_ok=True)
        clean_singleton_locks(tmp_dir)

        cdp_port = _find_free_port()
        extra_args = [
            f"--window-size={profile.viewport_width},{profile.viewport_height}",
            "--window-position=0,0",
            "--no-first-run",
            "--no-default-browser-check",
            f"--remote-debugging-port={cdp_port}",
            *SLIM_BROWSER_ARGS,
        ]
        if proxy_arg:
            extra_args.append(f"--proxy-server={proxy_arg}")
            extra_args.append("--proxy-bypass-list=localhost;127.0.0.1;::1")
        if get_settings().running_in_docker:
            extra_args.append("--disable-dev-shm-usage")

        if use_cloak:
            args = [
                exe,
                f"--user-data-dir={tmp_dir}",
                *cloak_spawn_args(
                    profile_dir=str(tmp_dir),
                    extra_args=extra_args,
                    timezone_id=profile.timezone_id,
                    locale=profile.locale,
                ),
                start_url,
            ]
        else:
            if get_settings().running_in_docker:
                extra_args.append("--no-sandbox")
            extra_args.append("--disable-blink-features=AutomationControlled")
            args = [exe, f"--user-data-dir={tmp_dir}", *extra_args, start_url]

        env = dict(os.environ)
        if not env.get("DISPLAY") and os.name != "nt":
            env["DISPLAY"] = ":99"
        if profile.timezone_id:
            env["TZ"] = profile.timezone_id

        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            env=env,
        )

        ready = False
        for _ in range(60):
            if proc.returncode is not None:
                break
            try:
                r = await asyncio.to_thread(curl_requests.get, f"http://127.0.0.1:{cdp_port}/json/version", timeout=2)
                if r.status_code == 200:
                    ready = True
                    break
            except Exception:
                pass
            await asyncio.sleep(0.35)

        if not ready:
            await self._cleanup_browser(proc, relay, tmp_dir)
            raise RuntimeError(f"原生浏览器启动失败 (rc={proc.returncode})，如刚强停 CloakBrowser 请稍候重试")

        return proc, relay, proxy_arg, tmp_dir, cdp_port

    @staticmethod
    async def _cleanup_browser(
        proc: asyncio.subprocess.Process | None,
        relay: LocalProxyChainRelay | None,
        tmp_dir: Path | None,
    ) -> None:
        if proc is not None:
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if relay is not None:
            try:
                await relay.stop()
            except Exception:
                pass
        if tmp_dir is not None:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    @staticmethod
    async def _is_clickable(loc: Any) -> bool:
        try:
            if await loc.count() <= 0 or not await loc.is_visible() or not await loc.is_enabled():
                return False
            if (await loc.get_attribute("aria-busy") or "").lower() == "true":
                return False
            if (await loc.get_attribute("aria-disabled") or "").lower() == "true":
                return False
            return True
        except Exception:
            return False

    @classmethod
    async def _safe_click(cls, loc: Any, timeout_ms: int = 5000) -> bool:
        if not await cls._is_clickable(loc):
            return False
        try:
            await loc.click(timeout=timeout_ms)
            return True
        except Exception:
            return False

    @classmethod
    async def _try_auto_auth_step(
        cls,
        page: Any,
        *,
        email: str,
        pwd_plain: str,
        totp_plain: str,
        workspace_name: str | None,
        allow_consent: bool,
    ) -> tuple[str | None, str | None]:
        """Attempt one automatic step on auth.openai.com. Returns (action_taken, needs_human_reason)."""
        cur = page.url or ""
        try:
            title = await page.title()
        except Exception:
            title = ""
        try:
            body_txt = (await page.inner_text("body"))[:900].replace("\n", " | ")
        except Exception:
            body_txt = ""

        # Never click or bypass Cloudflare / CAPTCHA / human email OTP challenges
        if "just a moment" in title.lower() or "challenges.cloudflare.com" in cur.lower() or "__cf_chl" in cur.lower():
            return None, "触发 Cloudflare 人机验证，请在 noVNC 手动完成后自动继续"
        if "email-verification" in cur.lower() or "check your inbox" in title.lower():
            return None, "触发邮箱验证码 (Check your inbox)，请在 noVNC 输入验证码后自动继续"
        if "authentication error" in title.lower() or "restricts access" in body_txt.lower():
            return None, "该 Team 尚未开启 External access → OSS 开关，请先为母号开启 OSS 开关"

        # If a button/control is already submitting (aria-busy="true"), wait quietly for navigation
        try:
            if await page.locator("[aria-busy='true']").count() > 0:
                return None, None
        except Exception:
            return None, None

        if "choose-an-account" in cur:
            btn = page.locator(f"button:has-text('{email}'), button:has-text('Select account')").first
            if await cls._safe_click(btn):
                await asyncio.sleep(2.5)
                return "自动选择已登录账号", None
            return None, None

        em_in = page.locator("input[type='email'], input[name='email'], input[name='username']").first
        if await em_in.count() > 0 and await em_in.is_visible() and "/password" not in cur:
            pw_vis = await page.locator("input[type='password']").count() > 0 and await page.locator("input[type='password']").first.is_visible()
            if not pw_vis and email:
                await em_in.fill(email, timeout=5000)
                await cls._safe_click(page.locator("button[type='submit'], button:has-text('Continue')").first)
                await asyncio.sleep(2)
                return "自动填写邮箱并继续", None

        pw_in = page.locator("input[type='password']").first
        if await pw_in.count() > 0 and await pw_in.is_visible():
            if not pwd_plain:
                return None, "账号未保存密码，请在 noVNC 手动输入密码"
            await pw_in.fill(pwd_plain, timeout=5000)
            await cls._safe_click(page.locator("button[type='submit'], button:has-text('Continue')").first)
            await asyncio.sleep(2.5)
            return "自动填写密码并提交", None

        if "mfa" in cur.lower() or "authenticator" in body_txt.lower() or "6-digit" in body_txt.lower():
            code_in = page.locator("input[name='code'], input[autocomplete='one-time-code'], input[inputmode='numeric'], input[type='text']").first
            if await code_in.count() > 0 and await code_in.is_visible():
                if not totp_plain:
                    return None, "需要 2FA 验证码但账号未配置 TOTP 密钥，请在 noVNC 手动输入"
                info = generate_totp(totp_plain)
                if info["remaining"] < 4:
                    await asyncio.sleep(info["remaining"] + 1)
                    info = generate_totp(totp_plain)
                await code_in.fill(info["code"], timeout=5000)
                await cls._safe_click(page.locator("button[type='submit'], button:has-text('Continue')").first)
                await asyncio.sleep(2.5)
                return "自动生成并填写 2FA 验证码", None

        if "workspace" in cur.lower() or "choose a workspace" in body_txt.lower():
            if workspace_name:
                wloc = page.locator(f"button:has-text('{workspace_name}'), [role='radio']:has-text('{workspace_name}')").first
                if await cls._safe_click(wloc):
                    await asyncio.sleep(2)
                    return f"自动选择工作区 {workspace_name}", None
            # Prefer first non-Personal workspace if no exact name provided
            btns = page.locator("button, [role='radio']")
            for i in range(min(await btns.count(), 12)):
                txt = (await btns.nth(i).inner_text()).strip()
                if txt and "personal" not in txt.lower() and not any(k in txt.lower() for k in ("continue", "cancel", "sign out", "privacy", "terms")):
                    if await cls._safe_click(btns.nth(i)):
                        await asyncio.sleep(2)
                        return f"自动选择 Team 工作区 ({txt[:32]})", None

        if allow_consent and ("sign-in-with-chatgpt" in cur.lower() or "consent" in cur.lower()):
            for bt in ("Allow", "Approve", "Authorize", "Continue", "Accept"):
                loc = page.locator(f"button:has-text('{bt}')").first
                if await cls._safe_click(loc):
                    await asyncio.sleep(2.5)
                    return f"自动确认授权 ({bt})", None

        return None, None

    async def start_oss_enable_job(
        self,
        db: Session,
        *,
        account_id: int,
        team_id: int | None = None,
    ) -> dict[str, Any]:
        async with self._lock:
            await self._check_browser_slot_free(db)
            acc = db.get(Account, account_id)
            if acc is None:
                raise ValueError(f"账号 #{account_id} 不存在")
            team = db.get(Team, team_id) if team_id else (
                db.query(Team).filter(Team.owner_account_id == account_id).first()
            )
            team_name = team.name if team else None
            ws_id = team.account_id if team else (acc.chatgpt_account_id or "")

            self._cancel_event = asyncio.Event()
            self._state = {
                "job_id": secrets.token_hex(6),
                "kind": "oss_enable",
                "status": "running",
                "account_id": acc.id,
                "email": acc.email,
                "team_id": team.id if team else None,
                "workspace_name": team_name,
                "needs_human_reason": None,
                "result": None,
                "error": None,
                "logs": [],
                "started_at": dt_to_iso(utcnow()),
                "updated_at": dt_to_iso(utcnow()),
            }
            self._append_log(f"启动原生 CloakBrowser，准备为 {team_name or acc.email} 开启 External access → OSS 开关")
            self._task = asyncio.create_task(
                self._run_oss_enable(acc.id, team_name, ws_id, self._cancel_event)
            )
            return self.get_status()

    async def _run_oss_enable(
        self,
        account_id: int,
        team_name: str | None,
        ws_id: str,
        cancel_event: asyncio.Event,
    ) -> None:
        from playwright.async_api import async_playwright

        proc = relay = tmp_dir = None
        db = SessionLocal()
        try:
            acc = db.get(Account, account_id)
            if acc is None:
                raise RuntimeError("账号不存在")
            crypto = get_crypto()
            pwd_plain = crypto.decrypt(acc.password_enc) or ""
            totp_plain = crypto.decrypt(acc.totp_secret_enc) or ""

            target_url = "https://admin.openai.com/external-access?app=dynamic_agent&view=scopes"
            proc, relay, _proxy_arg, tmp_dir, cdp_port = await self._spawn_native_browser(db, acc, target_url)
            self._append_log("原生 CloakBrowser 已启动，正在自动进入 admin.openai.com...")

            async with async_playwright() as p:
                browser = await p.chromium.connect_over_cdp(f"http://127.0.0.1:{cdp_port}")
                page = browser.contexts[0].pages[0]

                enabled = False
                last_human_msg: str | None = None
                for step in range(120):
                    if cancel_event.is_set():
                        break
                    await asyncio.sleep(2.5)
                    try:
                        cur = page.url or ""
                        title = await page.title()
                    except Exception:
                        continue

                    # Cloudflare / human verification -> pause cleanly on noVNC, NEVER bypass
                    if "just a moment" in title.lower() or "challenges.cloudflare.com" in cur.lower() or "__cf_chl" in cur.lower():
                        msg = "admin.openai.com 触发 Cloudflare 人机验证，请在 noVNC 手动完成后自动继续"
                        if self._state and last_human_msg != msg:
                            self._state["status"] = "needs_human"
                            self._state["needs_human_reason"] = msg
                            self._append_log(msg)
                            last_human_msg = msg
                        continue

                    if "auth.openai.com" in cur:
                        try:
                            act, human_reason = await self._try_auto_auth_step(
                                page,
                                email=acc.email,
                                pwd_plain=pwd_plain,
                                totp_plain=totp_plain,
                                workspace_name=team_name,
                                allow_consent=True,
                            )
                        except Exception:
                            continue
                        if act:
                            if self._state:
                                self._state["status"] = "running"
                                self._state["needs_human_reason"] = None
                            last_human_msg = None
                            self._append_log(act)
                        elif human_reason and self._state and last_human_msg != human_reason:
                            self._state["status"] = "needs_human"
                            self._state["needs_human_reason"] = human_reason
                            self._append_log(human_reason)
                            last_human_msg = human_reason
                        continue

                    if "admin.openai.com/auth/tenant-picker" in cur:
                        try:
                            if team_name:
                                tbtn = page.locator(f"button:has-text('{team_name}'), a:has-text('{team_name}'), [role='button']:has-text('{team_name}')").first
                                if await self._safe_click(tbtn):
                                    self._append_log(f"自动点选租户 {team_name}")
                                    await asyncio.sleep(3)
                                    continue
                            btns = page.locator("main button, [role='button'], button")
                            for i in range(min(await btns.count(), 12)):
                                bt = (await btns.nth(i).inner_text()).strip()
                                if bt and not any(k in bt.lower() for k in ("sign out", "log out", "logout", "privacy", "terms", "help", "another")):
                                    if await self._safe_click(btns.nth(i)):
                                        self._append_log(f"自动点选租户 ({bt[:32]})")
                                        await asyncio.sleep(3)
                                        break
                        except Exception:
                            pass
                        continue

                    if "admin.openai.com/auth/logout" in cur or "admin.openai.com/auth/login" in cur:
                        try:
                            li = page.locator("button:has-text('Log in'), a:has-text('Log in')").first
                            if await self._safe_click(li):
                                self._append_log("点击 admin.openai.com Log in")
                                await asyncio.sleep(2.5)
                        except Exception:
                            pass
                        continue

                    if "admin.openai.com" in cur and "/auth/" not in cur:
                        if self._state:
                            self._state["status"] = "running"
                            self._state["needs_human_reason"] = None
                        last_human_msg = None
                        try:
                            res = await page.evaluate(
                                """async (wsId) => {
                                    try {
                                        let g = await fetch('/api/external-access/apps/dynamic_agent', { credentials: 'include' });
                                        if ((g.status === 401 || g.status === 403) && wsId) {
                                            await fetch('/auth/workspace-token', {
                                                method: 'POST', credentials: 'include',
                                                headers: {'Content-Type': 'application/json'},
                                                body: JSON.stringify({ workspaceId: wsId, forceExchange: false })
                                            });
                                            g = await fetch('/api/external-access/apps/dynamic_agent', { credentials: 'include' });
                                        }
                                        const txt = await g.text();
                                        if (!g.ok) return { stage: 'get_fail', status: g.status, text: txt.slice(0, 300) };
                                        const data = JSON.parse(txt);
                                        const ca = (data.permissions || []).find(x => x.name === 'chatgpt_allowance');
                                        if (ca && ca.allowed === true) {
                                            return { stage: 'already_allowed', generation: data.generation };
                                        }
                                        const pr = await fetch('/api/external-access/apps/dynamic_agent', {
                                            method: 'PATCH', credentials: 'include',
                                            headers: { 'Content-Type': 'application/json' },
                                            body: JSON.stringify({
                                                expected_generation: data.generation,
                                                registration_revision: data.registration_revision,
                                                permissions: { chatgpt_allowance: true }
                                            })
                                        });
                                        return { stage: 'patched', status: pr.status, text: (await pr.text()).slice(0, 400) };
                                    } catch (e) {
                                        return { stage: 'exception', err: String(e) };
                                    }
                                }""",
                                ws_id,
                            )
                        except Exception:
                            continue
                        if res.get("stage") == "already_allowed":
                            enabled = True
                            self._append_log("OSS 开关 (chatgpt_allowance) 已处于开启状态 ✅")
                            break
                        if res.get("stage") == "patched" and res.get("status") == 200:
                            enabled = True
                            self._append_log("已通过 PATCH /api/external-access/apps/dynamic_agent 成功开启 OSS 开关 ✅")
                            break
                        if step > 10 and res.get("stage") == "get_fail":
                            msg = f"自动调用 OSS 开关接口返回 HTTP {res.get('status')}，请在 noVNC 检查是否需要手动切换或确认"
                            if self._state and last_human_msg != msg:
                                self._state["status"] = "needs_human"
                                self._state["needs_human_reason"] = msg
                                self._append_log(msg)
                                last_human_msg = msg
                await browser.close()

            if self._state is not None and not cancel_event.is_set():
                if enabled:
                    self._state["status"] = "succeeded"
                    self._state["needs_human_reason"] = None
                    self._state["result"] = {"oss_enabled": True, "workspace_name": team_name}
                    # Persist Team.siwc_oss_enabled flag
                    target_team = (
                        db.query(Team).filter(Team.account_id == ws_id).first()
                        if ws_id
                        else (db.query(Team).filter(Team.owner_account_id == account_id).first())
                    )
                    if target_team is not None:
                        target_team.siwc_oss_enabled = True
                        target_team.siwc_oss_updated_at = utcnow()
                        db.commit()
                    write_log(db, "system", f"SIWC: 已为 {team_name or acc.email} 开启 External access → OSS 开关", target=acc.email)
                else:
                    self._state["status"] = "failed"
                    self._state["error"] = "等待超时，未检测到 OSS 开关开启完成"
                    self._append_log("任务超时退出")
        except asyncio.CancelledError:
            if self._state is not None:
                self._state["status"] = "cancelled"
        except Exception as exc:
            logger.exception("OSS enable job failed")
            if self._state is not None:
                self._state["status"] = "failed"
                self._state["error"] = str(exc)
                self._append_log(f"任务异常: {exc}")
        finally:
            await self._cleanup_browser(proc, relay, tmp_dir)
            db.close()

    async def start_auto_siwc_auth_job(
        self,
        db: Session,
        *,
        account_id: int,
        workspace_name: str | None = None,
        group_name: str = "default",
        label: str | None = None,
        agent_name_hint: str = SIWC_DEFAULT_AGENT_NAME,
    ) -> dict[str, Any]:
        async with self._lock:
            await self._check_browser_slot_free(db)
            acc = db.get(Account, account_id)
            if acc is None:
                raise ValueError(f"账号 #{account_id} 不存在")
            ws_name = (workspace_name or "").strip() or None
            if not ws_name:
                own_team = db.query(Team).filter(Team.owner_account_id == account_id).first()
                if own_team:
                    ws_name = own_team.name

            self._cancel_event = asyncio.Event()
            self._state = {
                "job_id": secrets.token_hex(6),
                "kind": "siwc_auth",
                "status": "running",
                "account_id": acc.id,
                "email": acc.email,
                "workspace_name": ws_name,
                "group_name": (group_name or "default").strip() or "default",
                "needs_human_reason": None,
                "result": None,
                "error": None,
                "logs": [],
                "started_at": dt_to_iso(utcnow()),
                "updated_at": dt_to_iso(utcnow()),
            }
            self._append_log(f"启动原生 CloakBrowser 执行官方 SIWC 授权：{acc.email} ({ws_name or '默认空间'})")
            self._task = asyncio.create_task(
                self._run_auto_siwc_auth(
                    acc.id,
                    ws_name,
                    (group_name or "default").strip() or "default",
                    label,
                    agent_name_hint or SIWC_DEFAULT_AGENT_NAME,
                    self._cancel_event,
                )
            )
            return self.get_status()

    async def _run_auto_siwc_auth(
        self,
        account_id: int,
        workspace_name: str | None,
        group_name: str,
        label: str | None,
        agent_name_hint: str,
        cancel_event: asyncio.Event,
    ) -> None:
        from playwright.async_api import async_playwright

        proc = relay = tmp_dir = None
        srv: http.server.HTTPServer | None = None
        db = SessionLocal()
        try:
            acc = db.get(Account, account_id)
            if acc is None:
                raise RuntimeError("账号不存在")
            crypto = get_crypto()
            pwd_plain = crypto.decrypt(acc.password_enc) or ""
            totp_plain = crypto.decrypt(acc.totp_secret_enc) or ""

            cb_result: dict[str, Any] = {}
            cb_event = threading.Event()

            class _CbHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    parsed = urlparse(self.path)
                    if parsed.path == "/auth/callback":
                        qs = parse_qs(parsed.query)
                        cb_result["qs"] = {k: v[0] for k, v in qs.items()}
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html; charset=utf-8")
                        self.end_headers()
                        self.wfile.write(b"<h3>SIWC Authorization Captured. You may close this window.</h3>")
                        cb_event.set()
                    else:
                        self.send_response(404)
                        self.end_headers()

                def log_message(self, *args):
                    pass

            srv = http.server.HTTPServer(("127.0.0.1", 0), _CbHandler)
            cb_port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            redirect_uri = f"http://127.0.0.1:{cb_port}/auth/callback"

            pkce = generate_siwc_pkce()
            auth_url = build_siwc_authorize_url(
                redirect_uri=redirect_uri,
                state=pkce["state"],
                nonce=pkce["nonce"],
                code_challenge=pkce["code_challenge"],
                agent_name_hint=agent_name_hint,
            )

            proc, relay, proxy_arg, tmp_dir, cdp_port = await self._spawn_native_browser(db, acc, auth_url)
            self._append_log("原生 CloakBrowser 已打开官方 SIWC 授权页，开始自动流转...")

            async with async_playwright() as p:
                browser = await p.chromium.connect_over_cdp(f"http://127.0.0.1:{cdp_port}")
                page = browser.contexts[0].pages[0]

                def _on_req(req):
                    u = req.url or ""
                    if u.startswith(redirect_uri) and not cb_event.is_set():
                        cb_result["qs"] = {k: v[0] for k, v in parse_qs(urlparse(u).query).items()}
                        cb_event.set()

                page.on("request", _on_req)

                last_human_msg: str | None = None
                for _step in range(120):
                    if cancel_event.is_set() or cb_event.is_set():
                        break
                    await asyncio.sleep(2.2)
                    if cancel_event.is_set() or cb_event.is_set():
                        break
                    try:
                        act, human_reason = await self._try_auto_auth_step(
                            page,
                            email=acc.email,
                            pwd_plain=pwd_plain,
                            totp_plain=totp_plain,
                            workspace_name=workspace_name,
                            allow_consent=True,
                        )
                        if act:
                            if self._state:
                                self._state["status"] = "running"
                                self._state["needs_human_reason"] = None
                            last_human_msg = None
                            self._append_log(act)
                        elif human_reason and self._state and last_human_msg != human_reason:
                            self._state["status"] = "needs_human"
                            self._state["needs_human_reason"] = human_reason
                            self._append_log(human_reason)
                            last_human_msg = human_reason
                    except Exception:
                        if cb_event.is_set():
                            break
                await browser.close()

            if cancel_event.is_set():
                return
            if not cb_event.is_set():
                raise RuntimeError("等待 SIWC 授权回调超时")

            qs = cb_result.get("qs") or {}
            if qs.get("error"):
                raise RuntimeError(f"OpenAI 拒绝授权: {qs.get('error')} {qs.get('error_description') or ''}".strip())
            if qs.get("state") != pkce["state"]:
                raise RuntimeError("OAuth state 校验不匹配")
            code = qs.get("code") or ""
            issued_cid = qs.get("client_id") or ""
            if not code or not issued_cid:
                raise RuntimeError("回调缺少 code 或动态签发的 client_id")

            self._append_log(f"已捕获回调与专属 client_id ({issued_cid[:14]}...)，正在换取 SIWC Token...")
            runtime = get_runtime_settings(db)
            token_data = await asyncio.to_thread(
                exchange_siwc_code_sync,
                client_id=issued_cid,
                code=code,
                code_verifier=pkce["code_verifier"],
                redirect_uri=redirect_uri,
                proxy_url=proxy_arg or "",
                impersonate=runtime.default_impersonate or "chrome131",
            )
            pool_acc = upsert_siwc_pool_account(
                db,
                token_data=token_data,
                issued_client_id=issued_cid,
                account_id=acc.id,
                workspace_name=workspace_name,
                group_name=group_name,
                label=label,
            )
            self._append_log(f"Token 入库成功 (号池 #{pool_acc.id})，正在执行真实 /v1/models + /v1/responses 探活校验...")
            # Close browser BEFORE probe so proxy relay isn't duplicated
            await self._cleanup_browser(proc, relay, tmp_dir)
            proc = relay = tmp_dir = None

            probe_res = await probe_pool_account(db, pool_acc.id)
            if self._state is not None:
                self._state["status"] = "succeeded"
                self._state["needs_human_reason"] = None
                self._state["result"] = {
                    "pool_account_id": pool_acc.id,
                    "probe": probe_res,
                }
                if probe_res.get("ok"):
                    self._append_log(
                        f"入池探活通过 ✅ 状态=ready | 模型={probe_res.get('models_count')} | {probe_res.get('probe_model')} ({probe_res.get('latency_ms')}ms)"
                    )
                else:
                    self._append_log(
                        f"已入池但探活未通过：状态={probe_res.get('status')} | {probe_res.get('error_code')}: {probe_res.get('error')}"
                    )
            write_log(
                db,
                "system",
                f"SIWC 入池 #{pool_acc.id} ({pool_acc.label}): probe={probe_res.get('status')}",
                target=acc.email,
            )
        except asyncio.CancelledError:
            if self._state is not None:
                self._state["status"] = "cancelled"
        except Exception as exc:
            logger.exception("Auto SIWC auth job failed")
            if self._state is not None:
                self._state["status"] = "failed"
                self._state["error"] = str(exc)
                self._append_log(f"授权失败: {exc}")
        finally:
            if srv is not None:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass
            await self._cleanup_browser(proc, relay, tmp_dir)
            db.close()


siwc_browser_manager = SiwcBrowserJobManager()


# ---------------------------------------------------------------------------
# Persistent Sequential SIWC / OSS Task Queue (SQLite-backed `siwc_tasks`)
# ---------------------------------------------------------------------------

class SiwcTaskQueue:
    """Background sequential worker for batch native-CloakBrowser OSS & SIWC tasks."""

    def __init__(self) -> None:
        self._worker_task: asyncio.Task[Any] | None = None
        self._wake_event: asyncio.Event | None = None
        self._stop_event: asyncio.Event | None = None
        self._current_task_id: int | None = None

    def start(self) -> None:
        if self._worker_task is not None and not self._worker_task.done():
            return
        self._recover_interrupted_tasks()
        self._wake_event = asyncio.Event()
        self._stop_event = asyncio.Event()
        self._worker_task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self._stop_event is not None:
            self._stop_event.set()
        if self._wake_event is not None:
            self._wake_event.set()
        await siwc_browser_manager.cancel_active()
        if self._worker_task is not None and not self._worker_task.done():
            self._worker_task.cancel()
            try:
                await asyncio.wait_for(self._worker_task, timeout=6)
            except (asyncio.CancelledError, Exception):
                pass
        self._worker_task = None
        self._current_task_id = None

    def wake(self) -> None:
        if self._wake_event is not None:
            self._wake_event.set()

    @staticmethod
    def _recover_interrupted_tasks() -> None:
        db = SessionLocal()
        try:
            stale = db.query(SiwcTask).filter(SiwcTask.status.in_(["running", "needs_human"])).all()
            now = utcnow()
            for t in stale:
                t.status = "failed"
                t.message = "服务重启中断，可点击重试继续"
                t.finished_at = now
                t.updated_at = now
            if stale:
                db.commit()
        except Exception:
            db.rollback()
        finally:
            db.close()

    def enqueue(
        self,
        db: Session,
        *,
        account_id: int,
        task_type: str = "siwc_auth",
        team_id: int | None = None,
        workspace_name: str | None = None,
        group_name: str = "default",
        label: str | None = None,
        agent_name_hint: str = SIWC_DEFAULT_AGENT_NAME,
    ) -> tuple[SiwcTask, bool]:
        """Enqueue a SiwcTask. Returns (task, created_new)."""
        if task_type not in {"oss_enable", "siwc_auth", "oss_and_siwc"}:
            raise ValueError(f"不支持的任务类型: {task_type}")
        acc = db.get(Account, account_id)
        if acc is None:
            raise ValueError(f"账号 #{account_id} 不存在")

        ws_clean = (workspace_name or "").strip() or None
        resolved_team_id = team_id
        if resolved_team_id:
            tm = db.get(Team, resolved_team_id)
            if tm and not ws_clean:
                ws_clean = tm.name
        elif ws_clean:
            tm = db.query(Team).filter(Team.name == ws_clean).first()
            if tm:
                resolved_team_id = tm.id
        else:
            own_t = db.query(Team).filter(Team.owner_account_id == account_id).first()
            if own_t:
                resolved_team_id = own_t.id
                ws_clean = own_t.name

        # Deduplicate already-queued/active identical task
        dup_q = db.query(SiwcTask).filter(
            SiwcTask.account_id == account_id,
            SiwcTask.task_type == task_type,
            SiwcTask.status.in_(["queued", "running", "needs_human"]),
        )
        if ws_clean:
            dup = dup_q.filter(SiwcTask.workspace_name == ws_clean).first()
        else:
            dup = dup_q.first()
        if dup is not None:
            return dup, False

        task = SiwcTask(
            account_id=account_id,
            team_id=resolved_team_id,
            task_type=task_type,
            workspace_name=ws_clean,
            group_name=(group_name or "default").strip() or "default",
            label=(label or "").strip() or None,
            agent_name_hint=(agent_name_hint or SIWC_DEFAULT_AGENT_NAME).strip()[:64],
            status="queued",
            message="已加入队列，等待原生 CloakBrowser 顺序执行",
            logs_json="[]",
        )
        db.add(task)
        db.commit()
        db.refresh(task)
        self.wake()
        return task, True

    async def cancel_task(self, db: Session, task_id: int) -> SiwcTask:
        task = db.get(SiwcTask, task_id)
        if task is None:
            raise ValueError(f"任务 #{task_id} 不存在")
        if task.status == "queued":
            task.status = "cancelled"
            task.message = "已从队列取消"
            task.finished_at = utcnow()
            task.updated_at = utcnow()
            db.commit()
            db.refresh(task)
            return task
        if task.status in {"running", "needs_human"} and self._current_task_id == task.id:
            await siwc_browser_manager.cancel_active()
            db.refresh(task)
            if task.status in {"running", "needs_human"}:
                task.status = "cancelled"
                task.message = "已手动取消"
                task.finished_at = utcnow()
                task.updated_at = utcnow()
                db.commit()
                db.refresh(task)
        return task

    def retry_task(self, db: Session, task_id: int) -> SiwcTask:
        task = db.get(SiwcTask, task_id)
        if task is None:
            raise ValueError(f"任务 #{task_id} 不存在")
        if task.status in {"running", "needs_human"}:
            raise ValueError("任务正在运行中，无法重试")
        task.status = "queued"
        task.message = "已重新入队等待执行"
        task.started_at = None
        task.finished_at = None
        task.result_summary = None
        task.updated_at = utcnow()
        db.commit()
        db.refresh(task)
        self.wake()
        return task

    async def _mirror_job_to_task(self, task_id: int, prefix: str = "") -> dict[str, Any]:
        """Poll siwc_browser_manager until its current job finishes, mirroring logs & status to SiwcTask."""
        while True:
            st = siwc_browser_manager.get_status()
            job = st.get("job") or {}
            j_status = job.get("status") or "running"
            logs = list(job.get("logs") or [])
            db = SessionLocal()
            try:
                row = db.get(SiwcTask, task_id)
                if row is not None:
                    if j_status in {"running", "needs_human"}:
                        row.status = j_status
                        row.message = (
                            job.get("needs_human_reason")
                            if j_status == "needs_human"
                            else (f"{prefix}{logs[-1]}" if logs else f"{prefix}正在执行...")
                        )
                    # Keep merged logs up to 80 lines
                    try:
                        prev_logs = json.loads(row.logs_json or "[]")
                    except Exception:
                        prev_logs = []
                    merged = prev_logs[:]
                    for line in logs:
                        tagged = f"{prefix}{line}"
                        if tagged not in merged:
                            merged.append(tagged)
                    row.logs_json = json.dumps(merged[-80:], ensure_ascii=False)
                    row.updated_at = utcnow()
                    db.commit()
            finally:
                db.close()

            if not st.get("active"):
                return job
            await asyncio.sleep(1.5)

    async def _run_one(self, task_id: int) -> None:
        self._current_task_id = task_id
        db = SessionLocal()
        try:
            task = db.get(SiwcTask, task_id)
            if task is None or task.status != "queued":
                return
            task.status = "running"
            task.started_at = utcnow()
            task.message = "正在启动原生 CloakBrowser..."
            task.updated_at = utcnow()
            db.commit()

            acc_id = task.account_id
            team_id = task.team_id
            ws_name = task.workspace_name
            group_name = task.group_name
            label = task.label
            agent_hint = task.agent_name_hint
            ttype = task.task_type
        finally:
            db.close()

        try:
            # Stage 1: OSS Enable (for oss_enable or oss_and_siwc)
            if ttype in {"oss_enable", "oss_and_siwc"}:
                s_db = SessionLocal()
                try:
                    await siwc_browser_manager.start_oss_enable_job(
                        s_db, account_id=acc_id, team_id=team_id
                    )
                finally:
                    s_db.close()
                oss_job = await self._mirror_job_to_task(task_id, prefix="[OSS] " if ttype == "oss_and_siwc" else "")
                if oss_job.get("status") == "cancelled":
                    self._finish_task(task_id, "cancelled", "任务已取消")
                    return
                if oss_job.get("status") != "succeeded":
                    self._finish_task(task_id, "failed", oss_job.get("error") or "开启 OSS 开关失败")
                    return
                if ttype == "oss_enable":
                    self._finish_task(task_id, "succeeded", f"已成功开启 {ws_name or 'Team'} OSS 开关 ✅", summary="OSS 已开启")
                    return
                await asyncio.sleep(1.5)

            # Stage 2: SIWC Auth + Probe + Quota Sync (for siwc_auth or oss_and_siwc)
            s_db2 = SessionLocal()
            try:
                await siwc_browser_manager.start_auto_siwc_auth_job(
                    s_db2,
                    account_id=acc_id,
                    workspace_name=ws_name,
                    group_name=group_name,
                    label=label,
                    agent_name_hint=agent_hint,
                )
            finally:
                s_db2.close()
            siwc_job = await self._mirror_job_to_task(task_id, prefix="[SIWC] " if ttype == "oss_and_siwc" else "")
            if siwc_job.get("status") == "cancelled":
                self._finish_task(task_id, "cancelled", "任务已取消")
                return
            if siwc_job.get("status") != "succeeded":
                self._finish_task(task_id, "failed", siwc_job.get("error") or "SIWC 授权失败")
                return

            res = siwc_job.get("result") or {}
            pid = res.get("pool_account_id")
            probe = res.get("probe") or {}
            if probe.get("ok"):
                summary = f"入池 #{pid} 就绪 ✅ ({probe.get('models_count')} 模型, {probe.get('probe_model')} {probe.get('latency_ms')}ms)"
            else:
                summary = f"已入池 #{pid} 但探活={probe.get('status')} ({probe.get('error_code') or probe.get('error')})"
            self._finish_task(task_id, "succeeded", summary, pool_account_id=pid, summary=summary)
        except Exception as exc:
            logger.exception("SiwcTask #%s failed", task_id)
            self._finish_task(task_id, "failed", str(exc))
        finally:
            self._current_task_id = None

    @staticmethod
    def _finish_task(
        task_id: int,
        status: str,
        message: str,
        *,
        pool_account_id: int | None = None,
        summary: str | None = None,
    ) -> None:
        db = SessionLocal()
        try:
            row = db.get(SiwcTask, task_id)
            if row is not None:
                row.status = status
                row.message = message[:500]
                if pool_account_id is not None:
                    row.result_pool_account_id = pool_account_id
                if summary is not None:
                    row.result_summary = summary[:500]
                row.finished_at = utcnow()
                row.updated_at = utcnow()
                db.commit()
        finally:
            db.close()

    async def _loop(self) -> None:
        assert self._wake_event is not None and self._stop_event is not None
        while not self._stop_event.is_set():
            next_id: int | None = None
            busy = False
            db = SessionLocal()
            try:
                if db.query(LoginTask).filter(LoginTask.status.in_(["running", "needs_human"])).count() > 0:
                    busy = True
                elif siwc_browser_manager.get_status().get("active"):
                    busy = True
                else:
                    row = (
                        db.query(SiwcTask)
                        .filter(SiwcTask.status == "queued")
                        .order_by(SiwcTask.id.asc())
                        .first()
                    )
                    if row is not None:
                        next_id = row.id
            finally:
                db.close()

            if next_id is not None:
                await self._run_one(next_id)
                continue

            self._wake_event.clear()
            try:
                await asyncio.wait_for(self._wake_event.wait(), timeout=3.0 if busy else 10.0)
            except asyncio.TimeoutError:
                pass


siwc_task_queue = SiwcTaskQueue()
