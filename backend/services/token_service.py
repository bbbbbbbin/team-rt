from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlencode
from weakref import WeakKeyDictionary

from curl_cffi import requests as curl_requests
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.crypto import extract_openai_claims, get_crypto, utcnow
from backend.models import Account, BrowserProfile
from backend.services.ban_detection import detect_account_banned_reason
from backend.services.settings_service import (
    get_runtime_settings,
    normalize_proxy_for_curl,
    open_runtime_proxy,
    write_log,
)


class TokenRefreshError(RuntimeError):
    def __init__(self, message: str, status_code: int | None = None, body: str | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body


# Per-loop, per-account locks to serialize RT rotations and prevent invalid_grant races
_LOOP_LOCKS: WeakKeyDictionary[asyncio.AbstractEventLoop, dict[int, asyncio.Lock]] = WeakKeyDictionary()


def get_account_lock(account_id: int) -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    locks = _LOOP_LOCKS.setdefault(loop, {})
    lock = locks.get(account_id)
    if lock is None:
        lock = asyncio.Lock()
        locks[account_id] = lock
    return lock


def generate_pkce_pair() -> tuple[str, str]:
    """Generate RFC 7636 PKCE (code_verifier, code_challenge S256)."""
    verifier = secrets.token_urlsafe(64)[:96]
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


def build_oauth_authorize_url(
    state: str,
    code_challenge: str,
    client_id: str | None = None,
    redirect_uri: str | None = None,
) -> str:
    env = get_settings()
    cid = client_id or env.oauth_client_id
    ruri = redirect_uri or f"http://localhost:{env.oauth_callback_port}/auth/callback"
    params = {
        "response_type": "code",
        "client_id": cid,
        "redirect_uri": ruri,
        "scope": "openid profile email offline_access",
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "id_token_add_organizations": "true",
        "codex_cli_simplified_flow": "true",
        "originator": "codex_cli_rs",
        "state": state,
    }
    return f"{env.oauth_authorize_url}?{urlencode(params)}"


def exchange_code_for_tokens_sync(
    code: str,
    code_verifier: str,
    client_id: str,
    redirect_uri: str,
    proxy_url: str = "",
    impersonate: str = "chrome152",
) -> dict[str, Any]:
    env = get_settings()
    proxies = normalize_proxy_for_curl(proxy_url)
    payload = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": client_id,
        "code_verifier": code_verifier,
    }
    resp = curl_requests.post(
        env.oauth_token_url,
        data=payload,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        proxies=proxies,
        impersonate=impersonate,
        timeout=30,
    )
    if resp.status_code != 200:
        raise TokenRefreshError(
            f"OAuth 换取 Token 失败 (HTTP {resp.status_code})",
            status_code=resp.status_code,
            body=resp.text[:1000],
        )
    data = resp.json()
    if not data.get("access_token"):
        raise TokenRefreshError("OAuth 响应缺少 access_token", status_code=resp.status_code, body=resp.text[:1000])
    return data


def refresh_with_rt_sync(
    refresh_token: str,
    client_id: str,
    proxy_url: str = "",
    impersonate: str = "chrome152",
) -> dict[str, Any]:
    env = get_settings()
    proxies = normalize_proxy_for_curl(proxy_url)
    payload = {
        "client_id": client_id,
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "scope": "openid profile email",
    }
    resp = curl_requests.post(
        env.oauth_token_url,
        json=payload,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        proxies=proxies,
        impersonate=impersonate,
        timeout=30,
    )
    if resp.status_code != 200:
        err_msg = f"RT 刷新失败 (HTTP {resp.status_code})"
        try:
            err_json = resp.json()
            code = err_json.get("error") or err_json.get("code")
            desc = err_json.get("error_description") or err_json.get("message")
            if code or desc:
                err_msg = f"RT 刷新失败 ({code}: {desc})"
        except Exception:
            pass
        raise TokenRefreshError(err_msg, status_code=resp.status_code, body=resp.text[:1000])
    data = resp.json()
    if not data.get("access_token"):
        raise TokenRefreshError("RT 刷新响应缺少 access_token", status_code=resp.status_code, body=resp.text[:1000])
    return data


def _decode_session_cookies(session_token: str) -> dict[str, str]:
    """
    Decode stored Session Token into HTTP cookie dict.
    Supports both single '__Secure-next-auth.session-token' strings and NextAuth v4 chunked
    cookie bundles serialized as JSON ({"__chunked_st__": true, "cookies": {...}}).
    """
    raw = (session_token or "").strip()
    if raw.startswith("{"):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict) and parsed.get("__chunked_st__") and isinstance(parsed.get("cookies"), dict):
                return {str(k): str(v) for k, v in parsed["cookies"].items() if k and v}
        except Exception:
            pass
    return {"__Secure-next-auth.session-token": raw} if raw else {}


def encode_session_cookies(cookie_map: dict[str, str]) -> str | None:
    """Serialize captured NextAuth session cookie(s) (single or chunked .0/.1/...) into one string."""
    if not cookie_map:
        return None
    if "__Secure-next-auth.session-token" in cookie_map and cookie_map["__Secure-next-auth.session-token"]:
        return cookie_map["__Secure-next-auth.session-token"]
    chunked = {
        k: v
        for k, v in sorted(cookie_map.items())
        if k.startswith("__Secure-next-auth.session-token.") and v
    }
    if chunked:
        return json.dumps({"__chunked_st__": True, "cookies": chunked}, separators=(",", ":"))
    return None


def refresh_with_st_sync(
    session_token: str,
    proxy_url: str = "",
    impersonate: str = "chrome152",
) -> dict[str, Any]:
    proxies = normalize_proxy_for_curl(proxy_url)
    req_cookies = _decode_session_cookies(session_token)
    if not req_cookies:
        raise TokenRefreshError("Session Token 为空")
    resp = curl_requests.get(
        "https://chatgpt.com/api/auth/session",
        cookies=req_cookies,
        headers={
            "Accept": "application/json",
            "Referer": "https://chatgpt.com/",
        },
        proxies=proxies,
        impersonate=impersonate,
        timeout=30,
    )
    if resp.status_code != 200:
        raise TokenRefreshError(
            f"Session Token 刷新失败 (HTTP {resp.status_code})",
            status_code=resp.status_code,
            body=resp.text[:1000],
        )
    data = resp.json()
    access_token = data.get("accessToken") or data.get("access_token")
    if not access_token:
        raise TokenRefreshError("Session 已失效或未返回 accessToken", status_code=resp.status_code, body=resp.text[:1000])

    # Check if OpenAI rotated the session cookie (single or chunked) in Set-Cookie
    rotated_map: dict[str, str] = {}
    for k, v in resp.cookies.items():
        if k == "__Secure-next-auth.session-token" or k.startswith("__Secure-next-auth.session-token."):
            if v:
                rotated_map[k] = v
    new_st = encode_session_cookies(rotated_map)
    return {
        "access_token": access_token,
        "session_token": new_st or session_token,
        "expires": data.get("expires"),
        "user": data.get("user") if isinstance(data.get("user"), dict) else {},
        "account": data.get("account") if isinstance(data.get("account"), dict) else {},
    }


def fetch_web_session_json_sync(
    session_token: str,
    proxy_url: str = "",
    impersonate: str = "chrome152",
) -> dict[str, Any]:
    """
    GET https://chatgpt.com/api/auth/session and return the COMPLETE JSON.

    This backs the account-pool "凭证" dialog, which lets the operator copy the
    whole session payload (user/account/accessToken/sessionToken/expires/...).
    The response's rotated session cookie is returned alongside so the caller
    can persist it and never lose the session.
    """
    proxies = normalize_proxy_for_curl(proxy_url)
    req_cookies = _decode_session_cookies(session_token)
    if not req_cookies:
        raise TokenRefreshError("Session Token 为空")
    try:
        resp = curl_requests.get(
            "https://chatgpt.com/api/auth/session",
            cookies=req_cookies,
            headers={
                "Accept": "application/json",
                "Referer": "https://chatgpt.com/",
            },
            proxies=proxies,
            impersonate=impersonate or "chrome152",
            timeout=40,
        )
    except Exception as exc:  # curl_cffi raises its own error types
        raise TokenRefreshError(f"请求 /api/auth/session 失败: {exc}") from exc
    if resp.status_code != 200:
        raise TokenRefreshError(
            f"获取 /api/auth/session 失败 (HTTP {resp.status_code})",
            status_code=resp.status_code,
            body=resp.text[:500],
        )
    data = resp.json()
    if not isinstance(data, dict):
        raise TokenRefreshError(" /api/auth/session 返回格式异常")

    rotated_map: dict[str, str] = {}
    for k, v in resp.cookies.items():
        if k == "__Secure-next-auth.session-token" or k.startswith("__Secure-next-auth.session-token."):
            if v:
                rotated_map[k] = v
    new_st = encode_session_cookies(rotated_map)
    return {"session": data, "session_token": new_st or session_token}


def exchange_workspace_access_token_sync(
    session_token: str,
    workspace_id: str,
    proxy_url: str = "",
    impersonate: str = "chrome152",
) -> str | None:
    """
    Exchange a workspace-scoped Access Token via ChatGPT's NextAuth session endpoint
    using the stored session cookie + _account workspace context cookie.
    Read-only helper used as a fallback when a multi-workspace owner's default AT
    cannot query /subscriptions/update/preview for a specific workspace.
    """
    ws_id = (workspace_id or "").strip()
    if not ws_id:
        return None
    req_cookies = _decode_session_cookies(session_token)
    if not req_cookies:
        return None
    req_cookies["_account"] = ws_id
    req_cookies["_account_is_fedramp"] = "false"
    req_cookies["_account_residency_region"] = "no_constraint"

    proxies = normalize_proxy_for_curl(proxy_url)
    try:
        resp = curl_requests.get(
            "https://chatgpt.com/api/auth/session",
            params={
                "exchange_workspace_token": "true",
                "workspace_id": ws_id,
                "reason": "setCurrentAccount",
            },
            cookies=req_cookies,
            headers={
                "Accept": "application/json",
                "Referer": "https://chatgpt.com/",
                "X-OpenAI-Target-Path": "/api/auth/session",
                "X-OpenAI-Target-Route": "/api/auth/session",
            },
            proxies=proxies,
            impersonate=impersonate or "chrome152",
            timeout=30,
        )
    except Exception:
        return None
    if resp.status_code != 200:
        return None
    try:
        data = resp.json()
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    token = str(data.get("accessToken") or data.get("access_token") or "").strip()
    return token or None


def verify_access_token_sync(
    access_token: str,
    proxy_url: str = "",
    impersonate: str = "chrome152",
    oai_device_id: str | None = None,
) -> tuple[bool | None, str]:
    """
    Probe a lightweight ChatGPT endpoint to confirm an Access Token is still accepted.

    A web session cookie can stay valid while the access token embedded in it has been
    revoked/rotated, so ``/api/auth/session`` may still hand back a dead token. Doing a
    real API call is the only reliable way to tell whether the AT actually works.

    Returns ``(verdict, detail)``:
      - ``(True, "")``      token accepted (HTTP 2xx)
      - ``(False, detail)`` token rejected (HTTP 401, e.g. ``token_revoked``)
      - ``(None, detail)``  check inconclusive (network/proxy/5xx/403): caller must not fail on this alone
    """
    token = (access_token or "").strip()
    if not token:
        return False, "access_token 为空"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "Referer": "https://chatgpt.com/",
    }
    if oai_device_id:
        headers["oai-device-id"] = oai_device_id
    try:
        resp = curl_requests.get(
            "https://chatgpt.com/backend-api/me",
            headers=headers,
            proxies=normalize_proxy_for_curl(proxy_url),
            impersonate=impersonate or "chrome152",
            timeout=30,
        )
    except Exception as exc:
        return None, f"AT 有效性校验请求失败: {exc}"

    if 200 <= resp.status_code < 300:
        return True, ""

    detail = (resp.text or "")[:300].strip()
    try:
        payload = resp.json()
        if isinstance(payload, dict):
            err = payload.get("error")
            if isinstance(err, dict):
                code = str(err.get("code") or "").strip()
                msg = str(err.get("message") or "").strip()
                detail = f"{code}: {msg}" if (code and msg and code not in msg) else (msg or code or detail)
            elif isinstance(err, str) and err.strip():
                detail = err.strip()
            elif payload.get("detail"):
                detail = str(payload["detail"])
    except Exception:
        pass

    if resp.status_code == 401:
        # Definitive: ChatGPT rejected the bearer token (e.g. token_revoked / account_deactivated).
        return False, f"HTTP {resp.status_code}: {detail or 'token rejected'}"
    if resp.status_code == 403 and detect_account_banned_reason(detail):
        return False, f"HTTP {resp.status_code}: {detail}"
    # Other 403s are usually Cloudflare / WAF rather than a revoked token, so treat them
    # as inconclusive and let the caller keep the login instead of falsely failing it.
    return None, f"HTTP {resp.status_code}: {detail or 'unexpected response'}"


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt
    except Exception:
        return None


def apply_token_bundle(
    db: Session,
    account: Account,
    *,
    access_token: str | None = None,
    refresh_token: str | None = None,
    session_token: str | None = None,
    id_token: str | None = None,
    oai_device_id: str | None = None,
    token_source: str | None = None,
    expires_in: int | None = None,
    expires_iso: str | None = None,
    commit: bool = True,
) -> Account:
    """Atomically encrypt and persist token bundle + parsed OpenAI JWT metadata."""
    crypto = get_crypto()

    if access_token:
        account.access_token_enc = crypto.encrypt(access_token)
    if refresh_token:
        account.refresh_token_enc = crypto.encrypt(refresh_token)
    if session_token:
        account.session_token_enc = crypto.encrypt(session_token)
    if id_token:
        account.id_token_enc = crypto.encrypt(id_token)
    if oai_device_id:
        account.oai_device_id = oai_device_id.strip()
    if token_source:
        account.token_source = token_source

    # Extract claims from id_token first (richer org/account info), then access_token
    id_claims = extract_openai_claims(id_token) if id_token else {}
    at_claims = extract_openai_claims(access_token) if access_token else {}

    account_id = id_claims.get("chatgpt_account_id") or at_claims.get("chatgpt_account_id")
    user_id = id_claims.get("chatgpt_user_id") or at_claims.get("chatgpt_user_id")
    plan_type = id_claims.get("plan_type") or at_claims.get("plan_type")

    if account_id:
        account.chatgpt_account_id = str(account_id)
    if user_id:
        account.chatgpt_user_id = str(user_id)
    if plan_type:
        account.plan_type = str(plan_type)

    exp_dt = at_claims.get("expires_at")
    if exp_dt is None and isinstance(expires_in, (int, float)) and expires_in > 0:
        exp_dt = utcnow() + timedelta(seconds=int(expires_in))
    if exp_dt is None and expires_iso:
        exp_dt = _parse_iso_dt(expires_iso)
    if exp_dt is not None:
        account.at_expires_at = exp_dt

    now = utcnow()
    if access_token:
        account.last_refresh_at = now
        account.auth_status = "active"
        account.last_error = None
    elif refresh_token or session_token:
        if account.auth_status == "unverified":
            account.auth_status = "expired"
    account.updated_at = now

    if commit:
        db.commit()
        db.refresh(account)
    return account


def is_at_valid(account: Account, min_ttl_seconds: int = 300) -> bool:
    if not account.access_token_enc:
        return False
    if account.at_expires_at is None:
        return True
    return account.at_expires_at > (utcnow() + timedelta(seconds=min_ttl_seconds))


async def refresh_account_token(
    db: Session,
    account_id: int,
    prefer: str = "auto",
    force: bool = True,
    min_ttl_seconds: int = 300,
) -> dict[str, Any]:
    """
    Refresh an account's Access Token via RT (preferred) or ST (fallback).
    Serialized per-account via asyncio.Lock so RT rotation is atomic and race-free.
    """
    lock = get_account_lock(account_id)
    async with lock:
        db.expire_all()
        account = db.get(Account, account_id)
        if account is None:
            raise TokenRefreshError(f"账号 ID={account_id} 不存在")

        crypto = get_crypto()
        if not force and is_at_valid(account, min_ttl_seconds=min_ttl_seconds):
            return {
                "refreshed": False,
                "method": "cached",
                "access_token": crypto.decrypt(account.access_token_enc),
            }

        rt = crypto.decrypt(account.refresh_token_enc)
        st = crypto.decrypt(account.session_token_enc)
        if not rt and not st:
            account.auth_status = "expired"
            account.last_error = "无可用 RT 或 ST，请先通过浏览器登录获取 Token"
            db.commit()
            raise TokenRefreshError(account.last_error)

        runtime = get_runtime_settings(db)
        client_id = account.client_id or runtime.oauth_client_id
        impersonate = runtime.default_impersonate

        methods: list[str]
        if prefer == "rt":
            methods = ["rt"]
        elif prefer == "st":
            methods = ["st"]
        else:
            methods = []
            if rt:
                methods.append("rt")
            if st:
                methods.append("st")

        # Keep the refresh exit IP in the same country the environment was
        # logged in with. Refreshing a JP session from the default (US) region
        # makes OpenAI treat it as a foreign request and can invalidate the
        # browser login, so mirror the profile's pinned country here too.
        profile = (
            db.query(BrowserProfile)
            .filter(BrowserProfile.account_id == account.id)
            .first()
        )
        exit_region = ((profile.exit_region if profile else None) or "").strip() or None

        last_exc: Exception | None = None
        async with open_runtime_proxy(
            runtime,
            account_proxy_url=account.proxy_url,
            account_hint=account.email.split("@")[0],
            region_override=exit_region,
        ) as (proxy_url, chain_desc):
            for method in methods:
                try:
                    if method == "rt" and rt:
                        prev_at = crypto.decrypt(account.access_token_enc)
                        data = await asyncio.to_thread(
                            refresh_with_rt_sync, rt, client_id, proxy_url, impersonate
                        )
                        # Persist the rotated bundle first: the old RT is already invalidated,
                        # so dropping the new one would force a full re-login.
                        apply_token_bundle(
                            db,
                            account,
                            access_token=data.get("access_token"),
                            refresh_token=data.get("refresh_token") or rt,
                            id_token=data.get("id_token"),
                            token_source="oauth",
                            expires_in=data.get("expires_in"),
                            commit=True,
                        )
                        new_at = data.get("access_token") or ""
                        verdict, vdetail = await asyncio.to_thread(
                            verify_access_token_sync,
                            new_at,
                            proxy_url,
                            impersonate,
                            account.oai_device_id,
                        )
                        if verdict is False:
                            banned_why = detect_account_banned_reason(vdetail)
                            account.auth_status = "banned" if banned_why else "expired"
                            account.last_error = (
                                f"账号已被封禁/停用（{vdetail}）"
                                if banned_why
                                else f"RT 刷新得到的 AT 已被服务端拒绝（{vdetail}）"
                            )
                            account.updated_at = utcnow()
                            db.commit()
                            raise TokenRefreshError(account.last_error)
                        write_log(
                            db,
                            "refresh",
                            f"已通过 RT 静默刷新 AT（{'RT 已轮换更新' if data.get('refresh_token') and data.get('refresh_token') != rt else 'RT 保持不变'}，通道: {chain_desc}）",
                            target=account.email,
                        )
                        return {
                            "refreshed": True,
                            "method": "rt",
                            "access_token": new_at,
                            "rotated": new_at != prev_at,
                        }

                    if method == "st" and st:
                        prev_at = crypto.decrypt(account.access_token_enc)
                        data = await asyncio.to_thread(
                            refresh_with_st_sync, st, proxy_url, impersonate
                        )
                        new_at = data.get("access_token") or ""
                        apply_token_bundle(
                            db,
                            account,
                            access_token=new_at,
                            session_token=data.get("session_token"),
                            token_source="session",
                            expires_iso=data.get("expires"),
                            commit=True,
                        )
                        verdict, vdetail = await asyncio.to_thread(
                            verify_access_token_sync,
                            new_at,
                            proxy_url,
                            impersonate,
                            account.oai_device_id,
                        )
                        if verdict is False:
                            banned_why = detect_account_banned_reason(vdetail)
                            account.auth_status = "banned" if banned_why else "expired"
                            account.last_error = (
                                f"账号已被封禁/停用（{vdetail}）"
                                if banned_why
                                else f"Session 中的 AT 已被服务端吊销，ST 无法刷新（{vdetail}），请重新登录"
                            )
                            account.updated_at = utcnow()
                            db.commit()
                            raise TokenRefreshError(account.last_error)
                        rotated = bool(new_at and new_at != prev_at)
                        write_log(
                            db,
                            "refresh",
                            f"已通过 Session Token 刷新 AT（{'AT 已更新' if rotated else 'Session 未轮换，沿用当前有效 Token'}，通道: {chain_desc}）",
                            target=account.email,
                        )
                        return {
                            "refreshed": True,
                            "method": "st",
                            "access_token": new_at,
                            "rotated": rotated,
                        }
                except Exception as exc:
                    last_exc = exc
                    if detect_account_banned_reason(str(exc)):
                        break
                    continue

        err_msg = str(last_exc or "Token 刷新失败")
        banned_why = detect_account_banned_reason(err_msg)
        account.auth_status = "banned" if banned_why else "expired"
        account.last_error = f"账号已被封禁/停用：{err_msg}" if banned_why else err_msg
        account.updated_at = utcnow()
        db.commit()
        write_log(
            db,
            "refresh",
            f"{'检测到账号已被封禁/停用' if banned_why else 'Token 刷新失败'}: {err_msg}",
            level="error",
            target=account.email,
        )
        raise TokenRefreshError(account.last_error)


async def ensure_valid_access_token(
    db: Session,
    account_id: int,
    min_ttl_seconds: int = 300,
) -> str:
    account = db.get(Account, account_id)
    if account is None:
        raise TokenRefreshError(f"账号 ID={account_id} 不存在")
    crypto = get_crypto()
    if is_at_valid(account, min_ttl_seconds=min_ttl_seconds):
        token = crypto.decrypt(account.access_token_enc)
        if token:
            return token
    res = await refresh_account_token(db, account_id, prefer="auto", force=False, min_ttl_seconds=min_ttl_seconds)
    token = res.get("access_token")
    if not token:
        raise TokenRefreshError("未能获取有效的 Access Token")
    return token
