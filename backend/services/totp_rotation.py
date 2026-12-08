from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import json
import logging
import re
from typing import Any, Callable
from urllib.parse import parse_qs, urlencode, urlparse

from sqlalchemy.orm import Session

from backend.crypto import (
    generate_totp,
    get_crypto,
    mask_secret,
    normalize_totp_secret,
    utcnow,
)
from backend.models import Account
from backend.services.settings_service import write_log
from backend.services.token_service import apply_token_bundle

logger = logging.getLogger(__name__)


@dataclass
class TotpRotationResult:
    ok: bool
    new_secret: str | None = None
    status: str = "failed"  # rotated | enrolled | failed | cancelled
    message: str = ""
    remote_mfa_disabled: bool = False
    fresh_session: dict[str, Any] | None = None
    recovery_codes_count: int = 0
    recovery_codes: list[str] = field(default_factory=list)


def _extract_recovery_codes(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if str(x).strip()]
    if isinstance(raw, str) and raw.strip():
        return [ln.strip() for ln in raw.splitlines() if ln.strip()]
    return []


_SAFE_TRACE_QUERY_KEYS = ("action", "factor", "factor_type", "reauth", "connection", "max_age")
_HEX_OR_UUID_SEG_RE = re.compile(
    r"^[0-9a-f]{16,64}$|^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.I,
)


def format_sanitized_mfa_trace(
    *,
    method: str,
    url: str,
    status: int,
    post_data: str | None = None,
    resp_json: Any = None,
) -> str:
    """
    Build a strictly redacted single-line trace of an OpenAI MFA/reauth HTTP call.
    Logs ONLY host + normalized path + safe query keys + status + JSON/form key names.
    Never logs secrets, TOTP codes, passwords, emails, tokens, or raw payloads.
    """
    parsed = urlparse(url or "")
    segs = [
        "<id>" if _HEX_OR_UUID_SEG_RE.match(seg) else seg
        for seg in (parsed.path or "").split("/")
    ]
    norm_path = "/".join(segs)
    qs = parse_qs(parsed.query)
    safe_q = {k: qs[k][0][:40] for k in _SAFE_TRACE_QUERY_KEYS if k in qs and qs[k]}
    q_part = f"?{urlencode(safe_q)}" if safe_q else ""

    req_summary = "[]"
    cb_hint = ""
    if post_data:
        stripped = post_data.strip()
        if stripped.startswith("{"):
            try:
                obj = json.loads(stripped)
                if isinstance(obj, dict):
                    req_summary = f"json_keys={sorted(str(k) for k in obj.keys())}"
            except Exception:
                req_summary = "json_unparsed"
        else:
            try:
                form = parse_qs(stripped)
                if form:
                    req_summary = f"form_keys={sorted(str(k) for k in form.keys())}"
                    cb_raw = (form.get("callbackUrl") or [""])[0]
                    if cb_raw:
                        cb_p = urlparse(cb_raw)
                        cb_qs = parse_qs(cb_p.query)
                        cb_safe = {k: cb_qs[k][0][:40] for k in _SAFE_TRACE_QUERY_KEYS if k in cb_qs and cb_qs[k]}
                        cb_q = f"?{urlencode(cb_safe)}" if cb_safe else ""
                        cb_frag = f"#{cb_p.fragment[:40]}" if cb_p.fragment else ""
                        cb_hint = f" callback={cb_p.path or '/'}{cb_q}{cb_frag}"
            except Exception:
                req_summary = "form_unparsed"

    resp_keys = sorted(str(k) for k in resp_json.keys()) if isinstance(resp_json, dict) else []
    return (
        f"[MFA-TRACE] {(method or 'GET').upper()} {parsed.netloc}{norm_path}{q_part} "
        f"status={status} {req_summary}{cb_hint} resp_keys={resp_keys}"
    )


def _should_trace_mfa_url(url: str) -> bool:
    parsed = urlparse(url or "")
    host = (parsed.netloc or "").lower()
    if host not in {"chatgpt.com", "auth.openai.com"}:
        return False
    path = (parsed.path or "").lower()
    return (
        "/api/auth/signin/openai" in path
        or any(tok in path for tok in ("/mfa", "mfa_", "totp", "unenroll", "/factors"))
    )


def parse_mfa_state(payload: dict[str, Any] | None) -> dict[str, Any]:
    """Normalize ChatGPT /backend-api/accounts/mfa_info response into clear TOTP flags."""
    if not isinstance(payload, dict):
        return {"known": False, "mfa_enabled": False, "has_totp": False, "totp_ids": []}

    mfa_enabled = bool(payload.get("mfa_enabled") or payload.get("mfa_enabled_v2"))
    factors = payload.get("factors")
    totp_ids: list[str] = []
    if isinstance(factors, dict):
        totp_list = factors.get("totp")
        if isinstance(totp_list, list):
            for item in totp_list:
                if isinstance(item, dict) and item.get("id"):
                    totp_ids.append(str(item["id"]))
        has_totp = bool(totp_ids)
    else:
        # Older / simplified payloads without a factors dict
        has_totp = mfa_enabled

    return {
        "known": True,
        "mfa_enabled": mfa_enabled,
        "has_totp": has_totp,
        "totp_ids": totp_ids,
    }


def save_rotated_totp_secret(
    db: Session,
    account_id: int,
    new_secret: str,
    *,
    fresh_session: dict[str, Any] | None = None,
    had_existing: bool = True,
    recovery_codes: list[str] | None = None,
) -> str:
    """
    Atomically validate and overwrite Account.totp_secret_enc AFTER remote activation succeeds.
    Also refreshes web AT/ST if re-auth rotated the session cookies, without discarding RT.
    """
    cleaned = normalize_totp_secret(new_secret)
    if not cleaned:
        raise ValueError("新 2FA 密钥为空或格式无效")
    # Verify the Base32 secret actually generates a valid 6-digit RFC 6238 code before persisting
    totp_check = generate_totp(cleaned)
    if not totp_check.get("code") or len(totp_check["code"]) != 6:
        raise ValueError("新 2FA 密钥无法生成有效的 6 位 TOTP 验证码")

    acc = db.get(Account, account_id)
    if acc is None:
        raise ValueError("目标账号不存在")

    crypto = get_crypto()
    now = utcnow()
    acc.totp_secret_enc = crypto.encrypt(cleaned)
    acc.totp_rotated_at = now
    cleaned_codes = _extract_recovery_codes(recovery_codes)
    if cleaned_codes:
        acc.totp_recovery_codes_enc = crypto.encrypt("\n".join(cleaned_codes))
    acc.updated_at = now

    if isinstance(fresh_session, dict) and (
        fresh_session.get("access_token") or fresh_session.get("session_token")
    ):
        # NEVER overwrite a Codex OAuth access_token (which carries Team workspace scope &
        # longer lifetime for CPA export) with a chatgpt.com Web Session AT.
        is_oauth = (acc.token_source == "oauth") or bool(acc.refresh_token_enc)
        apply_token_bundle(
            db,
            acc,
            access_token=None if is_oauth else fresh_session.get("access_token"),
            session_token=fresh_session.get("session_token"),
            oai_device_id=fresh_session.get("oai_device_id"),
            token_source="oauth" if is_oauth else (acc.token_source or "session"),
            expires_iso=None if is_oauth else fresh_session.get("expires"),
            commit=False,
        )

    db.commit()
    masked = mask_secret(cleaned, head=4, tail=4) or "****"
    verb = "更换并覆盖" if had_existing else "新绑定并保存"
    write_log(
        db,
        "auth",
        f"2FA 已{verb}账号密钥（新密钥: {masked}）",
        target=acc.email,
    )
    return cleaned


def clear_stale_totp_secret_after_remote_disable(
    db: Session,
    account_id: int,
    reason: str,
) -> None:
    """
    Called ONLY when remote mfa_info confirms old TOTP was turned off AND new TOTP failed to activate.
    Clears stale local totp_secret_enc so DB state stays consistent with OpenAI remote state.
    """
    acc = db.get(Account, account_id)
    if acc is None:
        return
    acc.totp_secret_enc = None
    acc.totp_rotated_at = None
    acc.totp_recovery_codes_enc = None
    acc.last_error = reason
    acc.updated_at = utcnow()
    db.commit()
    write_log(
        db,
        "auth",
        f"2FA 更换中断：远端旧 2FA 已关闭但新 2FA 未激活，已清空本地旧密钥（{reason}）",
        level="warning",
        target=acc.email,
    )


async def _in_page_json_fetch(
    page: Any,
    url: str,
    *,
    method: str = "GET",
    access_token: str | None = None,
    device_id: str | None = None,
    body_obj: dict[str, Any] | None = None,
    form_body: str | None = None,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    """Execute a same-origin fetch inside the authenticated chatgpt.com Playwright page."""
    headers: dict[str, str] = {"Accept": "application/json"}
    if access_token:
        headers["Authorization"] = f"Bearer {access_token}"
    if device_id:
        headers["oai-device-id"] = device_id

    payload_text: str | None = None
    if body_obj is not None:
        import json as _json

        headers["Content-Type"] = "application/json"
        payload_text = _json.dumps(body_obj)
    elif form_body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        payload_text = form_body

    res = await asyncio.wait_for(
        page.evaluate(
            """
            async ([url, method, headers, body]) => {
                try {
                    const ctrl = new AbortController();
                    const timer = setTimeout(() => ctrl.abort(), 12000);
                    const opts = {
                        method,
                        credentials: 'include',
                        headers,
                        signal: ctrl.signal,
                    };
                    if (body !== null && body !== undefined) {
                        opts.body = body;
                    }
                    const r = await fetch(url, opts);
                    clearTimeout(timer);
                    const text = await r.text();
                    let data = null;
                    try { data = JSON.parse(text); } catch (_) {}
                    return { status: r.status, ok: r.ok, data, text: text.slice(0, 600) };
                } catch (e) {
                    return { status: 0, ok: false, data: null, text: String(e) };
                }
            }
            """,
            [url, method, headers, payload_text],
        ),
        timeout=timeout_s,
    )
    return res if isinstance(res, dict) else {"status": 0, "ok": False, "data": None, "text": "invalid response"}


async def fetch_mfa_info(
    page: Any,
    access_token: str,
    device_id: str | None = None,
) -> dict[str, Any]:
    return await _in_page_json_fetch(
        page,
        "https://chatgpt.com/backend-api/accounts/mfa_info",
        method="GET",
        access_token=access_token,
        device_id=device_id,
    )


async def disable_totp_factor_api(
    page: Any,
    access_token: str,
    device_id: str | None,
    factor_id: str,
) -> dict[str, Any]:
    """Disable an enrolled in-house TOTP factor directly via ChatGPT's official MFA endpoint."""
    return await _in_page_json_fetch(
        page,
        "https://chatgpt.com/backend-api/accounts/mfa/user/disable_in_house",
        method="POST",
        access_token=access_token,
        device_id=device_id,
        body_obj={"factor_id": factor_id},
    )


async def enroll_totp_api(
    page: Any,
    access_token: str,
    device_id: str | None = None,
) -> dict[str, Any]:
    return await _in_page_json_fetch(
        page,
        "https://chatgpt.com/backend-api/accounts/mfa/enroll",
        method="POST",
        access_token=access_token,
        device_id=device_id,
        body_obj={"factor_type": "totp"},
    )


async def activate_totp_api(
    page: Any,
    access_token: str,
    device_id: str | None,
    secret: str,
    session_id: str,
    *,
    retry_next_window: bool = True,
) -> dict[str, Any]:
    """Generate a fresh 6-digit TOTP code and submit activate_enrollment (retrying once on 30s boundary)."""
    for attempt in range(2 if retry_next_window else 1):
        totp_info = generate_totp(secret)
        if totp_info["remaining"] <= 3:
            await asyncio.sleep(totp_info["remaining"] + 1)
            totp_info = generate_totp(secret)

        res = await _in_page_json_fetch(
            page,
            "https://chatgpt.com/backend-api/accounts/mfa/user/activate_enrollment",
            method="POST",
            access_token=access_token,
            device_id=device_id,
            body_obj={
                "code": totp_info["code"],
                "factor_type": "totp",
                "session_id": session_id,
            },
        )
        data = res.get("data") if isinstance(res.get("data"), dict) else {}
        if res.get("status") == 200 and data.get("success") is not False:
            return res
        # Retry once on next 30s window if 400 invalid/expired code due to clock skew
        if attempt == 0 and retry_next_window and res.get("status") in (400, 422):
            wait_s = min(32, max(2, int(totp_info["remaining"]) + 1))
            logger.info("activate_enrollment returned HTTP %s; waiting %ss for next TOTP window", res.get("status"), wait_s)
            await asyncio.sleep(wait_s)
            continue
        return res
    return {"status": 0, "ok": False, "data": None, "text": "activate retries exhausted"}


async def trigger_reauth_url_in_page(
    page: Any,
    email: str,
    device_id: str | None = None,
    *,
    callback_url: str = "https://chatgpt.com/#settings/Security",
) -> str | None:
    """Invoke ChatGPT's NextAuth reauth flow (/api/auth/csrf -> /api/auth/signin/openai) inside the page."""
    csrf_res = await _in_page_json_fetch(
        page,
        "https://chatgpt.com/api/auth/csrf",
        method="GET",
    )
    csrf_data = csrf_res.get("data") if isinstance(csrf_res.get("data"), dict) else {}
    csrf_token = str(csrf_data.get("csrfToken") or "").strip()
    if not csrf_token:
        return None

    query = {
        "connection": "password",
        "login_hint": email,
        "reauth": "password",
        "max_age": "0",
    }
    if device_id:
        query["ext-oai-did"] = device_id
    signin_url = "https://chatgpt.com/api/auth/signin/openai?" + urlencode(query)
    form_body = urlencode(
        {
            "callbackUrl": callback_url,
            "csrfToken": csrf_token,
            "json": "true",
        }
    )
    signin_res = await _in_page_json_fetch(
        page,
        signin_url,
        method="POST",
        form_body=form_body,
    )
    signin_data = signin_res.get("data") if isinstance(signin_res.get("data"), dict) else {}
    auth_url = str(signin_data.get("url") or "").strip()
    return auth_url or None


def _is_reauth_required_response(res: dict[str, Any]) -> bool:
    status = int(res.get("status") or 0)
    if status in (401, 403):
        return True
    txt = str(res.get("text") or "").lower()
    return any(k in txt for k in ("reauth", "fresh", "recent_auth", "pwd_auth_time", "authentication_required"))


_SECURITY_TAB_RE = re.compile(
    r"^\s*(security|security\s+and\s+login|安全|安全性|セキュリティ|sicherheit|sécurité|seguridad|보안)\s*$",
    re.I,
)
_MFA_ROW_RE = re.compile(
    r"(authenticator(\s+app)?|totp|multi[\-\s]?factor|two[\-\s]?factor|"
    r"身份验证器|验证器应用|多因素|双因素|双重验证|二次验证|"
    r"認証アプリ|多要素認証|二要素認証|2要素認証|"
    r"authentifizierungs|multi-faktor|application d'authentification|multifacteur)",
    re.I,
)
_DISABLE_BTN_RE = re.compile(
    r"(turn\s*off|disable|remove|unenroll|deactivate|"
    r"关闭|關閉|停用|禁用|移除|解绑|解綁|关闭验证|"
    r"無効にする|オフにする|削除|解除|"
    r"deaktivieren|entfernen|désactiver|supprimer|desactivar)",
    re.I,
)
_MANAGE_BTN_RE = re.compile(
    r"^\s*(manage|configure|edit|settings|管理|设置|設定|verwalten|gérer)\s*$",
    re.I,
)
_DANGEROUS_OR_OTHER_BTN_RE = re.compile(
    r"(log\s*out|sign\s*out|delete\s+account|delete\s+all|all\s+devices|"
    r"passkey|sms|phone|whatsapp|password|email|cancel|back|close|learn\s+more|"
    r"退出|注销|註銷|删除账号|刪除帳號|密码|密碼|邮箱|郵箱|取消|返回|了解更多|"
    r"ログアウト|アカウントを削除|キャンセル|戻る|passwort|abmelden|abbrechen|déconnexion|annuler)",
    re.I,
)


async def _click_visible_password_switch_link(page: Any, worker_cls: Any | None = None) -> bool:
    """Click 'Continue with password' ONLY when visibly present (never blind-navigate during MFA reauth)."""
    pwd_link_re = re.compile(
        r"continue with (a )?password|use (a )?password|"
        r"パスワード(を)?(使用|で続行|でログイン)|"
        r"mit (dem )?passwort|continuer avec (un )?mot de passe|"
        r"使用密码继续|使用密碼繼續|密码登录|密碼登入",
        re.I,
    )
    dialog = None
    if worker_cls is not None and hasattr(worker_cls, "_get_visible_dialog"):
        try:
            dialog = await worker_cls._get_visible_dialog(page)
        except Exception:
            dialog = None
    scopes = [dialog, page] if dialog is not None else [page]
    for scope in scopes:
        for sel in (
            "a[href='/log-in/password']",
            "a[href*='/log-in/password']",
            "button:has-text('Continue with password')",
            "a:has-text('Continue with password')",
            "[role='button']:has-text('Continue with password')",
        ):
            try:
                loc = scope.locator(sel)
                if await loc.count() > 0 and await loc.first.is_visible() and await loc.first.is_enabled():
                    await loc.first.click(timeout=4000)
                    return True
            except Exception:
                pass
        for role in ("button", "link"):
            try:
                loc = scope.get_by_role(role, name=pwd_link_re)
                if await loc.count() > 0 and await loc.first.is_visible() and await loc.first.is_enabled():
                    await loc.first.click(timeout=4000)
                    return True
            except Exception:
                pass
        try:
            loc = scope.locator(
                "button:visible, [role='button']:visible, a:visible"
            ).filter(has_text=pwd_link_re)
            if await loc.count() > 0 and await loc.first.is_visible() and await loc.first.is_enabled():
                await loc.first.click(timeout=4000)
                return True
        except Exception:
            pass
    return False


async def _click_disable_totp_in_security_ui(page: Any) -> tuple[bool, str]:
    """
    Best-effort multilingual Playwright helper to disable Authenticator App TOTP
    inside https://chatgpt.com/#settings/Security. Strictly avoids destructive buttons.
    """
    try:
        dialogs = page.locator("[role='dialog'], dialog, [aria-modal='true']")
        dlg_count = await dialogs.count()
    except Exception:
        dlg_count = 0

    visible_dialogs: list[Any] = []
    for idx in range(min(dlg_count, 6)):
        d = dialogs.nth(idx)
        try:
            if await d.is_visible():
                visible_dialogs.append(d)
        except Exception:
            continue

    # 1. Check topmost modal first: is it a Turn Off / Remove MFA confirmation dialog?
    for dlg in reversed(visible_dialogs):
        try:
            txt = (await dlg.inner_text(timeout=1500) or "")[:1500]
        except Exception:
            continue
        if _MFA_ROW_RE.search(txt) and _DISABLE_BTN_RE.search(txt):
            # Look for an explicit confirm/turn-off/disable button inside this dialog
            btns = dlg.locator("button:visible, [role='button']:visible")
            bcnt = await btns.count()
            for bi in range(min(bcnt, 12)):
                btn = btns.nth(bi)
                try:
                    if not await btn.is_visible() or not await btn.is_enabled():
                        continue
                    label = " ".join((await btn.inner_text(timeout=1000) or "").strip().split())
                    if not label or _DANGEROUS_OR_OTHER_BTN_RE.search(label):
                        continue
                    if _DISABLE_BTN_RE.search(label):
                        # Only click directly if this looks like a focused confirm dialog (few buttons)
                        # or if the button is inside an MFA/authenticator row.
                        if bcnt <= 4:
                            await btn.click(timeout=4000)
                            return True, f"已点击确认停用旧 2FA（{label}）"
                except Exception:
                    continue

    # 2. Ensure the Security tab is active inside Settings dialog (scan ALL visible dialogs
    # in case an unrelated welcome/tips modal is also mounted)
    settings_scope: Any | None = None
    has_mfa_text = False
    for dlg in reversed(visible_dialogs):
        try:
            dtxt = (await dlg.inner_text(timeout=1500) or "")[:3000]
        except Exception:
            continue
        if _MFA_ROW_RE.search(dtxt):
            settings_scope = dlg
            has_mfa_text = True
            break
        if _SECURITY_TAB_RE.search(dtxt) or any(
            k in dtxt.lower() for k in ("general", "security", "settings", "设置", "設定", "通用", "常规")
        ):
            settings_scope = dlg

    if not has_mfa_text:
        if settings_scope is None:
            try:
                body_txt = (await page.inner_text("body", timeout=1500) or "")[:3000]
                if _MFA_ROW_RE.search(body_txt):
                    has_mfa_text = True
            except Exception:
                pass
        if not has_mfa_text:
            search_scope = settings_scope if settings_scope is not None else page
            for role in ("tab", "button", "link"):
                try:
                    sec_tab = search_scope.get_by_role(role, name=_SECURITY_TAB_RE)
                    if await sec_tab.count() > 0 and await sec_tab.first.is_visible() and await sec_tab.first.is_enabled():
                        await sec_tab.first.click(timeout=4000)
                        await asyncio.sleep(0.8)
                        return True, "已切换到安全设置页签"
                except Exception:
                    continue
            return False, "未定位到安全设置弹窗"

    # 3. Inside Security settings, inspect rows mentioning Authenticator / Multi-factor
    # Prefer the specific "Authenticator app" row over generic "Multi-factor" row.
    try:
        clicked_desc = await page.evaluate(
            """
            () => {
                const vis = (el) => {
                    if (!el) return false;
                    const r = el.getBoundingClientRect();
                    const s = getComputedStyle(el);
                    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
                };
                const authRe = /authenticator|totp|身份验证器|验证器应用|認証アプリ|authentifizierungs|application d'authentification/i;
                const mfaRe = /multi[-\\s]?factor|two[-\\s]?factor|多因素|双因素|多要素|二要素|2要素|multifacteur/i;
                const disableRe = /turn\\s*off|disable|remove|unenroll|deactivate|关闭|關閉|停用|禁用|移除|解绑|無効|オフ|削除|deaktivieren|entfernen|désactiver|supprimer/i;
                const manageRe = /^\\s*(manage|configure|管理|设置|設定|verwalten|gérer)\\s*$/i;
                const dangerRe = /log\\s*out|sign\\s*out|delete\\s+account|all\\s+devices|passkey|sms|phone|whatsapp|password|email|cancel|back|close|退出|注销|删除账号|密码|取消|返回|ログアウト/i;

                const dialogs = [...document.querySelectorAll('[role="dialog"], dialog, [aria-modal="true"]')].filter(vis);
                const mfaDialog = dialogs.slice().reverse().find((d) => authRe.test(d.innerText || '') || mfaRe.test(d.innerText || ''));
                const root = mfaDialog || (dialogs.length ? dialogs[dialogs.length - 1] : document.body);

                const findActionInContainer = (container) => {
                    // Priority A: checked switch inside the row
                    const switches = [...container.querySelectorAll('[role="switch"], input[type="checkbox"]')].filter(vis);
                    for (const sw of switches) {
                        const checked = sw.getAttribute('aria-checked') === 'true' || sw.checked === true;
                        if (checked && !sw.disabled) {
                            sw.click();
                            return '已点击关闭旧 2FA 开关';
                        }
                    }
                    // Priority B: explicit Turn off / Disable / Remove button
                    const btns = [...container.querySelectorAll('button, [role="button"]')].filter(vis);
                    for (const b of btns) {
                        if (b.disabled) continue;
                        const label = (b.innerText || b.getAttribute('aria-label') || '').trim();
                        if (!label || dangerRe.test(label)) continue;
                        if (disableRe.test(label)) {
                            b.click();
                            return '已点击按钮: ' + label;
                        }
                    }
                    // Priority C: Manage button to expand MFA details
                    for (const b of btns) {
                        if (b.disabled) continue;
                        const label = (b.innerText || b.getAttribute('aria-label') || '').trim();
                        if (!label || dangerRe.test(label)) continue;
                        if (manageRe.test(label)) {
                            b.click();
                            return '已点击展开按钮: ' + label;
                        }
                    }
                    return null;
                };

                // Walk leaf/small row containers matching Authenticator first, then MFA
                for (const re of [authRe, mfaRe]) {
                    const candidates = [...root.querySelectorAll('div, section, li, tr')]
                        .filter(vis)
                        .filter((el) => {
                            const t = (el.innerText || '').trim();
                            return t.length > 0 && t.length < 320 && re.test(t) && !/passkey|sms|phone/i.test(t.split('\\n')[0] || '');
                        })
                        .sort((a, b) => (a.innerText || '').length - (b.innerText || '').length);
                    for (const row of candidates) {
                        const res = findActionInContainer(row);
                        if (res) return res;
                    }
                }
                return null;
            }
            """
        )
        if clicked_desc:
            return True, str(clicked_desc)
    except Exception:
        logger.debug("Security UI disable click attempt failed", exc_info=True)

    return False, "未在安全设置页找到可点击的关闭按钮"


async def _ensure_chatgpt_web_session(
    page: Any,
    context: Any,
    worker_cls: Any,
    *,
    email: str,
    password: str | None,
    old_totp_secret: str | None,
    target_team_names: list[str],
    cancel_event: asyncio.Event,
    set_ui: Callable[..., None],
    deadline: float,
) -> dict[str, Any] | None:
    """Guarantee an active authenticated chatgpt.com page + Web Session accessToken."""
    current_url = page.url or ""
    if not current_url.startswith("https://chatgpt.com"):
        try:
            await asyncio.wait_for(
                page.goto("https://chatgpt.com/", wait_until="domcontentloaded", timeout=45000),
                timeout=60,
            )
            await asyncio.sleep(1.2)
        except Exception as exc:
            logger.warning("Failed to navigate to chatgpt.com for 2FA rotation: %s", exc)
            return None

    sess = await worker_cls._try_capture_web_session(page, context)
    if sess and sess.get("access_token"):
        return sess

    email_attempts = 0
    pwd_attempts = 0
    pwd_switch_attempts = 0
    totp_attempts = 0
    last_totp_code = ""
    last_login_btn_ts = 0.0
    last_check_ts = 0.0
    ws_attempts = 0
    last_ws_ts = 0.0

    set_ui(
        "running",
        "rotating_2fa_web_session",
        "登录已成功，正在建立 ChatGPT 网页会话以准备更换 2FA...",
        account_status="active",
    )

    while asyncio.get_running_loop().time() < deadline:
        if cancel_event.is_set():
            return None
        now = asyncio.get_running_loop().time()
        cur_url = page.url or ""

        is_email_otp_fn = getattr(worker_cls, "_is_email_otp_step", None)
        switch_pwd_fn = getattr(worker_cls, "_switch_to_password_login", None)
        if (
            password
            and pwd_attempts == 0
            and pwd_switch_attempts < 2
            and (
                (is_email_otp_fn and await is_email_otp_fn(page))
                or "/email-verification" in cur_url.lower()
            )
        ):
            pwd_switch_attempts += 1
            if switch_pwd_fn and await switch_pwd_fn(page):
                await asyncio.sleep(0.5)
                continue
            if await _click_visible_password_switch_link(page, worker_cls):
                await asyncio.sleep(0.8)
                continue

        human_reason = await worker_cls._detect_human_gate(page)
        if human_reason:
            set_ui(
                "needs_human",
                "rotating_2fa_human",
                f"准备更换 2FA 时触发验证：{human_reason}",
                account_status="needs_human",
            )
            await asyncio.sleep(1.2)
            continue

        if cur_url.startswith("https://chatgpt.com") and "/auth/" not in cur_url and (now - last_check_ts >= 2.0):
            last_check_ts = now
            sess = await worker_cls._try_capture_web_session(page, context)
            if sess and sess.get("access_token"):
                return sess

        try:
            if old_totp_secret and totp_attempts < 3 and await worker_cls._is_authenticator_totp_step(page):
                find_code_fn = getattr(worker_cls, "_find_totp_code_input", None)
                code_input = (
                    await find_code_fn(page)
                    if find_code_fn
                    else await worker_cls._find_first_visible(
                        page,
                        [
                            "[role='dialog'] input[autocomplete='one-time-code']",
                            "input[name='code']",
                            "input[autocomplete='one-time-code']",
                            "input[inputmode='numeric']",
                        ],
                        require_editable=True,
                    )
                )
                if code_input is not None:
                    totp_info = generate_totp(old_totp_secret)
                    if totp_info["remaining"] <= 3 or totp_info["code"] == last_totp_code:
                        await asyncio.sleep(totp_info["remaining"] + 1)
                        totp_info = generate_totp(old_totp_secret)
                    last_totp_code = totp_info["code"]
                    totp_attempts += 1
                    await code_input.fill(last_totp_code, timeout=5000)
                    await asyncio.sleep(0.3)
                    await worker_cls._click_continue(page, input_loc=code_input)
                    await asyncio.sleep(1.5)
                    continue

            if password and pwd_attempts < 3:
                pwd_input = await worker_cls._find_password_input(page)
                if pwd_input is not None:
                    pwd_attempts += 1
                    await pwd_input.fill(password, timeout=5000)
                    await asyncio.sleep(0.3)
                    await worker_cls._click_continue(page, input_loc=pwd_input)
                    await asyncio.sleep(1.5)
                    continue

            if email_attempts < 2:
                blocked = (
                    any(k in cur_url.lower() for k in ("/password", "/mfa", "mfa-challenge", "email-verification"))
                    or await worker_cls._find_password_input(page) is not None
                    or (is_email_otp_fn is not None and await is_email_otp_fn(page))
                    or await worker_cls._is_authenticator_totp_step(page)
                )
                email_input = None if blocked else await worker_cls._find_email_input(page)
                if email_input is not None:
                    email_attempts += 1
                    await email_input.fill(email, timeout=5000)
                    await asyncio.sleep(0.3)
                    await worker_cls._click_continue(page, input_loc=email_input)
                    await asyncio.sleep(1.5)
                    continue

            ws_msg, ws_hint = await worker_cls._handle_workspace_or_consent(
                page,
                target_team_names=target_team_names,
                allow_auto_select=(ws_attempts < 3 and (now - last_ws_ts) > 2.5),
            )
            if ws_msg:
                ws_attempts += 1
                last_ws_ts = now
                await asyncio.sleep(1.5)
                continue
            if ws_hint:
                set_ui("needs_human", "rotating_2fa_human", ws_hint, account_status="needs_human")
                await asyncio.sleep(1.2)
                continue

            if "chatgpt.com" in cur_url and (now - last_login_btn_ts) > 6.0:
                login_btn = await worker_cls._find_chatgpt_login_button(page)
                last_login_btn_ts = now
                if login_btn is not None:
                    await login_btn.click(timeout=5000)
                    await asyncio.sleep(1.5)
                    continue
        except Exception:
            logger.debug("ensure web session step error", exc_info=True)

        await asyncio.sleep(1.0)

    return None


async def _drive_reauth_page(
    page: Any,
    worker_cls: Any,
    *,
    email: str,
    password: str | None,
    old_totp_secret: str | None,
    state: dict[str, Any],
    set_ui: Callable[..., None],
    stage_label: str,
) -> None:
    """Handle auth.openai.com re-authentication steps during MFA disable or enroll."""
    cur_url = page.url or ""
    low_url = cur_url.lower()

    # On email-verification (or inline modal), prefer switching to password ONLY if visibly offered
    is_email_otp_fn = getattr(worker_cls, "_is_email_otp_step", None)
    is_email_otp = (await is_email_otp_fn(page)) if is_email_otp_fn else ("/email-verification" in low_url)
    if password and state["pwd_switch"] < 2 and is_email_otp:
        if await _click_visible_password_switch_link(page, worker_cls):
            state["pwd_switch"] += 1
            set_ui(
                "running",
                "rotating_2fa_reauth",
                f"{stage_label}：已切换为密码重认证...",
                account_status="logging_in",
            )
            await asyncio.sleep(0.9)
            return

    human_reason = await worker_cls._detect_human_gate(page)
    if human_reason:
        set_ui(
            "needs_human",
            "rotating_2fa_reauth_human",
            f"{stage_label}需要人工/邮箱验证：{human_reason}",
            account_status="needs_human",
        )
        return

    # 1. Authenticator TOTP challenge (uses OLD secret!)
    if await worker_cls._is_authenticator_totp_step(page):
        if not old_totp_secret:
            set_ui(
                "needs_human",
                "rotating_2fa_reauth_human",
                f"{stage_label}需要旧 2FA 验证码（本地未保存旧密钥），请在实时浏览器画面中手动输入。",
                account_status="needs_human",
            )
            return
        if state["totp_attempts"] < 3:
            find_code_fn = getattr(worker_cls, "_find_totp_code_input", None)
            code_input = (
                await find_code_fn(page)
                if find_code_fn
                else await worker_cls._find_first_visible(
                    page,
                    [
                        "[role='dialog'] input[autocomplete='one-time-code']",
                        "input[name='code']",
                        "input[autocomplete='one-time-code']",
                        "input[inputmode='numeric']",
                    ],
                    require_editable=True,
                )
            )
            if code_input is not None:
                totp_info = generate_totp(old_totp_secret)
                if totp_info["remaining"] <= 3 or totp_info["code"] == state["last_totp_code"]:
                    await asyncio.sleep(totp_info["remaining"] + 1)
                    totp_info = generate_totp(old_totp_secret)
                state["last_totp_code"] = totp_info["code"]
                state["totp_attempts"] += 1
                set_ui(
                    "running",
                    "rotating_2fa_reauth",
                    f"{stage_label}：正在自动填入旧 2FA 验证码完成重认证...",
                    account_status="logging_in",
                )
                await code_input.fill(totp_info["code"], timeout=5000)
                await asyncio.sleep(0.3)
                await worker_cls._click_continue(page, input_loc=code_input)
                await asyncio.sleep(1.5)
                return

    # 2. Password re-auth challenge
    pwd_input = await worker_cls._find_password_input(page)
    if pwd_input is not None:
        if not password:
            set_ui(
                "needs_human",
                "rotating_2fa_reauth_human",
                f"{stage_label}需要输入账号密码（本地未保存密码），请在实时浏览器画面中手动输入。",
                account_status="needs_human",
            )
            return
        now = asyncio.get_running_loop().time()
        if state["pwd_attempts"] < 3 and (cur_url != state["last_pwd_url"] or (now - state["last_pwd_ts"]) > 8.0):
            state["pwd_attempts"] += 1
            state["last_pwd_url"] = cur_url
            state["last_pwd_ts"] = now
            set_ui(
                "running",
                "rotating_2fa_reauth",
                f"{stage_label}：正在自动填入密码完成重认证...",
                account_status="logging_in",
            )
            await pwd_input.fill(password, timeout=5000)
            await asyncio.sleep(0.3)
            await worker_cls._click_continue(page, input_loc=pwd_input)
            await asyncio.sleep(1.5)
            return

    # 3. Email prompt (rare during reauth)
    blocked = (
        any(k in low_url for k in ("/password", "/mfa", "mfa-challenge", "email-verification"))
        or is_email_otp
        or await worker_cls._is_authenticator_totp_step(page)
    )
    if not blocked and state["email_attempts"] < 2:
        email_input = await worker_cls._find_email_input(page)
        if email_input is not None:
            state["email_attempts"] += 1
            await email_input.fill(email, timeout=5000)
            await asyncio.sleep(0.3)
            await worker_cls._click_continue(page, input_loc=email_input)
            await asyncio.sleep(1.5)
            return


async def rotate_account_2fa(
    page: Any,
    context: Any,
    worker_cls: Any,
    *,
    email: str,
    password: str | None,
    old_totp_secret: str | None,
    target_team_names: list[str],
    cancel_event: asyncio.Event,
    set_ui: Callable[..., None],
    timeout_seconds: int = 240,
) -> TotpRotationResult:
    """
    Safely rotate (or newly enroll) TOTP 2FA inside an authenticated Playwright session.

    Safety guarantees:
    - Never returns ok=True until OpenAI confirms activate_enrollment succeeded.
    - If old TOTP is enabled remotely, disables it via ChatGPT Security UI (with auto-reauth + noVNC fallback).
    - Enrolls & activates new TOTP via ChatGPT backend-api/accounts/mfa/enroll + activate_enrollment.
    - Passively observes /accounts/mfa/enroll and /activate_enrollment network traffic too, so manual
      clicks inside noVNC still capture the new secret cleanly.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + max(5, int(timeout_seconds))

    observed: dict[str, Any] = {
        "enroll_secret": None,
        "enroll_session_id": None,
        "activated_secret": None,
        "recovery_codes_count": 0,
    }

    async def _inspect_response(resp: Any) -> None:
        try:
            url = str(resp.url or "")
            status = int(getattr(resp, "status", 0) or 0)
            req = getattr(resp, "request", None)
            method = str(getattr(req, "method", "GET") or "GET") if req is not None else "GET"
            post_data = getattr(req, "post_data", None) if req is not None else None
            data: Any = None
            try:
                data = await resp.json()
            except Exception:
                data = None

            logger.info(
                "%s",
                format_sanitized_mfa_trace(
                    method=method,
                    url=url,
                    status=status,
                    post_data=post_data,
                    resp_json=data,
                ),
            )

            if "/backend-api/accounts/mfa/enroll" in url and status == 200:
                if isinstance(data, dict) and data.get("secret"):
                    cleaned = normalize_totp_secret(str(data["secret"]))
                    if cleaned:
                        observed["enroll_secret"] = cleaned
                        observed["enroll_session_id"] = str(data.get("session_id") or "")
            elif "/backend-api/accounts/mfa/user/activate_enrollment" in url and status == 200:
                if isinstance(data, dict) and data.get("success") is not False:
                    if observed.get("enroll_secret"):
                        observed["activated_secret"] = observed["enroll_secret"]
                    codes = _extract_recovery_codes(data.get("recovery_codes") or data.get("recovery_code"))
                    if codes:
                        observed["recovery_codes"] = codes
                        observed["recovery_codes_count"] = len(codes)
        except Exception:
            pass

    observer_tasks: set[asyncio.Task[None]] = set()

    def _on_response(resp: Any) -> None:
        url = str(getattr(resp, "url", "") or "")
        if _should_trace_mfa_url(url):
            t = asyncio.create_task(_inspect_response(resp))
            observer_tasks.add(t)
            t.add_done_callback(observer_tasks.discard)

    async def _drain_observer() -> None:
        if observer_tasks:
            await asyncio.gather(*list(observer_tasks), return_exceptions=True)

    async def _open_security_settings_page(*, force_reload: bool = False) -> None:
        was_on_chatgpt = (page.url or "").startswith("https://chatgpt.com")
        try:
            await asyncio.wait_for(
                page.goto("https://chatgpt.com/#settings/Security", wait_until="domcontentloaded", timeout=45000),
                timeout=60,
            )
            # Hash-only navigation on an already-mounted ChatGPT SPA can be a no-op;
            # reloading once guarantees the Security settings dialog mounts cleanly.
            if (force_reload or was_on_chatgpt) and hasattr(page, "reload"):
                await asyncio.sleep(0.6)
                await asyncio.wait_for(
                    page.reload(wait_until="domcontentloaded", timeout=45000),
                    timeout=60,
                )
        except Exception as exc:
            logger.warning("open #settings/Security error: %s", exc)

    has_on = hasattr(page, "on")
    if has_on:
        page.on("response", _on_response)

    had_existing_totp = False
    session_bundle: dict[str, Any] | None = None
    access_token = ""
    device_id: str | None = None

    try:
        session_bundle = await _ensure_chatgpt_web_session(
            page,
            context,
            worker_cls,
            email=email,
            password=password,
            old_totp_secret=old_totp_secret,
            target_team_names=target_team_names,
            cancel_event=cancel_event,
            set_ui=set_ui,
            deadline=deadline,
        )
        if cancel_event.is_set():
            return TotpRotationResult(ok=False, status="cancelled", message="用户取消了 2FA 更换任务")
        if not session_bundle or not session_bundle.get("access_token"):
            return TotpRotationResult(
                ok=False,
                status="failed",
                message="未能建立 ChatGPT 网页会话（无法获取网页 AT），原 2FA 保持不变",
            )

        access_token = str(session_bundle["access_token"])
        device_id = session_bundle.get("oai_device_id")

        # Step 1: Query remote MFA state (if stale cached web session gives 401, clear & re-establish once)
        set_ui(
            "running",
            "rotating_2fa_check",
            "登录成功，正在检查账号当前 2FA 状态...",
            account_status="active",
        )
        info_res = await fetch_mfa_info(page, access_token, device_id)
        if info_res.get("status") == 401 and hasattr(worker_cls, "_clear_web_session"):
            set_ui(
                "running",
                "rotating_2fa_web_session",
                "网页会话已过期，正在刷新 ChatGPT 网页登录态后重试查询 2FA...",
                account_status="logging_in",
            )
            await worker_cls._clear_web_session(page, context)
            session_bundle = await _ensure_chatgpt_web_session(
                page,
                context,
                worker_cls,
                email=email,
                password=password,
                old_totp_secret=old_totp_secret,
                target_team_names=target_team_names,
                cancel_event=cancel_event,
                set_ui=set_ui,
                deadline=deadline,
            )
            if cancel_event.is_set():
                return TotpRotationResult(ok=False, status="cancelled", message="用户取消了 2FA 更换任务")
            if session_bundle and session_bundle.get("access_token"):
                access_token = str(session_bundle["access_token"])
                device_id = session_bundle.get("oai_device_id") or device_id
                info_res = await fetch_mfa_info(page, access_token, device_id)

        mfa_state = parse_mfa_state(info_res.get("data"))
        if not mfa_state["known"]:
            return TotpRotationResult(
                ok=False,
                status="failed",
                message=f"查询账号 2FA 状态失败（HTTP {info_res.get('status')}），原 2FA 保持不变",
                fresh_session=session_bundle,
            )

        had_existing_totp = bool(mfa_state["has_totp"])
        logger.info("rotate_2fa %s initial mfa_state=%s", email, mfa_state)

        async def _run_browser_reauth(*, stage_label: str, use_old_totp: bool) -> bool:
            nonlocal session_bundle, access_token, device_id
            set_ui(
                "running",
                "rotating_2fa_reauth",
                f"{stage_label}：需要安全重认证，正在发起重认证...",
                account_status="logging_in",
            )
            auth_url = await trigger_reauth_url_in_page(
                page,
                email,
                device_id,
                callback_url="https://chatgpt.com/",
            )
            if not auth_url:
                return False
            try:
                await asyncio.wait_for(
                    page.goto(auth_url, wait_until="domcontentloaded", timeout=45000),
                    timeout=60,
                )
            except Exception as exc:
                logger.warning("rotate_2fa reauth goto failed: %s", exc)
                return False

            r_state = {
                "email_attempts": 0,
                "pwd_attempts": 0,
                "totp_attempts": 0,
                "pwd_switch": 0,
                "last_totp_code": "",
                "last_pwd_url": "",
                "last_pwd_ts": 0.0,
            }
            while loop.time() < deadline:
                if cancel_event.is_set():
                    return False
                await _drain_observer()
                if observed.get("activated_secret"):
                    return True
                cur_url = page.url or ""
                if cur_url.startswith("https://chatgpt.com") and "/auth/" not in cur_url:
                    await asyncio.sleep(1.2)
                    refreshed = await worker_cls._try_capture_web_session(page, context)
                    if refreshed and refreshed.get("access_token"):
                        session_bundle = refreshed
                        access_token = str(refreshed["access_token"])
                        device_id = refreshed.get("oai_device_id") or device_id
                        return True
                elif "auth.openai.com" in cur_url or "/auth/" in cur_url:
                    await _drive_reauth_page(
                        page,
                        worker_cls,
                        email=email,
                        password=password,
                        old_totp_secret=old_totp_secret if use_old_totp else None,
                        state=r_state,
                        set_ui=set_ui,
                        stage_label=stage_label,
                    )
                await asyncio.sleep(1.0)
            return False

        # Step 2: If TOTP is currently enabled remotely, disable it first!
        # Fast path: call POST /backend-api/accounts/mfa/user/disable_in_house directly with factor_id.
        # Fallback: open https://chatgpt.com/#settings/Security UI + noVNC only if API path fails.
        if had_existing_totp:
            disabled_confirmed = False
            totp_ids: list[str] = list(mfa_state.get("totp_ids") or [])
            if totp_ids:
                set_ui(
                    "running",
                    "rotating_2fa_disable",
                    "检测到账号已启用旧 2FA，正在通过官方接口直接停用旧 2FA（步骤 1/2）...",
                    account_status="active",
                )
                did_reauth_for_disable = False
                api_disable_ok = True
                for fid in totp_ids:
                    if cancel_event.is_set():
                        api_disable_ok = False
                        break
                    dis_res = await disable_totp_factor_api(page, access_token, device_id, fid)
                    if (
                        dis_res.get("status") != 200
                        and not did_reauth_for_disable
                        and _is_reauth_required_response(dis_res)
                    ):
                        did_reauth_for_disable = True
                        if await _run_browser_reauth(
                            stage_label="停用旧 2FA（步骤 1/2）",
                            use_old_totp=True,
                        ):
                            dis_res = await disable_totp_factor_api(page, access_token, device_id, fid)
                    if dis_res.get("status") != 200:
                        logger.warning(
                            "rotate_2fa %s disable_in_house returned HTTP %s; falling back to Security UI",
                            email,
                            dis_res.get("status"),
                        )
                        api_disable_ok = False
                        break

                if api_disable_ok and not cancel_event.is_set():
                    await asyncio.sleep(0.6)
                    poll_res = await fetch_mfa_info(page, access_token, device_id)
                    poll_state = parse_mfa_state(poll_res.get("data"))
                    if poll_state["known"] and not poll_state["has_totp"]:
                        disabled_confirmed = True
                        logger.info("rotate_2fa %s confirmed old TOTP disabled via API disable_in_house", email)

            if not disabled_confirmed and not cancel_event.is_set():
                set_ui(
                    "running",
                    "rotating_2fa_disable",
                    "正在打开 ChatGPT 安全设置停用旧 2FA（步骤 1/2）...",
                    account_status="active",
                )
                await _open_security_settings_page(force_reload=False)
                await asyncio.sleep(1.8)

                reauth_state = {
                    "email_attempts": 0,
                    "pwd_attempts": 0,
                    "totp_attempts": 0,
                    "pwd_switch": 0,
                    "last_totp_code": "",
                    "last_pwd_url": "",
                    "last_pwd_ts": 0.0,
                }
                disable_clicks = 0
                disable_misses = 0
                last_click_ts = 0.0
                last_mfa_poll_ts = 0.0
                visited_auth_during_disable = False

                while loop.time() < deadline:
                    if cancel_event.is_set():
                        break
                    await _drain_observer()
                    if observed.get("activated_secret"):
                        # User completed the entire rotation directly in UI!
                        break

                    now = loop.time()
                    cur_url = page.url or ""

                    if "auth.openai.com" in cur_url or "/auth/" in cur_url:
                        visited_auth_during_disable = True
                        await _drive_reauth_page(
                            page,
                            worker_cls,
                            email=email,
                            password=password,
                            old_totp_secret=old_totp_secret,
                            state=reauth_state,
                            set_ui=set_ui,
                            stage_label="停用旧 2FA（步骤 1/2）",
                        )
                        await asyncio.sleep(1.0)
                        continue

                    if cur_url.startswith("https://chatgpt.com"):
                        human_reason = await worker_cls._detect_human_gate(page)
                        if human_reason:
                            set_ui(
                                "needs_human",
                                "rotating_2fa_disable_human",
                                f"停用旧 2FA 时触发验证：{human_reason}",
                                account_status="needs_human",
                            )
                            await asyncio.sleep(1.2)
                            continue

                        if visited_auth_during_disable:
                            visited_auth_during_disable = False
                            # Give ChatGPT's callback JS ~2.5s to finalize the disable call before extra clicks
                            await asyncio.sleep(2.5)
                            refreshed = await worker_cls._try_capture_web_session(page, context)
                            if refreshed and refreshed.get("access_token"):
                                session_bundle = refreshed
                                access_token = str(refreshed["access_token"])
                                device_id = refreshed.get("oai_device_id") or device_id
                            last_mfa_poll_ts = 0.0
                            last_click_ts = loop.time()

                        if now - last_mfa_poll_ts >= 2.2:
                            last_mfa_poll_ts = now
                            poll_res = await fetch_mfa_info(page, access_token, device_id)
                            poll_state = parse_mfa_state(poll_res.get("data"))
                            if poll_state["known"] and not poll_state["has_totp"]:
                                disabled_confirmed = True
                                logger.info("rotate_2fa %s confirmed old TOTP disabled", email)
                                break

                        if disable_clicks < 4 and disable_misses < 2 and (now - last_click_ts >= 3.0):
                            last_click_ts = now
                            clicked, desc = await _click_disable_totp_in_security_ui(page)
                            if clicked:
                                disable_clicks += 1
                                disable_misses = 0
                                set_ui(
                                    "running",
                                    "rotating_2fa_disable",
                                    f"步骤 1/2（停用旧 2FA）：{desc}...",
                                    account_status="active",
                                )
                                await asyncio.sleep(1.4)
                                continue
                            else:
                                disable_misses += 1
                                if disable_misses == 1:
                                    await _open_security_settings_page(force_reload=True)
                                    await asyncio.sleep(1.6)
                                    continue

                        if disable_clicks >= 4 or disable_misses >= 2:
                            set_ui(
                                "needs_human",
                                "rotating_2fa_disable_human",
                                "步骤 1/2：请在实时浏览器画面（设置 → 安全 → 多因素身份验证）中关闭旧的身份验证器 2FA；关闭后系统将自动绑定新 2FA 并覆盖保存。",
                                account_status="needs_human",
                            )

                    await asyncio.sleep(1.0)

            if observed.get("activated_secret"):
                refreshed = await worker_cls._try_capture_web_session(page, context)
                if refreshed and refreshed.get("access_token"):
                    session_bundle = refreshed
                return TotpRotationResult(
                    ok=True,
                    new_secret=str(observed["activated_secret"]),
                    status="rotated",
                    message="已捕获新 2FA 激活并覆盖账号密钥",
                    fresh_session=session_bundle,
                    recovery_codes_count=int(observed.get("recovery_codes_count") or 0),
                    recovery_codes=list(observed.get("recovery_codes") or []),
                )

            if cancel_event.is_set():
                # Check whether old 2FA was already disabled before cancellation
                rem_disabled = False
                try:
                    chk = parse_mfa_state((await fetch_mfa_info(page, access_token, device_id)).get("data"))
                    rem_disabled = bool(chk["known"] and not chk["has_totp"])
                except Exception:
                    pass
                return TotpRotationResult(
                    ok=False,
                    status="cancelled",
                    message="用户取消了 2FA 更换任务",
                    remote_mfa_disabled=rem_disabled,
                    fresh_session=session_bundle,
                )

            if not disabled_confirmed:
                return TotpRotationResult(
                    ok=False,
                    status="failed",
                    message="等待停用旧 2FA 超时，原 2FA 保持不变",
                    remote_mfa_disabled=False,
                    fresh_session=session_bundle,
                )

        # Step 3: Enroll & Activate brand-new TOTP!
        set_ui(
            "running",
            "rotating_2fa_enroll",
            "正在向 OpenAI 申请新的 2FA (TOTP) 密钥（步骤 2/2）...",
            account_status="active",
        )

        # Refresh session token right before enroll so pwd_auth_time is as fresh as possible
        refreshed = await worker_cls._try_capture_web_session(page, context)
        if refreshed and refreshed.get("access_token"):
            session_bundle = refreshed
            access_token = str(refreshed["access_token"])
            device_id = refreshed.get("oai_device_id") or device_id

        did_reauth_for_enroll = False
        last_enroll_err = "申请新 2FA 失败"

        for enroll_attempt in range(2):
            if cancel_event.is_set():
                return TotpRotationResult(
                    ok=False,
                    status="cancelled",
                    message="用户取消了 2FA 更换任务",
                    remote_mfa_disabled=had_existing_totp,
                    fresh_session=session_bundle,
                )
            if observed.get("activated_secret"):
                return TotpRotationResult(
                    ok=True,
                    new_secret=str(observed["activated_secret"]),
                    status="rotated" if had_existing_totp else "enrolled",
                    message="新 2FA 已激活并覆盖账号密钥",
                    fresh_session=session_bundle,
                    recovery_codes_count=int(observed.get("recovery_codes_count") or 0),
                    recovery_codes=list(observed.get("recovery_codes") or []),
                )

            enroll_res = await enroll_totp_api(page, access_token, device_id)
            enroll_data = enroll_res.get("data") if isinstance(enroll_res.get("data"), dict) else {}

            if enroll_res.get("status") == 200 and enroll_data.get("secret") and enroll_data.get("session_id"):
                new_secret = normalize_totp_secret(str(enroll_data["secret"]))
                session_id = str(enroll_data["session_id"])
                if not new_secret:
                    last_enroll_err = "OpenAI 返回了无效的新 2FA 密钥"
                    break

                set_ui(
                    "running",
                    "rotating_2fa_activate",
                    "已获取新 2FA 密钥，正在生成 6 位动态码并验证激活...",
                    account_status="active",
                )
                act_res = await activate_totp_api(page, access_token, device_id, new_secret, session_id)
                act_data = act_res.get("data") if isinstance(act_res.get("data"), dict) else {}
                if act_res.get("status") == 200 and act_data.get("success") is not False:
                    rec_list = _extract_recovery_codes(act_data.get("recovery_codes") or act_data.get("recovery_code"))
                    rec_cnt = len(rec_list)
                    # Best-effort refresh session after activation
                    final_sess = await worker_cls._try_capture_web_session(page, context)
                    if final_sess and final_sess.get("access_token"):
                        session_bundle = final_sess
                    return TotpRotationResult(
                        ok=True,
                        new_secret=new_secret,
                        status="rotated" if had_existing_totp else "enrolled",
                        message="2FA 更换并验证激活成功" if had_existing_totp else "2FA 新绑定并验证激活成功",
                        fresh_session=session_bundle,
                        recovery_codes_count=rec_cnt,
                        recovery_codes=rec_list,
                    )

                last_enroll_err = f"激活新 2FA 失败（HTTP {act_res.get('status')}）：{str(act_res.get('text') or '')[:180]}"
                break

            # Needs fresh re-auth (401/403) before enroll is allowed
            if enroll_attempt == 0 and not did_reauth_for_enroll and _is_reauth_required_response(enroll_res):
                did_reauth_for_enroll = True
                if await _run_browser_reauth(
                    stage_label="绑定新 2FA 重认证（步骤 2/2）",
                    use_old_totp=not had_existing_totp,
                ):
                    continue
                last_enroll_err = "等待绑定新 2FA 的安全重认证超时或失败"
                break

            last_enroll_err = f"申请新 2FA 失败（HTTP {enroll_res.get('status')}）：{str(enroll_res.get('text') or '')[:180]}"
            break

        # Final safety verification of remote MFA status on failure
        remote_disabled = False
        if had_existing_totp:
            try:
                chk_res = await fetch_mfa_info(page, access_token, device_id)
                chk_state = parse_mfa_state(chk_res.get("data"))
                remote_disabled = bool(chk_state["known"] and not chk_state["has_totp"])
            except Exception:
                remote_disabled = True  # Step 2 already confirmed disable

        return TotpRotationResult(
            ok=False,
            status="failed",
            message=last_enroll_err,
            remote_mfa_disabled=remote_disabled,
            fresh_session=session_bundle,
        )
    finally:
        if has_on and hasattr(page, "remove_listener"):
            try:
                page.remove_listener("response", _on_response)
            except Exception:
                pass
        for t in list(observer_tasks):
            if not t.done():
                t.cancel()
