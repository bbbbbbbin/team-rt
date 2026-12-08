from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from typing import AsyncIterator

from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.crypto import utcnow
from backend.models import Account, AppSetting, BrowserProfile, OperationLog
from backend.schemas import SettingsPayload
from backend.services.proxy_chain import (
    ProxyChainError,
    ProxyEndpoint,
    apply_region_to_proxy,
    fetch_dynamic_proxy_from_api_sync,
    is_rotatable_proxy_template,
    normalize_proxy_url,
    open_proxy_session,
    parse_proxy_endpoint,
    render_dynamic_template,
    rewrite_localhost_for_docker,
)

_POOL_CURSOR = 0


def get_runtime_settings(db: Session) -> SettingsPayload:
    env = get_settings()
    rows = {row.key: row.value for row in db.query(AppSetting).all()}

    def _bool(key: str, default: bool) -> bool:
        if key not in rows:
            return default
        return rows[key].strip().lower() in {"1", "true", "yes", "on"}

    def _int(key: str, default: int) -> int:
        if key not in rows:
            return default
        try:
            return int(rows[key])
        except ValueError:
            return default

    mode = rows.get("dynamic_proxy_mode", "template")
    if mode not in {"template", "api", "pool"}:
        mode = "template"
    api_scheme = rows.get("dynamic_proxy_api_scheme", "http")
    if api_scheme not in {"http", "socks5"}:
        api_scheme = "http"

    return SettingsPayload(
        global_proxy=rows.get("global_proxy", env.global_proxy),
        dynamic_proxy_enabled=_bool("dynamic_proxy_enabled", False),
        dynamic_proxy_mode=mode,  # type: ignore[arg-type]
        dynamic_proxy_template=rows.get("dynamic_proxy_template", ""),
        dynamic_proxy_api_url=rows.get("dynamic_proxy_api_url", ""),
        dynamic_proxy_api_scheme=api_scheme,  # type: ignore[arg-type]
        dynamic_proxy_api_user=rows.get("dynamic_proxy_api_user", ""),
        dynamic_proxy_api_pass=rows.get("dynamic_proxy_api_pass", ""),
        dynamic_proxy_api_via_base=_bool("dynamic_proxy_api_via_base", True),
        dynamic_proxy_pool=rows.get("dynamic_proxy_pool", ""),
        dynamic_proxy_chain_via_base=_bool("dynamic_proxy_chain_via_base", True),
        chain_account_proxy_via_base=_bool("chain_account_proxy_via_base", False),
        docker_rewrite_localhost=_bool("docker_rewrite_localhost", env.docker_rewrite_localhost),
        playwright_persist_profile=_bool("playwright_persist_profile", True),
        auto_refresh_enabled=_bool("auto_refresh_enabled", True),
        refresh_interval_minutes=max(1, _int("refresh_interval_minutes", 15)),
        refresh_ahead_minutes=max(1, _int("refresh_ahead_minutes", 20)),
        oauth_client_id=rows.get("oauth_client_id", env.oauth_client_id) or env.oauth_client_id,
        default_impersonate=rows.get("default_impersonate", env.default_impersonate) or env.default_impersonate,
        novnc_url=rows.get("novnc_url", env.novnc_url),
    )


def save_runtime_settings(db: Session, payload: SettingsPayload) -> SettingsPayload:
    kv = {
        "global_proxy": payload.global_proxy.strip(),
        "dynamic_proxy_enabled": "true" if payload.dynamic_proxy_enabled else "false",
        "dynamic_proxy_mode": payload.dynamic_proxy_mode,
        "dynamic_proxy_template": payload.dynamic_proxy_template.strip(),
        "dynamic_proxy_api_url": payload.dynamic_proxy_api_url.strip(),
        "dynamic_proxy_api_scheme": payload.dynamic_proxy_api_scheme,
        "dynamic_proxy_api_user": payload.dynamic_proxy_api_user.strip(),
        "dynamic_proxy_api_pass": payload.dynamic_proxy_api_pass.strip(),
        "dynamic_proxy_api_via_base": "true" if payload.dynamic_proxy_api_via_base else "false",
        "dynamic_proxy_pool": payload.dynamic_proxy_pool.strip(),
        "dynamic_proxy_chain_via_base": "true" if payload.dynamic_proxy_chain_via_base else "false",
        "chain_account_proxy_via_base": "true" if payload.chain_account_proxy_via_base else "false",
        "docker_rewrite_localhost": "true" if payload.docker_rewrite_localhost else "false",
        "playwright_persist_profile": "true" if payload.playwright_persist_profile else "false",
        "auto_refresh_enabled": "true" if payload.auto_refresh_enabled else "false",
        "refresh_interval_minutes": str(payload.refresh_interval_minutes),
        "refresh_ahead_minutes": str(payload.refresh_ahead_minutes),
        "oauth_client_id": payload.oauth_client_id.strip() or get_settings().oauth_client_id,
        "default_impersonate": payload.default_impersonate.strip() or get_settings().default_impersonate,
        "novnc_url": payload.novnc_url.strip(),
    }
    now = utcnow()
    for k, v in kv.items():
        existing = db.get(AppSetting, k)
        if existing is None:
            db.add(AppSetting(key=k, value=v, updated_at=now))
        else:
            existing.value = v
            existing.updated_at = now
    db.commit()
    return get_runtime_settings(db)


def resolve_effective_proxy(
    db: Session,
    account: Account | None = None,
    runtime: SettingsPayload | None = None,
) -> str:
    """Human-readable display proxy summary for UI listing."""
    runtime = runtime or get_runtime_settings(db)
    if account is not None and account.proxy_url and account.proxy_url.strip():
        acc_p = account.proxy_url.strip()
        if runtime.chain_account_proxy_via_base and runtime.global_proxy.strip():
            return f"{runtime.global_proxy.strip()} -> {acc_p}"
        return acc_p
    if runtime.dynamic_proxy_enabled:
        mode_name = {"template": "动态模板", "api": "动态API", "pool": "代理池"}.get(runtime.dynamic_proxy_mode, "动态")
        if runtime.dynamic_proxy_chain_via_base and runtime.global_proxy.strip():
            return f"{runtime.global_proxy.strip()} -> [{mode_name}]"
        return f"[{mode_name}]"
    return runtime.global_proxy.strip()


def _pick_from_pool(pool_text: str) -> str:
    global _POOL_CURSOR
    lines = [ln.strip() for ln in (pool_text or "").splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not lines:
        raise ProxyChainError("动态代理池列表为空，请至少填写一行代理地址")
    chosen = lines[_POOL_CURSOR % len(lines)]
    _POOL_CURSOR += 1
    return chosen


def build_account_proxy_hint(email: str, session_nonce: int = 0) -> str:
    """Build deterministic proxy session hint for an account.

    When ``session_nonce == 0`` this returns the exact legacy ``email.split('@')[0]``
    string so existing healthy accounts keep their sticky 711Proxy session untouched.
    Incrementing ``session_nonce`` mixes a salt into ``{acct_session8}`` (and literal
    ``-session-XXXX`` tokens) so the account immediately receives a fresh exit IP.
    """
    base = (email or "").split("@")[0].strip()
    nonce = max(0, int(session_nonce or 0))
    return f"{base}#s{nonce}" if nonce > 0 else base


def resolve_account_proxy_context(
    db: Session,
    account: Account,
    profile: BrowserProfile | None = None,
) -> tuple[str | None, str, str | None]:
    """Return ``(effective_proxy_override, account_hint, exit_region)`` for an account."""
    prof = profile
    if prof is None:
        prof = db.query(BrowserProfile).filter(BrowserProfile.account_id == account.id).first()
    override = ((prof.proxy_override if prof else None) or "").strip() or (account.proxy_url or "").strip() or None
    nonce = int(getattr(prof, "proxy_session_nonce", 0) or 0) if prof is not None else 0
    exit_region = ((prof.exit_region if prof else None) or "").strip() or None
    return override, build_account_proxy_hint(account.email, nonce), exit_region


def can_rotate_account_proxy(
    runtime: SettingsPayload,
    account_proxy_url: str | None = None,
) -> bool:
    """Return True if rotating session nonce / rebuilding proxy hops can produce a new exit IP."""
    if account_proxy_url and account_proxy_url.strip():
        return is_rotatable_proxy_template(account_proxy_url)
    if not runtime.dynamic_proxy_enabled:
        return False
    if runtime.dynamic_proxy_mode in {"api", "pool"}:
        return True
    return is_rotatable_proxy_template(runtime.dynamic_proxy_template)


async def build_proxy_hops(
    runtime: SettingsPayload,
    *,
    account_proxy_url: str | None = None,
    account_hint: str = "",
    region_override: str | None = None,
) -> list[ProxyEndpoint]:
    """
    Build ordered proxy hop list [hop1, hop2, ...] for an outgoing task/request.
    Supports chaining dynamic proxy (or account proxy) through local base proxy (e.g. 127.0.0.1:10808).
    """
    env = get_settings()

    base_raw = normalize_proxy_url(runtime.global_proxy, default_scheme="socks5")
    base_raw = rewrite_localhost_for_docker(base_raw, env.running_in_docker, runtime.docker_rewrite_localhost)
    base_ep = parse_proxy_endpoint(base_raw, default_scheme="socks5") if base_raw else None

    # 1. Per-account proxy override
    if account_proxy_url and account_proxy_url.strip():
        rendered = render_dynamic_template(account_proxy_url.strip(), account_hint=account_hint)
        rendered = rewrite_localhost_for_docker(rendered, env.running_in_docker, runtime.docker_rewrite_localhost)
        rendered = apply_region_to_proxy(rendered, region_override) or rendered
        acc_ep = parse_proxy_endpoint(rendered, default_scheme="http")
        if acc_ep is None:
            return [base_ep] if base_ep else []
        if runtime.chain_account_proxy_via_base and base_ep is not None:
            return [base_ep, acc_ep]
        return [acc_ep]

    # 2. Global dynamic proxy (chained via base 127.0.0.1:10808 by default)
    if runtime.dynamic_proxy_enabled:
        dyn_raw = ""
        if runtime.dynamic_proxy_mode == "template":
            if not runtime.dynamic_proxy_template.strip():
                raise ProxyChainError("已启用动态代理（模板模式），但未填写动态代理模板地址")
            dyn_raw = render_dynamic_template(runtime.dynamic_proxy_template, account_hint=account_hint)
        elif runtime.dynamic_proxy_mode == "api":
            if not runtime.dynamic_proxy_api_url.strip():
                raise ProxyChainError("已启用动态代理（API 提取模式），但未填写提取 API 地址")
            via_base = base_ep.raw_url if (runtime.dynamic_proxy_api_via_base and base_ep is not None) else ""
            dyn_raw = await asyncio.to_thread(
                fetch_dynamic_proxy_from_api_sync,
                runtime.dynamic_proxy_api_url,
                via_base_proxy=via_base,
                default_scheme=runtime.dynamic_proxy_api_scheme,
                default_user=runtime.dynamic_proxy_api_user,
                default_pass=runtime.dynamic_proxy_api_pass,
            )
        elif runtime.dynamic_proxy_mode == "pool":
            picked = _pick_from_pool(runtime.dynamic_proxy_pool)
            dyn_raw = render_dynamic_template(picked, account_hint=account_hint)

        dyn_raw = rewrite_localhost_for_docker(dyn_raw, env.running_in_docker, runtime.docker_rewrite_localhost)
        dyn_raw = apply_region_to_proxy(dyn_raw, region_override) or dyn_raw
        dyn_ep = parse_proxy_endpoint(dyn_raw, default_scheme="http")
        if dyn_ep is None:
            return [base_ep] if base_ep else []
        if runtime.dynamic_proxy_chain_via_base and base_ep is not None:
            return [base_ep, dyn_ep]
        return [dyn_ep]

    # 3. Fallback: local base proxy only (e.g. socks5://127.0.0.1:10808)
    return [base_ep] if base_ep else []


@asynccontextmanager
async def open_runtime_proxy(
    runtime: SettingsPayload,
    *,
    account_proxy_url: str | None = None,
    account_hint: str = "",
    force_relay: bool = False,
    region_override: str | None = None,
) -> AsyncIterator[tuple[str, str]]:
    hops = await build_proxy_hops(
        runtime,
        account_proxy_url=account_proxy_url,
        account_hint=account_hint,
        region_override=region_override,
    )
    async with open_proxy_session(hops, force_relay=force_relay) as pair:
        yield pair


def normalize_proxy_for_curl(proxy_url: str | None) -> dict[str, str] | None:
    if not proxy_url or not proxy_url.strip():
        return None
    p = normalize_proxy_url(proxy_url.strip(), default_scheme="socks5")
    # Route DNS through SOCKS5 proxy to prevent local DNS leaks
    if p.lower().startswith("socks5://"):
        p = "socks5h://" + p[len("socks5://") :]
    return {"http": p, "https": p}


def write_log(
    db: Session,
    category: str,
    message: str,
    level: str = "info",
    target: str | None = None,
    details: str | None = None,
) -> OperationLog:
    entry = OperationLog(
        category=category,
        level=level,
        target=target,
        message=message,
        details=details[:4000] if details else None,
        created_at=utcnow(),
    )
    db.add(entry)
    db.commit()
    return entry
