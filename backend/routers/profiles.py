from __future__ import annotations

import asyncio
import shutil
import time
from typing import Any

from curl_cffi import requests as curl_requests
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.crypto import dt_to_iso, utcnow
from backend.database import get_db
from backend.models import Account, BrowserProfile, LoginTask, Team, TeamInvite, TeamMember
from backend.routers.auth import require_admin
from backend.schemas import (
    BrowserProfileBatchGenerateRequest,
    BrowserProfileOpenRequest,
    BrowserProfileOut,
    BrowserProfileProbeRequest,
    BrowserProfileRandomizeRequest,
    BrowserProfileRotateSessionRequest,
    BrowserProfileUpdate,
    SettingsPayload,
)
from backend.services.profile_service import (
    apply_geo_to_profile,
    detect_chrome_executable,
    detect_chromium_executable,
    get_or_create_profile,
    get_profile_dir,
    get_profile_disk_stats,
    infer_locale_for_region,
    invalidate_profile_disk_stats,
    probe_exit_health,
    profile_browser_manager,
    prune_all_profiles,
    prune_profile_cache,
    randomize_profile,
    rotate_profile_session_nonce,
    REGION_PROFILES,
)
from backend.services.search_utils import matches_smart_search, parse_smart_search
from backend.services.settings_service import (
    can_rotate_account_proxy,
    get_runtime_settings,
    normalize_proxy_for_curl,
    open_runtime_proxy,
    resolve_account_proxy_context,
    resolve_effective_proxy,
    write_log,
)

router = APIRouter(prefix="/api/profiles", tags=["profiles"], dependencies=[Depends(require_admin)])


def _serialize_profile(
    db: Session,
    account: Account,
    profile: BrowserProfile,
    runtime: SettingsPayload,
    *,
    owned_team_count: int = 0,
    team_names: list[str] | None = None,
) -> BrowserProfileOut:
    cache_exists, cache_mb = get_profile_disk_stats(account.id)
    eff_proxy = (
        (profile.proxy_override or "").strip()
        or resolve_effective_proxy(db, account, runtime=runtime)
        or None
    )
    return BrowserProfileOut(
        id=profile.id,
        account_id=account.id,
        email=account.email,
        account_role=account.role,
        label=account.label,
        auth_status=account.auth_status,
        has_totp=bool(account.totp_secret_enc),
        totp_rotated=bool(account.totp_rotated_at is not None and account.totp_secret_enc),
        has_at=bool(account.access_token_enc),
        has_rt=bool(account.refresh_token_enc),
        has_st=bool(account.session_token_enc),
        owned_team_count=owned_team_count,
        team_names=list(team_names or []),
        profile_name=profile.profile_name,
        engine=profile.engine,
        cdp_url=profile.cdp_url,
        user_agent=profile.user_agent,
        viewport_width=profile.viewport_width,
        viewport_height=profile.viewport_height,
        device_scale_factor=profile.device_scale_factor,
        timezone_id=profile.timezone_id,
        locale=profile.locale,
        color_scheme=profile.color_scheme,
        proxy_override=profile.proxy_override,
        proxy_session_nonce=int(getattr(profile, "proxy_session_nonce", 0) or 0),
        exit_region=profile.exit_region,
        effective_proxy=eff_proxy,
        last_exit_ip=profile.last_exit_ip,
        last_exit_location=profile.last_exit_location,
        last_exit_timezone=profile.last_exit_timezone,
        last_used_at=dt_to_iso(profile.last_used_at),
        notes=profile.notes,
        profile_dir=str(get_profile_dir(account.id)),
        cache_exists=cache_exists,
        cache_size_mb=cache_mb,
        is_open=profile_browser_manager.is_account_open(account.id),
    )


@router.get("")
def list_profiles(
    role: str = Query(default="all"),
    search: str = Query(default=""),
    auth_status: str = Query(default="all"),
    engine: str = Query(default="all"),
    exit_region: str = Query(default="all"),
    label: str = Query(default="all"),
    totp_status: str = Query(default="all"),
    proxy_mode: str = Query(default="all"),
    cache_status: str = Query(default="all"),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    total_all = db.query(Account).count()
    q = db.query(Account)
    if role in {"owner", "member"}:
        q = q.filter(Account.role == role)
    accounts = q.order_by(Account.role.desc(), Account.id.desc()).all()
    runtime = get_runtime_settings(db)

    # Ensure every account has a persisted BrowserProfile row
    existing_map = {
        p.account_id: p
        for p in db.query(BrowserProfile)
        .filter(BrowserProfile.account_id.in_([a.id for a in accounts]))
        .all()
    } if accounts else {}

    teams = db.query(Team).all()
    teams_by_id = {t.id: t for t in teams}
    owned_count_by_acc: dict[int, int] = {}
    team_names_by_acc: dict[int, set[str]] = {}
    owned_tids_by_acc: dict[int, set[int]] = {}
    for t in teams:
        owned_count_by_acc[t.owner_account_id] = owned_count_by_acc.get(t.owner_account_id, 0) + 1
        owned_tids_by_acc.setdefault(t.owner_account_id, set()).add(t.id)
        if t.name:
            team_names_by_acc.setdefault(t.owner_account_id, set()).add(t.name)

    member_emails_by_tid: dict[int, set[str]] = {}
    joined_names_by_email: dict[str, set[str]] = {}
    for m_tid, m_email in db.query(TeamMember.team_id, TeamMember.email).all():
        em = (m_email or "").strip().lower()
        if not em:
            continue
        member_emails_by_tid.setdefault(m_tid, set()).add(em)
        t = teams_by_id.get(m_tid)
        if t and t.name:
            joined_names_by_email.setdefault(em, set()).add(t.name)
    for i_tid, i_email in db.query(TeamInvite.team_id, TeamInvite.email).all():
        em = (i_email or "").strip().lower()
        if not em:
            continue
        member_emails_by_tid.setdefault(i_tid, set()).add(em)
        t = teams_by_id.get(i_tid)
        if t and t.name:
            joined_names_by_email.setdefault(em, set()).add(t.name)

    auth_norm = (auth_status or "all").strip().lower()
    eng_norm = (engine or "all").strip().lower()
    reg_norm = (exit_region or "all").strip().upper()
    lbl_norm = (label or "all").strip()
    totp_norm = (totp_status or "all").strip().lower()
    proxy_norm = (proxy_mode or "all").strip().lower()
    cache_norm = (cache_status or "all").strip().lower()
    s_mode, s_inc, _s_exc = parse_smart_search(search)
    is_multi_batch = s_mode == "batch" and len(s_inc) >= 2

    created_any = False
    items: list[dict[str, Any]] = []
    for acc in accounts:
        prof = existing_map.get(acc.id)
        if prof is None:
            prof = get_or_create_profile(db, acc, commit=False)
            created_any = True

        em = acc.email.lower()
        t_names = sorted(team_names_by_acc.get(acc.id, set()) | joined_names_by_email.get(em, set()))

        if auth_norm in {"active", "unverified", "expired", "error", "banned", "logging_in", "needs_human"}:
            if acc.auth_status != auth_norm:
                continue
        elif auth_norm == "attention":
            if acc.auth_status not in {"unverified", "expired", "error", "banned"}:
                continue

        if eng_norm != "all" and (prof.engine or "").lower() != eng_norm:
            continue

        if reg_norm and reg_norm != "ALL":
            p_reg = (prof.exit_region or "").strip().upper()
            if reg_norm == "__NONE__":
                if p_reg:
                    continue
            elif p_reg != reg_norm:
                continue

        if lbl_norm and lbl_norm.lower() != "all":
            albl = (acc.label or "").strip()
            if lbl_norm == "__none__":
                if albl:
                    continue
            elif albl.lower() != lbl_norm.lower():
                continue

        has_totp = bool(acc.totp_secret_enc)
        rotated = bool(acc.totp_rotated_at is not None and acc.totp_secret_enc)
        if totp_norm == "rotated" and not rotated:
            continue
        elif totp_norm == "unrotated" and not (has_totp and not rotated):
            continue
        elif totp_norm == "has" and not has_totp:
            continue
        elif totp_norm == "none" and has_totp:
            continue

        has_custom_proxy = bool((prof.proxy_override or "").strip() or (acc.proxy_url or "").strip())
        if proxy_norm == "custom" and not has_custom_proxy:
            continue
        elif proxy_norm == "global" and has_custom_proxy:
            continue
        elif proxy_norm == "probed" and not prof.last_exit_ip:
            continue
        elif proxy_norm == "unprobed" and prof.last_exit_ip:
            continue

        if search and search.strip():
            hay_parts: list[str | None] = [
                acc.email,
                acc.label,
                acc.notes,
                prof.profile_name,
                prof.notes,
                prof.last_exit_ip,
                prof.last_exit_location,
                prof.exit_region,
                *t_names,
            ]
            if not is_multi_batch:
                for tid in owned_tids_by_acc.get(acc.id, set()):
                    hay_parts.extend(member_emails_by_tid.get(tid, set()))
            if not matches_smart_search(search, hay_parts):
                continue

        ser = _serialize_profile(
            db,
            acc,
            prof,
            runtime,
            owned_team_count=owned_count_by_acc.get(acc.id, 0),
            team_names=t_names,
        )
        if cache_norm == "has" and not ser.cache_exists:
            continue
        if cache_norm == "none" and ser.cache_exists:
            continue
        items.append(ser.model_dump())

    if created_any:
        db.commit()

    chrome_path = detect_chrome_executable()
    chromium_path = detect_chromium_executable()
    total_cache_mb = round(sum(float(x.get("cache_size_mb") or 0.0) for x in items), 2)
    return {
        "profiles": items,
        "total_count": total_all,
        "chrome_installed": bool(chrome_path),
        "chrome_path": chrome_path,
        "chromium_path": chromium_path,
        "total_cache_mb": total_cache_mb,
        "active_window": profile_browser_manager.get_active(),
    }


@router.patch("/{account_id}", response_model=BrowserProfileOut)
def update_profile(
    account_id: int,
    payload: BrowserProfileUpdate,
    db: Session = Depends(get_db),
) -> BrowserProfileOut:
    acc = db.get(Account, account_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="账号不存在")
    profile = get_or_create_profile(db, acc, commit=False)

    if payload.profile_name is not None and payload.profile_name.strip():
        profile.profile_name = payload.profile_name.strip()
    if payload.engine is not None:
        profile.engine = payload.engine
    if payload.cdp_url is not None:
        profile.cdp_url = payload.cdp_url.strip() or None
    if payload.user_agent is not None:
        profile.user_agent = payload.user_agent.strip() or None
    if payload.viewport_width is not None:
        profile.viewport_width = payload.viewport_width
    if payload.viewport_height is not None:
        profile.viewport_height = payload.viewport_height
    if payload.device_scale_factor is not None:
        profile.device_scale_factor = payload.device_scale_factor
    if payload.timezone_id is not None and payload.timezone_id.strip():
        profile.timezone_id = payload.timezone_id.strip()
    if payload.locale is not None and payload.locale.strip():
        profile.locale = payload.locale.strip()
    if payload.color_scheme is not None:
        profile.color_scheme = payload.color_scheme
    if payload.proxy_override is not None:
        profile.proxy_override = payload.proxy_override.strip() or None
    if payload.proxy_session_nonce is not None:
        profile.proxy_session_nonce = max(0, int(payload.proxy_session_nonce))
    if payload.exit_region is not None:
        reg = (payload.exit_region or "").strip().upper() or None
        profile.exit_region = reg
        # When only the country is supplied (e.g. via API), align timezone/locale
        # to it unless the caller explicitly provided them.
        entry = REGION_PROFILES.get(reg) if reg else None
        if entry:
            if not (payload.timezone_id and payload.timezone_id.strip()):
                profile.timezone_id = entry[0][0]
            if not (payload.locale and payload.locale.strip()):
                profile.locale = entry[1]
    if payload.notes is not None:
        profile.notes = payload.notes.strip() or None

    if profile.engine == "cdp" and not profile.cdp_url:
        raise HTTPException(status_code=400, detail="引擎设为外部 CDP 时必须填写 CDP 地址（如 http://127.0.0.1:9222）")

    profile.updated_at = utcnow()
    db.commit()
    db.refresh(profile)
    runtime = get_runtime_settings(db)
    write_log(db, "system", f"更新浏览器环境配置 [{profile.profile_name}]", target=acc.email)
    return _serialize_profile(db, acc, profile, runtime)


@router.post("/{account_id}/randomize", response_model=BrowserProfileOut)
def randomize_single_profile(
    account_id: int,
    payload: BrowserProfileRandomizeRequest,
    db: Session = Depends(get_db),
) -> BrowserProfileOut:
    acc = db.get(Account, account_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="账号不存在")
    profile = get_or_create_profile(db, acc, commit=False)
    randomize_profile(profile, region=payload.region, engine=payload.engine)
    db.commit()
    db.refresh(profile)
    runtime = get_runtime_settings(db)
    return _serialize_profile(db, acc, profile, runtime)


@router.post("/batch-generate")
def batch_generate_profiles(
    payload: BrowserProfileBatchGenerateRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    q = db.query(Account)
    if payload.account_ids:
        q = q.filter(Account.id.in_(payload.account_ids))
    accounts = q.order_by(Account.id.asc()).all()
    if not accounts:
        return {"updated": 0}

    use_engine = payload.engine
    if use_engine == "chrome" and not detect_chrome_executable():
        use_engine = "chromium"

    for acc in accounts:
        prof = get_or_create_profile(db, acc, commit=False)
        randomize_profile(prof, region=payload.region, engine=use_engine)
    db.commit()
    write_log(
        db,
        "system",
        f"批量生成/随机分配 {len(accounts)} 个独立浏览器环境（引擎: {use_engine}，区域: {payload.region or 'US'}）",
    )
    return {"updated": len(accounts), "engine": use_engine}


@router.post("/rotate-all-sessions")
def rotate_all_profile_sessions(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Increment proxy_session_nonce across all accounts so every account gets a fresh 711Proxy IP."""
    accounts = db.query(Account).order_by(Account.id.asc()).all()
    if not accounts:
        return {"ok": True, "rotated_count": 0}
    existing_map = {
        p.account_id: p
        for p in db.query(BrowserProfile)
        .filter(BrowserProfile.account_id.in_([a.id for a in accounts]))
        .all()
    }
    now = utcnow()
    for acc in accounts:
        prof = existing_map.get(acc.id) or get_or_create_profile(db, acc, commit=False)
        prof.proxy_session_nonce = int(getattr(prof, "proxy_session_nonce", 0) or 0) + 1
        prof.last_exit_ip = None
        prof.last_exit_location = None
        prof.last_exit_timezone = None
        prof.updated_at = now
    db.commit()
    write_log(
        db,
        "system",
        f"全员切换 711Proxy 粘性 Session：已更新 {len(accounts)} 个账号的 Session 版本号",
    )
    return {"ok": True, "rotated_count": len(accounts)}


@router.post("/{account_id}/rotate-session")
async def rotate_single_profile_session(
    account_id: int,
    payload: BrowserProfileRotateSessionRequest | None = None,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Manually switch an account to a fresh 711Proxy sticky session and optionally probe it."""
    req = payload or BrowserProfileRotateSessionRequest()
    acc = db.get(Account, account_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="账号不存在")
    profile = get_or_create_profile(db, acc, commit=True)
    runtime = get_runtime_settings(db)
    override_proxy, _old_hint, exit_region = resolve_account_proxy_context(db, acc, profile)
    rotatable = can_rotate_account_proxy(runtime, override_proxy)

    rotate_profile_session_nonce(db, acc, profile=profile, commit=True)
    if not req.probe:
        write_log(
            db,
            "system",
            f"手动切换 711Proxy Session (#{profile.proxy_session_nonce})",
            target=acc.email,
        )
        return {
            "ok": True,
            "rotatable": rotatable,
            "proxy_session_nonce": profile.proxy_session_nonce,
            "attempts": 1,
            "profile": _serialize_profile(db, acc, profile, runtime).model_dump(),
        }

    t0 = time.perf_counter()
    max_attempts = 3 if rotatable else 1
    chain_desc = ""
    last_err = ""
    for attempt in range(1, max_attempts + 1):
        override_proxy, current_hint, exit_region = resolve_account_proxy_context(db, acc, profile)
        try:
            async with open_runtime_proxy(
                runtime,
                account_proxy_url=override_proxy,
                account_hint=current_hint,
                region_override=exit_region,
            ) as (proxy_url, desc):
                chain_desc = desc
                health = await probe_exit_health(proxy_url, impersonate=runtime.default_impersonate or "chrome152")
                if health.get("ok"):
                    geo = health.get("geo") if isinstance(health.get("geo"), dict) else {}
                    exit_ip = geo.get("ip")
                    country = geo.get("country")
                    tz = geo.get("timezone")
                    loc_parts = [p for p in (country, geo.get("region"), geo.get("city")) if p]
                    location = " / ".join(loc_parts) if loc_parts else None
                    aligned_tz = False
                    if geo:
                        if req.align_timezone:
                            aligned_tz = apply_geo_to_profile(profile, geo)
                        else:
                            if exit_ip:
                                profile.last_exit_ip = str(exit_ip)
                            if location:
                                profile.last_exit_location = location
                            if tz:
                                profile.last_exit_timezone = str(tz)
                        profile.updated_at = utcnow()
                        db.commit()
                    write_log(
                        db,
                        "system",
                        f"切换 711Proxy Session (#{profile.proxy_session_nonce}) 成功 · 出口 IP: {exit_ip or '已连通'}"
                        f"{f' ({location})' if location else ''}",
                        target=acc.email,
                    )
                    return {
                        "ok": True,
                        "rotatable": rotatable,
                        "proxy_session_nonce": profile.proxy_session_nonce,
                        "attempts": attempt,
                        "latency_ms": int((time.perf_counter() - t0) * 1000),
                        "chain": chain_desc,
                        "exit_ip": exit_ip,
                        "location": location,
                        "timezone": tz,
                        "aligned_timezone": aligned_tz,
                        "profile": _serialize_profile(db, acc, profile, runtime).model_dump(),
                    }
                last_err = str(health.get("error") or "新 Session 出口不可达")
        except Exception as exc:
            last_err = str(exc)

        if attempt < max_attempts and rotatable:
            rotate_profile_session_nonce(db, acc, profile=profile, commit=True)

    write_log(
        db,
        "system",
        f"切换 711Proxy Session (#{profile.proxy_session_nonce}) 探测失败（共尝试 {max_attempts} 次）: {last_err}",
        level="warning",
        target=acc.email,
    )
    return {
        "ok": False,
        "rotatable": rotatable,
        "proxy_session_nonce": profile.proxy_session_nonce,
        "attempts": max_attempts,
        "latency_ms": int((time.perf_counter() - t0) * 1000),
        "chain": chain_desc or "解析失败",
        "detail": last_err or "探测失败",
        "profile": _serialize_profile(db, acc, profile, runtime).model_dump(),
    }


@router.post("/{account_id}/probe-proxy")
async def probe_profile_proxy(
    account_id: int,
    payload: BrowserProfileProbeRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    acc = db.get(Account, account_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="账号不存在")
    profile = get_or_create_profile(db, acc, commit=True)
    runtime = get_runtime_settings(db)
    override_proxy, account_hint, exit_region = resolve_account_proxy_context(db, acc, profile)

    t0 = time.perf_counter()
    chain_desc = ""
    try:
        async with open_runtime_proxy(
            runtime,
            account_proxy_url=override_proxy,
            account_hint=account_hint,
            region_override=exit_region,
        ) as (proxy_url, desc):
            chain_desc = desc
            proxies = normalize_proxy_for_curl(proxy_url)

            def _do_probe():
                try:
                    r = curl_requests.get(
                        "https://ipinfo.io/json",
                        proxies=proxies,
                        impersonate=runtime.default_impersonate or "chrome152",
                        timeout=20,
                    )
                    if r.status_code == 200:
                        return r
                except Exception:
                    pass
                return curl_requests.get(
                    "https://api.ipify.org?format=json",
                    proxies=proxies,
                    impersonate=runtime.default_impersonate or "chrome152",
                    timeout=20,
                )

            resp = await asyncio.to_thread(_do_probe)
            latency_ms = int((time.perf_counter() - t0) * 1000)
            exit_ip = None
            location = None
            tz = None
            country = None
            org = None
            try:
                j = resp.json()
                if isinstance(j, dict):
                    exit_ip = j.get("ip") or j.get("origin")
                    country = j.get("country")
                    loc_parts = [p for p in [country, j.get("region"), j.get("city")] if p]
                    location = " / ".join(loc_parts) if loc_parts else None
                    tz = j.get("timezone")
                    org = j.get("org")
            except Exception:
                exit_ip = resp.text.strip()[:64]

            aligned_tz = False
            if resp.status_code == 200:
                profile.last_exit_ip = exit_ip
                profile.last_exit_location = location
                profile.last_exit_timezone = tz
                if payload.align_timezone and tz:
                    profile.timezone_id = tz
                    aligned_tz = True
                    inferred_loc = infer_locale_for_region(country)
                    if inferred_loc:
                        profile.locale = inferred_loc
                profile.updated_at = utcnow()
                db.commit()

            return {
                "ok": resp.status_code == 200,
                "latency_ms": latency_ms,
                "chain": chain_desc,
                "exit_ip": exit_ip,
                "location": location,
                "timezone": tz,
                "org": org,
                "aligned_timezone": aligned_tz,
                "profile": _serialize_profile(db, acc, profile, runtime).model_dump(),
            }
    except Exception as exc:
        return {
            "ok": False,
            "latency_ms": int((time.perf_counter() - t0) * 1000),
            "chain": chain_desc or "解析失败",
            "detail": str(exc),
        }


@router.post("/{account_id}/open")
async def open_interactive_profile(
    account_id: int,
    payload: BrowserProfileOpenRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    active_login = (
        db.query(LoginTask)
        .filter(LoginTask.account_id == account_id, LoginTask.status.in_(["running", "needs_human"]))
        .first()
    )
    if active_login is not None:
        raise HTTPException(
            status_code=409,
            detail="该账号正在执行自动登录任务，请先在「登录队列」完成或取消后再手动打开环境窗口",
        )
    try:
        meta = await profile_browser_manager.open_profile(db, account_id, url=payload.url)
        return {"ok": True, "active_window": meta}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"启动浏览器环境失败: {exc}")


@router.post("/close")
async def close_interactive_profile() -> dict[str, bool]:
    closed = await profile_browser_manager.close_active()
    return {"ok": True, "closed": closed}


@router.post("/prune-all")
async def prune_all_profile_caches(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Losslessly slim expendable Chrome caches across all idle profiles while keeping login sessions intact."""
    skip_ids: set[int] = set()
    active_win = profile_browser_manager.get_active()
    if active_win and isinstance(active_win.get("account_id"), int):
        skip_ids.add(active_win["account_id"])
    active_tasks = (
        db.query(LoginTask.account_id)
        .filter(LoginTask.status.in_(["running", "needs_human"]))
        .all()
    )
    for (aid,) in active_tasks:
        skip_ids.add(aid)

    res = await asyncio.to_thread(prune_all_profiles, skip_account_ids=skip_ids)
    write_log(
        db,
        "system",
        f"一键精简全部浏览器缓存（保登录）：处理 {res['pruned_count']} 个环境，"
        f"释放 {res['freed_mb']:.1f} MB（{res['before_mb']:.1f} MB → {res['after_mb']:.1f} MB）",
    )
    return {"ok": True, **res}


@router.post("/{account_id}/prune-cache")
async def prune_single_profile_cache(account_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Losslessly slim expendable Chrome caches for a single account while preserving login Cookies/Storage."""
    acc = db.get(Account, account_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="账号不存在")
    if profile_browser_manager.is_account_open(account_id):
        raise HTTPException(status_code=409, detail="该账号的独立浏览器窗口正在运行，请先关闭后再精简缓存")
    active_login = (
        db.query(LoginTask)
        .filter(LoginTask.account_id == account_id, LoginTask.status.in_(["running", "needs_human"]))
        .first()
    )
    if active_login is not None:
        raise HTTPException(status_code=409, detail="该账号正在执行自动登录任务，完成后将自动精简缓存")

    res = await asyncio.to_thread(prune_profile_cache, get_profile_dir(account_id))
    write_log(
        db,
        "system",
        f"精简浏览器缓存（保登录）：释放 {res['freed_mb']:.1f} MB（{res['before_mb']:.1f} MB → {res['after_mb']:.1f} MB）",
        target=acc.email,
    )
    return {"ok": True, **res}


@router.delete("/{account_id}/cache")
async def clear_profile_cache(account_id: int, db: Session = Depends(get_db)) -> dict[str, bool]:
    acc = db.get(Account, account_id)
    if acc is None:
        raise HTTPException(status_code=404, detail="账号不存在")
    await profile_browser_manager.close_active(only_account_id=account_id)
    profile_dir = get_profile_dir(account_id)
    if profile_dir.exists():
        shutil.rmtree(profile_dir, ignore_errors=True)
    invalidate_profile_disk_stats(account_id)
    write_log(db, "system", f"已清理浏览器环境缓存 ({acc.email})", target=acc.email)
    return {"ok": True}
