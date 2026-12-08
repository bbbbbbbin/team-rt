from __future__ import annotations

import asyncio
import glob
import os
import random
import shutil
import time
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.crypto import dt_to_iso, utcnow
from backend.models import Account, BrowserProfile, LoginTask
from backend.services.browser_engine import (
    cloak_spawn_args,
    ensure_cloak_binary,
    use_cloak_browser,
)
from backend.services.proxy_chain import LocalProxyChainRelay
from backend.services.settings_service import (
    build_account_proxy_hint,
    build_proxy_hops,
    can_rotate_account_proxy,
    get_runtime_settings,
    normalize_proxy_for_curl,
    resolve_account_proxy_context,
    write_log,
)

# Common realistic desktop viewports that fit comfortably in noVNC (1440x900)
DESKTOP_VIEWPORT_PRESETS: list[tuple[int, int]] = [
    (1280, 820),
    (1366, 768),
    (1440, 900),
    (1280, 800),
    (1360, 768),
    (1400, 840),
]

REGION_PROFILES: dict[str, tuple[list[str], str]] = {
    "US": (
        ["America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles"],
        "en-US",
    ),
    "GB": (["Europe/London"], "en-GB"),
    "UK": (["Europe/London"], "en-GB"),
    "CA": (["America/Toronto", "America/Vancouver"], "en-CA"),
    "JP": (["Asia/Tokyo"], "ja-JP"),
    "SG": (["Asia/Singapore"], "en-SG"),
    "DE": (["Europe/Berlin"], "de-DE"),
    "FR": (["Europe/Paris"], "fr-FR"),
    "HK": (["Asia/Hong_Kong"], "zh-HK"),
    "TW": (["Asia/Taipei"], "zh-TW"),
    "AU": (["Australia/Sydney", "Australia/Melbourne"], "en-AU"),
}


_BIN_CACHE_TTL_SEC = 60.0
_CHROME_BIN_CACHE: tuple[float, str | None] | None = None
_CHROMIUM_BIN_CACHE: tuple[float, str | None] | None = None
_DISK_STATS_TTL_SEC = 60.0
_DISK_STATS_CACHE: dict[str, tuple[float, bool, float]] = {}


def detect_chrome_executable() -> str | None:
    """Locate official Google Chrome Stable binary if installed on the host/container."""
    global _CHROME_BIN_CACHE
    now = time.monotonic()
    if _CHROME_BIN_CACHE is not None and (now - _CHROME_BIN_CACHE[0]) < _BIN_CACHE_TTL_SEC:
        return _CHROME_BIN_CACHE[1]

    found_path: str | None = None
    for name in ("google-chrome", "google-chrome-stable"):
        found = shutil.which(name)
        if found:
            found_path = found
            break

    if found_path is None:
        candidates = [
            "/usr/bin/google-chrome",
            "/usr/bin/google-chrome-stable",
            "/opt/google/chrome/chrome",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        ]
        for path in candidates:
            if os.path.isfile(path):
                found_path = path
                break

    _CHROME_BIN_CACHE = (now, found_path)
    return found_path


def detect_chromium_executable() -> str | None:
    """Locate Playwright-bundled Chromium or system Chromium binary."""
    global _CHROMIUM_BIN_CACHE
    now = time.monotonic()
    if _CHROMIUM_BIN_CACHE is not None and (now - _CHROMIUM_BIN_CACHE[0]) < _BIN_CACHE_TTL_SEC:
        return _CHROMIUM_BIN_CACHE[1]

    found_path: str | None = None
    for name in ("chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            found_path = found
            break

    if found_path is None:
        pw_patterns = [
            "/ms-playwright/chromium-*/chrome-linux/chrome",
            str(Path.home() / ".cache" / "ms-playwright" / "chromium-*" / "chrome-linux" / "chrome"),
            str(Path.home() / "AppData" / "Local" / "ms-playwright" / "chromium-*" / "chrome-win" / "chrome.exe"),
        ]
        for pattern in pw_patterns:
            matches = sorted(glob.glob(pattern), reverse=True)
            for m in matches:
                if os.path.isfile(m):
                    found_path = m
                    break
            if found_path is not None:
                break

    _CHROMIUM_BIN_CACHE = (now, found_path)
    return found_path


# Non-intrusive Chromium/Chrome launch flags that prevent multi-hundred-MB
# background component/model downloads and bound HTTP/media caches without
# touching web-facing fingerprint or auth/cookie persistence.
SLIM_BROWSER_ARGS: tuple[str, ...] = (
    "--disable-component-update",
    "--disable-background-networking",
    "--disk-cache-size=10485760",
    "--media-cache-size=1048576",
    "--disable-crash-reporter",
    "--no-crash-upload",
    "--metrics-recording-only",
    "--disable-sync",
)

# Chrome 137+ disables the SwiftShader WebGL fallback by default on GPU-less
# Linux hosts, leaving WebGL unavailable (a strong headless/VM signal).
# Restore the software renderer so WebGL / WebGL2 behave like a normal desktop.
WEBGL_BROWSER_ARGS: tuple[str, ...] = (
    "--enable-unsafe-swiftshader",
)

# Expendable Chrome root-level component downloads, telemetry & shader caches.
# NEVER includes Local State or Default/ auth/storage directories.
_PRUNABLE_ROOT_ITEMS: tuple[str, ...] = (
    "optimization_guide_model_store",
    "component_crx_cache",
    "WasmTtsEngine",
    "CertificateRevocation",
    "BrowserMetrics",
    "BrowserMetrics-spare.pma",
    "Safe Browsing",
    "OnDeviceHeadSuggestModel",
    "ActorSafetyLists",
    "hyphen-data",
    "ZxcvbnData",
    "Dictionaries",
    "Subresource Filter",
    "WidevineCdm",
    "Crashpad",
    "GrShaderCache",
    "GraphiteDawnCache",
    "ShaderCache",
    "Crowd Deny",
    "MEIPreload",
    "OriginTrials",
    "PKIMetadata",
    "PrivacySandboxAttestationsPreloaded",
    "ProbabilisticRevealTokenRegistry",
    "SafetyTips",
    "SSLErrorAssistant",
    "ThirdPartyModuleList64",
    "TrustTokenKeyCommitments",
    "FileTypePolicies",
    "MediaFoundationWidevineCdm",
    "AmountExtractionHeuristicRegexes",
    "AutofillStates",
    "DesktopSharingHub",
    "FirstPartySetsPreloaded",
    "InterventionPolicyDatabase",
    "OpenCookieDatabase",
    "TpcdMetadata",
    "SingletonLock",
    "SingletonSocket",
    "SingletonCookie",
)

# Expendable caches inside Default/ (strictly preserves Cookies, Local Storage,
# Session Storage, IndexedDB, Storage, Preferences, Login Data, Web Data, etc.).
_PRUNABLE_DEFAULT_ITEMS: tuple[str, ...] = (
    "Cache",
    "Code Cache",
    "GPUCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "Shared Dictionary",
    "GrShaderCache",
    "GraphiteDawnCache",
    "ShaderCache",
    "Service Worker/CacheStorage",
    "Service Worker/ScriptCache",
    "Application Cache",
    "Blob_Storage",
    "Media Cache",
    "VideoDecodeStats",
    "Site Characteristics Database",
    "optimization_guide_hint_cache_store",
    "optimization_guide_model_metadata_store",
)


def _dir_size_bytes(path: Path) -> int:
    if not path.exists():
        return 0
    if path.is_file() or path.is_symlink():
        try:
            return 0 if path.is_symlink() else path.stat().st_size
        except OSError:
            return 0
    total = 0
    try:
        for root, _dirs, files in os.walk(path):
            for fname in files:
                fpath = os.path.join(root, fname)
                try:
                    if not os.path.islink(fpath):
                        total += os.path.getsize(fpath)
                except OSError:
                    pass
    except OSError:
        pass
    return total


def get_profile_dir(account_id: int) -> Path:
    return get_settings().data_path / "profiles" / f"acc_{account_id}"


def clean_singleton_locks(profile_dir: Path) -> None:
    """Remove stale Chromium Singleton lock files left after container restarts or crashes."""
    for lock_name in ("SingletonLock", "SingletonSocket", "SingletonCookie"):
        p = profile_dir / lock_name
        try:
            if p.exists() or p.is_symlink():
                p.unlink()
        except Exception:
            pass


def prune_profile_cache(profile_dir: Path) -> dict[str, Any]:
    """
    Losslessly slim a persistent Chrome/Chromium profile directory by removing only
    re-downloadable static caches, shader caches, telemetry, and background component
    models. Strictly preserves Cookies, Local Storage, Session Storage, IndexedDB,
    Preferences, and Local State so login sessions & Cloudflare trust remain intact.
    """
    if not profile_dir.exists():
        return {"before_mb": 0.0, "after_mb": 0.0, "freed_mb": 0.0, "removed_items": 0}

    before_bytes = _dir_size_bytes(profile_dir)
    removed = 0

    def _remove_target(target: Path) -> None:
        nonlocal removed
        try:
            if target.is_symlink() or target.is_file():
                target.unlink(missing_ok=True)
                removed += 1
            elif target.is_dir():
                shutil.rmtree(target, ignore_errors=True)
                removed += 1
        except Exception:
            pass

    for name in _PRUNABLE_ROOT_ITEMS:
        _remove_target(profile_dir / name)

    default_dir = profile_dir / "Default"
    if default_dir.is_dir():
        for rel in _PRUNABLE_DEFAULT_ITEMS:
            _remove_target(default_dir / rel)

    after_bytes = _dir_size_bytes(profile_dir)
    _DISK_STATS_CACHE[str(profile_dir)] = (time.monotonic(), profile_dir.exists(), round(after_bytes / (1024 * 1024), 2))
    freed_bytes = max(0, before_bytes - after_bytes)
    return {
        "before_mb": round(before_bytes / (1024 * 1024), 2),
        "after_mb": round(after_bytes / (1024 * 1024), 2),
        "freed_mb": round(freed_bytes / (1024 * 1024), 2),
        "removed_items": removed,
    }


def prune_all_profiles(*, skip_account_ids: set[int] | None = None) -> dict[str, Any]:
    """Prune expendable caches across all acc_* profile directories on disk."""
    base = get_settings().data_path / "profiles"
    skip = skip_account_ids or set()
    if not base.exists():
        return {
            "pruned_count": 0,
            "skipped_count": 0,
            "before_mb": 0.0,
            "after_mb": 0.0,
            "freed_mb": 0.0,
        }

    pruned_count = 0
    skipped_count = 0
    before_mb = 0.0
    after_mb = 0.0

    for entry in sorted(base.iterdir()):
        if not entry.is_dir() or not entry.name.startswith("acc_"):
            continue
        aid_str = entry.name[4:]
        if aid_str.isdigit() and int(aid_str) in skip:
            skipped_count += 1
            sz = round(_dir_size_bytes(entry) / (1024 * 1024), 2)
            before_mb += sz
            after_mb += sz
            continue
        res = prune_profile_cache(entry)
        pruned_count += 1
        before_mb += res["before_mb"]
        after_mb += res["after_mb"]

    return {
        "pruned_count": pruned_count,
        "skipped_count": skipped_count,
        "before_mb": round(before_mb, 2),
        "after_mb": round(after_mb, 2),
        "freed_mb": round(max(0.0, before_mb - after_mb), 2),
    }


def invalidate_profile_disk_stats(account_id: int | None = None) -> None:
    """Clear cached disk size stats for one profile or all profiles."""
    if account_id is None:
        _DISK_STATS_CACHE.clear()
        return
    _DISK_STATS_CACHE.pop(str(get_profile_dir(account_id)), None)


def get_profile_disk_stats(account_id: int, *, force_refresh: bool = False) -> tuple[bool, float]:
    """Return (dir_exists, size_in_mb) for an account's persistent browser profile directory.

    Cached for 60s per profile path so listing 200+ profiles does not synchronously
    os.walk tens of thousands of Chromium files on every request.
    """
    d = get_profile_dir(account_id)
    key = str(d)
    now = time.monotonic()
    if not force_refresh:
        cached = _DISK_STATS_CACHE.get(key)
        if cached is not None and (now - cached[0]) < _DISK_STATS_TTL_SEC:
            return cached[1], cached[2]
    if not d.exists():
        _DISK_STATS_CACHE[key] = (now, False, 0.0)
        return False, 0.0
    size_mb = round(_dir_size_bytes(d) / (1024 * 1024), 2)
    _DISK_STATS_CACHE[key] = (now, True, size_mb)
    return True, size_mb


def infer_locale_for_region(country_code: str | None) -> str | None:
    if not country_code:
        return None
    entry = REGION_PROFILES.get(country_code.strip().upper())
    return entry[1] if entry else None


async def probe_exit_health(
    proxy_url: str | None,
    impersonate: str = "chrome152",
    timeout: int = 12,
) -> dict[str, Any]:
    """Probe proxy tunnel health & exit geo through the exact exit proxy the browser will use.

    Returns ``{"ok": bool, "geo": dict | None, "error": str | None}``.
    - Tries ``ipinfo.io/json`` first to get exit IP + timezone + country.
    - Falls back to ``api.ipify.org`` / ``cloudflare.com/cdn-cgi/trace`` when ``ipinfo.io``
      returns non-200 (e.g. HTTP 429 rate-limit) or fails, so a healthy residential IP is
      never falsely discarded due to an upstream IP-info hiccup.
    """
    if not proxy_url:
        return {"ok": True, "geo": None, "error": None}
    proxies = normalize_proxy_for_curl(proxy_url)
    if not proxies:
        return {"ok": True, "geo": None, "error": None}

    def _fetch() -> dict[str, Any]:
        from curl_cffi import requests as curl_requests

        last_err: str | None = None
        imp = impersonate or "chrome152"
        # 1. Primary: ipinfo.io (provides IP + timezone + country)
        try:
            resp = curl_requests.get(
                "https://ipinfo.io/json",
                proxies=proxies,
                impersonate=imp,
                timeout=timeout,
            )
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, dict) and data.get("ip"):
                    return {"ok": True, "geo": data, "error": None}
            elif resp.status_code in {407, 502, 503, 504}:
                last_err = f"HTTP {resp.status_code}"
            else:
                # Non-proxy HTTP status (e.g. 429 rate-limit from ipinfo.io): tunnel works!
                last_err = f"ipinfo HTTP {resp.status_code}"
        except Exception as exc:
            last_err = str(exc)

        # 2. Fallback: cloudflare trace (fast, global, no rate-limit, confirms HTTPS CONNECT)
        try:
            resp2 = curl_requests.get(
                "https://cloudflare.com/cdn-cgi/trace",
                proxies=proxies,
                impersonate=imp,
                timeout=min(timeout, 10),
            )
            if resp2.status_code == 200:
                kv: dict[str, str] = {}
                for ln in (resp2.text or "").splitlines():
                    if "=" in ln:
                        k, v = ln.split("=", 1)
                        kv[k.strip()] = v.strip()
                geo_fallback: dict[str, Any] = {}
                if kv.get("ip"):
                    geo_fallback["ip"] = kv["ip"]
                if kv.get("loc"):
                    geo_fallback["country"] = kv["loc"]
                return {"ok": True, "geo": geo_fallback or None, "error": None}
            last_err = f"cloudflare trace HTTP {resp2.status_code}"
        except Exception as exc:
            last_err = str(exc)

        # 3. Last fallback: api.ipify.org
        try:
            resp3 = curl_requests.get(
                "https://api.ipify.org?format=json",
                proxies=proxies,
                impersonate=imp,
                timeout=min(timeout, 10),
            )
            if resp3.status_code == 200:
                d3 = resp3.json()
                if isinstance(d3, dict) and d3.get("ip"):
                    return {"ok": True, "geo": {"ip": d3["ip"]}, "error": None}
            last_err = f"ipify HTTP {resp3.status_code}"
        except Exception as exc:
            last_err = str(exc)

        return {"ok": False, "geo": None, "error": last_err or "代理出口连接失败"}

    try:
        return await asyncio.to_thread(_fetch)
    except Exception as exc:
        return {"ok": False, "geo": None, "error": str(exc)}


async def probe_exit_geo(proxy_url: str | None, impersonate: str = "chrome152") -> dict[str, Any] | None:
    """Probe ipinfo through the exact exit proxy the browser will use.

    Used to keep the browser timezone/locale aligned with the real exit IP,
    which is one of the strongest anti-bot consistency signals.
    """
    res = await probe_exit_health(proxy_url, impersonate=impersonate)
    geo = res.get("geo")
    return geo if isinstance(geo, dict) else None


def rotate_profile_session_nonce(
    db: Session,
    account: Account,
    *,
    profile: BrowserProfile | None = None,
    commit: bool = True,
) -> BrowserProfile:
    """Increment an account's proxy session nonce so {acct_session8} gets a fresh 711Proxy IP."""
    prof = profile or get_or_create_profile(db, account, commit=False)
    prof.proxy_session_nonce = int(getattr(prof, "proxy_session_nonce", 0) or 0) + 1
    prof.last_exit_ip = None
    prof.last_exit_location = None
    prof.last_exit_timezone = None
    prof.updated_at = utcnow()
    if commit:
        db.commit()
        db.refresh(prof)
    return prof


def apply_geo_to_profile(profile: BrowserProfile, geo: dict[str, Any]) -> bool:
    """Align profile timezone/locale and last-exit fields with a probe result.

    Returns True when the timezone was changed.
    """
    tz = str(geo.get("timezone") or "").strip()
    country = str(geo.get("country") or "").strip().upper()
    tz_changed = bool(tz) and tz != (profile.timezone_id or "")
    if tz_changed:
        profile.timezone_id = tz
    locale = infer_locale_for_region(country) if country else None
    if locale and locale != (profile.locale or ""):
        profile.locale = locale
    if geo.get("ip"):
        profile.last_exit_ip = str(geo["ip"])
    parts = [str(p) for p in (geo.get("country"), geo.get("region"), geo.get("city")) if p]
    if parts:
        profile.last_exit_location = " / ".join(parts)
    if tz:
        profile.last_exit_timezone = tz
    return tz_changed


def get_or_create_profile(db: Session, account: Account, *, commit: bool = True) -> BrowserProfile:
    """Fetch an account's BrowserProfile or create one with clean varied desktop defaults."""
    existing = db.query(BrowserProfile).filter(BrowserProfile.account_id == account.id).first()
    if existing is not None:
        return existing

    vp_w, vp_h = DESKTOP_VIEWPORT_PRESETS[account.id % len(DESKTOP_VIEWPORT_PRESETS)]
    us_tzs, us_locale = REGION_PROFILES["US"]
    tz = us_tzs[account.id % len(us_tzs)]
    prefix = account.email.split("@")[0][:24]
    default_engine = "chrome" if detect_chrome_executable() else "chromium"

    profile = BrowserProfile(
        account_id=account.id,
        profile_name=f"Env-{prefix}",
        engine=default_engine,
        viewport_width=vp_w,
        viewport_height=vp_h,
        device_scale_factor=1,
        timezone_id=tz,
        locale=us_locale,
        color_scheme="light",
    )
    db.add(profile)
    db.flush()
    if commit:
        db.commit()
        db.refresh(profile)
    return profile


def randomize_profile(
    profile: BrowserProfile,
    *,
    region: str | None = None,
    engine: str | None = None,
) -> BrowserProfile:
    """Assign a fresh realistic desktop viewport, timezone, locale, and color scheme."""
    vp_w, vp_h = random.choice(DESKTOP_VIEWPORT_PRESETS)
    # A pinned exit country wins so the browser timezone/locale never disagrees
    # with the proxy's region-XX; otherwise fall back to the requested region.
    reg_key = ((profile.exit_region or region or "US")).strip().upper()
    tzs, loc = REGION_PROFILES.get(reg_key, REGION_PROFILES["US"])

    profile.viewport_width = vp_w
    profile.viewport_height = vp_h
    profile.timezone_id = random.choice(tzs)
    profile.locale = loc
    profile.color_scheme = random.choice(["light", "light", "dark"])
    # Keep user_agent native (None) so UA matches the actual browser binary & Client Hints
    profile.user_agent = None
    if engine in {"chrome", "chromium", "cdp"}:
        profile.engine = engine
    profile.updated_at = utcnow()
    return profile


class InteractiveBrowserManager:
    """
    Launches a standalone, unmodified Google Chrome / Chromium window on noVNC (DISPLAY=:99)
    bound to a specific account's persistent profile directory, timezone, locale, window size,
    and per-account sticky proxy (via LocalProxyChainRelay so Chrome never prompts for proxy auth).
    Enforces a single-window mutex suitable for 2c2g VPS resources.
    """

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._proc: asyncio.subprocess.Process | None = None
        self._relay: LocalProxyChainRelay | None = None
        self._active_meta: dict[str, Any] | None = None
        self._watcher_task: asyncio.Task[None] | None = None

    def get_active(self) -> dict[str, Any] | None:
        if self._proc is None or self._proc.returncode is not None:
            return None
        return dict(self._active_meta) if self._active_meta else None

    def is_account_open(self, account_id: int) -> bool:
        active = self.get_active()
        return bool(active and active.get("account_id") == account_id)

    async def open_profile(
        self,
        db: Session,
        account_id: int,
        *,
        url: str = "https://chatgpt.com/",
    ) -> dict[str, Any]:
        target_url = (url or "https://chatgpt.com/").strip()
        if not target_url.startswith(("http://", "https://")):
            raise ValueError("打开的初始网址必须以 http:// 或 https:// 开头")

        account = db.get(Account, account_id)
        if account is None:
            raise ValueError(f"账号 ID={account_id} 不存在")
        profile = get_or_create_profile(db, account, commit=True)

        if profile.engine == "cdp":
            raise ValueError("当前环境引擎设为外部 CDP，请在外部指纹浏览器中打开，或将引擎切换为 Chrome / Chromium")

        use_cloak = use_cloak_browser()
        if use_cloak:
            # Free CloakBrowser licences allow one concurrent browser. The login
            # worker is sequential and closes any noVNC window first, so the only
            # conflict is a manual open requested while a login task is running.
            running = (
                db.query(LoginTask)
                .filter(LoginTask.status.in_(["running", "needs_human"]))
                .count()
            )
            if running:
                raise ValueError(
                    "自动登录任务正在使用浏览器；CloakBrowser 免费版仅允许 1 个并发实例，"
                    "请等待当前任务结束后再打开环境"
                )
            try:
                exe = await ensure_cloak_binary()
            except Exception as exc:
                raise RuntimeError(f"CloakBrowser 不可用：{exc}") from exc
        else:
            exe = (
                detect_chrome_executable() or detect_chromium_executable()
                if profile.engine == "chrome"
                else detect_chromium_executable() or detect_chrome_executable()
            )
            if not exe:
                raise RuntimeError("服务器未检测到可用的 Chrome / Chromium 可执行文件")

        runtime = get_runtime_settings(db)
        effective_override, account_hint, exit_region = resolve_account_proxy_context(db, account, profile)
        rotatable = can_rotate_account_proxy(runtime, effective_override)
        hops = await build_proxy_hops(
            runtime,
            account_proxy_url=effective_override,
            account_hint=account_hint,
            region_override=exit_region,
        )

        async with self._lock:
            await self._close_locked()

            relay: LocalProxyChainRelay | None = None
            proxy_arg: str | None = None
            chain_desc = "直连"
            geo: dict[str, Any] | None = None
            if hops:
                relay = LocalProxyChainRelay(hops)
                proxy_arg = await relay.start()
                chain_desc = " → ".join(h.masked_url for h in hops)

            # Keep the native Chrome window's timezone consistent with the real
            # exit IP, and automatically rotate dead 711Proxy sessions before launch.
            if proxy_arg:
                max_attempts = 3 if rotatable else 1
                for attempt in range(1, max_attempts + 1):
                    health = await probe_exit_health(proxy_arg, impersonate=runtime.default_impersonate)
                    if health.get("ok"):
                        geo = health.get("geo")
                        if geo:
                            apply_geo_to_profile(profile, geo)
                            profile.updated_at = utcnow()
                            db.commit()
                        break
                    if attempt < max_attempts and rotatable:
                        rotate_profile_session_nonce(db, account, profile=profile, commit=True)
                        new_hint = build_account_proxy_hint(account.email, profile.proxy_session_nonce)
                        new_hops = await build_proxy_hops(
                            runtime,
                            account_proxy_url=effective_override,
                            account_hint=new_hint,
                            region_override=exit_region,
                        )
                        if relay is not None and new_hops:
                            relay.hops = new_hops
                            chain_desc = " → ".join(h.masked_url for h in new_hops)
                        write_log(
                            db,
                            "system",
                            f"打开环境前探测代理失败（{health.get('error')}），已自动切换 711 Session (#{profile.proxy_session_nonce})",
                            level="warning",
                            target=account.email,
                        )

            profile_dir = get_profile_dir(account.id)
            profile_dir.mkdir(parents=True, exist_ok=True)
            clean_singleton_locks(profile_dir)

            env = dict(os.environ)
            if profile.timezone_id:
                env["TZ"] = profile.timezone_id
            if profile.locale and os.name != "nt":
                env["LANG"] = f"{profile.locale.replace('-', '_')}.UTF-8"

            if use_cloak:
                extra_args = [
                    f"--window-size={profile.viewport_width},{profile.viewport_height}",
                    "--window-position=0,0",
                    "--no-first-run",
                    "--no-default-browser-check",
                    *SLIM_BROWSER_ARGS,
                ]
                if proxy_arg:
                    extra_args.append(f"--proxy-server={proxy_arg}")
                    extra_args.append("--proxy-bypass-list=localhost;127.0.0.1;::1")
                if geo and geo.get("ip"):
                    extra_args.append(f"--fingerprint-webrtc-ip={geo['ip']}")
                if get_settings().running_in_docker:
                    extra_args.append("--disable-dev-shm-usage")
                args = [
                    exe,
                    f"--user-data-dir={profile_dir}",
                    *cloak_spawn_args(
                        profile_dir=str(profile_dir),
                        extra_args=extra_args,
                        timezone_id=profile.timezone_id,
                        locale=profile.locale,
                    ),
                    target_url,
                ]
            else:
                args = [
                    exe,
                    f"--user-data-dir={profile_dir}",
                    f"--window-size={profile.viewport_width},{profile.viewport_height}",
                    "--window-position=0,0",
                    f"--lang={profile.locale or 'en-US'}",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--disable-blink-features=AutomationControlled",
                    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                    *WEBGL_BROWSER_ARGS,
                    *SLIM_BROWSER_ARGS,
                ]
                if get_settings().running_in_docker:
                    args.extend(["--no-sandbox", "--disable-dev-shm-usage"])
                if proxy_arg:
                    args.append(f"--proxy-server={proxy_arg}")
                    args.append("--proxy-bypass-list=localhost;127.0.0.1;::1")
                args.append(target_url)

            try:
                proc = await asyncio.create_subprocess_exec(
                    *args,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                    env=env,
                )
            except Exception:
                if relay is not None:
                    await relay.stop()
                raise

            self._proc = proc
            self._relay = relay
            self._active_meta = {
                "account_id": account.id,
                "email": account.email,
                "profile_name": profile.profile_name,
                "engine": "cloak" if use_cloak else ("chrome" if "google-chrome" in exe.lower() or "chrome.exe" in exe.lower() else "chromium"),
                "pid": proc.pid,
                "url": target_url,
                "proxy_chain": chain_desc,
                "started_at": dt_to_iso(utcnow()),
            }
            self._watcher_task = asyncio.create_task(self._watch_exit(proc, relay, account.id))

        profile.last_used_at = utcnow()
        db.commit()
        write_log(
            db,
            "system",
            f"已在 noVNC 打开独立浏览器环境 [{profile.profile_name}]（通道: {chain_desc}）",
            target=account.email,
        )
        return dict(self._active_meta)

    async def _watch_exit(
        self,
        proc: asyncio.subprocess.Process,
        relay: LocalProxyChainRelay | None,
        account_id: int,
    ) -> None:
        cancelled = False
        try:
            await proc.wait()
        except asyncio.CancelledError:
            cancelled = True
            return
        except Exception:
            pass
        finally:
            if not cancelled:
                async with self._lock:
                    if self._proc is proc:
                        self._proc = None
                        self._active_meta = None
                        self._relay = None
                if relay is not None:
                    try:
                        await relay.stop()
                    except Exception:
                        pass
                try:
                    await asyncio.to_thread(prune_profile_cache, get_profile_dir(account_id))
                except Exception:
                    pass

    async def _close_locked(self) -> bool:
        proc = self._proc
        relay = self._relay
        watcher = self._watcher_task
        closed_account_id = self._active_meta.get("account_id") if self._active_meta else None
        self._proc = None
        self._relay = None
        self._active_meta = None
        self._watcher_task = None

        if watcher is not None and not watcher.done():
            watcher.cancel()

        had_proc = proc is not None and proc.returncode is None
        if proc is not None and proc.returncode is None:
            try:
                proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=4.0)
                except asyncio.TimeoutError:
                    proc.kill()
                    await proc.wait()
            except Exception:
                pass
        if relay is not None:
            try:
                await relay.stop()
            except Exception:
                pass
        if had_proc and isinstance(closed_account_id, int):
            try:
                await asyncio.to_thread(prune_profile_cache, get_profile_dir(closed_account_id))
            except Exception:
                pass
        return had_proc

    async def close_active(self, *, only_account_id: int | None = None) -> bool:
        async with self._lock:
            if only_account_id is not None:
                if not self._active_meta or self._active_meta.get("account_id") != only_account_id:
                    return False
            return await self._close_locked()


profile_browser_manager = InteractiveBrowserManager()
