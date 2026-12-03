from __future__ import annotations

import asyncio
import glob
import os
import random
import shutil
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.crypto import dt_to_iso, utcnow
from backend.models import Account, BrowserProfile
from backend.services.proxy_chain import LocalProxyChainRelay
from backend.services.settings_service import (
    build_proxy_hops,
    get_runtime_settings,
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


def detect_chrome_executable() -> str | None:
    """Locate official Google Chrome Stable binary if installed on the host/container."""
    for name in ("google-chrome", "google-chrome-stable"):
        found = shutil.which(name)
        if found:
            return found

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
            return path
    return None


def detect_chromium_executable() -> str | None:
    """Locate Playwright-bundled Chromium or system Chromium binary."""
    for name in ("chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return found

    pw_patterns = [
        "/ms-playwright/chromium-*/chrome-linux/chrome",
        str(Path.home() / ".cache" / "ms-playwright" / "chromium-*" / "chrome-linux" / "chrome"),
        str(Path.home() / "AppData" / "Local" / "ms-playwright" / "chromium-*" / "chrome-win" / "chrome.exe"),
    ]
    for pattern in pw_patterns:
        matches = sorted(glob.glob(pattern), reverse=True)
        for m in matches:
            if os.path.isfile(m):
                return m
    return None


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


def get_profile_disk_stats(account_id: int) -> tuple[bool, float]:
    """Return (dir_exists, size_in_mb) for an account's persistent browser profile directory."""
    d = get_profile_dir(account_id)
    if not d.exists():
        return False, 0.0
    total = 0
    try:
        for root, _dirs, files in os.walk(d):
            for fname in files:
                fpath = os.path.join(root, fname)
                try:
                    if not os.path.islink(fpath):
                        total += os.path.getsize(fpath)
                except OSError:
                    pass
    except OSError:
        pass
    return True, round(total / (1024 * 1024), 2)


def infer_locale_for_region(country_code: str | None) -> str | None:
    if not country_code:
        return None
    entry = REGION_PROFILES.get(country_code.strip().upper())
    return entry[1] if entry else None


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
    reg_key = (region or "US").strip().upper()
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

        exe = (
            detect_chrome_executable() or detect_chromium_executable()
            if profile.engine == "chrome"
            else detect_chromium_executable() or detect_chrome_executable()
        )
        if not exe:
            raise RuntimeError("服务器未检测到可用的 Chrome / Chromium 可执行文件")

        runtime = get_runtime_settings(db)
        effective_override = (profile.proxy_override or "").strip() or account.proxy_url
        hops = await build_proxy_hops(
            runtime,
            account_proxy_url=effective_override,
            account_hint=account.email.split("@")[0],
        )

        async with self._lock:
            await self._close_locked()

            relay: LocalProxyChainRelay | None = None
            proxy_arg: str | None = None
            chain_desc = "直连"
            if hops:
                relay = LocalProxyChainRelay(hops)
                proxy_arg = await relay.start()
                chain_desc = " → ".join(h.masked_url for h in hops)

            profile_dir = get_profile_dir(account.id)
            profile_dir.mkdir(parents=True, exist_ok=True)
            clean_singleton_locks(profile_dir)

            env = dict(os.environ)
            if profile.timezone_id:
                env["TZ"] = profile.timezone_id
            if profile.locale and os.name != "nt":
                env["LANG"] = f"{profile.locale.replace('-', '_')}.UTF-8"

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
                "engine": "chrome" if "google-chrome" in exe.lower() or "chrome.exe" in exe.lower() else "chromium",
                "pid": proc.pid,
                "url": target_url,
                "proxy_chain": chain_desc,
                "started_at": dt_to_iso(utcnow()),
            }
            self._watcher_task = asyncio.create_task(self._watch_exit(proc, relay))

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
    ) -> None:
        try:
            await proc.wait()
        except asyncio.CancelledError:
            return
        except Exception:
            pass
        finally:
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

    async def _close_locked(self) -> bool:
        proc = self._proc
        relay = self._relay
        watcher = self._watcher_task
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
        return had_proc

    async def close_active(self, *, only_account_id: int | None = None) -> bool:
        async with self._lock:
            if only_account_id is not None:
                if not self._active_meta or self._active_meta.get("account_id") != only_account_id:
                    return False
            return await self._close_locked()


profile_browser_manager = InteractiveBrowserManager()
