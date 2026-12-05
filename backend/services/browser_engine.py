from __future__ import annotations

import asyncio
import importlib.util
import logging
import os
from typing import Any

logger = logging.getLogger(__name__)

# CloakBrowser is opt-in so an install without the extra binary/licence keeps
# working exactly as before. docker-compose.prod.yml sets this to "true".
CLOAK_ENABLED_ENV = "CLOAKBROWSER_ENABLED"
_TRUTHY = {"1", "true", "yes", "on"}


def cloak_requested() -> bool:
    return (os.environ.get(CLOAK_ENABLED_ENV) or "").strip().lower() in _TRUTHY


def cloak_installed() -> bool:
    try:
        return importlib.util.find_spec("cloakbrowser") is not None
    except (ImportError, ValueError):
        return False


def use_cloak_browser() -> bool:
    """True when CloakBrowser is enabled and importable."""
    return cloak_requested() and cloak_installed()


def cloak_unavailable_reason() -> str:
    if not cloak_requested():
        return f"{CLOAK_ENABLED_ENV} 未开启"
    if not cloak_installed():
        return "未安装 cloakbrowser"
    return ""


async def ensure_cloak_binary() -> str:
    """Return the patched Chromium path, validating the licence / downloading once.

    First call may download ~200 MB; later calls hit the local cache under
    ~/.cloakbrowser. It is blocking, so keep it off the event loop.
    """
    from cloakbrowser.download import ensure_binary

    return await asyncio.to_thread(ensure_binary)


async def launch_cloak_context(
    profile_dir: str,
    *,
    headless: bool,
    proxy_url: str | None,
    args: list[str] | None,
    timezone_id: str | None,
    locale: str | None,
    color_scheme: str | None,
) -> Any:
    """Launch the patched Chromium with a persistent profile.

    Mirrors ``playwright.chromium.launch_persistent_context`` but routes the
    fingerprint through CloakBrowser's binary flags. Timezone/locale are passed
    as *dedicated params* (binary flags, not CDP emulation) so the spoofed
    identity stays coherent.
    """
    from cloakbrowser.browser import launch_persistent_context_async

    return await launch_persistent_context_async(
        profile_dir,
        headless=headless,
        proxy=(proxy_url or None),
        args=args,
        timezone=timezone_id,
        locale=locale,
        color_scheme=color_scheme,
        viewport=None,  # real window geometry in headed mode, no emulated viewport
    )


def cloak_spawn_args(
    *,
    profile_dir: str,
    extra_args: list[str],
    timezone_id: str | None,
    locale: str | None,
) -> list[str]:
    """Build the same patched-browser flags used by the automation path.

    Used by the noVNC ``open_profile`` path so a manually opened profile has the
    same fingerprint seed, platform, timezone and locale as an automated login.
    """
    from cloakbrowser.browser import build_args
    from cloakbrowser.config import persistent_seed_args

    # Pin (or reuse) <profile>/.cloakbrowser-seed: the identity must stay stable
    # across logins. A random seed per launch would look like a brand-new device
    # every time, which is worse than no spoofing at all.
    seeded = persistent_seed_args(profile_dir, True, list(extra_args))
    return build_args(
        True,
        seeded,
        timezone=timezone_id,
        locale=locale,
        headless=False,
    )
