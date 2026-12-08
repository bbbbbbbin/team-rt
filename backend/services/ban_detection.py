from __future__ import annotations

import re

# Explicit OpenAI account-level ban / deactivation markers.
# Carefully excludes normal token revocation (token_revoked, invalidated oauth token, invalid_grant)
# and workspace-only deactivation markers so we never confuse expired sessions or banned teams
# with a banned personal account.
_ACCOUNT_BAN_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"you do not have an account because it has been deleted or deactivated", re.I),
        "OpenAI 提示该账号已被删除或停用",
    ),
    (
        re.compile(r"(?:your\s+openai\s+account|your\s+account|this\s+account)\s+(?:has\s+been|was|is)\s+(?:deactivated|suspended|banned|disabled|terminated)", re.I),
        "OpenAI 提示账号已被封禁/停用",
    ),
    (
        re.compile(r"\b(?:user_deactivated|user_suspended|user_banned|account_suspended|account_banned|account_terminated)\b", re.I),
        "OpenAI 返回账号封禁/停用错误码",
    ),
    (
        re.compile(r"\baccount_deactivated\b", re.I),
        "OpenAI 返回 account_deactivated",
    ),
    (
        re.compile(r"account[^\n]{0,60}deleted\s+or\s+deactivated|deleted\s+or\s+deactivated[^\n]{0,40}account", re.I),
        "账号已被删除或停用",
    ),
    (
        re.compile(r"账号已被(?:封禁|停用|禁用|注销)|账户已被(?:封禁|停用|禁用)|アカウント(?:は|が)(?:無効|停止)|konto\s+wurde\s+deaktiviert|compte\s+a\s+été\s+désactivé", re.I),
        "页面提示账号已被封禁/停用",
    ),
)

_WORKSPACE_ONLY_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\b(?:deactivated_workspace|workspace_deactivated|organization_deactivated|workspace_suspended|workspace_banned)\b", re.I),
        "OpenAI 返回空间已封禁/停用错误码",
    ),
    (
        re.compile(r"(?:this\s+|your\s+|team\s+)?(?:workspace|organization)\s+(?:has\s+been|was|is)\s+(?:deactivated|suspended|banned|disabled)", re.I),
        "OpenAI 提示 Team 空间已被封禁/停用",
    ),
    (
        re.compile(r"\bdeactivated\s+workspace\b|空间已(?:封禁|停用)|工作空间已(?:封禁|停用)", re.I),
        "Team 空间已被封禁/停用",
    ),
)

_WORKSPACE_GENERIC_ACCOUNT_DEACTIVATED_RE = re.compile(
    r"\b(?:account_deactivated|account_suspended|account_banned)\b|account\s+(?:has\s+been|was|is)\s+deactivated",
    re.I,
)


def detect_workspace_banned_reason(text: str | None) -> str | None:
    """Return a concise Chinese reason if an upstream workspace API error indicates a banned/deactivated Team."""
    raw = (text or "").strip()
    if not raw:
        return None
    for pat, label in _WORKSPACE_ONLY_PATTERNS:
        if pat.search(raw):
            return label
    if _WORKSPACE_GENERIC_ACCOUNT_DEACTIVATED_RE.search(raw):
        return "OpenAI 提示该空间账户已停用/封禁"
    return None


def detect_account_banned_reason(text: str | None) -> str | None:
    """Return a concise Chinese reason if an auth/login/token error indicates the user account itself is banned."""
    raw = (text or "").strip()
    if not raw:
        return None
    # Guard: workspace-only errors must NOT wrongly flag the user's personal account as banned
    # unless an explicit personal-account deactivation sentence is also present.
    has_workspace_only = any(pat.search(raw) for pat, _ in _WORKSPACE_ONLY_PATTERNS)
    if has_workspace_only:
        if not re.search(
            r"you do not have an account|your\s+openai\s+account|user_deactivated|user_suspended",
            raw,
            re.I,
        ):
            return None
    for pat, label in _ACCOUNT_BAN_PATTERNS:
        if pat.search(raw):
            return label
    return None
