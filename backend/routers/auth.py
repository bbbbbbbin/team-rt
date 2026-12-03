from __future__ import annotations

import hashlib
import hmac

from fastapi import APIRouter, Cookie, Depends, HTTPException, Response, status

from backend.config import get_settings
from backend.schemas import AdminLoginRequest
from backend.version import get_build_info

router = APIRouter(prefix="/api/auth", tags=["auth"])
COOKIE_NAME = "team_rt_admin"


def _compute_session_token(password: str, secret_key: str) -> str:
    return hmac.new(
        secret_key.encode("utf-8"),
        f"team-rt-admin:{password}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def is_admin_authenticated(cookie_val: str | None) -> bool:
    settings = get_settings()
    if not settings.admin_password.strip():
        return True
    if not cookie_val:
        return False
    expected = _compute_session_token(settings.admin_password.strip(), settings.resolve_secret_key())
    return hmac.compare_digest(cookie_val, expected)


def require_admin(team_rt_admin: str | None = Cookie(default=None, alias=COOKIE_NAME)) -> None:
    if not is_admin_authenticated(team_rt_admin):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="需要管理员密码登录",
        )


@router.get("/status")
def auth_status(team_rt_admin: str | None = Cookie(default=None, alias=COOKIE_NAME)) -> dict[str, object]:
    protected = bool(get_settings().admin_password.strip())
    return {
        "protected": protected,
        "authenticated": is_admin_authenticated(team_rt_admin),
        "build_info": get_build_info(),
    }


@router.post("/login")
def admin_login(payload: AdminLoginRequest, response: Response) -> dict[str, bool]:
    settings = get_settings()
    expected_pwd = settings.admin_password.strip()
    if not expected_pwd:
        return {"ok": True}
    if not hmac.compare_digest(payload.password, expected_pwd):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="密码错误")
    token = _compute_session_token(expected_pwd, settings.resolve_secret_key())
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=7 * 24 * 3600,
    )
    return {"ok": True}


@router.post("/logout")
def admin_logout(response: Response) -> dict[str, bool]:
    response.delete_cookie(key=COOKIE_NAME)
    return {"ok": True}
