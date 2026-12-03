from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import struct
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, urlparse

from cryptography.fernet import Fernet, InvalidToken

from backend.config import get_settings

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
PROXY_RE = re.compile(r"^(?:https?|socks5h?|socks4)://", re.IGNORECASE)
BASE32_RE = re.compile(r"^[A-Z2-7]{16,128}=*$")


def utcnow() -> datetime:
    """Return timezone-naive UTC datetime for consistent SQLite storage."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def dt_to_iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class CryptoManager:
    def __init__(self, raw_key: str) -> None:
        self._fernet = self._build_fernet(raw_key)

    @staticmethod
    def _build_fernet(raw_key: str) -> Fernet:
        key_bytes = raw_key.strip().encode("utf-8")
        try:
            return Fernet(key_bytes)
        except Exception:
            derived = base64.urlsafe_b64encode(hashlib.sha256(key_bytes).digest())
            return Fernet(derived)

    def encrypt(self, plaintext: str | None) -> str | None:
        if plaintext is None:
            return None
        text = plaintext.strip()
        if not text:
            return None
        return self._fernet.encrypt(text.encode("utf-8")).decode("ascii")

    def decrypt(self, ciphertext: str | None) -> str | None:
        if not ciphertext:
            return None
        try:
            return self._fernet.decrypt(ciphertext.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError):
            return None


_crypto_instance: CryptoManager | None = None


def get_crypto() -> CryptoManager:
    global _crypto_instance
    if _crypto_instance is None:
        _crypto_instance = CryptoManager(get_settings().resolve_secret_key())
    return _crypto_instance


def reset_crypto(raw_key: str | None = None) -> CryptoManager:
    global _crypto_instance
    key = raw_key if raw_key is not None else get_settings().resolve_secret_key()
    _crypto_instance = CryptoManager(key)
    return _crypto_instance


def mask_secret(value: str | None, head: int = 8, tail: int = 6) -> str | None:
    if not value:
        return None
    if len(value) <= head + tail + 3:
        return "*" * min(len(value), 8)
    return f"{value[:head]}...{value[-tail:]}"


def normalize_totp_secret(secret: str | None) -> str | None:
    if not secret:
        return None
    raw = secret.strip()
    if not raw:
        return None
    if raw.lower().startswith("otpauth://"):
        parsed = urlparse(raw)
        params = parse_qs(parsed.query)
        extracted = params.get("secret", [""])[0]
        raw = extracted or raw
    cleaned = re.sub(r"[\s\-]+", "", raw).upper()
    return cleaned or None


def generate_totp(secret: str, interval: int = 30, digits: int = 6) -> dict[str, Any]:
    """Generate RFC 6238 TOTP code (compatible with 16-char 80-bit and 32-char 160-bit Base32 secrets)."""
    cleaned = normalize_totp_secret(secret)
    if not cleaned:
        raise ValueError("Invalid TOTP secret")
    pad = (-len(cleaned)) % 8
    key = base64.b32decode(cleaned + ("=" * pad), casefold=True)
    now = int(time.time())
    counter = now // interval
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return {
        "code": str(code_int).zfill(digits),
        "remaining": interval - (now % interval),
        "period": interval,
    }


def decode_jwt_payload(token: str | None) -> dict[str, Any]:
    if not token or token.count(".") < 2:
        return {}
    try:
        payload_b64 = token.split(".")[1]
        pad = (-len(payload_b64)) % 4
        raw = base64.urlsafe_b64decode(payload_b64 + ("=" * pad))
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def extract_openai_claims(token: str | None) -> dict[str, Any]:
    """Extract normalized OpenAI identity and expiry claims from an AT or id_token JWT."""
    payload = decode_jwt_payload(token)
    if not payload:
        return {}

    auth_claim = payload.get("https://api.openai.com/auth")
    if not isinstance(auth_claim, dict):
        auth_claim = {}
    profile_claim = payload.get("https://api.openai.com/profile")
    if not isinstance(profile_claim, dict):
        profile_claim = {}

    email = payload.get("email") or profile_claim.get("email") or auth_claim.get("email")
    exp_ts = payload.get("exp")
    expires_at: datetime | None = None
    if isinstance(exp_ts, (int, float)) and exp_ts > 0:
        expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc).replace(tzinfo=None)

    return {
        "email": email.strip().lower() if isinstance(email, str) and email.strip() else None,
        "chatgpt_account_id": auth_claim.get("chatgpt_account_id") or payload.get("account_id"),
        "chatgpt_user_id": auth_claim.get("chatgpt_user_id") or auth_claim.get("user_id") or payload.get("sub"),
        "plan_type": auth_claim.get("chatgpt_plan_type") or auth_claim.get("plan_type"),
        "organizations": auth_claim.get("organizations") if isinstance(auth_claim.get("organizations"), list) else [],
        "expires_at": expires_at,
        "raw": payload,
    }


def _looks_like_proxy_url(s: str) -> bool:
    """Distinguish real proxy endpoints from webmail/inbox URLs like https://inbox.xxx/m/..."""
    if not PROXY_RE.match(s):
        return False
    parsed = urlparse(s)
    scheme = (parsed.scheme or "").lower()
    if scheme in {"socks5", "socks5h", "socks4"}:
        return bool(parsed.hostname and parsed.port)
    # For http:// or https://, require an explicit port and no deep page path
    path = (parsed.path or "").strip("/")
    return bool(parsed.hostname and parsed.port and not path and not parsed.query)
def _looks_like_jwt(s: str) -> bool:
    return s.startswith("eyJ") and s.count(".") >= 2 and len(s) > 60


def _looks_like_rt(s: str) -> bool:
    return s.startswith("rt_") or (len(s) >= 32 and re.match(r"^[A-Za-z0-9_\-\.]+$", s) is not None and "." not in s and not BASE32_RE.match(s))


def _looks_like_totp(s: str) -> bool:
    if s.lower().startswith("otpauth://"):
        return True
    cleaned = re.sub(r"[\s\-]+", "", s).upper()
    return bool(BASE32_RE.match(cleaned)) and 16 <= len(cleaned.rstrip("=")) <= 64


def _split_account_line(line: str) -> list[str]:
    """Split an account credential line without breaking proxy URLs or otpauth URIs."""
    if "----" in line:
        return [p.strip() for p in line.split("----") if p.strip()]
    if "\t" in line:
        return [p.strip() for p in line.split("\t") if p.strip()]
    if "|" in line:
        return [p.strip() for p in line.split("|") if p.strip()]
    if "," in line and not line.strip().startswith("{"):
        return [p.strip() for p in line.split(",") if p.strip()]
    if ";" in line:
        return [p.strip() for p in line.split(";") if p.strip()]
    if ":" in line:
        # Protect URL schemes before colon splitting
        protected = line
        placeholders: dict[str, str] = {}
        for idx, match in enumerate(re.finditer(r"(?:https?|socks5h?|socks4|otpauth)://[^\s,;|]+", line, re.IGNORECASE)):
            token = f"__URI_{idx}__"
            placeholders[token] = match.group(0)
            protected = protected.replace(match.group(0), token, 1)
        parts = [p.strip() for p in protected.split(":") if p.strip()]
        restored = []
        for p in parts:
            for k, v in placeholders.items():
                p = p.replace(k, v)
            restored.append(p)
        if len(restored) >= 2 and EMAIL_RE.match(restored[0]):
            return restored
    return [p.strip() for p in line.split() if p.strip()]


def _parse_json_item(item: dict[str, Any]) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    # Support ChatGPT /api/auth/session payload
    user_obj = item.get("user") if isinstance(item.get("user"), dict) else {}
    at = item.get("access_token") or item.get("accessToken") or item.get("at")
    rt = item.get("refresh_token") or item.get("refreshToken") or item.get("rt")
    st = item.get("session_token") or item.get("sessionToken") or item.get("st")
    id_token = item.get("id_token") or item.get("idToken")
    email = (
        item.get("email")
        or user_obj.get("email")
        or extract_openai_claims(id_token).get("email")
        or extract_openai_claims(at).get("email")
    )
    if not email:
        return None
    return {
        "email": str(email).strip().lower(),
        "password": item.get("password") or None,
        "totp_secret": normalize_totp_secret(item.get("totp_secret") or item.get("totp") or item.get("2fa")),
        "proxy_url": item.get("proxy_url") or item.get("proxy") or None,
        "access_token": at or None,
        "refresh_token": rt or None,
        "session_token": st or None,
        "id_token": id_token or None,
        "chatgpt_account_id": item.get("chatgpt_account_id") or item.get("account_id") or None,
        "chatgpt_user_id": item.get("chatgpt_user_id") or None,
        "plan_type": item.get("plan_type") or None,
        "label": item.get("label") or None,
        "notes": item.get("notes") or None,
    }


def parse_batch_accounts(raw_text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """
    Parse multi-format batch import text into normalized account dicts.
    Returns (parsed_items, error_messages).
    """
    text = (raw_text or "").strip()
    if not text:
        return [], ["导入内容为空"]

    # Try full JSON object or JSON array first
    if text.startswith("{") or text.startswith("["):
        try:
            loaded = json.loads(text)
            items_raw = loaded if isinstance(loaded, list) else [loaded]
            parsed: list[dict[str, Any]] = []
            errors: list[str] = []
            for i, obj in enumerate(items_raw, start=1):
                entry = _parse_json_item(obj)
                if entry:
                    parsed.append(entry)
                else:
                    errors.append(f"JSON 第 {i} 项缺少有效邮箱")
            return parsed, errors
        except json.JSONDecodeError:
            pass  # Fall through to line-by-line parsing

    parsed_list: list[dict[str, Any]] = []
    errors_list: list[str] = []

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        # Single-line JSON
        if line.startswith("{") and line.endswith("}"):
            try:
                entry = _parse_json_item(json.loads(line))
                if entry:
                    parsed_list.append(entry)
                else:
                    errors_list.append(f"第 {line_no} 行 JSON 缺少有效邮箱")
                continue
            except json.JSONDecodeError:
                pass

        # Bare JWT Access Token line (extract email from claims)
        if _looks_like_jwt(line) and " " not in line:
            claims = extract_openai_claims(line)
            if claims.get("email"):
                parsed_list.append({
                    "email": claims["email"],
                    "access_token": line,
                    "chatgpt_account_id": claims.get("chatgpt_account_id"),
                    "chatgpt_user_id": claims.get("chatgpt_user_id"),
                    "plan_type": claims.get("plan_type"),
                })
                continue

        parts = _split_account_line(line)
        if not parts:
            continue

        email_idx = next((idx for idx, p in enumerate(parts) if EMAIL_RE.match(p)), None)
        if email_idx is None:
            errors_list.append(f"第 {line_no} 行未识别到有效邮箱: {line[:48]}")
            continue

        email = parts[email_idx].lower()
        rest = parts[email_idx + 1 :]
        record: dict[str, Any] = {"email": email}

        # Standard positional order after email: password, 2fa, optional extra fields
        remaining_tokens: list[str] = []
        for idx, token in enumerate(rest):
            if _looks_like_proxy_url(token):
                record["proxy_url"] = token
            elif PROXY_RE.match(token):
                # Webmail inbox URL or non-proxy link -> preserve safely in notes!
                record["notes"] = f"{record['notes']} {token}".strip() if record.get("notes") else token
            elif _looks_like_jwt(token):
                if "access_token" not in record:
                    record["access_token"] = token
                else:
                    record["session_token"] = token
            elif token.startswith("rt_"):
                record["refresh_token"] = token
            elif token.lower().startswith("otpauth://"):
                record["totp_secret"] = normalize_totp_secret(token)
            else:
                remaining_tokens.append(token)

        if len(remaining_tokens) >= 1:
            # Default 1st field after email is password (email----password----2fa is standard)
            record["password"] = remaining_tokens[0]
        if len(remaining_tokens) >= 2:
            if _looks_like_totp(remaining_tokens[1]):
                record["totp_secret"] = normalize_totp_secret(remaining_tokens[1])
            elif _looks_like_rt(remaining_tokens[1]):
                record["refresh_token"] = remaining_tokens[1]
            else:
                record["totp_secret"] = normalize_totp_secret(remaining_tokens[1])
        if len(remaining_tokens) >= 3:
            third = remaining_tokens[2]
            if _looks_like_proxy_url(third):
                record["proxy_url"] = third
            elif _looks_like_rt(third):
                record["refresh_token"] = third
            else:
                record["notes"] = f"{record['notes']} {third}".strip() if record.get("notes") else third

        parsed_list.append(record)

    return parsed_list, errors_list
