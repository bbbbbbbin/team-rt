from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import re
from typing import Any

from curl_cffi import requests as curl_requests

from backend.services.settings_service import normalize_proxy_for_curl

ZERO_DECIMAL_CURRENCIES = frozenset({
    "BIF", "CLP", "DJF", "GNF", "JPY", "KMF", "KRW", "MGA",
    "PYG", "RWF", "VND", "VUV", "XAF", "XOF", "XPF",
})
THREE_DECIMAL_CURRENCIES = frozenset({
    "BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND",
})
FOUR_DECIMAL_CURRENCIES = frozenset({"CLF", "UYW"})
_CURRENCY_CODE_RE = re.compile(r"^[A-Z]{3}$")
_CURRENCY_SYMBOLS: dict[str, str] = {
    "USD": "$",
    "EUR": "€",
    "GBP": "£",
    "JPY": "¥",
    "CNY": "¥",
    "KRW": "₩",
    "HKD": "HK$",
    "TWD": "NT$",
    "SGD": "S$",
    "CAD": "CA$",
    "AUD": "A$",
}


def currency_minor_unit(currency: str) -> int:
    code = (currency or "").strip().upper()
    if code in ZERO_DECIMAL_CURRENCIES:
        return 0
    if code in THREE_DECIMAL_CURRENCIES:
        return 3
    if code in FOUR_DECIMAL_CURRENCIES:
        return 4
    return 2


def format_currency_display(amount_str: str | None, currency: str | None) -> str | None:
    if amount_str is None or not str(amount_str).strip():
        return None
    code = (currency or "").strip().upper()
    try:
        dec = Decimal(str(amount_str).strip())
    except (InvalidOperation, ValueError):
        return f"{code} {amount_str}".strip() if code else str(amount_str).strip()
    decimals = currency_minor_unit(code) if code else 2
    formatted_num = f"{dec:,.{decimals}f}"
    if not code:
        return formatted_num
    sym = _CURRENCY_SYMBOLS.get(code)
    if sym:
        if dec < 0:
            return f"-{sym}{formatted_num.lstrip('-')}"
        return f"{sym}{formatted_num}"
    return f"{code} {formatted_num}"


def parse_preview_amount(preview: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
    """
    Parse OpenAI /subscriptions/update/preview minor-unit amount & currency.
    Returns (amount_str, currency_upper, formatted_display).
    """
    if not isinstance(preview, dict):
        return None, None, None
    amount_due = preview.get("amount_due") if isinstance(preview.get("amount_due"), dict) else {}
    raw_amount = amount_due.get("amount")
    if raw_amount is None:
        raw_amount = preview.get("total_amount")
    currency = str(preview.get("currency") or amount_due.get("currency") or "").strip().upper()
    if raw_amount is None or not _CURRENCY_CODE_RE.match(currency):
        return None, None, None
    try:
        minor = Decimal(str(raw_amount))
    except (InvalidOperation, ValueError):
        return None, None, None
    decimals = currency_minor_unit(currency)
    scale = Decimal(10) ** decimals
    major = minor / scale
    amount_str = f"{major:.{decimals}f}"
    return amount_str, currency, format_currency_display(amount_str, currency)


class TeamAPIError(RuntimeError):
    def __init__(self, message: str, status_code: int | None = None, body: str | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body


TEAM_ROLE_MAP: dict[str, str] = {
    "account-owner": "account-owner",
    "owner": "account-owner",
    "account_owner": "account-owner",
    "account-admin": "account-admin",
    "admin": "account-admin",
    "account_admin": "account-admin",
    "standard-user": "standard-user",
    "member": "standard-user",
    "standard_user": "standard-user",
}


def normalize_team_role(role: str) -> str:
    key = (role or "").strip().lower()
    mapped = TEAM_ROLE_MAP.get(key)
    if not mapped:
        raise ValueError(f"不支持的 Team 角色: {role!r}（可选: account-owner / account-admin / standard-user）")
    return mapped


def _parse_dt(val: Any) -> datetime | None:
    if not val:
        return None
    if isinstance(val, (int, float)) and val > 0:
        return datetime.fromtimestamp(val, tz=timezone.utc).replace(tzinfo=None)
    if isinstance(val, str):
        try:
            dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
            return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt
        except Exception:
            return None
    return None


class ChatGPTTeamClient:
    """Thin curl_cffi client for ChatGPT Team internal workspace administration endpoints."""

    BASE_URL = "https://chatgpt.com/backend-api"

    def __init__(
        self,
        access_token: str,
        proxy_url: str = "",
        oai_device_id: str | None = None,
        impersonate: str = "chrome152",
    ) -> None:
        self.access_token = access_token
        self.proxies = normalize_proxy_for_curl(proxy_url)
        self.oai_device_id = oai_device_id or ""
        self.impersonate = impersonate or "chrome152"

    def _headers(self, account_id: str | None = None) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self.access_token}",
            "Accept": "*/*",
            "Content-Type": "application/json",
            "Origin": "https://chatgpt.com",
            "Referer": "https://chatgpt.com/admin",
        }
        if account_id:
            headers["chatgpt-account-id"] = account_id
        if self.oai_device_id:
            headers["oai-device-id"] = self.oai_device_id
        return headers

    def _request(
        self,
        method: str,
        path: str,
        *,
        account_id: str | None = None,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        timeout: int = 30,
    ) -> Any:
        url = f"{self.BASE_URL}{path}"
        resp = curl_requests.request(
            method,
            url,
            headers=self._headers(account_id),
            params=params,
            json=json_body,
            proxies=self.proxies,
            impersonate=self.impersonate,
            timeout=timeout,
        )
        if resp.status_code >= 400:
            detail = resp.text[:600]
            try:
                j = resp.json()
                detail = j.get("detail") or j.get("message") or j.get("error") or detail
                if isinstance(detail, dict):
                    detail = detail.get("message") or str(detail)
            except Exception:
                pass
            raise TeamAPIError(
                f"ChatGPT API 请求失败 (HTTP {resp.status_code}): {detail}",
                status_code=resp.status_code,
                body=resp.text[:1000],
            )
        if not resp.text or not resp.text.strip():
            return {}
        try:
            return resp.json()
        except Exception:
            return {"raw": resp.text}

    def check_accounts(self) -> list[dict[str, Any]]:
        """
        Fetch all Team/Workspace accounts accessible by this access_token.
        Calls GET /backend-api/accounts/check/v4-2023-04-27
        """
        data = self._request("GET", "/accounts/check/v4-2023-04-27")
        accounts_map = data.get("accounts") if isinstance(data, dict) else {}
        if not isinstance(accounts_map, dict):
            return []

        workspaces: list[dict[str, Any]] = []
        for acc_key, entry in accounts_map.items():
            if not isinstance(entry, dict) or acc_key == "default":
                continue
            acc_info = entry.get("account") if isinstance(entry.get("account"), dict) else {}
            entitlement = entry.get("entitlement") if isinstance(entry.get("entitlement"), dict) else {}
            subscription = entry.get("subscription") if isinstance(entry.get("subscription"), dict) else {}

            structure = str(acc_info.get("structure") or "").lower()
            plan_type = str(
                acc_info.get("plan_type")
                or entitlement.get("subscription_plan")
                or subscription.get("plan_type")
                or ""
            ).lower()

            # Include workspace / team / business / enterprise accounts
            is_team = (
                structure == "workspace"
                or plan_type in {"team", "chatgptteamplan", "business", "enterprise"}
                or bool(acc_info.get("is_deactivated") is not None and structure != "personal")
            )
            if not is_team:
                continue

            account_id = str(acc_info.get("account_id") or acc_key)
            name = (
                acc_info.get("name")
                or acc_info.get("organization_name")
                or f"Team-{account_id[:8]}"
            )
            seats_entitled = int(
                subscription.get("seats_entitled")
                or entitlement.get("seats_entitled")
                or acc_info.get("seats_entitled")
                or 0
            )
            seats_in_use = int(
                subscription.get("seats_in_use")
                or entitlement.get("seats_in_use")
                or 0
            )
            active_until = _parse_dt(
                entitlement.get("expires_at")
                or subscription.get("active_until")
                or entitlement.get("active_until")
            )
            renews_at = _parse_dt(
                entitlement.get("renews_at")
                or subscription.get("renews_at")
            )
            remote_created_at = _parse_dt(
                acc_info.get("created_time")
                or acc_info.get("created_at")
                or subscription.get("created_at")
            )
            has_active = entitlement.get("has_active_subscription")
            raw_sub_status = str(subscription.get("status") or "").strip().lower()
            deact_status = str(acc_info.get("deactivation_status") or entry.get("deactivation_status") or "").strip().lower()
            is_deactivated = bool(
                acc_info.get("is_deactivated")
                or entry.get("is_deactivated")
                or deact_status in {"deactivated", "banned", "suspended"}
                or raw_sub_status in {"deactivated", "banned", "suspended"}
            )
            ban_reason = (
                acc_info.get("deactivation_reason")
                or entry.get("deactivation_reason")
                or subscription.get("deactivation_reason")
            )
            if is_deactivated:
                sub_status = "deactivated"
            elif has_active is False:
                sub_status = "expired"
            else:
                sub_status = raw_sub_status or "active"

            workspaces.append(
                {
                    "account_id": account_id,
                    "name": str(name),
                    "plan_type": plan_type or "team",
                    "subscription_status": sub_status,
                    "seats_entitled": seats_entitled,
                    "seats_in_use": seats_in_use,
                    "active_until": active_until,
                    "renews_at": renews_at,
                    "remote_created_at": remote_created_at,
                    "user_role": acc_info.get("account_user_role"),
                    "ban_reason": str(ban_reason).strip() if ban_reason else None,
                }
            )
        return workspaces

    def list_my_pending_invites(self) -> list[dict[str, Any]]:
        """
        Fetch pending Team/Workspace invitations waiting to be accepted by this account.
        Calls GET /backend-api/accounts/pending_invites
        """
        data = self._request("GET", "/accounts/pending_invites")
        items = data.get("pending_invites") if isinstance(data, dict) else []
        if not isinstance(items, list):
            return []
        result: list[dict[str, Any]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            result.append(
                {
                    "id": str(item.get("id") or ""),
                    "role": str(item.get("role") or "standard-user"),
                    "seat_type": item.get("seat_type"),
                    "inviting_account_id": str(item.get("inviting_account_id") or ""),
                    "inviting_account_name": str(item.get("inviting_account_name") or ""),
                    "inviting_user_name": item.get("inviting_user_name"),
                    "inviting_user_email": item.get("inviting_user_email"),
                }
            )
        return result

    def get_subscription(self, account_id: str) -> dict[str, Any]:
        """Optional direct subscription detail call for accurate seat quotas."""
        try:
            data = self._request("GET", f"/subscriptions?account_id={account_id}", account_id=account_id)
            return data if isinstance(data, dict) else {}
        except TeamAPIError:
            return {}

    def preview_subscription_update(self, account_id: str, updated_seats: int) -> dict[str, Any]:
        """
        Read-only subscription update preview call. Never modifies the subscription.
        Calls GET /backend-api/subscriptions/update/preview?account_id=<id>&updated_seats=<n>
        """
        data = self._request(
            "GET",
            "/subscriptions/update/preview",
            account_id=account_id,
            params={
                "account_id": account_id,
                "updated_seats": int(updated_seats),
            },
        )
        if not isinstance(data, dict):
            raise TeamAPIError("账单预览接口未返回 JSON 对象")
        return data

    def preview_single_seat_billing(
        self,
        account_id: str,
        *,
        known_seats: int = 0,
    ) -> dict[str, Any]:
        """
        Query exact renewal_date and +1 seat cost using OpenAI's read-only preview endpoint.
        Converges updated_seats to (current_seat_quantity + 1) in at most 3 attempts.
        """
        target_seats = max(2, int(known_seats) + 1) if (known_seats and int(known_seats) >= 1) else 3
        for _attempt in range(3):
            preview = self.preview_subscription_update(account_id, target_seats)
            raw_current = preview.get("current_seat_quantity")
            try:
                current_seats = int(raw_current)
            except (TypeError, ValueError):
                current_seats = 0
            if current_seats < 1:
                raise TeamAPIError("账单预览未返回当前席位数")
            desired_seats = current_seats + 1
            if target_seats == desired_seats:
                amount_str, currency, formatted_price = parse_preview_amount(preview)
                renewal_raw = preview.get("renewal_date")
                renewal_dt = _parse_dt(renewal_raw)
                pm = (
                    preview.get("default_payment_method")
                    if isinstance(preview.get("default_payment_method"), dict)
                    else {}
                )
                brand = str(pm.get("card_brand") or "").strip()
                last4 = str(pm.get("card_last4") or "").strip()
                if brand and last4:
                    payment_card = f"{brand} •••• {last4}"
                elif last4:
                    payment_card = f"•••• {last4}"
                else:
                    payment_card = None
                return {
                    "renewal_date": renewal_dt,
                    "renewal_date_raw": str(renewal_raw) if renewal_raw else None,
                    "current_seats": current_seats,
                    "updated_seats": target_seats,
                    "seat_price_amount": amount_str,
                    "seat_price_currency": currency,
                    "seat_price_formatted": formatted_price,
                    "payment_card": payment_card,
                }
            target_seats = desired_seats
        raise TeamAPIError("检测期间当前席位数连续变化，请稍后重试")

    def list_members(self, account_id: str) -> list[dict[str, Any]]:
        """Fetch all active members in a Team workspace (paginated)."""
        members: list[dict[str, Any]] = []
        offset = 0
        limit = 100
        while True:
            data = self._request(
                "GET",
                f"/accounts/{account_id}/users",
                account_id=account_id,
                params={"offset": offset, "limit": limit, "query": ""},
            )
            items = data.get("items") if isinstance(data, dict) else []
            if not isinstance(items, list) or not items:
                break
            for item in items:
                if not isinstance(item, dict):
                    continue
                uid = str(item.get("id") or item.get("account_user_id") or "")
                email = str(item.get("email") or "").strip().lower()
                if not uid or not email:
                    continue
                members.append(
                    {
                        "remote_user_id": uid,
                        "email": email,
                        "name": item.get("name"),
                        "role": str(item.get("role") or "standard-user"),
                        "seat_type": item.get("seat_type"),
                        "created_time": item.get("created_time") or item.get("created"),
                    }
                )
            total = int(data.get("total") or 0) if isinstance(data, dict) else 0
            offset += len(items)
            if len(items) < limit or (total and offset >= total):
                break
        return members

    def list_invites(self, account_id: str) -> list[dict[str, Any]]:
        """Fetch all pending invitations in a Team workspace (paginated)."""
        invites: list[dict[str, Any]] = []
        offset = 0
        limit = 100
        while True:
            data = self._request(
                "GET",
                f"/accounts/{account_id}/invites",
                account_id=account_id,
                params={"offset": offset, "limit": limit, "query": ""},
            )
            items = data.get("items") if isinstance(data, dict) else []
            if not isinstance(items, list) or not items:
                break
            for item in items:
                if not isinstance(item, dict):
                    continue
                email = str(item.get("email_address") or item.get("email") or "").strip().lower()
                if not email:
                    continue
                invites.append(
                    {
                        "remote_invite_id": item.get("id"),
                        "email": email,
                        "role": str(item.get("role") or "standard-user"),
                        "created_time": item.get("created_time"),
                    }
                )
            total = int(data.get("total") or 0) if isinstance(data, dict) else 0
            offset += len(items)
            if len(items) < limit or (total and offset >= total):
                break
        return invites

    def invite_members(
        self,
        account_id: str,
        emails: list[str],
        role: str = "standard-user",
        resend_emails: bool = True,
    ) -> dict[str, Any]:
        payload = {
            "email_addresses": [e.strip().lower() for e in emails if e.strip()],
            "role": normalize_team_role(role),
            "resend_emails": resend_emails,
        }
        return self._request(
            "POST",
            f"/accounts/{account_id}/invites",
            account_id=account_id,
            json_body=payload,
        )

    def revoke_invite(self, account_id: str, email: str) -> dict[str, Any]:
        return self._request(
            "DELETE",
            f"/accounts/{account_id}/invites",
            account_id=account_id,
            json_body={"email_address": email.strip().lower()},
        )

    def update_member_role(self, account_id: str, remote_user_id: str, role: str) -> dict[str, Any]:
        """Update an existing Team member's workspace role via PATCH /accounts/{account_id}/users/{user_id}."""
        wire_role = normalize_team_role(role)
        return self._request(
            "PATCH",
            f"/accounts/{account_id}/users/{remote_user_id}",
            account_id=account_id,
            json_body={"role": wire_role},
        )

    def remove_member(self, account_id: str, remote_user_id: str) -> dict[str, Any]:
        return self._request(
            "DELETE",
            f"/accounts/{account_id}/users/{remote_user_id}",
            account_id=account_id,
        )
