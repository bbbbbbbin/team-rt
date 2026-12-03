from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from curl_cffi import requests as curl_requests

from backend.services.settings_service import normalize_proxy_for_curl


class TeamAPIError(RuntimeError):
    def __init__(self, message: str, status_code: int | None = None, body: str | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body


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
        impersonate: str = "chrome136",
    ) -> None:
        self.access_token = access_token
        self.proxies = normalize_proxy_for_curl(proxy_url)
        self.oai_device_id = oai_device_id or ""
        self.impersonate = impersonate or "chrome136"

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
            has_active = entitlement.get("has_active_subscription")
            if acc_info.get("is_deactivated"):
                sub_status = "deactivated"
            elif has_active is False:
                sub_status = "expired"
            else:
                sub_status = str(subscription.get("status") or "active")

            workspaces.append(
                {
                    "account_id": account_id,
                    "name": str(name),
                    "plan_type": plan_type or "team",
                    "subscription_status": sub_status,
                    "seats_entitled": seats_entitled,
                    "seats_in_use": seats_in_use,
                    "active_until": active_until,
                    "user_role": acc_info.get("account_user_role"),
                }
            )
        return workspaces

    def get_subscription(self, account_id: str) -> dict[str, Any]:
        """Optional direct subscription detail call for accurate seat quotas."""
        try:
            data = self._request("GET", f"/subscriptions?account_id={account_id}", account_id=account_id)
            return data if isinstance(data, dict) else {}
        except TeamAPIError:
            return {}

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
            "role": role,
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

    def remove_member(self, account_id: str, remote_user_id: str) -> dict[str, Any]:
        return self._request(
            "DELETE",
            f"/accounts/{account_id}/users/{remote_user_id}",
            account_id=account_id,
        )
