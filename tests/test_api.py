from __future__ import annotations

import pytest

from backend.config import get_settings
from backend.services.team_client import ChatGPTTeamClient
from tests.conftest import make_fake_jwt


def test_full_owner_subaccount_invite_kick_export_flow(test_client, monkeypatch: pytest.MonkeyPatch):
    # 1. Health & Index UI
    assert test_client.get("/api/health").json() == {"status": "ok"}
    idx = test_client.get("/")
    assert idx.status_code == 200
    assert "TEAM-RT" in idx.text

    # 2. Batch import Owner and Sub-accounts (email----password----2fa)
    r_own = test_client.post(
        "/api/accounts/batch-import",
        json={
            "role": "owner",
            "raw_text": "boss@example.com----BossPass1----JBSWY3DPEHPK3PXP",
        },
    )
    assert r_own.status_code == 200
    owner_id = r_own.json()["account_ids"][0]

    r_sub = test_client.post(
        "/api/accounts/batch-import",
        json={
            "role": "member",
            "raw_text": (
                "my-sub1@example.com----SubPass1----JBSWY3DPEHPK3PXP\n"
                "my-sub2@example.com----SubPass2----JBSWY3DPEHPK3PXP"
            ),
        },
    )
    assert r_sub.status_code == 200
    sub_ids = r_sub.json()["account_ids"]
    assert len(sub_ids) == 2

    # 3. Verify live 2FA code generation endpoint
    totp_res = test_client.get(f"/api/accounts/{owner_id}/totp")
    assert totp_res.status_code == 200
    assert len(totp_res.json()["code"]) == 6

    # 4. Paste tokens for Owner & Sub1
    owner_at = make_fake_jwt("boss@example.com", account_id="acct_team_001")
    sub1_at = make_fake_jwt("my-sub1@example.com", account_id="acct_team_001")
    assert test_client.post(
        f"/api/accounts/{owner_id}/tokens",
        json={"access_token": owner_at, "refresh_token": "rt_boss_001"},
    ).status_code == 200
    assert test_client.post(
        f"/api/accounts/{sub_ids[0]}/tokens",
        json={"access_token": sub1_at, "refresh_token": "rt_sub1_team_001"},
    ).status_code == 200

    # 5. Mock ChatGPTTeamClient remote responses
    remote_members = [
        {"remote_user_id": "uid_owner", "email": "boss@example.com", "name": "Boss", "role": "account-owner"},
        {"remote_user_id": "uid_sub1", "email": "my-sub1@example.com", "name": "Sub1", "role": "standard-user"},
    ]
    remote_invites = [
        {"remote_invite_id": "inv_1", "email": "old-pending@example.com", "role": "standard-user"},
    ]
    invited_calls: list[list[str]] = []
    kicked_uids: list[str] = []
    revoked_emails: list[str] = []

    monkeypatch.setattr(
        ChatGPTTeamClient,
        "check_accounts",
        lambda self: [
            {
                "account_id": "acct_team_001",
                "name": "Alpha Team",
                "plan_type": "team",
                "subscription_status": "active",
                "seats_entitled": 5,
                "seats_in_use": len(remote_members),
                "active_until": None,
            }
        ],
    )
    monkeypatch.setattr(ChatGPTTeamClient, "list_members", lambda self, aid: list(remote_members))
    monkeypatch.setattr(ChatGPTTeamClient, "list_invites", lambda self, aid: list(remote_invites))

    def _mock_invite(self, aid, emails, role="standard-user", resend_emails=True):
        invited_calls.append(emails)
        for em in emails:
            remote_invites.append({"remote_invite_id": f"inv_{em}", "email": em, "role": role})
        return {"account_invites": []}

    def _mock_kick(self, aid, uid):
        kicked_uids.append(uid)
        remote_members[:] = [m for m in remote_members if m["remote_user_id"] != uid]
        return {}

    def _mock_revoke(self, aid, email):
        revoked_emails.append(email)
        remote_invites[:] = [i for i in remote_invites if i["email"] != email]
        return {}

    monkeypatch.setattr(ChatGPTTeamClient, "invite_members", _mock_invite)
    monkeypatch.setattr(ChatGPTTeamClient, "remove_member", _mock_kick)
    monkeypatch.setattr(ChatGPTTeamClient, "revoke_invite", _mock_revoke)

    # 6. Sync all Teams
    sync_res = test_client.post("/api/teams/sync-all")
    assert sync_res.status_code == 200
    assert sync_res.json()["succeeded"] == 1

    teams = test_client.get("/api/teams").json()
    assert len(teams) == 1
    team_id = teams[0]["id"]
    assert teams[0]["seats_entitled"] == 5
    assert teams[0]["seats_in_use"] == 2
    assert teams[0]["pending_invites_count"] == 1
    assert teams[0]["seats_available"] == 2

    # 7. Verify Team Detail cross-links owned sub-account my-sub1
    detail = test_client.get(f"/api/teams/{team_id}").json()
    sub1_member = next(m for m in detail["members"] if m["email"] == "my-sub1@example.com")
    assert sub1_member["local_account_id"] == sub_ids[0]
    assert sub1_member["local_has_rt"] is True

    # 8. Invite own sub-account #2 by account_ids
    inv_res = test_client.post(f"/api/teams/{team_id}/invite", json={"account_ids": [sub_ids[1]]})
    assert inv_res.status_code == 200
    assert inv_res.json()["succeeded"] == 1
    assert invited_calls == [["my-sub2@example.com"]]

    # 9. Attempt to kick account-owner -> MUST be refused!
    kick_owner = test_client.post(f"/api/teams/{team_id}/kick", json={"remote_user_ids": ["uid_owner"]})
    assert kick_owner.status_code == 200
    assert kick_owner.json()["succeeded"] == 0
    assert kick_owner.json()["failed"] == 1
    assert "account-owner" in kick_owner.json()["results"][0]["detail"]
    assert kicked_uids == []

    # 10. Kick normal member -> succeeds
    kick_sub = test_client.post(f"/api/teams/{team_id}/kick", json={"remote_user_ids": ["uid_sub1"]})
    assert kick_sub.status_code == 200
    assert kick_sub.json()["succeeded"] == 1
    assert kicked_uids == ["uid_sub1"]

    # 11. Revoke pending invite -> succeeds
    rev_res = test_client.post(f"/api/teams/{team_id}/revoke-invites", json={"emails": ["old-pending@example.com"]})
    assert rev_res.status_code == 200
    assert rev_res.json()["succeeded"] == 1
    assert revoked_emails == ["old-pending@example.com"]

    # 12. Export own sub-accounts' RTs
    exp = test_client.post(
        "/api/exports/preview",
        json={"format": "email_rt", "role": "member", "only_with_rt": True},
    )
    assert exp.status_code == 200
    assert exp.json()["count"] == 1
    assert exp.json()["preview"] == "my-sub1@example.com----rt_sub1_team_001"

    # 13. Settings update (including dynamic chained proxy via 127.0.0.1:10808) + audit logs
    put_set = test_client.put(
        "/api/settings",
        json={
            "global_proxy": "socks5://127.0.0.1:10808",
            "dynamic_proxy_enabled": True,
            "dynamic_proxy_mode": "template",
            "dynamic_proxy_template": "http://user-{session}:pass@gate.example.com:7777",
            "dynamic_proxy_chain_via_base": True,
            "chain_account_proxy_via_base": False,
            "docker_rewrite_localhost": True,
            "auto_refresh_enabled": True,
            "refresh_interval_minutes": 10,
            "refresh_ahead_minutes": 15,
            "oauth_client_id": "app_EMoamEEZ73f0CkXaXp7hrann",
            "default_impersonate": "chrome136",
            "novnc_url": "",
        },
    )
    assert put_set.status_code == 200
    assert put_set.json()["global_proxy"] == "socks5://127.0.0.1:10808"
    assert put_set.json()["dynamic_proxy_enabled"] is True
    assert put_set.json()["dynamic_proxy_chain_via_base"] is True

    # Verify account effective_proxy reflects chained dynamic proxy
    accs_after = test_client.get("/api/accounts").json()
    assert "127.0.0.1:10808 -> [动态模板]" in accs_after[0]["effective_proxy"]

    logs = test_client.get("/api/logs").json()
    assert len(logs) >= 3


def test_admin_password_protection(test_client, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ADMIN_PASSWORD", "super-secret-admin")
    get_settings.cache_clear()

    st = test_client.get("/api/auth/status").json()
    assert st["protected"] is True
    assert st["authenticated"] is False

    # Protected route rejects without login
    assert test_client.get("/api/accounts").status_code == 401

    # Wrong password rejected
    assert test_client.post("/api/auth/login", json={"password": "wrong"}).status_code == 401

    # Right password sets cookie -> access granted
    assert test_client.post("/api/auth/login", json={"password": "super-secret-admin"}).status_code == 200
    assert test_client.get("/api/accounts").status_code == 200

    # Logout revokes cookie
    assert test_client.post("/api/auth/logout").status_code == 200
    assert test_client.get("/api/accounts").status_code == 401
    # Same-origin noVNC proxy must also enforce ADMIN_PASSWORD
    assert test_client.get("/novnc/vnc.html").status_code == 401


def test_manual_oauth_link_and_callback_exchange(test_client, monkeypatch: pytest.MonkeyPatch):
    r_sub = test_client.post(
        "/api/accounts",
        json={"email": "manual-oauth@example.com", "role": "member"},
    )
    assert r_sub.status_code == 200
    acc_id = r_sub.json()["id"]

    start_res = test_client.post(f"/api/accounts/{acc_id}/oauth/start")
    assert start_res.status_code == 200
    start_data = start_res.json()
    assert "auth.openai.com/oauth/authorize" in start_data["authorize_url"]
    session_id = start_data["session_id"]

    # State mismatch must be rejected
    bad_cb = test_client.post(
        f"/api/accounts/{acc_id}/oauth/complete",
        json={
            "session_id": session_id,
            "callback_url": "http://localhost:1455/auth/callback?code=ac_123&state=wrong_state",
        },
    )
    assert bad_cb.status_code == 400

    # Extract actual state from authorize_url
    from urllib.parse import parse_qs, urlparse

    real_state = parse_qs(urlparse(start_data["authorize_url"]).query)["state"][0]
    fake_at = make_fake_jwt("manual-oauth@example.com", account_id="acct_manual_team")

    monkeypatch.setattr(
        "backend.routers.accounts.exchange_code_for_tokens_sync",
        lambda code, verifier, cid, ruri, proxy, imp: {
            "access_token": fake_at,
            "refresh_token": "rt_manual_oauth_999",
            "id_token": fake_at,
            "expires_in": 3600,
        },
    )

    ok_cb = test_client.post(
        f"/api/accounts/{acc_id}/oauth/complete",
        json={
            "session_id": session_id,
            "callback_url": f"http://localhost:1455/auth/callback?code=ac_good_123&state={real_state}",
        },
    )
    assert ok_cb.status_code == 200
    out = ok_cb.json()
    assert out["has_rt"] is True
    assert out["has_at"] is True
    assert out["chatgpt_account_id"] == "acct_manual_team"

    # Profile cleanup endpoint
    assert test_client.delete(f"/api/accounts/{acc_id}/browser-profile").status_code == 200


def test_auto_login_mode_routing_by_role(test_client, monkeypatch: pytest.MonkeyPatch):
    # Prevent actual background Playwright launch during unit test
    monkeypatch.setattr("backend.routers.login_tasks.login_queue.notify", lambda: None)
    monkeypatch.setattr("backend.services.login_worker.login_queue._claim_next_task_id", lambda: None)

    o_id = test_client.post("/api/accounts", json={"email": "boss-auto@example.com", "role": "owner"}).json()["id"]
    m_id = test_client.post("/api/accounts", json={"email": "sub-auto@example.com", "role": "member"}).json()["id"]

    res = test_client.post("/api/login-tasks", json={"account_ids": [o_id, m_id], "mode": "auto"})
    assert res.status_code == 200
    tasks = {t["account_id"]: t for t in res.json()}
    assert tasks[o_id]["mode"] == "session_only"
    assert tasks[m_id]["mode"] == "oauth_and_session"


def test_browser_profiles_crud_randomize_probe_and_cleanup(test_client, monkeypatch: pytest.MonkeyPatch):
    acc_res = test_client.post(
        "/api/accounts",
        json={
            "email": "env-owner@example.com",
            "role": "owner",
            "notes": "inbox https://inbox.shishizixun.cn/m/demo123",
        },
    )
    assert acc_res.status_code == 200
    acc_id = acc_res.json()["id"]

    # 1. Listing profiles auto-creates a BrowserProfile for the account
    list_res = test_client.get("/api/profiles")
    assert list_res.status_code == 200
    data = list_res.json()
    assert len(data["profiles"]) >= 1
    prof = next(p for p in data["profiles"] if p["account_id"] == acc_id)
    assert prof["profile_name"] == "Env-env-owner"
    assert prof["viewport_width"] >= 800

    # 2. CDP engine requires cdp_url
    bad_cdp = test_client.patch(f"/api/profiles/{acc_id}", json={"engine": "cdp", "cdp_url": ""})
    assert bad_cdp.status_code == 400

    # 3. Valid PATCH update
    upd = test_client.patch(
        f"/api/profiles/{acc_id}",
        json={
            "profile_name": "US-Main-Owner",
            "engine": "chrome",
            "viewport_width": 1366,
            "viewport_height": 768,
            "timezone_id": "America/Los_Angeles",
            "locale": "en-US",
            "color_scheme": "dark",
        },
    )
    assert upd.status_code == 200
    assert upd.json()["profile_name"] == "US-Main-Owner"
    assert upd.json()["viewport_width"] == 1366
    assert upd.json()["timezone_id"] == "America/Los_Angeles"
    assert upd.json()["color_scheme"] == "dark"

    # 4. Randomize & batch-generate
    rnd = test_client.post(f"/api/profiles/{acc_id}/randomize", json={"region": "JP"})
    assert rnd.status_code == 200
    assert rnd.json()["timezone_id"] == "Asia/Tokyo"
    assert rnd.json()["locale"] == "ja-JP"

    batch = test_client.post("/api/profiles/batch-generate", json={"region": "GB", "engine": "chromium"})
    assert batch.status_code == 200
    assert batch.json()["updated"] >= 1

    # 5. Proxy probe with automatic timezone & locale alignment
    class _FakeResp:
        status_code = 200
        text = '{"ip":"198.51.100.42","country":"US","region":"California","city":"San Jose","timezone":"America/Los_Angeles","org":"AS12345 Residential"}'

        def json(self):
            return {
                "ip": "198.51.100.42",
                "country": "US",
                "region": "California",
                "city": "San Jose",
                "timezone": "America/Los_Angeles",
                "org": "AS12345 Residential",
            }

    monkeypatch.setattr("backend.routers.profiles.curl_requests.get", lambda *a, **kw: _FakeResp())
    probe = test_client.post(f"/api/profiles/{acc_id}/probe-proxy", json={"align_timezone": True})
    assert probe.status_code == 200
    p_data = probe.json()
    assert p_data["ok"] is True
    assert p_data["exit_ip"] == "198.51.100.42"
    assert p_data["aligned_timezone"] is True
    assert p_data["profile"]["timezone_id"] == "America/Los_Angeles"
    assert p_data["profile"]["locale"] == "en-US"

    # 6. Cache clear & close endpoint
    assert test_client.delete(f"/api/profiles/{acc_id}/cache").status_code == 200
    assert test_client.post("/api/profiles/close").status_code == 200

    # 7. Deleting account cascades BrowserProfile
    assert test_client.delete(f"/api/accounts/{acc_id}").status_code == 200
    after = test_client.get("/api/profiles").json()["profiles"]
    assert all(p["account_id"] != acc_id for p in after)
