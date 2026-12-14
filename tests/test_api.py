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
            "default_impersonate": "chrome152",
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


def test_team_member_role_change_and_owner_handoff(test_client, monkeypatch: pytest.MonkeyPatch):
    # 1. Verify ChatGPTTeamClient.update_member_role wire contract directly
    captured: list[tuple[str, str, str | None, dict | None]] = []

    def _capture_req(self, method, path, *, account_id=None, params=None, json_body=None, timeout=30):
        captured.append((method, path, account_id, json_body))
        return {"ok": True}

    monkeypatch.setattr(ChatGPTTeamClient, "_request", _capture_req)
    cli = ChatGPTTeamClient("at_dummy")
    cli.update_member_role("acct_xyz", "user-abc", "owner")
    assert captured[-1] == ("PATCH", "/accounts/acct_xyz/users/user-abc", "acct_xyz", {"role": "account-owner"})
    cli.update_member_role("acct_xyz", "user-abc", "standard-user")
    assert captured[-1] == ("PATCH", "/accounts/acct_xyz/users/user-abc", "acct_xyz", {"role": "standard-user"})
    with pytest.raises(ValueError):
        cli.update_member_role("acct_xyz", "user-abc", "super-root")

    # 2. Seed primary owner + sub-account + Team via sync
    r_own = test_client.post(
        "/api/accounts/batch-import",
        json={"role": "owner", "raw_text": "boss1@example.com----Pass1----JBSWY3DPEHPK3PXP"},
    )
    owner_id = r_own.json()["account_ids"][0]
    r_sub = test_client.post(
        "/api/accounts/batch-import",
        json={"role": "member", "raw_text": "sub1@example.com----Pass2----JBSWY3DPEHPK3PXP"},
    )
    sub_id = r_sub.json()["account_ids"][0]

    assert test_client.post(
        f"/api/accounts/{owner_id}/tokens",
        json={"access_token": make_fake_jwt("boss1@example.com", account_id="acct_role_01"), "refresh_token": "rt_o1"},
    ).status_code == 200
    assert test_client.post(
        f"/api/accounts/{sub_id}/tokens",
        json={"access_token": make_fake_jwt("sub1@example.com", account_id="acct_role_01"), "refresh_token": "rt_s1"},
    ).status_code == 200

    remote_members = [
        {"remote_user_id": "user-owner1", "email": "boss1@example.com", "name": "Boss1", "role": "account-owner"},
        {"remote_user_id": "user-sub1", "email": "sub1@example.com", "name": "Sub1", "role": "standard-user"},
    ]
    role_calls: list[tuple[str, str, str]] = []

    monkeypatch.setattr(
        ChatGPTTeamClient,
        "check_accounts",
        lambda self: [
            {
                "account_id": "acct_role_01",
                "name": "Role Team",
                "plan_type": "team",
                "subscription_status": "active",
                "seats_entitled": 5,
                "seats_in_use": len(remote_members),
                "active_until": None,
            }
        ],
    )
    monkeypatch.setattr(ChatGPTTeamClient, "list_members", lambda self, aid: list(remote_members))
    monkeypatch.setattr(ChatGPTTeamClient, "list_invites", lambda self, aid: [])

    def _mock_update_role(self, aid, uid, role):
        role_calls.append((aid, uid, role))
        for m in remote_members:
            if m["remote_user_id"] == uid:
                m["role"] = role
        return {"role": role}

    monkeypatch.setattr(ChatGPTTeamClient, "update_member_role", _mock_update_role)

    assert test_client.post("/api/teams/sync-all").status_code == 200
    team_id = test_client.get("/api/teams").json()[0]["id"]

    # Guard 1: cannot demote currently-bound primary mother directly
    r_guard = test_client.patch(
        f"/api/teams/{team_id}/members/user-owner1/role",
        json={"role": "standard-user"},
    )
    assert r_guard.status_code == 400
    assert "主控母号" in r_guard.json()["detail"]

    # Switch-owner rejected before sub1 is promoted to account-owner
    r_sw_early = test_client.post(f"/api/teams/{team_id}/switch-owner", json={"account_id": sub_id})
    assert r_sw_early.status_code == 400

    # Promote sub1 -> account-owner
    r_prom = test_client.patch(
        f"/api/teams/{team_id}/members/user-sub1/role",
        json={"role": "account-owner"},
    )
    assert r_prom.status_code == 200
    assert r_prom.json()["role"] == "account-owner"
    assert role_calls[-1] == ("acct_role_01", "user-sub1", "account-owner")

    # Idempotent repeat returns already=True without extra upstream call
    r_idem = test_client.patch(
        f"/api/teams/{team_id}/members/user-sub1/role",
        json={"role": "account-owner"},
    )
    assert r_idem.status_code == 200
    assert r_idem.json()["already"] is True
    assert len(role_calls) == 1

    # Switch local managing primary owner to sub1 (now an account-owner with valid tokens)
    r_sw = test_client.post(f"/api/teams/{team_id}/switch-owner", json={"account_id": sub_id})
    assert r_sw.status_code == 200
    sw_detail = r_sw.json()
    assert sw_detail["owner_email"] == "sub1@example.com"
    new_primary = next(m for m in sw_detail["members"] if m["email"] == "sub1@example.com")
    assert new_primary["is_primary_owner"] is True

    # Now old owner (boss1) is co-owner -> can safely be demoted to standard-user
    r_dem = test_client.patch(
        f"/api/teams/{team_id}/members/user-owner1/role",
        json={"role": "standard-user"},
    )
    assert r_dem.status_code == 200
    assert role_calls[-1] == ("acct_role_01", "user-owner1", "standard-user")

    # Guard 2: last remaining owner cannot be demoted even if bypassed primary check
    # Simulate an external sole owner by making sub1 non-owner remotely and checking live guard
    remote_members[:] = [
        {"remote_user_id": "user-owner1", "email": "boss1@example.com", "name": "Boss1", "role": "account-owner"},
    ]
    # Re-sync DB cache so boss1 is account-owner in DB (while team.owner_account_id is still sub1)
    assert test_client.post(f"/api/teams/{team_id}/sync").status_code == 200
    r_last = test_client.patch(
        f"/api/teams/{team_id}/members/user-owner1/role",
        json={"role": "standard-user"},
    )
    assert r_last.status_code == 400
    assert "最后一个所有者" in r_last.json()["detail"]


def test_multi_team_batch_invite_distribute_and_broadcast(test_client, monkeypatch: pytest.MonkeyPatch):
    # Seed 2 owners -> 2 Teams: Team A (seats_available=2), Team B (seats_available=1)
    r_o1 = test_client.post(
        "/api/accounts/batch-import",
        json={"role": "owner", "raw_text": "own-a@example.com----P1----JBSWY3DPEHPK3PXP"},
    )
    o1_id = r_o1.json()["account_ids"][0]
    r_o2 = test_client.post(
        "/api/accounts/batch-import",
        json={"role": "owner", "raw_text": "own-b@example.com----P2----JBSWY3DPEHPK3PXP"},
    )
    o2_id = r_o2.json()["account_ids"][0]

    assert test_client.post(
        f"/api/accounts/{o1_id}/tokens",
        json={"access_token": make_fake_jwt("own-a@example.com", account_id="acct_multi_a"), "refresh_token": "rt_oa"},
    ).status_code == 200
    assert test_client.post(
        f"/api/accounts/{o2_id}/tokens",
        json={"access_token": make_fake_jwt("own-b@example.com", account_id="acct_multi_b"), "refresh_token": "rt_ob"},
    ).status_code == 200

    members_map = {
        "acct_multi_a": [
            {"remote_user_id": "u_oa", "email": "own-a@example.com", "name": "OwnA", "role": "account-owner"},
            {"remote_user_id": "u_old", "email": "already-in@example.com", "name": "Old", "role": "standard-user"},
        ],
        "acct_multi_b": [
            {"remote_user_id": "u_ob", "email": "own-b@example.com", "name": "OwnB", "role": "account-owner"},
        ],
    }
    invites_map: dict[str, list[dict]] = {"acct_multi_a": [], "acct_multi_b": []}
    invite_calls: list[tuple[str, list[str], str]] = []

    def _mock_check(self):
        from backend.crypto import extract_openai_claims

        claims = extract_openai_claims(self.access_token)
        aid = claims.get("chatgpt_account_id")
        if aid == "acct_multi_a":
            return [{
                "account_id": "acct_multi_a",
                "name": "Team A",
                "plan_type": "team",
                "subscription_status": "active",
                "seats_entitled": 4,  # 4 - 2 members = 2 available
                "seats_in_use": len(members_map["acct_multi_a"]),
                "active_until": None,
            }]
        return [{
            "account_id": "acct_multi_b",
            "name": "Team B",
            "plan_type": "team",
            "subscription_status": "active",
            "seats_entitled": 2,  # 2 - 1 member = 1 available
            "seats_in_use": len(members_map["acct_multi_b"]),
            "active_until": None,
        }]

    def _mock_invite(self, aid, emails, role="standard-user", resend_emails=True):
        invite_calls.append((aid, list(emails), role))
        for em in emails:
            invites_map[aid].append({"remote_invite_id": f"inv_{aid}_{em}", "email": em, "role": role})
        return {"account_invites": []}

    monkeypatch.setattr(ChatGPTTeamClient, "check_accounts", _mock_check)
    monkeypatch.setattr(ChatGPTTeamClient, "get_subscription", lambda self, aid: {})
    monkeypatch.setattr(ChatGPTTeamClient, "list_members", lambda self, aid: list(members_map[aid]))
    monkeypatch.setattr(ChatGPTTeamClient, "list_invites", lambda self, aid: list(invites_map[aid]))
    monkeypatch.setattr(ChatGPTTeamClient, "invite_members", _mock_invite)

    sync_res = test_client.post("/api/teams/sync-all")
    assert sync_res.status_code == 200
    assert sync_res.json()["succeeded"] == 2, sync_res.json()
    teams = {t["name"]: t for t in test_client.get("/api/teams").json()}
    tid_a, tid_b = teams["Team A"]["id"], teams["Team B"]["id"]

    # 1. Dry-run distribute: 5 emails (1 already in Team A -> skipped, 2 -> Team A, 1 -> Team B, 1 -> unassigned)
    r_dry = test_client.post(
        "/api/teams/batch-invite",
        json={
            "team_ids": [tid_a, tid_b],
            "mode": "distribute",
            "emails": [
                "already-in@example.com",
                "s1@example.com",
                "s2@example.com",
                "s3@example.com",
                "s4@example.com",
            ],
            "role": "standard-user",
            "skip_already_in_any_team": True,
            "dry_run": True,
        },
    )
    assert r_dry.status_code == 200
    dry = r_dry.json()
    assert dry["dry_run"] is True
    assert dry["total_planned"] == 3
    assert dry["skipped_emails"] == ["already-in@example.com"]
    assert dry["unassigned_emails"] == ["s4@example.com"]
    assert dry["plan"][0]["emails"] == ["s1@example.com", "s2@example.com"]
    assert dry["plan"][1]["emails"] == ["s3@example.com"]
    assert invite_calls == []  # Dry-run MUST NOT call upstream!

    # 2. Live broadcast with role=account-owner & max_per_team=1 -> invites backup@example.com into BOTH teams
    r_bcast = test_client.post(
        "/api/teams/batch-invite",
        json={
            "team_ids": [tid_a, tid_b],
            "mode": "broadcast",
            "emails": ["backup-owner@example.com", "already-in@example.com"],
            "role": "account-owner",
            "max_per_team": 1,
            "dry_run": False,
        },
    )
    assert r_bcast.status_code == 200
    bcast = r_bcast.json()
    assert bcast["succeeded"] == 2
    assert bcast["failed"] == 0
    assert sorted(invite_calls) == [
        ("acct_multi_a", ["backup-owner@example.com"], "account-owner"),
        ("acct_multi_b", ["backup-owner@example.com"], "account-owner"),
    ]

    # 3. After broadcast, Team B now has 0 seats left (1 member + 1 pending invite / 2), Team A has 1 seat left
    r_live_dist = test_client.post(
        "/api/teams/batch-invite",
        json={
            "team_ids": [tid_a, tid_b],
            "mode": "distribute",
            "emails": ["new-sub@example.com", "overflow-sub@example.com"],
            "role": "standard-user",
            "dry_run": False,
        },
    )
    assert r_live_dist.status_code == 200
    ld = r_live_dist.json()
    assert ld["succeeded"] == 1
    assert ld["unassigned_emails"] == ["overflow-sub@example.com"]
    assert ld["plan"][0]["emails"] == ["new-sub@example.com"]
    assert ld["plan"][1]["skipped_reason"] == "当前无剩余空位"


def test_login_task_rotate_2fa_enqueue_and_secrets_totp(test_client, monkeypatch):
    from backend.services.login_worker import login_queue

    monkeypatch.setattr(login_queue, "_claim_next_task_id", lambda: None)
    monkeypatch.setattr(login_queue, "notify", lambda: None)

    r_acc = test_client.post(
        "/api/accounts",
        json={
            "email": "rot2fa@example.com",
            "role": "member",
            "password": "secret-password",
            "totp_secret": "JBSWY3DPEHPK3PXP",
        },
    )
    assert r_acc.status_code == 200
    acc_id = r_acc.json()["id"]

    # Secrets endpoint exposes current decrypted TOTP secret
    r_sec = test_client.get(f"/api/accounts/{acc_id}/secrets")
    assert r_sec.status_code == 200
    assert r_sec.json()["totp_secret"] == "JBSWY3DPEHPK3PXP"

    # Default login task has rotate_2fa=False
    r_q1 = test_client.post("/api/login-tasks", json={"account_ids": [acc_id], "mode": "auto"})
    assert r_q1.status_code == 200
    t1 = r_q1.json()[0]
    assert t1["rotate_2fa"] is False

    # Re-enqueuing same queued account with rotate_2fa=True upgrades the queued task
    r_q2 = test_client.post(
        "/api/login-tasks",
        json={"account_ids": [acc_id], "mode": "auto", "rotate_2fa": True},
    )
    assert r_q2.status_code == 200
    t2 = r_q2.json()[0]
    assert t2["id"] == t1["id"]
    assert t2["rotate_2fa"] is True

    # Cancel and enqueue fresh task with rotate_2fa=True
    assert test_client.post(f"/api/login-tasks/{t1['id']}/cancel").status_code == 200
    r_q3 = test_client.post(
        "/api/login-tasks",
        json={"account_ids": [acc_id], "mode": "session_only", "rotate_2fa": True},
    )
    assert r_q3.status_code == 200
    t3 = r_q3.json()[0]
    assert t3["id"] != t1["id"]
    assert t3["rotate_2fa"] is True
    assert "2FA" in (t3["message"] or "")

    r_list = test_client.get("/api/login-tasks")
    assert r_list.status_code == 200
    listed = {x["id"]: x for x in r_list.json()["tasks"]}
    assert listed[t3["id"]]["rotate_2fa"] is True
    assert test_client.post(f"/api/login-tasks/{t3['id']}/cancel").status_code == 200


def test_accounts_advanced_filters_sorting_and_total_header(test_client):
    from datetime import timedelta
    from backend.crypto import get_crypto, utcnow
    from backend.database import SessionLocal
    from backend.models import Account

    crypto = get_crypto()
    now = utcnow()
    db = SessionLocal()
    try:
        rows = [
            Account(
                email="alpha@example.com",
                role="owner",
                auth_status="active",
                access_token_enc=crypto.encrypt("eyJ.alpha.at"),
                session_token_enc=crypto.encrypt("st_alpha"),
                at_expires_at=now + timedelta(hours=4),
                last_refresh_at=now - timedelta(minutes=10),
                created_at=now - timedelta(days=3),
            ),
            Account(
                email="bravo@example.com",
                role="member",
                auth_status="active",
                access_token_enc=crypto.encrypt("eyJ.bravo.at"),
                refresh_token_enc=crypto.encrypt("rt_bravo_1234567890"),
                at_expires_at=now + timedelta(hours=1),
                last_refresh_at=now - timedelta(minutes=2),
                created_at=now - timedelta(days=2),
            ),
            Account(
                email="charlie@example.com",
                role="member",
                auth_status="expired",
                access_token_enc=crypto.encrypt("eyJ.charlie.at"),
                refresh_token_enc=crypto.encrypt("rt_charlie_1234567890"),
                session_token_enc=crypto.encrypt("st_charlie"),
                at_expires_at=now - timedelta(hours=2),
                last_refresh_at=now - timedelta(hours=5),
                created_at=now - timedelta(days=1),
            ),
            Account(
                email="delta@example.com",
                role="member",
                auth_status="unverified",
                created_at=now - timedelta(minutes=30),
            ),
            Account(
                email="echo@example.com",
                role="member",
                auth_status="needs_human",
                created_at=now - timedelta(minutes=10),
            ),
            Account(
                email="foxtrot@example.com",
                role="member",
                auth_status="error",
                created_at=now - timedelta(minutes=5),
            ),
        ]
        db.add_all(rows)
        db.commit()
    finally:
        db.close()

    # Auth status filters & X-Total-Count header
    r_att = test_client.get("/api/accounts?auth_status=attention")
    assert r_att.status_code == 200
    assert r_att.headers.get("X-Total-Count") == "6"
    assert {a["email"] for a in r_att.json()} == {"charlie@example.com", "delta@example.com", "foxtrot@example.com"}

    r_prog = test_client.get("/api/accounts?auth_status=in_progress")
    assert [a["email"] for a in r_prog.json()] == ["echo@example.com"]

    # AT status breakdown
    r_at_valid = test_client.get("/api/accounts?at_status=valid")
    assert {a["email"] for a in r_at_valid.json()} == {"alpha@example.com", "bravo@example.com"}

    r_at_exp = test_client.get("/api/accounts?at_status=expired")
    assert [a["email"] for a in r_at_exp.json()] == ["charlie@example.com"]

    r_at_miss = test_client.get("/api/accounts?at_status=missing")
    assert {a["email"] for a in r_at_miss.json()} == {"delta@example.com", "echo@example.com", "foxtrot@example.com"}

    # ST filter + combined RT/role/status
    r_st_yes = test_client.get("/api/accounts?has_st=true")
    assert {a["email"] for a in r_st_yes.json()} == {"alpha@example.com", "charlie@example.com"}

    r_combo = test_client.get("/api/accounts?role=member&auth_status=attention&has_rt=false&has_st=false")
    assert {a["email"] for a in r_combo.json()} == {"delta@example.com", "foxtrot@example.com"}

    # Sorting: at_exp_asc puts soonest-expiring first and NULLs last
    r_sort_exp = test_client.get("/api/accounts?sort_by=at_exp_asc")
    emails_exp = [a["email"] for a in r_sort_exp.json()]
    assert emails_exp[:3] == ["charlie@example.com", "bravo@example.com", "alpha@example.com"]

    # Sorting: refresh_desc puts most recently refreshed first and NULLs last
    r_sort_ref = test_client.get("/api/accounts?sort_by=refresh_desc")
    emails_ref = [a["email"] for a in r_sort_ref.json()]
    assert emails_ref[:3] == ["bravo@example.com", "alpha@example.com", "charlie@example.com"]

    # Sorting: email_asc
    r_sort_em = test_client.get("/api/accounts?sort_by=email_asc")
    assert [a["email"] for a in r_sort_em.json()] == [
        "alpha@example.com",
        "bravo@example.com",
        "charlie@example.com",
        "delta@example.com",
        "echo@example.com",
        "foxtrot@example.com",
    ]


def test_team_billing_preview_endpoint_and_sync_persistence(test_client, monkeypatch: pytest.MonkeyPatch):
    from datetime import datetime
    from backend.services.team_client import ChatGPTTeamClient, TeamAPIError

    owner_at = make_fake_jwt("bill-owner@example.com", account_id="acct_bill_1")
    r_own = test_client.post(
        "/api/accounts",
        json={"email": "bill-owner@example.com", "role": "owner", "password": "pwd"},
    )
    assert r_own.status_code == 200
    owner_id = r_own.json()["id"]
    assert (
        test_client.post(
            f"/api/accounts/{owner_id}/tokens",
            json={"access_token": owner_at, "session_token": "st_bill_owner"},
        ).status_code
        == 200
    )

    monkeypatch.setattr(
        ChatGPTTeamClient,
        "check_accounts",
        lambda self: [
            {
                "account_id": "acct_bill_1",
                "name": "Billing Team",
                "plan_type": "team",
                "subscription_status": "active",
                "seats_entitled": 5,
                "seats_in_use": 2,
                "active_until": datetime(2027, 1, 7, 11, 45, 1),
            }
        ],
    )
    monkeypatch.setattr(
        ChatGPTTeamClient,
        "list_members",
        lambda self, aid: [
            {"remote_user_id": "u_bill_1", "email": "bill-owner@example.com", "name": "Owner", "role": "account-owner"},
        ],
    )
    monkeypatch.setattr(ChatGPTTeamClient, "list_invites", lambda self, aid: [])

    state_box = {
        "mode": "direct",
        "renewal": datetime(2027, 1, 7, 5, 45, 1),
        "raw": "2027-01-07T05:45:01Z",
        "amount": "24.63",
        "currency": "USD",
        "formatted": "$24.63",
        "card": "mastercard •••• 9013",
    }

    def _mock_billing(self, account_id: str, *, known_seats: int = 0):
        if state_box["mode"] == "require_ws_token" and self.access_token == owner_at:
            raise TeamAPIError("forbidden", status_code=403)
        return {
            "renewal_date": state_box["renewal"],
            "renewal_date_raw": state_box["raw"],
            "current_seats": 5,
            "updated_seats": 6,
            "seat_price_amount": state_box["amount"],
            "seat_price_currency": state_box["currency"],
            "seat_price_formatted": state_box["formatted"],
            "payment_card": state_box["card"],
        }

    monkeypatch.setattr(ChatGPTTeamClient, "preview_single_seat_billing", _mock_billing)

    # 1. Sync owner automatically captures renewal_date & seat_price
    r_sync = test_client.post(f"/api/accounts/{owner_id}/sync-teams")
    assert r_sync.status_code == 200
    teams = test_client.get("/api/teams").json()
    assert len(teams) == 1
    t = teams[0]
    assert t["renewal_date"] == "2027-01-07T05:45:01Z"
    assert t["seat_price_amount"] == "24.63"
    assert t["seat_price_currency"] == "USD"
    assert t["seat_price_formatted"] == "$24.63"

    # 2. On-demand billing-preview endpoint with 403 -> workspace session exchange fallback
    state_box["mode"] = "require_ws_token"
    state_box["renewal"] = datetime(2027, 2, 14, 8, 30, 0)
    state_box["raw"] = "2027-02-14T08:30:00Z"
    state_box["amount"] = "25.00"
    state_box["currency"] = "EUR"
    state_box["formatted"] = "€25.00"
    state_box["card"] = "visa •••• 4242"

    ws_at = make_fake_jwt("bill-owner@example.com", account_id="acct_bill_1") + "_ws"
    assert ws_at != owner_at
    monkeypatch.setattr(
        "backend.services.sync_service.exchange_workspace_access_token_sync",
        lambda st, ws_id, proxy, imp: ws_at,
    )

    r_bill = test_client.post(f"/api/teams/{t['id']}/billing-preview")
    assert r_bill.status_code == 200, r_bill.text
    b = r_bill.json()
    assert b["renewal_date"] == "2027-02-14T08:30:00Z"
    assert b["current_seats"] == 5
    assert b["updated_seats"] == 6
    assert b["seat_price_amount"] == "25.00"
    assert b["seat_price_currency"] == "EUR"
    assert b["seat_price_formatted"] == "€25.00"
    assert b["payment_card"] == "visa •••• 4242"

    # Persisted on GET /api/teams/{id}
    detail = test_client.get(f"/api/teams/{t['id']}").json()
    assert detail["renewal_date"] == "2027-02-14T08:30:00Z"
    assert detail["seat_price_formatted"] == "€25.00"

    # Audit log recorded under category=billing
    logs = test_client.get("/api/logs?category=billing").json()
    assert any("Billing Team" in row["message"] and "€25.00" in row["message"] for row in logs)


def test_billing_preview_only_auto_fetched_on_first_sync(test_client, monkeypatch: pytest.MonkeyPatch):
    from datetime import datetime
    from backend.services.team_client import ChatGPTTeamClient

    owner_at = make_fake_jwt("once-owner@example.com", account_id="acct_once_1")
    r_own = test_client.post(
        "/api/accounts",
        json={"email": "once-owner@example.com", "role": "owner", "password": "pwd"},
    )
    owner_id = r_own.json()["id"]
    test_client.post(f"/api/accounts/{owner_id}/tokens", json={"access_token": owner_at})

    monkeypatch.setattr(
        ChatGPTTeamClient,
        "check_accounts",
        lambda self: [
            {
                "account_id": "acct_once_1",
                "name": "Once Team",
                "plan_type": "team",
                "subscription_status": "active",
                "seats_entitled": 5,
                "seats_in_use": 1,
                "active_until": datetime(2027, 1, 7, 11, 45, 1),
            }
        ],
    )
    monkeypatch.setattr(
        ChatGPTTeamClient,
        "list_members",
        lambda self, aid: [
            {"remote_user_id": "u_once_1", "email": "once-owner@example.com", "name": "Once", "role": "account-owner"}
        ],
    )
    monkeypatch.setattr(ChatGPTTeamClient, "list_invites", lambda self, aid: [])

    billing_calls = {"n": 0}

    def _count_billing(self, account_id: str, *, known_seats: int = 0):
        billing_calls["n"] += 1
        return {
            "renewal_date": datetime(2027, 1, 7, 5, 45, 1),
            "renewal_date_raw": "2027-01-07T05:45:01Z",
            "current_seats": 5,
            "updated_seats": 6,
            "seat_price_amount": "24.63",
            "seat_price_currency": "USD",
            "seat_price_formatted": "$24.63",
            "payment_card": None,
        }

    monkeypatch.setattr(ChatGPTTeamClient, "preview_single_seat_billing", _count_billing)

    # 1st sync fetches billing ONCE
    assert test_client.post(f"/api/accounts/{owner_id}/sync-teams").status_code == 200
    assert billing_calls["n"] == 1
    tid = test_client.get("/api/teams").json()[0]["id"]

    # 2nd owner sync & single-team sync MUST NOT re-fetch billing once renewal_date is cached
    assert test_client.post(f"/api/accounts/{owner_id}/sync-teams").status_code == 200
    assert test_client.post(f"/api/teams/{tid}/sync").status_code == 200
    assert billing_calls["n"] == 1

    # Explicit manual billing-preview button DOES query upstream on demand
    assert test_client.post(f"/api/teams/{tid}/billing-preview").status_code == 200
    assert billing_calls["n"] == 2


def test_team_and_account_filters_dual_owner_expiry_and_ban_reporting(test_client, monkeypatch: pytest.MonkeyPatch):
    from datetime import timedelta
    from backend.crypto import get_crypto, utcnow
    from backend.database import SessionLocal
    from backend.models import Account, Team, TeamMember
    from backend.services.team_client import ChatGPTTeamClient, TeamAPIError

    crypto = get_crypto()
    now = utcnow()
    db = SessionLocal()
    try:
        o1 = Account(email="o1@example.com", role="owner", auth_status="active", access_token_enc=crypto.encrypt("at1"))
        o2 = Account(email="o2@example.com", role="owner", auth_status="active", access_token_enc=crypto.encrypt("at2"))
        o3 = Account(email="o3-free@example.com", role="owner", auth_status="active", access_token_enc=crypto.encrypt("at3"))
        o4 = Account(email="o4-ban@example.com", role="owner", auth_status="banned", last_error="account_deactivated")
        m1 = Account(email="m1@example.com", role="member", auth_status="active")
        db.add_all([o1, o2, o3, o4, m1])
        db.flush()

        t_single = Team(
            owner_account_id=o1.id,
            account_id="acct_single",
            name="Single Owner Team",
            subscription_status="active",
            seats_entitled=5,
            seats_in_use=2,
            renewal_date=now + timedelta(days=2),
            seat_price_amount="24.50",
            seat_price_currency="USD",
        )
        t_dual = Team(
            owner_account_id=o2.id,
            account_id="acct_dual",
            name="Dual Owner Team",
            subscription_status="active",
            seats_entitled=5,
            seats_in_use=2,
            renewal_date=now + timedelta(days=25),
            seat_price_amount="29.00",
            seat_price_currency="USD",
        )
        t_banned = Team(
            owner_account_id=o4.id,
            account_id="acct_banned",
            name="Banned Team",
            subscription_status="deactivated",
            seats_entitled=5,
            seats_in_use=1,
            sync_error="空间已封禁/停用: deactivated_workspace",
        )
        db.add_all([t_single, t_dual, t_banned])
        db.flush()

        db.add_all([
            TeamMember(team_id=t_single.id, remote_user_id="u1", email="o1@example.com", role="account-owner"),
            TeamMember(team_id=t_single.id, remote_user_id="u2", email="m1@example.com", role="standard-user"),
            TeamMember(team_id=t_dual.id, remote_user_id="u3", email="o2@example.com", role="account-owner"),
            TeamMember(team_id=t_dual.id, remote_user_id="u4", email="co-owner@example.com", role="account-owner"),
            TeamMember(team_id=t_banned.id, remote_user_id="u5", email="o4-ban@example.com", role="account-owner"),
        ])
        db.commit()
        tid_single, tid_dual, tid_banned = t_single.id, t_dual.id, t_banned.id
    finally:
        db.close()

    # 1. Team filters: dual_owner, status=deactivated, expiry=3d, sort_by=expiry_asc
    r_no_dual = test_client.get("/api/teams?dual_owner=no&status=active")
    assert [t["name"] for t in r_no_dual.json()] == ["Single Owner Team"]
    assert r_no_dual.json()[0]["owners_count"] == 1
    assert r_no_dual.json()[0]["has_dual_owner"] is False

    r_dual = test_client.get("/api/teams?dual_owner=yes")
    assert [t["name"] for t in r_dual.json()] == ["Dual Owner Team"]
    assert r_dual.json()[0]["owners_count"] == 2
    assert r_dual.json()[0]["has_dual_owner"] is True

    r_ban_t = test_client.get("/api/teams?status=deactivated")
    assert [t["name"] for t in r_ban_t.json()] == ["Banned Team"]

    r_exp3 = test_client.get("/api/teams?expiry=3d")
    assert [t["name"] for t in r_exp3.json()] == ["Single Owner Team"]

    # 2. Batch invite with only_without_dual_owner=True skips dual-owner & banned teams
    r_bti = test_client.post(
        "/api/teams/batch-invite",
        json={
            "team_ids": [tid_single, tid_dual, tid_banned],
            "mode": "broadcast",
            "emails": ["backup-owner@example.com"],
            "role": "account-owner",
            "only_without_dual_owner": True,
            "dry_run": True,
        },
    )
    assert r_bti.status_code == 200
    plan_by_tid = {p["team_id"]: p for p in r_bti.json()["plan"]}
    assert plan_by_tid[tid_single]["emails"] == ["backup-owner@example.com"]
    assert "双所有者" in (plan_by_tid[tid_dual]["skipped_reason"] or "")
    assert "封禁" in (plan_by_tid[tid_banned]["skipped_reason"] or "")

    # 3. Account filters: owner_no_team, owner_has_team, banned, has_banned_team, expiry=3d, sort_by=team_exp_asc
    assert [a["email"] for a in test_client.get("/api/accounts?team_status=owner_no_team").json()] == ["o3-free@example.com"]
    assert {a["email"] for a in test_client.get("/api/accounts?team_status=owner_has_team").json()} == {
        "o1@example.com", "o2@example.com", "o4-ban@example.com"
    }
    assert [a["email"] for a in test_client.get("/api/accounts?auth_status=banned").json()] == ["o4-ban@example.com"]
    assert [a["email"] for a in test_client.get("/api/accounts?team_status=has_banned_team").json()] == ["o4-ban@example.com"]
    assert {a["email"] for a in test_client.get("/api/accounts?expiry=3d").json()} == {"o1@example.com", "m1@example.com"}

    sorted_accs = [a["email"] for a in test_client.get("/api/accounts?sort_by=team_exp_asc").json()]
    assert set(sorted_accs[:2]) == {"o1@example.com", "m1@example.com"}
    assert sorted_accs[2] == "o2@example.com"

    # 4. Overview exposes exact risk counters
    ov = test_client.get("/api/overview").json()
    assert ov["accounts"]["banned"] == 1
    assert ov["accounts"]["owners_without_team"] == 1
    assert ov["teams"]["deactivated"] == 1
    assert ov["teams"]["without_dual_owner"] == 1
    assert ov["teams"]["expiring_7d"] == 1

    # 5. Live sync returning deactivated_workspace automatically marks Team as deactivated
    monkeypatch.setattr(
        ChatGPTTeamClient,
        "check_accounts",
        lambda self: [
            {
                "account_id": "acct_single",
                "name": "Single Owner Team",
                "plan_type": "team",
                "subscription_status": "active",
                "seats_entitled": 5,
                "seats_in_use": 2,
                "active_until": None,
            }
        ],
    )

    def _raise_ws_ban(self, aid: str):
        raise TeamAPIError("HTTP 403: account_deactivated", status_code=403)

    monkeypatch.setattr(ChatGPTTeamClient, "list_members", _raise_ws_ban)
    r_fail = test_client.post(f"/api/teams/{tid_single}/sync")
    assert r_fail.status_code == 400
    assert test_client.get(f"/api/teams/{tid_single}").json()["subscription_status"] == "deactivated"
    # Workspace-stage account_deactivated MUST NOT falsely flag the living owner account as banned!
    owners_after = {a["email"]: a for a in test_client.get("/api/accounts?role=owner").json()}
    assert owners_after["o1@example.com"]["auth_status"] == "active"

    # 6. Syncing a secondary owner on an already-owned active Team MUST NOT hijack primary owner_account_id
    monkeypatch.setattr(
        ChatGPTTeamClient,
        "check_accounts",
        lambda self: [
            {
                "account_id": "acct_dual",
                "name": "Dual Owner Team",
                "plan_type": "team",
                "subscription_status": "active",
                "seats_entitled": 5,
                "seats_in_use": 2,
                "active_until": None,
                "user_role": "account-owner",
            }
        ],
    )
    monkeypatch.setattr(
        ChatGPTTeamClient,
        "list_members",
        lambda self, aid: [
            {"remote_user_id": "u3", "email": "o2@example.com", "name": "O2", "role": "account-owner"},
            {"remote_user_id": "u4", "email": "o3-free@example.com", "name": "O3", "role": "account-owner"},
        ],
    )
    monkeypatch.setattr(ChatGPTTeamClient, "list_invites", lambda self, aid: [])
    o3_id = owners_after["o3-free@example.com"]["id"]
    assert test_client.post(f"/api/accounts/{o3_id}/sync-teams").status_code == 200
    assert test_client.get(f"/api/teams/{tid_dual}").json()["owner_email"] == "o2@example.com"


def test_team_workspace_created_at_from_remote_and_member_fallback(test_client, monkeypatch: pytest.MonkeyPatch):
    from datetime import datetime
    from backend.crypto import get_crypto
    from backend.database import SessionLocal
    from backend.models import Account, Team, TeamMember
    from backend.services.team_client import ChatGPTTeamClient

    # Case 1: Synced team persists OpenAI account.created_time -> remote_created_at and entitlement.renews_at fallback
    owner_at = make_fake_jwt("cal-owner@example.com", account_id="acct_cal_1")
    r_own = test_client.post(
        "/api/accounts",
        json={"email": "cal-owner@example.com", "role": "owner", "password": "pwd"},
    )
    owner_id = r_own.json()["id"]
    test_client.post(f"/api/accounts/{owner_id}/tokens", json={"access_token": owner_at})

    monkeypatch.setattr(
        ChatGPTTeamClient,
        "check_accounts",
        lambda self: [
            {
                "account_id": "acct_cal_1",
                "name": "Calendar Remote Team",
                "plan_type": "team",
                "subscription_status": "active",
                "seats_entitled": 5,
                "seats_in_use": 1,
                "active_until": datetime(2027, 1, 7, 0, 19, 8),
                "renews_at": datetime(2027, 1, 6, 18, 19, 8),
                "remote_created_at": datetime(2026, 12, 6, 18, 19, 12),
            }
        ],
    )
    monkeypatch.setattr(
        ChatGPTTeamClient,
        "list_members",
        lambda self, aid: [
            {
                "remote_user_id": "u_cal_1",
                "email": "cal-owner@example.com",
                "name": "Owner",
                "role": "account-owner",
                "created_time": "2026-12-06T18:19:15Z",
            }
        ],
    )
    monkeypatch.setattr(ChatGPTTeamClient, "list_invites", lambda self, aid: [])
    # Simulate billing preview failing so renews_at fallback populates renewal_date cleanly
    monkeypatch.setattr(
        ChatGPTTeamClient,
        "preview_single_seat_billing",
        lambda self, aid, *, known_seats=0: (_ for _ in ()).throw(RuntimeError("preview unavailable")),
    )
    assert test_client.post(f"/api/accounts/{owner_id}/sync-teams").status_code == 200

    # Case 2: Legacy team with remote_created_at=None falls back to earliest TeamMember.created_time
    db = SessionLocal()
    try:
        legacy_team = Team(
            owner_account_id=owner_id,
            account_id="acct_cal_legacy",
            name="Calendar Legacy Team",
            subscription_status="active",
            seats_entitled=5,
            seats_in_use=2,
            created_at=datetime(2026, 12, 8, 1, 0, 0),
        )
        db.add(legacy_team)
        db.flush()
        db.add_all([
            TeamMember(
                team_id=legacy_team.id,
                remote_user_id="u_leg_2",
                email="late@example.com",
                role="standard-user",
                created_time="2026-12-07T10:00:00Z",
            ),
            TeamMember(
                team_id=legacy_team.id,
                remote_user_id="u_leg_1",
                email="cal-owner@example.com",
                role="account-owner",
                created_time="2026-12-05T09:15:30Z",
            ),
        ])
        db.commit()
    finally:
        db.close()

    by_name = {t["name"]: t for t in test_client.get("/api/teams").json()}
    assert by_name["Calendar Remote Team"]["workspace_created_at"] == "2026-12-06T18:19:12Z"
    assert by_name["Calendar Remote Team"]["renewal_date"] == "2027-01-06T18:19:08Z"
    assert by_name["Calendar Legacy Team"]["workspace_created_at"] == "2026-12-05T09:15:30Z"
    assert by_name["Calendar Legacy Team"]["created_at"] == "2026-12-08T01:00:00Z"


def test_login_task_force_relogin_defaults_to_session_only_and_upgrades_queued(
    test_client, monkeypatch: pytest.MonkeyPatch
):
    # Prevent background worker from consuming queued tasks during API assertion
    monkeypatch.setattr("backend.routers.login_tasks.login_queue.notify", lambda: None)

    r1 = test_client.post(
        "/api/accounts",
        json={"email": "relogin-sub1@example.com", "role": "member", "password": "pwd"},
    )
    r2 = test_client.post(
        "/api/accounts",
        json={"email": "relogin-sub2@example.com", "role": "member", "password": "pwd"},
    )
    assert r1.status_code == 200 and r2.status_code == 200
    sub1_id = r1.json()["id"]
    sub2_id = r2.json()["id"]

    # 1. force_relogin=True with mode="auto" resolves to session_only even for member accounts
    res_relogin = test_client.post(
        "/api/login-tasks",
        json={"account_ids": [sub1_id], "mode": "auto", "force_relogin": True},
    )
    assert res_relogin.status_code == 200, res_relogin.text
    t1 = res_relogin.json()[0]
    assert t1["mode"] == "session_only"
    assert t1["force_relogin"] is True
    assert "重登接邀" in (t1["message"] or "")

    # 2. Normal queued task for member resolves to oauth_and_session, then upgrades in-place on force_relogin
    res_norm = test_client.post(
        "/api/login-tasks",
        json={"account_ids": [sub2_id], "mode": "auto", "force_relogin": False},
    )
    assert res_norm.status_code == 200
    t2_before = res_norm.json()[0]
    assert t2_before["mode"] == "oauth_and_session"
    assert t2_before["force_relogin"] is False

    res_upgrade = test_client.post(
        "/api/login-tasks",
        json={"account_ids": [sub2_id], "mode": "auto", "force_relogin": True},
    )
    assert res_upgrade.status_code == 200
    t2_after = res_upgrade.json()[0]
    assert t2_after["id"] == t2_before["id"]
    assert t2_after["mode"] == "session_only"
    assert t2_after["force_relogin"] is True


def test_batch_invite_balance_mode_respects_per_email_cap_and_existing_load(test_client):
    from backend.crypto import get_crypto
    from backend.database import SessionLocal
    from backend.models import Account, Team, TeamInvite, TeamMember

    crypto = get_crypto()
    db = SessionLocal()
    try:
        owner = Account(
            email="bal-owner@example.com",
            role="owner",
            auth_status="active",
            access_token_enc=crypto.encrypt("at_bal_owner"),
        )
        b1 = Account(email="backup1@example.com", role="member", auth_status="active")
        b2 = Account(email="backup2@example.com", role="member", auth_status="active")
        b_full = Account(email="backup-full@example.com", role="member", auth_status="active")
        b_banned = Account(email="backup-banned@example.com", role="member", auth_status="banned")
        db.add_all([owner, b1, b2, b_full, b_banned])
        db.flush()

        # 4 pre-existing dual-owner teams to seed initial loads:
        # backup-full has 4 teams (already at cap=4), backup1 has 2 active teams (1 member + 1 invite)
        # PLUS 1 deactivated team (must NOT count against backup1's active cap!), backup2 has 0
        seed_teams: list[Team] = []
        for idx in range(4):
            st = Team(
                owner_account_id=owner.id,
                account_id=f"acct_seed_{idx}",
                name=f"Seed Team {idx}",
                subscription_status="active",
                seats_entitled=5,
                seats_in_use=2,
            )
            db.add(st)
            db.flush()
            seed_teams.append(st)
            db.add(TeamMember(team_id=st.id, remote_user_id=f"u_own_s{idx}", email=owner.email, role="account-owner"))
            db.add(TeamMember(team_id=st.id, remote_user_id=f"u_full_s{idx}", email=b_full.email, role="account-owner"))

        dead_team = Team(
            owner_account_id=owner.id,
            account_id="acct_dead_seed",
            name="Deactivated Seed Team",
            subscription_status="deactivated",
            seats_entitled=5,
            seats_in_use=2,
        )
        db.add(dead_team)
        db.flush()
        db.add(TeamMember(team_id=dead_team.id, remote_user_id="u_b1_dead", email=b1.email, role="account-owner"))

        db.add(TeamMember(team_id=seed_teams[0].id, remote_user_id="u_b1_s0", email=b1.email, role="account-owner"))
        db.add(TeamInvite(team_id=seed_teams[1].id, email=b1.email, role="account-owner"))

        # 7 target single-owner teams (only 6 remaining slots across b1[+2] and b2[+4], so 7th must hit cap!)
        target_tids: list[int] = []
        for idx in range(7):
            tt = Team(
                owner_account_id=owner.id,
                account_id=f"acct_target_{idx}",
                name=f"Target Team {idx}",
                subscription_status="active",
                seats_entitled=5,
                seats_in_use=1,
            )
            db.add(tt)
            db.flush()
            db.add(TeamMember(team_id=tt.id, remote_user_id=f"u_own_t{idx}", email=owner.email, role="account-owner"))
            target_tids.append(tt.id)

        db.commit()
        dual_tid = seed_teams[0].id
        b_ids = [b1.id, b2.id, b_full.id, b_banned.id]
    finally:
        db.close()

    res = test_client.post(
        "/api/teams/batch-invite",
        json={
            "team_ids": [*target_tids, dual_tid],
            "mode": "balance",
            "account_ids": b_ids,
            "role": "account-owner",
            "only_without_dual_owner": True,
            "max_teams_per_email": 4,
            "dry_run": True,
        },
    )
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["mode"] == "balance"
    assert set(data["skipped_emails"]) == {"backup-full@example.com", "backup-banned@example.com"}
    assert data["total_planned"] == 6

    plan_by_tid = {p["team_id"]: p for p in data["plan"]}
    assert "双所有者" in (plan_by_tid[dual_tid]["skipped_reason"] or "")

    # First 2 single-owner teams must go to least-loaded backup2 (0->1->2)
    assert plan_by_tid[target_tids[0]]["emails"] == ["backup2@example.com"]
    assert plan_by_tid[target_tids[1]]["emails"] == ["backup2@example.com"]

    # Total distribution across the 6 assigned teams: backup1 gets +2 (2->4), backup2 gets +4 (0->4)
    counts: dict[str, int] = {}
    for tid in target_tids[:6]:
        assert len(plan_by_tid[tid]["emails"]) == 1
        em = plan_by_tid[tid]["emails"][0]
        counts[em] = counts.get(em, 0) + 1
    assert counts == {"backup1@example.com": 2, "backup2@example.com": 4}

    # 7th target team must be skipped because every candidate reached cap 4
    assert plan_by_tid[target_tids[6]]["emails"] == []
    assert "每号上限 (4 车)" in (plan_by_tid[target_tids[6]]["skipped_reason"] or "")


def test_account_has_pending_invites_filter_and_check_invites_endpoint(
    test_client, monkeypatch: pytest.MonkeyPatch
):
    from backend.crypto import get_crypto
    from backend.database import SessionLocal
    from backend.models import Account, Team, TeamInvite, TeamMember
    from backend.services.team_client import ChatGPTTeamClient

    crypto = get_crypto()
    owner_at = make_fake_jwt("chk-owner@example.com", account_id="acct_chk_1")
    sub_at = make_fake_jwt("chk-sub@example.com", account_id="acct_chk_1")

    db = SessionLocal()
    try:
        owner = Account(
            email="chk-owner@example.com",
            role="owner",
            auth_status="active",
            access_token_enc=crypto.encrypt(owner_at),
        )
        sub_inv = Account(
            email="chk-sub@example.com",
            role="member",
            auth_status="active",
            access_token_enc=crypto.encrypt(sub_at),
        )
        sub_clean = Account(email="chk-clean@example.com", role="member", auth_status="active")
        db.add_all([owner, sub_inv, sub_clean])
        db.flush()

        team = Team(
            owner_account_id=owner.id,
            account_id="acct_chk_1",
            name="Check Invites Team",
            subscription_status="active",
            seats_entitled=5,
            seats_in_use=1,
            pending_invites_count=1,
            renewal_date=None,
        )
        db.add(team)
        db.flush()
        db.add(TeamMember(team_id=team.id, remote_user_id="u_chk_own", email=owner.email, role="account-owner"))
        db.add(TeamInvite(team_id=team.id, email=sub_inv.email, role="account-owner"))
        db.commit()
        sub_inv_id = sub_inv.id
        team_id = team.id
    finally:
        db.close()

    # 1. team_status=has_pending_invites filters strictly to accounts with local pending invites
    r_filt = test_client.get("/api/accounts?team_status=has_pending_invites")
    assert r_filt.status_code == 200
    assert [a["email"] for a in r_filt.json()] == ["chk-sub@example.com"]

    # 2. Remote invite still pending -> returns count=1 without wasting sync_single_team calls
    stage = {"accepted": False, "team_sync_calls": 0}

    def _mock_pending(self):
        if stage["accepted"]:
            return []
        return [
            {
                "id": "inv_1",
                "role": "account-owner",
                "seat_type": "standard",
                "inviting_account_id": "acct_chk_1",
                "inviting_account_name": "Check Invites Team",
                "inviting_user_name": "Owner",
                "inviting_user_email": "chk-owner@example.com",
            }
        ]

    def _mock_check_accounts(self):
        if not stage["accepted"] and self.access_token == sub_at:
            return []
        return [
            {
                "account_id": "acct_chk_1",
                "name": "Check Invites Team",
                "plan_type": "team",
                "subscription_status": "active",
                "seats_entitled": 5,
                "seats_in_use": 2 if stage["accepted"] else 1,
                "active_until": None,
                "user_role": "account-owner",
            }
        ]

    def _mock_list_members(self, aid):
        stage["team_sync_calls"] += 1
        rows = [{"remote_user_id": "u_chk_own", "email": "chk-owner@example.com", "name": "Own", "role": "account-owner"}]
        if stage["accepted"]:
            rows.append({"remote_user_id": "u_chk_sub", "email": "chk-sub@example.com", "name": "Sub", "role": "account-owner"})
        return rows

    def _mock_list_invites(self, aid):
        return [] if stage["accepted"] else [{"remote_invite_id": "inv_1", "email": "chk-sub@example.com", "role": "account-owner"}]

    monkeypatch.setattr(ChatGPTTeamClient, "list_my_pending_invites", _mock_pending)
    monkeypatch.setattr(ChatGPTTeamClient, "check_accounts", _mock_check_accounts)
    monkeypatch.setattr(ChatGPTTeamClient, "list_members", _mock_list_members)
    monkeypatch.setattr(ChatGPTTeamClient, "list_invites", _mock_list_invites)
    monkeypatch.setattr(
        ChatGPTTeamClient,
        "preview_single_seat_billing",
        lambda self, aid, *, known_seats=0: (_ for _ in ()).throw(RuntimeError("skip")),
    )

    r_still = test_client.post(f"/api/accounts/{sub_inv_id}/check-invites")
    assert r_still.status_code == 200, r_still.text
    d_still = r_still.json()
    assert d_still["remote_pending_count"] == 1
    assert d_still["synced_team_ids"] == []
    assert stage["team_sync_calls"] == 0
    assert "重登接邀" in d_still["detail"]

    # 3. Once invite is accepted remotely -> check-invites auto-syncs the Team to dual-owner and clears pending invite
    stage["accepted"] = True
    r_done = test_client.post(f"/api/accounts/{sub_inv_id}/check-invites")
    assert r_done.status_code == 200, r_done.text
    d_done = r_done.json()
    assert d_done["remote_pending_count"] == 0
    assert d_done["remote_workspaces_count"] == 1
    assert d_done["synced_team_ids"] == [team_id]
    assert stage["team_sync_calls"] == 1

    team_after = test_client.get(f"/api/teams/{team_id}").json()
    assert team_after["owners_count"] == 2
    assert team_after["has_dual_owner"] is True
    assert team_after["pending_invites_count"] == 0
    assert test_client.get("/api/accounts?team_status=has_pending_invites").json() == []


def test_export_space_filters_dual_owner_multi_space_and_member_group(test_client):
    import json
    from backend.crypto import get_crypto
    from backend.database import SessionLocal
    from backend.models import Account, Team, TeamMember

    crypto = get_crypto()
    db = SessionLocal()
    try:
        own_d1 = Account(email="exp-own-d1@example.com", role="owner", auth_status="active", refresh_token_enc=crypto.encrypt("rt_od1"))
        own_d2 = Account(email="exp-own-d2@example.com", role="owner", auth_status="active", refresh_token_enc=crypto.encrypt("rt_od2"))
        own_s1 = Account(email="exp-own-s1@example.com", role="owner", auth_status="active", refresh_token_enc=crypto.encrypt("rt_os1"))
        sub_multi = Account(email="exp-sub-multi@example.com", role="member", auth_status="active", access_token_enc=crypto.encrypt("at_sm"))
        sub_single = Account(email="exp-sub-single@example.com", role="member", auth_status="active", refresh_token_enc=crypto.encrypt("rt_ss"))
        sub_free = Account(email="exp-sub-free@example.com", role="member", auth_status="active", refresh_token_enc=crypto.encrypt("rt_sf"))
        sub_banned = Account(email="exp-sub-banned@example.com", role="member", auth_status="banned", refresh_token_enc=crypto.encrypt("rt_sb"))
        db.add_all([own_d1, own_d2, own_s1, sub_multi, sub_single, sub_free, sub_banned])
        db.flush()

        t_d1 = Team(owner_account_id=own_d1.id, account_id="acct_exp_d1", name="Dual 1", subscription_status="active", seats_entitled=5, seats_in_use=3)
        t_d2 = Team(owner_account_id=own_d2.id, account_id="acct_exp_d2", name="Dual 2", subscription_status="active", seats_entitled=5, seats_in_use=2)
        t_s1 = Team(owner_account_id=own_s1.id, account_id="acct_exp_s1", name="Single 1", subscription_status="active", seats_entitled=5, seats_in_use=2)
        t_dead = Team(owner_account_id=own_d1.id, account_id="acct_exp_dead", name="Dead 1", subscription_status="deactivated", seats_entitled=5, seats_in_use=2)
        db.add_all([t_d1, t_d2, t_s1, t_dead])
        db.flush()

        db.add_all([
            TeamMember(team_id=t_d1.id, remote_user_id="u_ed1", email=own_d1.email, role="account-owner"),
            TeamMember(team_id=t_d1.id, remote_user_id="u_esm1", email=sub_multi.email, role="account-owner"),
            TeamMember(team_id=t_d1.id, remote_user_id="u_esb1", email=sub_banned.email, role="standard-user"),
            TeamMember(team_id=t_d2.id, remote_user_id="u_ed2", email=own_d2.email, role="account-owner"),
            TeamMember(team_id=t_d2.id, remote_user_id="u_esm2", email=sub_multi.email, role="account-owner"),
            TeamMember(team_id=t_s1.id, remote_user_id="u_es1", email=own_s1.email, role="account-owner"),
            TeamMember(team_id=t_s1.id, remote_user_id="u_ess1", email=sub_single.email, role="standard-user"),
            TeamMember(team_id=t_dead.id, remote_user_id="u_edead", email=sub_multi.email, role="account-owner"),
        ])
        db.commit()
        sub_multi_id = sub_multi.id
        sub_single_id = sub_single.id
    finally:
        db.close()

    def _preview_emails(**kwargs) -> set[str]:
        body = {"format": "json", "only_with_rt": False, **kwargs}
        r = test_client.post("/api/exports/preview", json=body)
        assert r.status_code == 200, r.text
        items = json.loads(r.json()["preview"])
        assert r.json()["count"] == len(items)
        return {it["email"] for it in items}

    # 1. Dual-owner vs single-owner team filters
    assert _preview_emails(role="owner", dual_owner="yes") == {"exp-own-d1@example.com", "exp-own-d2@example.com"}
    assert _preview_emails(role="owner", dual_owner="no") == {"exp-own-s1@example.com"}

    # 2. Account active space-count filters (multi / single / none)
    assert _preview_emails(role="member", space_count="multi") == {"exp-sub-multi@example.com"}
    assert _preview_emails(role="member", space_count="single", exclude_banned=True) == {"exp-sub-single@example.com"}
    assert _preview_emails(role="member", space_count="none") == {"exp-sub-free@example.com"}

    # 3. Sub-account workspace role & membership filters
    assert _preview_emails(role="member", workspace_role="account-owner") == {"exp-sub-multi@example.com"}
    assert _preview_emails(role="member", workspace_role="standard-user", exclude_banned=True) == {"exp-sub-single@example.com"}
    assert _preview_emails(role="member", workspace_role="in_space", exclude_banned=True) == {
        "exp-sub-multi@example.com",
        "exp-sub-single@example.com",
    }
    assert _preview_emails(role="member", workspace_role="not_in_space") == {"exp-sub-free@example.com"}

    # 4. Filter by specific sub-account's associated spaces (group slice)
    assert _preview_emails(role="owner", member_account_id=sub_multi_id) == {
        "exp-own-d1@example.com",
        "exp-own-d2@example.com",
    }
    assert _preview_emails(role="all", member_account_id=sub_multi_id, exclude_banned=True) == {
        "exp-own-d1@example.com",
        "exp-own-d2@example.com",
        "exp-sub-multi@example.com",
    }
    assert _preview_emails(role="all", member_account_id=sub_multi_id, exclude_banned=False) == {
        "exp-own-d1@example.com",
        "exp-own-d2@example.com",
        "exp-sub-multi@example.com",
        "exp-sub-banned@example.com",
    }
    assert _preview_emails(role="owner", member_account_id=sub_single_id) == {"exp-own-s1@example.com"}

    # 5. email_only format works for Web-only accounts (no RT) and JSON includes active teams metadata
    r_em = test_client.post(
        "/api/exports/preview",
        json={"format": "email_only", "role": "member", "space_count": "multi", "only_with_rt": False},
    )
    assert r_em.status_code == 200
    assert r_em.json()["count"] == 1
    assert r_em.json()["preview"].strip() == "exp-sub-multi@example.com"

    r_json = test_client.post(
        "/api/exports/preview",
        json={"format": "json", "role": "member", "space_count": "multi", "only_with_rt": False},
    )
    assert r_json.status_code == 200
    parsed = json.loads(r_json.json()["preview"])
    assert len(parsed) == 1
    # Only the 2 active dual teams appear (deactivated Dead 1 is excluded)
    assert {t["team_name"] for t in parsed[0]["teams"]} == {"Dual 1", "Dual 2"}


def test_export_email_pass_2fa_and_multi_space_filters(test_client):
    from datetime import timedelta
    from backend.crypto import get_crypto, utcnow
    from backend.database import SessionLocal
    from backend.models import Account, OperationLog, Team, TeamMember

    crypto = get_crypto()
    now = utcnow()
    db = SessionLocal()
    try:
        o1 = Account(
            email="cred-o1@example.com",
            role="owner",
            auth_status="active",
            password_enc=crypto.encrypt("PassOne!123"),
            totp_secret_enc=crypto.encrypt("JBSWY3DPEHPK3PXP"),
        )
        o2 = Account(
            email="cred-o2@example.com",
            role="owner",
            auth_status="active",
            password_enc=crypto.encrypt("PassTwo!456"),
            totp_secret_enc=None,
        )
        o3 = Account(
            email="cred-o3@example.com",
            role="owner",
            auth_status="active",
            password_enc=None,
            totp_secret_enc=None,
        )
        db.add_all([o1, o2, o3])
        db.flush()

        t1 = Team(
            owner_account_id=o1.id,
            account_id="acct_cred_1",
            name="Alpha Soon Space",
            subscription_status="active",
            seats_entitled=5,
            seats_in_use=1,
            renewal_date=now + timedelta(days=2),
        )
        t2 = Team(
            owner_account_id=o2.id,
            account_id="acct_cred_2",
            name="Beta Later Space",
            subscription_status="active",
            seats_entitled=5,
            seats_in_use=1,
            renewal_date=now + timedelta(days=25),
        )
        t3 = Team(
            owner_account_id=o3.id,
            account_id="acct_cred_3",
            name="Gamma Banned Space",
            subscription_status="deactivated",
            seats_entitled=5,
            seats_in_use=1,
        )
        db.add_all([t1, t2, t3])
        db.flush()
        db.add_all([
            TeamMember(team_id=t1.id, remote_user_id="uc1", email=o1.email, role="account-owner"),
            TeamMember(team_id=t2.id, remote_user_id="uc2", email=o2.email, role="account-owner"),
            TeamMember(team_id=t3.id, remote_user_id="uc3", email=o3.email, role="account-owner"),
        ])
        db.commit()
        t1_id, t2_id, t3_id = t1.id, t2.id, t3.id
    finally:
        db.close()

    # 1. email_pass_2fa format outputs email----pass----2fa / email----pass / email cleanly
    r_prev = test_client.post(
        "/api/exports/preview",
        json={"format": "email_pass_2fa", "role": "owner", "team_ids": [t1_id, t2_id, t3_id], "only_with_rt": False},
    )
    assert r_prev.status_code == 200, r_prev.text
    assert r_prev.json()["filename"] == "team-rt-credentials.txt"
    assert r_prev.json()["count"] == 3
    lines = r_prev.json()["preview"].splitlines()
    assert lines == [
        "cred-o1@example.com----PassOne!123----JBSWY3DPEHPK3PXP",
        "cred-o2@example.com----PassTwo!456",
        "cred-o3@example.com",
    ]

    # 2. Download works and audit log MUST NOT leak passwords or TOTP secrets
    r_dl = test_client.post(
        "/api/exports/download",
        json={"format": "email_pass_2fa", "role": "owner", "team_ids": [t1_id], "only_with_rt": False},
    )
    assert r_dl.status_code == 200
    assert r_dl.text.strip() == "cred-o1@example.com----PassOne!123----JBSWY3DPEHPK3PXP"
    db = SessionLocal()
    try:
        latest_log = db.query(OperationLog).order_by(OperationLog.id.desc()).first()
        assert latest_log is not None
        assert "PassOne!123" not in latest_log.message
        assert "JBSWY3DPEHPK3PXP" not in latest_log.message
    finally:
        db.close()

    # 3. Space filters: team_expiry=3d, team_status=deactivated, team_search="Beta Later"
    r_exp = test_client.post(
        "/api/exports/preview",
        json={"format": "email_only", "role": "owner", "team_expiry": "3d", "only_with_rt": False},
    )
    assert r_exp.json()["preview"].splitlines() == ["cred-o1@example.com"]

    r_ban = test_client.post(
        "/api/exports/preview",
        json={"format": "email_only", "role": "owner", "team_status": "deactivated", "only_with_rt": False},
    )
    assert r_ban.json()["preview"].splitlines() == ["cred-o3@example.com"]

    r_srch = test_client.post(
        "/api/exports/preview",
        json={"format": "email_only", "role": "owner", "team_search": "Beta Later", "only_with_rt": False},
    )
    assert r_srch.json()["preview"].splitlines() == ["cred-o2@example.com"]


def test_co_owner_search_filter_summary_and_export(test_client):
    from backend.crypto import get_crypto
    from backend.database import SessionLocal
    from backend.models import Account, Team, TeamInvite, TeamMember

    crypto = get_crypto()
    db = SessionLocal()
    try:
        o1 = Account(
            email="co-o1@example.com",
            role="owner",
            auth_status="active",
            password_enc=crypto.encrypt("Pwd1!"),
            totp_secret_enc=crypto.encrypt("JBSWY3DPEHPK3PXP"),
        )
        o2 = Account(
            email="co-o2@example.com",
            role="owner",
            auth_status="active",
            password_enc=crypto.encrypt("Pwd2!"),
            totp_secret_enc=crypto.encrypt("MFRGGZDFMZTWQ2LK"),
        )
        o3 = Account(
            email="co-o3@example.com",
            role="owner",
            auth_status="active",
            password_enc=crypto.encrypt("Pwd3!"),
        )
        local_co = Account(
            email="local-co@example.com",
            role="member",
            auth_status="active",
            password_enc=crypto.encrypt("SubPwd!"),
        )
        db.add_all([o1, o2, o3, local_co])
        db.flush()

        t1 = Team(
            owner_account_id=o1.id,
            account_id="ws_co_1",
            name="Alpha Pending Co",
            subscription_status="active",
            seats_entitled=5,
            seats_in_use=1,
            pending_invites_count=1,
        )
        t2 = Team(
            owner_account_id=o2.id,
            account_id="ws_co_2",
            name="Beta Joined Co",
            subscription_status="active",
            seats_entitled=5,
            seats_in_use=3,
        )
        t3 = Team(
            owner_account_id=o3.id,
            account_id="ws_co_3",
            name="Gamma Banned Co",
            subscription_status="deactivated",
            seats_entitled=5,
            seats_in_use=2,
        )
        db.add_all([t1, t2, t3])
        db.flush()

        db.add_all([
            TeamMember(team_id=t1.id, remote_user_id="uo1", email=o1.email, role="account-owner"),
            # External manually typed co-owner (NOT in Account table!) as pending invite on t1
            TeamInvite(team_id=t1.id, remote_invite_id="inv_ext_1", email="ext-co@example.com", role="account-owner"),
            # Joined external co-owner + joined local sub-account co-owner on t2
            TeamMember(team_id=t2.id, remote_user_id="uo2", email=o2.email, role="account-owner"),
            TeamMember(team_id=t2.id, remote_user_id="uext2", email="ext-co@example.com", role="account-owner"),
            TeamMember(team_id=t2.id, remote_user_id="uloc2", email=local_co.email, role="account-owner"),
            # Joined external co-owner on deactivated team t3
            TeamMember(team_id=t3.id, remote_user_id="uo3", email=o3.email, role="account-owner"),
            TeamMember(team_id=t3.id, remote_user_id="uext3", email="ext-co@example.com", role="account-owner"),
        ])
        db.commit()
        t1_id, t2_id, t3_id = t1.id, t2.id, t3.id
    finally:
        db.close()

    # 1. GET /api/teams exposes co_owner_emails & pending_owner_emails (excluding primary owner)
    all_teams = {t["id"]: t for t in test_client.get("/api/teams").json()}
    assert all_teams[t1_id]["co_owner_emails"] == []
    assert all_teams[t1_id]["pending_owner_emails"] == ["ext-co@example.com"]
    assert all_teams[t2_id]["co_owner_emails"] == ["ext-co@example.com", "local-co@example.com"]
    assert all_teams[t2_id]["pending_owner_emails"] == []

    # 2. Filter by co_owner query & generic search both find manual external co-owner
    r_co = test_client.get("/api/teams?co_owner=ext-co")
    assert r_co.status_code == 200
    assert {t["id"] for t in r_co.json()} == {t1_id, t2_id, t3_id}

    r_search = test_client.get("/api/teams?search=ext-co@example.com")
    assert r_search.status_code == 200
    assert {t["id"] for t in r_search.json()} == {t1_id, t2_id, t3_id}

    # 3. GET /api/teams/co-owners summary distinguishes manual external vs local accounts
    r_sum = test_client.get("/api/teams/co-owners")
    assert r_sum.status_code == 200, r_sum.text
    by_em = {row["email"]: row for row in r_sum.json()}
    assert "ext-co@example.com" in by_em
    ext_row = by_em["ext-co@example.com"]
    assert ext_row["is_local_account"] is False
    assert ext_row["joined_count"] == 2
    assert ext_row["pending_count"] == 1
    assert ext_row["active_team_count"] == 2
    assert ext_row["total_count"] == 3

    assert "local-co@example.com" in by_em
    assert by_em["local-co@example.com"]["is_local_account"] is True
    assert by_em["local-co@example.com"]["local_account_role"] == "member"

    # 4. Route ordering check: GET /api/teams/{team_id} still works and includes co_owner_emails
    r_det = test_client.get(f"/api/teams/{t2_id}")
    assert r_det.status_code == 200
    assert r_det.json()["co_owner_emails"] == ["ext-co@example.com", "local-co@example.com"]

    # 5. Export by external manual co_owner_email (active teams only by default)
    r_exp = test_client.post(
        "/api/exports/preview",
        json={
            "format": "email_pass_2fa",
            "role": "owner",
            "co_owner_email": "ext-co@example.com",
            "only_with_rt": False,
        },
    )
    assert r_exp.status_code == 200, r_exp.text
    assert r_exp.json()["count"] == 2
    assert r_exp.json()["preview"].splitlines() == [
        "co-o1@example.com----Pwd1!----JBSWY3DPEHPK3PXP",
        "co-o2@example.com----Pwd2!----MFRGGZDFMZTWQ2LK",
    ]

    # 6. Export deactivated teams for same external co-owner when explicitly requested
    r_exp_ban = test_client.post(
        "/api/exports/preview",
        json={
            "format": "email_only",
            "role": "owner",
            "co_owner_email": "ext-co@example.com",
            "team_status": "deactivated",
            "only_with_rt": False,
        },
    )
    assert r_exp_ban.status_code == 200
    assert r_exp_ban.json()["preview"].splitlines() == ["co-o3@example.com"]

    # 7. team_search in export also matches co-owner email
    r_exp_srch = test_client.post(
        "/api/exports/preview",
        json={
            "format": "email_only",
            "role": "owner",
            "team_search": "ext-co@example.com",
            "only_with_rt": False,
        },
    )
    assert r_exp_srch.status_code == 200
    assert r_exp_srch.json()["preview"].splitlines() == [
        "co-o1@example.com",
        "co-o2@example.com",
        "co-o3@example.com",
    ]


def test_batch_import_protects_rotated_2fa_and_patch_requires_force(test_client):
    from backend.database import SessionLocal
    from backend.models import OperationLog
    from backend.services.totp_rotation import save_rotated_totp_secret

    old_secret = "JBSWY3DPEHPK3PXP"
    new_secret = "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U"
    other_secret = "KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TF"

    # 1. Initial batch import of two owners (neither rotated yet)
    r_imp1 = test_client.post(
        "/api/accounts/batch-import",
        json={
            "role": "owner",
            "overwrite_existing": True,
            "raw_text": (
                f"rot-boss@example.com----OldPass1----{old_secret}\n"
                f"plain-boss@example.com----OldPass2----{old_secret}"
            ),
        },
    )
    assert r_imp1.status_code == 200
    rot_id, plain_id = r_imp1.json()["account_ids"]

    # 2. Simulate online 2FA rotation on rot-boss ONLY
    db = SessionLocal()
    try:
        save_rotated_totp_secret(db, rot_id, new_secret, had_existing=True)
    finally:
        db.close()

    accs_by_id = {a["id"]: a for a in test_client.get("/api/accounts").json()}
    assert accs_by_id[rot_id]["totp_rotated"] is True
    assert accs_by_id[rot_id]["totp_rotated_at"] is not None
    assert accs_by_id[plain_id]["totp_rotated"] is False

    # 3. Re-paste old spreadsheet with overwrite_existing=True -> rot-boss 2FA MUST stay new_secret!
    r_imp2 = test_client.post(
        "/api/accounts/batch-import",
        json={
            "role": "owner",
            "overwrite_existing": True,
            "raw_text": (
                f"rot-boss@example.com----UpdatedPass1----{old_secret}\n"
                f"plain-boss@example.com----UpdatedPass2----{other_secret}"
            ),
        },
    )
    assert r_imp2.status_code == 200, r_imp2.text
    body2 = r_imp2.json()
    assert body2["updated"] == 2
    assert body2["protected_2fa"] == 1
    assert body2["protected_2fa_emails"] == ["rot-boss@example.com"]

    # Rotated account kept NEW secret; unrotated account allowed typo fix to other_secret
    assert test_client.get(f"/api/accounts/{rot_id}/secrets").json()["totp_secret"] == new_secret
    assert test_client.get(f"/api/accounts/{plain_id}/secrets").json()["totp_secret"] == other_secret

    # Password on rot-boss still updated cleanly without clobbering 2FA
    r_prev = test_client.post(
        "/api/exports/preview",
        json={"format": "email_pass_2fa", "account_ids": [rot_id], "only_with_rt": False},
    )
    assert r_prev.json()["preview"] == f"rot-boss@example.com----UpdatedPass1----{new_secret}"

    # Audit log mentions protection count without leaking secrets
    db = SessionLocal()
    try:
        latest = db.query(OperationLog).order_by(OperationLog.id.desc()).first()
        assert latest is not None
        assert "保护线上已改 2FA 未覆盖 1 个" in latest.message
        assert new_secret not in latest.message
        assert old_secret not in latest.message
    finally:
        db.close()

    # 4. PATCH /api/accounts/{rot_id} with different totp_secret rejects (409) without force_overwrite_totp
    r_patch_block = test_client.patch(
        f"/api/accounts/{rot_id}",
        json={"totp_secret": old_secret},
    )
    assert r_patch_block.status_code == 409
    assert test_client.get(f"/api/accounts/{rot_id}/secrets").json()["totp_secret"] == new_secret

    # 5. PATCH without totp_secret (editing notes/label) succeeds cleanly
    r_patch_meta = test_client.patch(
        f"/api/accounts/{rot_id}",
        json={"notes": "safe note update"},
    )
    assert r_patch_meta.status_code == 200
    assert test_client.get(f"/api/accounts/{rot_id}/secrets").json()["totp_secret"] == new_secret

    # 6. PATCH with explicit force_overwrite_totp=True succeeds and keeps account protected
    r_patch_force = test_client.patch(
        f"/api/accounts/{rot_id}",
        json={"totp_secret": other_secret, "force_overwrite_totp": True},
    )
    assert r_patch_force.status_code == 200
    assert r_patch_force.json()["totp_rotated"] is True
    assert test_client.get(f"/api/accounts/{rot_id}/secrets").json()["totp_secret"] == other_secret

    # 7. Batch importing an existing Team Owner under role='member' must NOT demote them
    from backend.models import Team

    db = SessionLocal()
    try:
        db.add(Team(owner_account_id=rot_id, account_id="ws_keep_owner", name="Keep Owner Team"))
        db.commit()
    finally:
        db.close()

    r_demote = test_client.post(
        "/api/accounts/batch-import",
        json={
            "role": "member",
            "overwrite_existing": True,
            "raw_text": f"rot-boss@example.com----UpdatedPass1----{old_secret}",
        },
    )
    assert r_demote.status_code == 200
    assert r_demote.json()["protected_2fa"] == 1
    refreshed = {a["id"]: a for a in test_client.get("/api/accounts").json()}[rot_id]
    assert refreshed["role"] == "owner"
    assert test_client.get(f"/api/accounts/{rot_id}/secrets").json()["totp_secret"] == other_secret


def test_account_trash_archive_restore_merge_recovery_codes_and_backup_api(test_client):
    import gzip
    import sqlite3
    from pathlib import Path
    from backend.database import SessionLocal
    from backend.services.totp_rotation import save_rotated_totp_secret

    old_sec = "JBSWY3DPEHPK3PXP"
    new_sec = "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U"

    r_imp = test_client.post(
        "/api/accounts/batch-import",
        json={
            "role": "owner",
            "raw_text": (
                f"trash-o1@example.com----PwdOne1----{old_sec}\n"
                f"trash-o2@example.com----PwdTwo2----{old_sec}"
            ),
        },
    )
    assert r_imp.status_code == 200
    id1, id2 = r_imp.json()["account_ids"]

    # Rotate 2FA on id1 with recovery codes saved
    db = SessionLocal()
    try:
        save_rotated_totp_secret(
            db,
            id1,
            new_sec,
            had_existing=True,
            recovery_codes=["REC-AAA-111", "REC-BBB-222"],
        )
    finally:
        db.close()

    sec1 = test_client.get(f"/api/accounts/{id1}/secrets").json()
    assert sec1["totp_secret"] == new_sec
    assert sec1["totp_recovery_codes"] == ["REC-AAA-111", "REC-BBB-222"]

    # Delete id1 (single) & id2 (batch) -> both archived in Trash
    assert test_client.delete(f"/api/accounts/{id1}").status_code == 200
    assert test_client.post("/api/accounts/batch-delete", json=[id2]).json()["deleted"] == 1
    assert test_client.get("/api/accounts").json() == []
    assert test_client.get("/api/overview").json()["accounts"]["trash"] == 2

    trash_items = test_client.get("/api/accounts/trash").json()
    assert len(trash_items) == 2
    by_em = {x["email"]: x for x in trash_items}
    assert by_em["trash-o1@example.com"]["totp_rotated"] is True
    assert by_em["trash-o1@example.com"]["has_recovery_codes"] is True
    assert by_em["trash-o1@example.com"]["totp_preview"] == "MFRG...E43U"

    # Direct secrets lookup from Trash returns exact 2FA + recovery codes
    t1_id = by_em["trash-o1@example.com"]["id"]
    t2_id = by_em["trash-o2@example.com"]["id"]
    t1_sec = test_client.get(f"/api/accounts/trash/{t1_id}/secrets").json()
    assert t1_sec["totp_secret"] == new_sec
    assert t1_sec["totp_recovery_codes"] == ["REC-AAA-111", "REC-BBB-222"]

    # Scenario A: Direct restore of trash-o2
    r_rest2 = test_client.post(f"/api/accounts/trash/{t2_id}/restore")
    assert r_rest2.status_code == 200, r_rest2.text
    assert r_rest2.json()["email"] == "trash-o2@example.com"
    assert test_client.get(f"/api/accounts/{r_rest2.json()['id']}/secrets").json()["totp_secret"] == old_sec

    # Scenario B: User re-imports trash-o1 with STALE old 2FA, then clicks Restore from Trash -> rescues NEW 2FA!
    r_reimp = test_client.post(
        "/api/accounts/batch-import",
        json={"role": "owner", "raw_text": f"trash-o1@example.com----PwdOne1----{old_sec}"},
    )
    reimp_id = r_reimp.json()["account_ids"][0]
    assert test_client.get(f"/api/accounts/{reimp_id}/secrets").json()["totp_secret"] == old_sec

    r_rest1 = test_client.post(f"/api/accounts/trash/{t1_id}/restore")
    assert r_rest1.status_code == 200, r_rest1.text
    assert r_rest1.json()["id"] == reimp_id
    assert r_rest1.json()["totp_rotated"] is True
    rescued = test_client.get(f"/api/accounts/{reimp_id}/secrets").json()
    assert rescued["totp_secret"] == new_sec
    assert rescued["totp_recovery_codes"] == ["REC-AAA-111", "REC-BBB-222"]
    assert test_client.get("/api/accounts/trash").json() == []

    # Trigger manual DB hot backup via Settings API & verify gzip SQLite integrity
    r_bak = test_client.post("/api/settings/backups/run")
    assert r_bak.status_code == 200, r_bak.text
    bak_info = r_bak.json()["backup"]
    assert bak_info["filename"].endswith(".db.gz")
    bak_path = Path(bak_info["path"])
    assert bak_path.exists()
    r_list = test_client.get("/api/settings/backups")
    assert r_list.status_code == 200
    assert any(b["filename"] == bak_info["filename"] for b in r_list.json()["backups"])

    raw_db_bytes = gzip.decompress(bak_path.read_bytes())
    tmp_check = bak_path.parent / "verify_restore.db"
    tmp_check.write_bytes(raw_db_bytes)
    conn = sqlite3.connect(tmp_check)
    try:
        emails_in_bak = {row[0] for row in conn.execute("SELECT email FROM accounts").fetchall()}
        assert {"trash-o1@example.com", "trash-o2@example.com"}.issubset(emails_in_bak)
    finally:
        conn.close()
        tmp_check.unlink(missing_ok=True)


def test_proxy_session_nonce_rotation_and_network_error_detection():
    from backend.schemas import SettingsPayload
    from backend.services.proxy_chain import (
        ProxyChainError,
        is_proxy_network_error,
        is_rotatable_proxy_template,
        render_dynamic_template,
    )
    from backend.services.settings_service import build_account_proxy_hint, can_rotate_account_proxy

    # Nonce 0 matches exact legacy hint; incrementing produces distinct 8-digit {acct_session8}
    assert build_account_proxy_hint("alice@example.com", 0) == "alice"
    assert build_account_proxy_hint("alice@example.com", 1) == "alice#s1"
    tpl = "http://USER-zone-custom-region-US-session-{acct_session8}-sessTime-60:PASS@gate.711proxy.com:10000"
    u0 = render_dynamic_template(tpl, account_hint=build_account_proxy_hint("alice@example.com", 0))
    u0_again = render_dynamic_template(tpl, account_hint=build_account_proxy_hint("alice@example.com", 0))
    u1 = render_dynamic_template(tpl, account_hint=build_account_proxy_hint("alice@example.com", 1))
    u2 = render_dynamic_template(tpl, account_hint=build_account_proxy_hint("alice@example.com", 2))
    assert u0 == u0_again
    assert len({u0, u1, u2}) == 3

    # Literal -session-12345678 stays untouched at nonce=0, rotates cleanly when nonce>0
    lit = "http://USER-zone-custom-region-US-session-12345678-sessTime-60:PASS@gate.711proxy.com:10000"
    assert is_rotatable_proxy_template(lit) is True
    assert render_dynamic_template(lit, account_hint="alice") == lit
    lit_rot = render_dynamic_template(lit, account_hint="alice#s1")
    assert lit_rot != lit and "-session-12345678-" not in lit_rot and "-sessTime-60:" in lit_rot

    # Error classification
    assert is_proxy_network_error("Page.goto: net::ERR_TUNNEL_CONNECTION_FAILED at https://chatgpt.com/") is True
    assert is_proxy_network_error("Page.goto: net::ERR_EMPTY_RESPONSE at https://chatgpt.com/") is True
    assert is_proxy_network_error("Page.goto: Timeout 45000ms exceeded.") is True
    assert is_proxy_network_error(ProxyChainError("CONNECT 502")) is True
    assert is_proxy_network_error('Navigation to "https://chatgpt.com/" is interrupted by another navigation') is False
    assert is_proxy_network_error("Wrong email or password") is False

    rt_dyn = SettingsPayload(dynamic_proxy_enabled=True, dynamic_proxy_mode="template", dynamic_proxy_template=tpl)
    rt_off = SettingsPayload(dynamic_proxy_enabled=False)
    assert can_rotate_account_proxy(rt_dyn, None) is True
    assert can_rotate_account_proxy(rt_dyn, "http://1.2.3.4:8080") is False
    assert can_rotate_account_proxy(rt_off, tpl) is True
    assert can_rotate_account_proxy(rt_off, None) is False


def test_profile_rotate_session_endpoints_and_login_task_rotate_flag(test_client, monkeypatch):
    from contextlib import asynccontextmanager
    from backend.routers import profiles as profiles_router

    # Enable 711Proxy dynamic template
    r_set = test_client.put(
        "/api/settings",
        json={
            "dynamic_proxy_enabled": True,
            "dynamic_proxy_mode": "template",
            "dynamic_proxy_template": "http://U-zone-custom-region-US-session-{acct_session8}-sessTime-60:P@gate.711proxy.com:10000",
        },
    )
    assert r_set.status_code == 200, r_set.text

    a1 = test_client.post("/api/accounts", json={"email": "rot1@example.com", "role": "owner"}).json()["id"]
    a2 = test_client.post("/api/accounts", json={"email": "rot2@example.com", "role": "member"}).json()["id"]

    seen_hints: list[str] = []

    @asynccontextmanager
    async def fake_open_proxy(runtime, *, account_proxy_url=None, account_hint="", force_relay=False, region_override=None):
        seen_hints.append(account_hint)
        yield f"http://mock-proxy/{account_hint}", f"mock://{account_hint}"

    probe_calls = {"n": 0}

    async def fake_probe_health(proxy_url, impersonate="chrome152", timeout=12):
        probe_calls["n"] += 1
        if probe_calls["n"] == 1:
            return {"ok": False, "geo": None, "error": "ERR_TUNNEL_CONNECTION_FAILED"}
        return {
            "ok": True,
            "geo": {"ip": "198.51.100.42", "country": "US", "region": "California", "city": "LA", "timezone": "America/Los_Angeles"},
            "error": None,
        }

    monkeypatch.setattr(profiles_router, "open_runtime_proxy", fake_open_proxy)
    monkeypatch.setattr(profiles_router, "probe_exit_health", fake_probe_health)

    # Single rotate-session: attempt 1 (#1) dead -> auto-skips to #2 and aligns timezone!
    r_rot = test_client.post(f"/api/profiles/{a1}/rotate-session", json={"probe": True, "align_timezone": True})
    assert r_rot.status_code == 200, r_rot.text
    d_rot = r_rot.json()
    assert d_rot["ok"] is True
    assert d_rot["attempts"] == 2
    assert d_rot["proxy_session_nonce"] == 2
    assert d_rot["exit_ip"] == "198.51.100.42"
    assert d_rot["timezone"] == "America/Los_Angeles"
    assert d_rot["aligned_timezone"] is True
    assert seen_hints == ["rot1#s1", "rot1#s2"]

    # Rotate-all-sessions increments every account's nonce (+1)
    r_all = test_client.post("/api/profiles/rotate-all-sessions")
    assert r_all.status_code == 200, r_all.text
    assert r_all.json()["rotated_count"] == 2
    profs = {p["account_id"]: p for p in test_client.get("/api/profiles").json()["profiles"]}
    assert profs[a1]["proxy_session_nonce"] == 3
    assert profs[a2]["proxy_session_nonce"] == 1

    # Enqueue login with rotate_proxy_session=True increments target nonce before queuing
    r_task = test_client.post(
        "/api/login-tasks",
        json={"account_ids": [a2], "mode": "session_only", "rotate_proxy_session": True},
    )
    assert r_task.status_code == 200, r_task.text
    assert "切新 711 IP" in (r_task.json()[0]["message"] or "")
    profs_after = {p["account_id"]: p for p in test_client.get("/api/profiles").json()["profiles"]}
    assert profs_after[a2]["proxy_session_nonce"] == 2


def test_login_worker_auto_rotates_711_session_on_dead_proxy_and_nav_error(test_client, monkeypatch):
    import asyncio
    from contextlib import asynccontextmanager
    from backend.database import SessionLocal
    from backend.models import BrowserProfile, LoginTask, OperationLog
    from backend.services import login_worker as lw_mod

    r_set = test_client.put(
        "/api/settings",
        json={
            "dynamic_proxy_enabled": True,
            "dynamic_proxy_mode": "template",
            "dynamic_proxy_template": "http://U-zone-custom-region-US-session-{acct_session8}-sessTime-60:P@gate.711proxy.com:10000",
        },
    )
    assert r_set.status_code == 200

    acc_id = test_client.post("/api/accounts", json={"email": "autofailover@example.com", "role": "owner"}).json()["id"]

    db = SessionLocal()
    try:
        task = LoginTask(account_id=acc_id, mode="session_only", status="running", step="starting_browser")
        db.add(task)
        db.commit()
        task_id = task.id
    finally:
        db.close()

    attempt_log: list[tuple[int, int, str]] = []

    async def fake_probe_health(proxy_url, impersonate="chrome152", timeout=12):
        # Attempt 1 fails pre-launch proxy health check -> rotates BEFORE launching browser
        if proxy_url.endswith("/autofailover"):
            return {"ok": False, "geo": None, "error": "ERR_TUNNEL_CONNECTION_FAILED"}
        return {"ok": True, "geo": {"ip": "203.0.113.9", "country": "US", "timezone": "America/Chicago"}, "error": None}

    @asynccontextmanager
    async def fake_open_proxy(runtime, *, account_proxy_url=None, account_hint="", force_relay=False, region_override=None):
        yield f"http://mock-proxy/{account_hint}", f"mock://{account_hint}"

    class _FakePage:
        def __init__(self, hint: str):
            self.hint = hint
            self.url = "about:blank"

        def on(self, *_a, **_k):
            pass

        async def goto(self, url, **_k):
            # Attempt 2 fails inside Playwright navigation with ERR_EMPTY_RESPONSE -> rotates to #2!
            if self.hint == "autofailover#s1":
                raise RuntimeError("Page.goto: net::ERR_EMPTY_RESPONSE at https://chatgpt.com/")
            self.url = "https://chatgpt.com/"

        async def inner_text(self, *_a, **_k):
            return ""

    class _FakeContext:
        def __init__(self, hint: str):
            self.pages = [_FakePage(hint)]

        async def new_page(self):
            return self.pages[0]

        async def close(self):
            pass

    class _FakePW:
        def __init__(self, hint_box: list[str]):
            self.hint_box = hint_box

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_a):
            pass

        @property
        def chromium(self):
            box = self.hint_box

            class _Chr:
                async def launch_persistent_context(self, *_a, **_k):
                    return _FakeContext(box[-1])

                async def launch(self, *_a, **_k):
                    raise AssertionError("expected persistent context")

            return _Chr()

    orig_run_attempt = lw_mod.LoginQueueManager._run_login_attempt
    seen_hints: list[str] = []

    async def spy_run_attempt(self, **kwargs):
        hint = lw_mod.build_account_proxy_hint(kwargs["email"], kwargs["profile_session_nonce"])
        seen_hints.append(hint)
        attempt_log.append((kwargs["session_attempt"], kwargs["profile_session_nonce"], hint))
        # On attempt 3 (nonce=2), simulate immediate clean login completion after passing proxy probe!
        if kwargs["session_attempt"] == 3:
            self._update_task(kwargs["task_id"], status="succeeded", step="completed", message="ok", account_status="active")
            return None
        return await orig_run_attempt(self, **kwargs)

    monkeypatch.setattr(lw_mod, "probe_exit_health", fake_probe_health)
    monkeypatch.setattr(lw_mod, "open_runtime_proxy", fake_open_proxy)
    monkeypatch.setattr(lw_mod, "use_cloak_browser", lambda: False)
    monkeypatch.setattr(lw_mod.LoginQueueManager, "_run_login_attempt", spy_run_attempt)

    import types, sys
    fake_pw_mod = types.SimpleNamespace(async_playwright=lambda: _FakePW(seen_hints))
    monkeypatch.setitem(sys.modules, "playwright.async_api", fake_pw_mod)
    real_sleep = asyncio.sleep

    async def _fast_sleep(_s):
        await real_sleep(0)

    monkeypatch.setattr(lw_mod.asyncio, "sleep", _fast_sleep)

    mgr = lw_mod.LoginQueueManager()
    asyncio.run(mgr._execute_task(task_id, asyncio.Event()))

    # Verify attempt 1 (pre-launch dead) -> rotated to #1 -> attempt 2 (nav ERR_EMPTY_RESPONSE) -> rotated to #2 -> attempt 3 succeeded!
    assert attempt_log == [
        (1, 0, "autofailover"),
        (2, 1, "autofailover#s1"),
        (3, 2, "autofailover#s2"),
    ]
    db = SessionLocal()
    try:
        prof = db.query(BrowserProfile).filter(BrowserProfile.account_id == acc_id).first()
        assert prof is not None
        assert prof.proxy_session_nonce == 2
        assert prof.timezone_id == "America/Chicago"
        t_after = db.get(LoginTask, task_id)
        assert t_after is not None and t_after.status == "succeeded"
        rot_logs = (
            db.query(OperationLog)
            .filter(OperationLog.target == "autofailover@example.com", OperationLog.message.like("%自动切换 711 Session%"))
            .all()
        )
        assert len(rot_logs) == 2
    finally:
        db.close()


def test_accounts_pagination_workspace_search_and_profiles_search_cache(test_client):
    from backend.database import SessionLocal
    from backend.models import BrowserProfile, Team
    from backend.services.profile_service import (
        get_profile_dir,
        get_profile_disk_stats,
        invalidate_profile_disk_stats,
    )

    ids = []
    for idx in range(5):
        r = test_client.post(
            "/api/accounts",
            json={"email": f"pg-user-{idx}@example.com", "role": "owner" if idx < 3 else "member"},
        )
        assert r.status_code == 200
        ids.append(r.json()["id"])

    # Attach a named workspace to pg-user-0 and custom profile_name/IP to pg-user-1
    db = SessionLocal()
    try:
        db.add(
            Team(
                owner_account_id=ids[0],
                account_id="acct_pg_ws_0",
                name="Nebula Alpha Workspace",
                subscription_status="active",
                seats_entitled=5,
                seats_in_use=1,
            )
        )
        db.commit()
    finally:
        db.close()

    # Accounts pagination headers & slicing
    r_p1 = test_client.get("/api/accounts?page=1&page_size=2")
    assert r_p1.status_code == 200
    assert len(r_p1.json()) == 2
    assert r_p1.headers["X-Total-Count"] == "5"
    assert r_p1.headers["X-Filtered-Count"] == "5"
    assert r_p1.headers["X-Page"] == "1"
    assert r_p1.headers["X-Total-Pages"] == "3"

    r_p3 = test_client.get("/api/accounts?page=3&page_size=2")
    assert r_p3.status_code == 200
    assert len(r_p3.json()) == 1

    # Accounts search matches associated Team workspace name
    r_ws = test_client.get("/api/accounts?search=Nebula%20Alpha")
    assert r_ws.status_code == 200
    assert [a["email"] for a in r_ws.json()] == ["pg-user-0@example.com"]

    # Profiles total_count + search by profile_name & last_exit_ip
    assert test_client.patch(f"/api/profiles/{ids[1]}", json={"profile_name": "Tokyo-VIP-Box"}).status_code == 200
    db = SessionLocal()
    try:
        prof = db.query(BrowserProfile).filter(BrowserProfile.account_id == ids[1]).first()
        assert prof is not None
        prof.last_exit_ip = "203.0.113.77"
        db.commit()
    finally:
        db.close()

    r_pf_name = test_client.get("/api/profiles?search=Tokyo-VIP")
    assert r_pf_name.status_code == 200
    d_pf = r_pf_name.json()
    assert d_pf["total_count"] == 5
    assert [p["account_id"] for p in d_pf["profiles"]] == [ids[1]]

    r_pf_ip = test_client.get("/api/profiles?search=203.0.113.77")
    assert r_pf_ip.status_code == 200
    assert [p["account_id"] for p in r_pf_ip.json()["profiles"]] == [ids[1]]

    # Profile disk stats TTL cache & explicit invalidation
    invalidate_profile_disk_stats(ids[0])
    pdir = get_profile_dir(ids[0])
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "blob.bin").write_bytes(b"x" * 1024 * 64)
    exists1, mb1 = get_profile_disk_stats(ids[0])
    assert exists1 is True and mb1 > 0
    # Removing file without invalidation still returns cached value
    (pdir / "blob.bin").unlink()
    exists_cached, mb_cached = get_profile_disk_stats(ids[0])
    assert exists_cached is True and mb_cached == mb1
    # After invalidation, recalculates immediately
    invalidate_profile_disk_stats(ids[0])
    exists2, mb2 = get_profile_disk_stats(ids[0])
    assert exists2 is True and mb2 == 0.0


def test_gzip_compression_and_versioned_static_cache_headers(test_client):
    # Versioned static assets carry immutable 1-year Cache-Control and gzip compression
    r_js = test_client.get("/static/app.js?v=abc1234", headers={"Accept-Encoding": "gzip"})
    assert r_js.status_code == 200
    assert r_js.headers.get("content-encoding") == "gzip"
    assert "immutable" in (r_js.headers.get("cache-control") or "")

    # Unversioned static asset stays no-cache
    r_js_plain = test_client.get("/static/app.js", headers={"Accept-Encoding": "gzip"})
    assert r_js_plain.status_code == 200
    assert r_js_plain.headers.get("cache-control") == "no-cache"

    # Large JSON API responses (>= 500B) are gzip-compressed automatically
    for i in range(4):
        test_client.post("/api/accounts", json={"email": f"gz-{i}@example.com", "role": "owner"})
    r_acc = test_client.get("/api/accounts", headers={"Accept-Encoding": "gzip"})
    assert r_acc.status_code == 200
    assert r_acc.headers.get("content-encoding") == "gzip"
    assert len(r_acc.json()) == 4


def test_smart_search_utils_and_date_range():
    from datetime import datetime
    from backend.services.search_utils import dt_matches_date_range, matches_smart_search, parse_smart_search

    # Multi-word AND + exclusion
    assert parse_smart_search("alpha beta -gamma") == ("and", ["alpha", "beta"], ["gamma"])
    assert matches_smart_search("alpha beta -gamma", ["Alpha Space", "beta@example.com"]) is True
    assert matches_smart_search("alpha beta -gamma", ["Alpha Gamma Space", "beta@example.com"]) is False

    # Batch paste: newlines, commas, and email----pass----2fa credential lines
    batch_q = "a1@icloud.com----Pass1!----ABCD1234\nb2@gmail.com, c3@outlook.com"
    mode, inc, exc = parse_smart_search(batch_q)
    assert mode == "batch"
    assert inc == ["a1@icloud.com", "b2@gmail.com", "c3@outlook.com"]
    assert exc == []
    assert matches_smart_search(batch_q, ["b2@gmail.com"]) is True
    assert matches_smart_search(batch_q, ["other@gmail.com"]) is False

    # Inclusive ISO date range
    dt = datetime(2026, 6, 15, 10, 30, 0)
    assert dt_matches_date_range(dt, "2026-06-15", "2026-06-15") is True
    assert dt_matches_date_range(dt, "2026-06-16", "") is False
    assert dt_matches_date_range(dt, "", "2026-06-14") is False
    assert dt_matches_date_range(None, "2026-06-01", "") is False


def test_unified_sub_account_search_and_filters_across_all_views(test_client):
    from datetime import datetime, timedelta
    from backend.crypto import get_crypto, utcnow
    from backend.database import SessionLocal
    from backend.models import Account, BrowserProfile, Team, TeamInvite, TeamMember

    crypto = get_crypto()
    now = utcnow()
    db = SessionLocal()
    try:
        o1 = Account(
            email="u-owner1@icloud.com",
            role="owner",
            label="batch-a",
            notes="https://mail.example.com/inbox1",
            auth_status="active",
            password_enc=crypto.encrypt("P1!"),
            totp_secret_enc=crypto.encrypt("JBSWY3DPEHPK3PXP"),
            totp_rotated_at=now,
            totp_recovery_codes_enc=crypto.encrypt("REC-1111\nREC-2222"),
            refresh_token_enc=crypto.encrypt("rt-o1"),
            session_token_enc=crypto.encrypt("st-o1"),
            created_at=now - timedelta(days=1),
        )
        o2 = Account(
            email="u-owner2@gmail.com",
            role="owner",
            label="batch-b",
            notes="plain note",
            auth_status="expired",
            password_enc=crypto.encrypt("P2!"),
            totp_secret_enc=crypto.encrypt("MFRGGZDFMZTWQ2LK"),
            totp_rotated_at=None,
            refresh_token_enc=None,
            created_at=now - timedelta(days=20),
        )
        sub_local = Account(
            email="u-sub-local@icloud.com",
            role="member",
            label="batch-a",
            auth_status="active",
            refresh_token_enc=crypto.encrypt("rt-sub"),
            created_at=now - timedelta(days=1),
        )
        sub_free = Account(
            email="u-sub-free@outlook.com",
            role="member",
            auth_status="unverified",
            created_at=now - timedelta(days=10),
        )
        db.add_all([o1, o2, sub_local, sub_free])
        db.flush()

        db.add(BrowserProfile(account_id=o1.id, profile_name="JP-Box-1", exit_region="JP", last_exit_ip="198.51.100.8"))
        db.add(BrowserProfile(account_id=o2.id, profile_name="US-Box-2", exit_region="US"))

        t1 = Team(
            owner_account_id=o1.id,
            account_id="ws_uni_1",
            name="Orion Fleet",
            subscription_status="active",
            seats_entitled=5,
            seats_in_use=3,
            pending_invites_count=1,
            renewal_date=now + timedelta(days=5),
            remote_created_at=now - timedelta(days=2),
        )
        t2 = Team(
            owner_account_id=o2.id,
            account_id="ws_uni_2",
            name="Vega Fleet",
            subscription_status="active",
            seats_entitled=2,
            seats_in_use=2,
            pending_invites_count=0,
            renewal_date=now + timedelta(days=40),
            remote_created_at=now - timedelta(days=25),
        )
        db.add_all([t1, t2])
        db.flush()

        db.add_all([
            TeamMember(team_id=t1.id, remote_user_id="ru1", email=o1.email, role="account-owner"),
            TeamMember(team_id=t1.id, remote_user_id="ru2", email=sub_local.email, role="standard-user"),
            TeamMember(team_id=t1.id, remote_user_id="ru3", email="ext-member@proton.me", role="standard-user"),
            TeamInvite(team_id=t1.id, remote_invite_id="ri1", email="ext-pending@yahoo.com", role="standard-user"),
            TeamMember(team_id=t2.id, remote_user_id="ru4", email=o2.email, role="account-owner"),
            TeamMember(team_id=t2.id, remote_user_id="ru5", email="co-vega@example.com", role="account-owner"),
        ])
        db.commit()
        t1_id, t2_id = t1.id, t2.id
    finally:
        db.close()

    # 1. Teams: searching ordinary sub-account OR external member OR pending invitee finds t1!
    for q in ["u-sub-local@icloud.com", "ext-member@proton.me", "ext-pending@yahoo.com", "batch-a"]:
        r = test_client.get("/api/teams", params={"search": q})
        assert r.status_code == 200
        assert [t["id"] for t in r.json()] == [t1_id], f"failed for team search={q}"

    # Teams: exclusion syntax & new filters (owner_totp_status, owner_label, pending_invites, expiry range)
    r_exc = test_client.get("/api/teams", params={"search": "Fleet -Vega"})
    assert [t["id"] for t in r_exc.json()] == [t1_id]
    r_rot = test_client.get("/api/teams", params={"owner_totp_status": "rotated", "owner_label": "batch-a", "pending_invites": "yes"})
    assert [t["id"] for t in r_rot.json()] == [t1_id]
    t1_obj = r_rot.json()[0]
    assert "ext-member@proton.me" in t1_obj["member_emails"]
    assert "ext-pending@yahoo.com" in t1_obj["pending_invite_emails"]
    assert t1_obj["owner_totp_rotated"] is True
    assert t1_obj["owner_has_recovery_codes"] is True

    # 2. Accounts: searching sub-account finds BOTH sub-account AND owning mother; external sub finds owning mother!
    r_acc_sub = test_client.get("/api/accounts", params={"search": "u-sub-local@icloud.com"})
    assert {a["email"] for a in r_acc_sub.json()} == {"u-owner1@icloud.com", "u-sub-local@icloud.com"}

    r_acc_ext = test_client.get("/api/accounts", params={"search": "ext-member@proton.me"})
    assert [a["email"] for a in r_acc_ext.json()] == ["u-owner1@icloud.com"]

    # Multi-batch paste in Accounts matches ONLY the pasted accounts (no sub-account noise)
    r_batch = test_client.get("/api/accounts", params={"search": "u-owner1@icloud.com\nu-sub-free@outlook.com"})
    assert {a["email"] for a in r_batch.json()} == {"u-owner1@icloud.com", "u-sub-free@outlook.com"}

    # New Account filters: totp_status, label, email_domain, dual_owner, space_count, has_webmail
    assert [a["email"] for a in test_client.get("/api/accounts", params={"totp_status": "has_recovery"}).json()] == ["u-owner1@icloud.com"]
    assert [a["email"] for a in test_client.get("/api/accounts", params={"email_domain": "gmail.com"}).json()] == ["u-owner2@gmail.com"]
    assert [a["email"] for a in test_client.get("/api/accounts", params={"dual_owner": "yes"}).json()] == ["u-owner2@gmail.com"]
    assert [a["email"] for a in test_client.get("/api/accounts", params={"space_count": "none"}).json()] == ["u-sub-free@outlook.com"]
    assert [a["email"] for a in test_client.get("/api/accounts", params={"has_webmail": "true"}).json()] == ["u-owner1@icloud.com"]

    # 3. Profiles: enriched metadata + sub-account search + region/totp filters
    r_pf_sub = test_client.get("/api/profiles", params={"search": "ext-member@proton.me"})
    assert [p["email"] for p in r_pf_sub.json()["profiles"]] == ["u-owner1@icloud.com"]
    r_pf_jp = test_client.get("/api/profiles", params={"exit_region": "JP", "totp_status": "rotated", "label": "batch-a"})
    assert [p["email"] for p in r_pf_jp.json()["profiles"]] == ["u-owner1@icloud.com"]

    # 4. Export Studio: /api/exports/count + unified filters + sub-account team_search + batch account_search
    r_cnt = test_client.post(
        "/api/exports/count",
        json={"role": "all", "team_search": "ext-member@proton.me", "only_with_rt": False},
    )
    assert r_cnt.status_code == 200
    assert r_cnt.json()["count"] == 2  # o1 + sub_local
    assert r_cnt.json()["rt_ready_count"] == 2

    r_exp_sub = test_client.post(
        "/api/exports/preview",
        json={
            "format": "email_only",
            "role": "owner",
            "team_search": "ext-pending@yahoo.com",
            "totp_status": "rotated",
            "label": "batch-a",
            "email_domain": "icloud.com",
            "has_seats": True,
            "pending_invites": "yes",
            "only_with_rt": False,
        },
    )
    assert r_exp_sub.status_code == 200, r_exp_sub.text
    assert r_exp_sub.json()["preview"].splitlines() == ["u-owner1@icloud.com"]

    # Batch-pasted email----pass----2fa lines in account_search export strictly those accounts sorted A->Z
    r_exp_batch = test_client.post(
        "/api/exports/preview",
        json={
            "format": "email_only",
            "role": "all",
            "account_search": "u-sub-free@outlook.com----pw----2fa\nu-owner2@gmail.com",
            "sort_by": "email_asc",
            "only_with_rt": False,
        },
    )
    assert r_exp_batch.status_code == 200
    assert r_exp_batch.json()["preview"].splitlines() == ["u-owner2@gmail.com", "u-sub-free@outlook.com"]
















