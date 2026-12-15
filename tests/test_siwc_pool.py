from __future__ import annotations

import base64
import json
import re
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from backend.services import gateway_service, siwc_service
from backend.routers import pool as pool_router


def _make_siwc_jwt(email: str, sub: str = "sub_test_1", client_id: str = "oaiapp_test123", exp_offset: int = 3600) -> str:
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    now = int(time.time())
    payload = {
        "iss": "https://auth.openai.com",
        "sub": sub,
        "email": email,
        "client_id": client_id,
        "aud": "https://api.openai.com/v1",
        "iat": now,
        "exp": now + exp_offset,
    }
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return f"{hdr}.{body}.sig"


def test_pool_page_and_dom_ids_integrity(test_client):
    res = test_client.get("/pool")
    assert res.status_code == 200
    assert "SIWC 号池网关" in res.text
    assert "/static/pool.css?v=" in res.text
    assert "/static/pool.js?v=" in res.text

    # Verify every $("...") reference in pool.js exists in pool.html
    root = Path(__file__).resolve().parent.parent
    html = (root / "frontend" / "pool.html").read_text(encoding="utf-8")
    js = (root / "frontend" / "pool.js").read_text(encoding="utf-8")
    html_ids = set(re.findall(r'\bid="([^"]+)"', html))
    js_ids = set(re.findall(r'\$\("([^"]+)"\)', js))
    missing = sorted(js_ids - html_ids)
    assert missing == [], f"Missing DOM IDs in pool.html: {missing}"


def test_siwc_manual_oauth_probe_ineligible_and_gateway_failover(test_client, monkeypatch: pytest.MonkeyPatch):
    gateway_service.scheduler_state.reset()

    sample_models = [
        {"slug": "gpt-6.3-astra", "display_name": "GPT-6.3-Astra", "visibility": "list", "context_window": 272000, "input_modalities": ["text", "image"], "supported_reasoning_levels": ["low", "high"]},
        {"slug": "gpt-6.2-sol", "display_name": "GPT-6.2-Sol", "visibility": "list", "context_window": 500000, "input_modalities": ["text", "image"], "supported_reasoning_levels": ["low", "medium"]},
        {"slug": "gpt-reserve", "display_name": "GPT-Reserve", "visibility": "hide", "context_window": 272000, "input_modalities": ["text"], "supported_reasoning_levels": ["low"]},
    ]

    # 1. Start & complete manual SIWC OAuth for Account A (eligible -> ready)
    start_a = test_client.post(
        "/api/pool/oauth/manual/start",
        json={"label": "Team Owner A", "workspace_name": "TeamAlpha", "group_name": "prod", "redirect_port": 1455},
    )
    assert start_a.status_code == 200
    sa_data = start_a.json()
    parsed_auth = urlparse(sa_data["authorize_url"])
    auth_qs = parse_qs(parsed_auth.query)
    assert auth_qs["client_id"] == ["dynamic_agent_client"]
    assert auth_qs["resource"] == ["https://api.openai.com/v1"]
    assert "chatgpt.tokens.use.direct" in auth_qs["scope"][0]

    def fake_exchange(**kwargs):
        cid = kwargs["client_id"]
        email = "owner_a@example.com" if cid == "oaiapp_owner_a" else ("member_bad@example.com" if cid == "oaiapp_bad_sub" else "owner_b@example.com")
        return {
            "access_token": _make_siwc_jwt(email, sub=f"sub_{cid}", client_id=cid),
            "refresh_token": f"rt_{cid}",
            "id_token": _make_siwc_jwt(email, sub=f"sub_{cid}", client_id=cid),
            "expires_in": 3600,
            "earliest_refresh_at": int(time.time()) + 3240,
            "scope": siwc_service.SIWC_SCOPES,
        }

    monkeypatch.setattr(pool_router, "exchange_siwc_code_sync", fake_exchange)
    monkeypatch.setattr(siwc_service, "list_siwc_models_sync", lambda **kw: sample_models)

    def fake_probe(**kwargs):
        claims = siwc_service.decode_jwt_payload_unverified(kwargs["access_token"])
        if claims.get("client_id") == "oaiapp_bad_sub":
            raise siwc_service.classify_siwc_error(
                403,
                json.dumps({"error": {"code": "subscription_sharing_user_not_eligible", "message": "The ChatGPT user is not eligible for subscription sharing."}}),
            )
        return {"ok": True, "model": kwargs["model"], "latency_ms": 420, "completed": True, "reply": "OK", "input_tokens": 10, "output_tokens": 2}

    monkeypatch.setattr(siwc_service, "probe_siwc_responses_sync", fake_probe)

    cb_a = f"http://127.0.0.1:1455/auth/callback?code=code_a&state={auth_qs['state'][0]}&client_id=oaiapp_owner_a"
    comp_a = test_client.post("/api/pool/oauth/manual/complete", json={"session_id": sa_data["session_id"], "callback_url": cb_a})
    assert comp_a.status_code == 200
    acc_a = comp_a.json()["account"]
    assert acc_a["client_id"] == "oaiapp_owner_a"
    assert acc_a["status"] == "ready"
    assert acc_a["models_count"] == 3

    # 2. Onboard Account B (ineligible sub-account -> auto-marked ineligible!)
    start_bad = test_client.post("/api/pool/oauth/manual/start", json={"label": "Young Sub", "group_name": "prod"})
    sb_data = start_bad.json()
    st_bad = parse_qs(urlparse(sb_data["authorize_url"]).query)["state"][0]
    comp_bad = test_client.post(
        "/api/pool/oauth/manual/complete",
        json={"session_id": sb_data["session_id"], "callback_url": f"http://127.0.0.1:1455/auth/callback?code=code_bad&state={st_bad}&client_id=oaiapp_bad_sub"},
    )
    assert comp_bad.status_code == 200
    assert comp_bad.json()["account"]["status"] == "ineligible"
    assert comp_bad.json()["account"]["last_error_code"] == "subscription_sharing_user_not_eligible"

    # 3. Onboard Account C (second ready account in prod for failover test!)
    start_c = test_client.post("/api/pool/oauth/manual/start", json={"label": "Team Owner B", "group_name": "prod"})
    sc_data = start_c.json()
    st_c = parse_qs(urlparse(sc_data["authorize_url"]).query)["state"][0]
    comp_c = test_client.post(
        "/api/pool/oauth/manual/complete",
        json={"session_id": sc_data["session_id"], "callback_url": f"http://127.0.0.1:1455/auth/callback?code=code_c&state={st_c}&client_id=oaiapp_owner_b"},
    )
    assert comp_c.status_code == 200
    acc_c = comp_c.json()["account"]
    assert acc_c["status"] == "ready"

    # Make Account A higher priority so it gets picked first
    assert test_client.patch(f"/api/pool/accounts/{acc_a['id']}", json={"priority": 10}).status_code == 200
    assert test_client.patch(f"/api/pool/accounts/{acc_c['id']}", json={"priority": 50}).status_code == 200

    # 4. Create Gateway API Key with alias mapping + priority strategy
    key_res = test_client.post(
        "/api/pool/keys",
        json={
            "name": "Dev Key",
            "group_name": "prod",
            "strategy": "priority",
            "model_aliases": {"my-fast": "gpt-6.2-sol"},
            "use_account_proxy": False,
        },
    )
    assert key_res.status_code == 200
    raw_key = key_res.json()["api_key"]
    assert raw_key.startswith("sk-tr-")
    auth_hdr = {"Authorization": f"Bearer {raw_key}"}

    # Invalid key rejected
    assert test_client.get("/v1/models", headers={"Authorization": "Bearer sk-tr-invalid"}).status_code == 401

    # 5. GET /v1/models returns deduplicated pool models + alias
    models_res = test_client.get("/v1/models", headers=auth_hdr)
    assert models_res.status_code == 200
    model_ids = [m["id"] for m in models_res.json()["data"]]
    assert "gpt-6.3-astra" in model_ids
    assert "gpt-6.2-sol" in model_ids
    assert "my-fast" in model_ids

    # 6. Mock upstream Responses stream: Account A returns 429 limit -> auto cooldown + transparent failover to Account C!
    seen_payloads: list[dict] = []

    async def fake_open_upstream(*, access_token, payload, proxy_url="", impersonate="chrome131"):
        seen_payloads.append(payload)
        claims = siwc_service.decode_jwt_payload_unverified(access_token)
        if claims.get("client_id") == "oaiapp_owner_a":
            raise siwc_service.classify_siwc_error(
                429,
                json.dumps({"error": {"code": "subscription_sharing_usage_limit_exceeded", "message": "Sharing cap reached"}}),
            )

        async def _gen():
            yield 'event: response.created'
            yield 'data: {"type":"response.created","response":{"id":"resp_test_001","object":"response","created_at":1797270000,"status":"in_progress"}}'
            yield 'event: response.output_text.delta'
            yield 'data: {"type":"response.output_text.delta","delta":"Hello "}'
            yield 'event: response.output_text.delta'
            yield 'data: {"type":"response.output_text.delta","delta":"SIWC!"}'
            yield 'event: response.completed'
            yield 'data: {"type":"response.completed","response":{"id":"resp_test_001","object":"response","created_at":1797270000,"status":"completed","model":"gpt-6.2-sol","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Hello SIWC!"}]}],"usage":{"input_tokens":12,"output_tokens":4,"total_tokens":16}}}'

        return 200, {}, _gen(), None

    monkeypatch.setattr(gateway_service, "_open_upstream_responses_stream", fake_open_upstream)

    # 6a. Non-streaming POST /v1/chat/completions via alias "my-fast" -> fails over A -> C seamlessly!
    chat_res = test_client.post(
        "/v1/chat/completions",
        headers=auth_hdr,
        json={"model": "my-fast", "messages": [{"role": "system", "content": "Be brief"}, {"role": "user", "content": "Hi"}]},
    )
    assert chat_res.status_code == 200
    chat_body = chat_res.json()
    assert chat_body["object"] == "chat.completion"
    assert chat_body["model"] == "my-fast"
    assert chat_body["choices"][0]["message"]["content"] == "Hello SIWC!"
    assert chat_body["usage"] == {"prompt_tokens": 12, "completion_tokens": 4, "total_tokens": 16}
    assert seen_payloads[-1]["model"] == "gpt-6.2-sol"
    assert seen_payloads[-1]["store"] is False
    assert seen_payloads[-1]["stream"] is True
    assert seen_payloads[-1]["instructions"] == "Be brief"

    # Verify Account A was automatically moved into cooling!
    accs_after = {a["id"]: a for a in test_client.get("/api/pool/accounts").json()}
    assert accs_after[acc_a["id"]]["status"] == "cooling"
    assert accs_after[acc_c["id"]]["status"] == "ready"
    assert accs_after[acc_c["id"]]["total_requests"] == 1
    assert accs_after[acc_c["id"]]["total_input_tokens"] == 12

    # 6b. Streaming POST /v1/chat/completions
    stream_chat = test_client.post(
        "/v1/chat/completions",
        headers=auth_hdr,
        json={"model": "gpt-6.2-sol", "stream": True, "stream_options": {"include_usage": True}, "messages": [{"role": "user", "content": "Hi"}]},
    )
    assert stream_chat.status_code == 200
    assert "chat.completion.chunk" in stream_chat.text
    assert "Hello " in stream_chat.text
    assert "SIWC!" in stream_chat.text
    assert "data: [DONE]" in stream_chat.text

    # 6c. Native POST /v1/responses (both non-stream & stream)
    resp_non = test_client.post(
        "/v1/responses",
        headers=auth_hdr,
        json={"model": "gpt-6.2-sol", "input": [{"role": "user", "content": "Hi"}], "stream": False},
    )
    assert resp_non.status_code == 200
    assert resp_non.json()["id"] == "resp_test_001"

    resp_sse = test_client.post(
        "/v1/responses",
        headers=auth_hdr,
        json={"model": "gpt-6.2-sol", "input": [{"role": "user", "content": "Hi"}], "stream": True},
    )
    assert resp_sse.status_code == 200
    assert "response.output_text.delta" in resp_sse.text
    assert "response.completed" in resp_sse.text

    # 7. Admin Playground + Overview + Logs
    pg = test_client.post("/api/pool/playground", json={"model": "gpt-6.2-sol", "prompt": "Ping", "group_name": "prod"})
    assert pg.status_code == 200
    assert pg.json()["reply"] == "Hello SIWC!"

    ov = test_client.get("/api/pool/overview").json()
    assert ov["counts"]["total"] == 3
    assert ov["counts"]["ready"] == 1
    assert ov["counts"]["cooling"] == 1
    assert ov["counts"]["ineligible"] == 1
    assert ov["stats_24h"]["requests"] >= 5

    logs = test_client.get("/api/pool/logs").json()
    assert len(logs) >= 5
    assert any(l["failover_attempts"] == 2 for l in logs)

    # 8. Reset cooldown on A & revoke+delete C
    rst = test_client.post(f"/api/pool/accounts/{acc_a['id']}/reset-cooldown")
    assert rst.status_code == 200
    assert rst.json()["account"]["status"] == "ready"

    revoked_calls: list[str] = []
    monkeypatch.setattr(pool_router, "revoke_siwc_token_sync", lambda **kw: (revoked_calls.append(kw["client_id"]), True)[1])
    del_c = test_client.delete(f"/api/pool/accounts/{acc_c['id']}?revoke=true")
    assert del_c.status_code == 200
    assert del_c.json()["revoked"] is True
    assert revoked_calls == ["oaiapp_owner_b"]


def test_siwc_quota_sync_and_auto_cooldown(test_client, monkeypatch: pytest.MonkeyPatch):
    from datetime import timedelta
    from backend.crypto import get_crypto, utcnow
    from backend.database import SessionLocal
    from backend.models import Account, SiwcPoolAccount, Team

    crypto = get_crypto()
    db = SessionLocal()
    try:
        acc = Account(
            email="quota_owner@example.com",
            role="owner",
            access_token_enc=crypto.encrypt("chatgpt_at_dummy"),
            chatgpt_account_id="ws_quota_123",
        )
        db.add(acc)
        db.commit()
        db.refresh(acc)

        team = Team(
            account_id="ws_quota_123",
            name="TeamQuota1",
            owner_account_id=acc.id,
            seats_in_use=1,
            seats_entitled=5,
            siwc_oss_enabled=True,
        )
        db.add(team)
        pool_acc = SiwcPoolAccount(
            account_id=acc.id,
            label="Quota Owner",
            siwc_email=acc.email,
            workspace_name="TeamQuota1",
            workspace_id="ws_quota_123",
            group_name="qgrp",
            client_id="oaiapp_quota_1",
            access_token_enc=crypto.encrypt(_make_siwc_jwt(acc.email, client_id="oaiapp_quota_1")),
            refresh_token_enc=crypto.encrypt("rt_quota_1"),
            use_proxy=False,
            status="ready",
        )
        db.add(pool_acc)
        db.commit()
        db.refresh(pool_acc)
        pid = pool_acc.id
    finally:
        db.close()

    future_reset = utcnow() + timedelta(hours=3)
    state_box = {"primary": 35, "secondary": 20, "limited": False}

    def fake_wham(**kwargs):
        assert kwargs["chatgpt_access_token"] == "chatgpt_at_dummy"
        assert kwargs["workspace_id"] == "ws_quota_123"
        return {
            "primary_used_pct": state_box["primary"],
            "primary_reset_at": future_reset,
            "secondary_used_pct": state_box["secondary"],
            "secondary_reset_at": future_reset + timedelta(days=4),
            "limit_reached": state_box["limited"],
            "workspace_id": "ws_quota_123",
        }

    monkeypatch.setattr(siwc_service, "fetch_wham_usage_sync", fake_wham)

    # 1. Normal quota sync
    r1 = test_client.post(f"/api/pool/accounts/{pid}/sync-quota")
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["ok"] is True
    assert d1["primary_used_pct"] == 35
    assert d1["secondary_used_pct"] == 20
    assert d1["account"]["status"] == "ready"
    assert d1["account"]["quota_source"] == "wham"

    ov = test_client.get("/api/pool/overview").json()
    assert ov["quota"]["synced_count"] >= 1
    assert ov["quota"]["avg_primary_remaining_pct"] == 65.0
    assert ov["quota"]["avg_secondary_remaining_pct"] == 80.0

    # 2. 100% / limit_reached -> auto-cooldown until reset_at
    state_box.update({"primary": 100, "secondary": 50, "limited": True})
    r2 = test_client.post(f"/api/pool/accounts/{pid}/sync-quota")
    assert r2.status_code == 200
    assert r2.json()["account"]["status"] == "cooling"
    assert r2.json()["account"]["last_error_code"] == "quota_limit_reached"
    assert r2.json()["account"]["quota_limit_reached"] is True

    # 3. Quota resets -> batch sync auto-recovers account back to ready
    state_box.update({"primary": 10, "secondary": 15, "limited": False})
    rb = test_client.post("/api/pool/accounts/sync-quota-all", json={"pool_account_ids": [pid]})
    assert rb.status_code == 200
    assert rb.json()["succeeded"] == 1
    accs = {a["id"]: a for a in test_client.get("/api/pool/accounts").json()}
    assert accs[pid]["status"] == "ready"
    assert accs[pid]["quota_primary_used_pct"] == 10


def test_siwc_task_queue_crud_and_dedup(test_client, monkeypatch: pytest.MonkeyPatch):
    from backend.database import SessionLocal
    from backend.models import Account, Team

    # Keep queue worker paused so enqueued tasks remain inspectable without launching a browser
    monkeypatch.setattr(siwc_service.siwc_task_queue, "wake", lambda: None)

    db = SessionLocal()
    try:
        a1 = Account(email="tq_owner@example.com", role="owner")
        a2 = Account(email="tq_member@example.com", role="member")
        db.add_all([a1, a2])
        db.commit()
        db.refresh(a1)
        db.refresh(a2)
        t1 = Team(account_id="ws_tq_1", name="TeamTQ1", owner_account_id=a1.id, siwc_oss_enabled=False)
        db.add(t1)
        db.commit()
        db.refresh(t1)
        id1, id2, tid1 = a1.id, a2.id, t1.id
    finally:
        db.close()

    # Batch enqueue 2 tasks
    enq = test_client.post(
        "/api/pool/tasks/enqueue",
        json={
            "task_type": "oss_and_siwc",
            "items": [
                {"account_id": id1, "team_id": tid1, "workspace_name": "TeamTQ1", "group_name": "vip"},
                {"account_id": id2, "workspace_name": "TeamTQ1", "group_name": "vip"},
            ],
        },
    )
    assert enq.status_code == 200
    assert enq.json()["enqueued"] == 2
    assert enq.json()["deduped"] == 0
    task_ids = [t["id"] for t in enq.json()["tasks"]]

    # Duplicate enqueue deduplicates cleanly
    dup = test_client.post(
        "/api/pool/tasks/enqueue",
        json={"task_type": "oss_and_siwc", "items": [{"account_id": id1, "workspace_name": "TeamTQ1"}]},
    )
    assert dup.status_code == 200
    assert dup.json()["enqueued"] == 0
    assert dup.json()["deduped"] == 1

    # Single legacy endpoints also enqueue cleanly without 409
    r_oss = test_client.post("/api/pool/oss/enable", json={"account_id": id1, "team_id": tid1})
    assert r_oss.status_code == 200
    assert r_oss.json()["ok"] is True

    r_auto = test_client.post("/api/pool/oauth/auto/start", json={"account_id": id2, "workspace_name": "TeamTQ1"})
    assert r_auto.status_code == 200
    assert r_auto.json()["ok"] is True

    # List, cancel, retry, cancel-queued, clear finished
    lst = test_client.get("/api/pool/tasks").json()
    assert lst["counts"]["queued"] >= 4

    c1 = test_client.post(f"/api/pool/tasks/{task_ids[0]}/cancel")
    assert c1.status_code == 200
    assert c1.json()["task"]["status"] == "cancelled"

    rt1 = test_client.post(f"/api/pool/tasks/{task_ids[0]}/retry")
    assert rt1.status_code == 200
    assert rt1.json()["task"]["status"] == "queued"

    cq = test_client.post("/api/pool/tasks/cancel-queued")
    assert cq.status_code == 200
    assert cq.json()["cancelled"] >= 4

    clr = test_client.delete("/api/pool/tasks/finished")
    assert clr.status_code == 200
    assert clr.json()["deleted"] >= 4


def test_siwc_pool_batch_ops_and_streaming_playground(test_client, monkeypatch: pytest.MonkeyPatch):
    from backend.crypto import get_crypto
    from backend.database import SessionLocal
    from backend.models import SiwcPoolAccount

    gateway_service.scheduler_state.reset()
    crypto = get_crypto()
    db = SessionLocal()
    try:
        p1 = SiwcPoolAccount(
            label="Batch Ready",
            siwc_email="b1@example.com",
            group_name="g1",
            client_id="oaiapp_b1",
            access_token_enc=crypto.encrypt(_make_siwc_jwt("b1@example.com", client_id="oaiapp_b1")),
            refresh_token_enc=crypto.encrypt("rt_b1"),
            use_proxy=False,
            status="ready",
        )
        p2 = SiwcPoolAccount(
            label="Batch Ineligible",
            siwc_email="b2@example.com",
            group_name="g1",
            client_id="oaiapp_b2",
            access_token_enc=crypto.encrypt(_make_siwc_jwt("b2@example.com", client_id="oaiapp_b2")),
            refresh_token_enc=crypto.encrypt("rt_b2"),
            use_proxy=False,
            status="ineligible",
        )
        db.add_all([p1, p2])
        db.commit()
        db.refresh(p1)
        db.refresh(p2)
        id1, id2 = p1.id, p2.id
    finally:
        db.close()

    # Batch set_group, disable, enable
    r_grp = test_client.post("/api/pool/accounts/batch", json={"action": "set_group", "pool_account_ids": [id1], "group_name": "vip"})
    assert r_grp.status_code == 200 and r_grp.json()["affected"] == 1

    r_dis = test_client.post("/api/pool/accounts/batch", json={"action": "disable", "pool_account_ids": [id1]})
    assert r_dis.status_code == 200
    r_en = test_client.post("/api/pool/accounts/batch", json={"action": "enable", "pool_account_ids": [id1]})
    assert r_en.status_code == 200

    # Batch clean_ineligible with revoke mocked
    revoked: list[str] = []
    monkeypatch.setattr(pool_router, "revoke_siwc_token_sync", lambda **kw: (revoked.append(kw["client_id"]), True)[1])
    r_clean = test_client.post("/api/pool/accounts/batch", json={"action": "clean_ineligible", "revoke": True})
    assert r_clean.status_code == 200
    assert r_clean.json()["affected"] >= 1
    assert "oaiapp_b2" in revoked

    # Streaming SSE Playground + upstream ratelimit header capture
    async def fake_open_stream(*, access_token, payload, proxy_url="", impersonate="chrome131"):
        async def _gen():
            yield 'event: response.reasoning_summary_text.delta'
            yield 'data: {"type":"response.reasoning_summary_text.delta","delta":"thinking..."}'
            yield 'event: response.output_text.delta'
            yield 'data: {"type":"response.output_text.delta","delta":"Stream OK!"}'
            yield 'event: response.completed'
            yield 'data: {"type":"response.completed","response":{"id":"resp_pg_1","status":"completed","usage":{"input_tokens":7,"output_tokens":3}}}'

        return 200, {"x-ratelimit-remaining-requests": "99", "x-ratelimit-limit-requests": "100"}, _gen(), None

    monkeypatch.setattr(gateway_service, "_open_upstream_responses_stream", fake_open_stream)
    sse = test_client.post(
        "/api/pool/playground/stream",
        json={"model": "gpt-6.2-sol", "prompt": "Hello", "api_mode": "responses", "pool_account_id": id1},
    )
    assert sse.status_code == 200
    assert "event: meta" in sse.text
    assert "event: reasoning" in sse.text
    assert "Stream OK!" in sse.text
    assert "event: done" in sse.text

    # Verify captured x-ratelimit-* header persisted onto pool account
    accs = {a["id"]: a for a in test_client.get("/api/pool/accounts").json()}
    assert accs[id1]["group_name"] == "vip"
    assert accs[id1]["upstream_ratelimit"].get("x-ratelimit-remaining-requests") == "99"


def test_fast_mode_strategies_quota_estimation_health_and_filters(test_client, monkeypatch: pytest.MonkeyPatch):
    from datetime import timedelta
    from backend.crypto import get_crypto, utcnow
    from backend.database import SessionLocal
    from backend.models import SiwcPoolAccount

    gateway_service.scheduler_state.reset()
    crypto = get_crypto()
    now = utcnow()
    sample_models_json = json.dumps([
        {"slug": "gpt-6.2-sol", "display_name": "GPT-6.2-Sol", "visibility": "list", "context_window": 500000, "input_modalities": ["text"], "supported_reasoning_levels": ["low", "high"]},
    ])

    db = SessionLocal()
    try:
        # High quota remaining (10% used), resets in 4h, Fast ON
        p_rich = SiwcPoolAccount(
            label="Rich Fast",
            siwc_email="rich@example.com",
            group_name="fastgrp",
            client_id="oaiapp_rich",
            access_token_enc=crypto.encrypt(_make_siwc_jwt("rich@example.com", client_id="oaiapp_rich")),
            refresh_token_enc=crypto.encrypt("rt_rich"),
            cached_models_json=sample_models_json,
            use_proxy=False,
            allow_fast_mode=True,
            quota_primary_used_pct=10,
            quota_primary_reset_at=now + timedelta(hours=4),
            quota_secondary_used_pct=15,
            quota_secondary_reset_at=now + timedelta(days=5),
            quota_synced_at=now,
            status="ready",
        )
        # Tight quota (85% used), resets soonest (0.5h), Fast OFF
        p_tight = SiwcPoolAccount(
            label="Tight Soonest",
            siwc_email="tight@example.com",
            group_name="fastgrp",
            client_id="oaiapp_tight",
            access_token_enc=crypto.encrypt(_make_siwc_jwt("tight@example.com", client_id="oaiapp_tight")),
            refresh_token_enc=crypto.encrypt("rt_tight"),
            cached_models_json=sample_models_json,
            use_proxy=False,
            allow_fast_mode=False,
            quota_primary_used_pct=85,
            quota_primary_reset_at=now + timedelta(minutes=30),
            quota_secondary_used_pct=40,
            quota_secondary_reset_at=now + timedelta(days=3),
            quota_synced_at=now,
            status="ready",
        )
        db.add_all([p_rich, p_tight])
        db.commit()
        db.refresh(p_rich)
        db.refresh(p_tight)
        id_rich, id_tight = p_rich.id, p_tight.id
    finally:
        db.close()

    # 1. Filters & sorting & quota_estimate
    tight_only = test_client.get("/api/pool/accounts?status=tight_quota").json()
    assert [a["id"] for a in tight_only] == [id_tight]
    assert tight_only[0]["quota_estimate"]["risk_level"] in {"warning", "critical"}
    assert tight_only[0]["quota_estimate"]["est_remaining_requests"] is not None

    fast_on = test_client.get("/api/pool/accounts?fast_mode=on&sort_by=quota_desc").json()
    assert [a["id"] for a in fast_on] == [id_rich]
    assert fast_on[0]["quota_estimate"]["primary_remaining_pct"] == 90

    abundant = test_client.get("/api/pool/accounts?quota_filter=abundant").json()
    assert [a["id"] for a in abundant] == [id_rich]

    # 2. Create API key with quota_aware + expose_fast_models=True
    k_res = test_client.post(
        "/api/pool/keys",
        json={
            "name": "Fast Key",
            "group_name": "fastgrp",
            "strategy": "quota_aware",
            "default_service_tier": "auto",
            "expose_fast_models": True,
            "use_account_proxy": False,
        },
    )
    assert k_res.status_code == 200
    raw_key = k_res.json()["api_key"]
    hdr = {"Authorization": f"Bearer {raw_key}"}

    # GET /v1/models exposes virtual -fast model
    models = test_client.get("/v1/models", headers=hdr).json()["data"]
    mids = [m["id"] for m in models]
    assert "gpt-6.2-sol" in mids
    assert "gpt-6.2-sol-fast" in mids

    # 3. Call with -fast suffix -> routes to p_rich and injects service_tier="priority"
    captured: list[dict] = []

    async def fake_open(*, access_token, payload, proxy_url="", impersonate="chrome131"):
        captured.append(dict(payload))
        async def _gen():
            yield 'event: response.output_text.delta'
            yield 'data: {"type":"response.output_text.delta","delta":"Fast!"}'
            yield 'event: response.completed'
            yield 'data: {"type":"response.completed","response":{"id":"resp_f1","status":"completed","usage":{"input_tokens":5,"output_tokens":2}}}'
        return 200, {}, _gen(), None

    monkeypatch.setattr(gateway_service, "_open_upstream_responses_stream", fake_open)

    r_fast = test_client.post(
        "/v1/chat/completions",
        headers=hdr,
        json={"model": "gpt-6.2-sol-fast", "messages": [{"role": "user", "content": "hi"}]},
    )
    assert r_fast.status_code == 200
    assert r_fast.headers.get("X-Pool-Account-Id") == str(id_rich)
    assert r_fast.headers.get("X-Service-Tier") == "priority"
    assert captured[-1]["model"] == "gpt-6.2-sol"
    assert captured[-1]["service_tier"] == "priority"

    # 4. Switch key to soonest_reset -> standard call routes to p_tight (resets in 30m!)
    key_id = k_res.json()["key"]["id"]
    assert test_client.patch(f"/api/pool/keys/{key_id}", json={"strategy": "soonest_reset"}).status_code == 200
    r_soon = test_client.post(
        "/v1/chat/completions",
        headers=hdr,
        json={"model": "gpt-6.2-sol", "messages": [{"role": "user", "content": "hi"}]},
    )
    assert r_soon.status_code == 200
    assert r_soon.headers.get("X-Pool-Account-Id") == str(id_tight)
    assert r_soon.headers.get("X-Service-Tier") == "default"

    # 5. Overall Pool Health Monitor endpoint
    hlth = test_client.get("/api/pool/health")
    assert hlth.status_code == 200
    hd = hlth.json()
    assert 0 <= hd["score"] <= 100
    assert hd["headroom"]["fast_enabled_count"] >= 1
    assert hd["headroom"]["total_est_remaining_requests"] > 0
    assert len(hd["hourly_trend_24h"]) == 24
    assert any(g["group_name"] == "fastgrp" for g in hd["group_health"])
    assert hd["performance_24h"]["fast_requests"] >= 1
    assert any(a["code"] == "high_quota_usage" for a in hd["alerts"])

    # 6. Batch enable_fast / disable_fast
    bf = test_client.post("/api/pool/accounts/batch", json={"action": "enable_fast", "pool_account_ids": [id_tight]})
    assert bf.status_code == 200 and bf.json()["affected"] == 1


def test_v4_share_and_pool_dom_id_integrity(test_client):
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    for html_name, js_name, route in [
        ("pool.html", "pool.js", "/pool"),
        ("share.html", "share.js", "/share"),
    ]:
        resp = test_client.get(route)
        assert resp.status_code == 200
        html_txt = (root / "frontend" / html_name).read_text(encoding="utf-8")
        js_txt = (root / "frontend" / js_name).read_text(encoding="utf-8")
        html_ids = set(re.findall(r'id="([^"]+)"', html_txt))
        js_ids = set(re.findall(r'\$\("([^"]+)"\)', js_txt))
        missing = sorted(js_ids - html_ids)
        assert not missing, f"{js_name} references missing DOM IDs in {html_name}: {missing}"


def test_v4_policy_usd_cache_anthropic_guardrails_logs_rotate_and_backup(test_client, monkeypatch: pytest.MonkeyPatch):
    from datetime import timedelta
    from backend.crypto import get_crypto, utcnow
    from backend.database import SessionLocal
    from backend.models import Account, SiwcPoolAccount

    gateway_service.scheduler_state.reset()
    crypto = get_crypto()
    now = utcnow()
    models_json = json.dumps([
        {"slug": "gpt-6.2-sol", "display_name": "GPT-6.2-Sol", "visibility": "list", "context_window": 400000},
        {"slug": "gpt-5.4-mini", "display_name": "GPT-5.4-Mini", "visibility": "list", "context_window": 200000},
    ])

    db = SessionLocal()
    try:
        main_acc = Account(email="v4owner@example.com", role="owner")
        db.add(main_acc)
        db.flush()
        p1 = SiwcPoolAccount(
            account_id=main_acc.id,
            label="V4 Main",
            siwc_email="v4owner@example.com",
            group_name="v4grp",
            client_id="oaiapp_v4_1",
            access_token_enc=crypto.encrypt(_make_siwc_jwt("v4owner@example.com", client_id="oaiapp_v4_1")),
            refresh_token_enc=crypto.encrypt("rt_v4_1"),
            cached_models_json=models_json,
            use_proxy=False,
            allow_fast_mode=True,
            quota_primary_used_pct=25,
            quota_primary_reset_at=now + timedelta(hours=3),
            quota_secondary_used_pct=10,
            quota_secondary_reset_at=now + timedelta(days=5),
            quota_synced_at=now,
            status="ready",
        )
        db.add(p1)
        db.commit()
        db.refresh(p1)
        pid = p1.id
    finally:
        db.close()

    # 1. Policy GET/PUT & real spend-based USD (strictly $0.00 before any requests!)
    r_pol = test_client.put(
        "/api/pool/policy",
        json={
            "soft_quota_limit_pct": 85,
            "circuit_breaker_threshold": 5,
            "circuit_breaker_cooldown_minutes": 10,
            "log_retention_days": 7,
            "warp_proxy_url": "socks5h://127.0.0.1:40000",
            "price_input_per_m": 2.0,
            "price_cached_per_m": 0.2,
            "price_output_per_m": 10.0,
            "fast_cost_multiplier": 2.0,
        },
    )
    assert r_pol.status_code == 200
    assert r_pol.json()["warp_proxy_url"] == "socks5h://127.0.0.1:40000"
    assert r_pol.json()["price_input_per_m"] == 2.0

    # Zero requests -> $0.00 spent and no fabricated capacity!
    accs = {a["id"]: a for a in test_client.get("/api/pool/accounts").json()}
    qest0 = accs[pid]["quota_estimate"]
    assert qest0["usd_5h_spent"] == 0.0
    assert qest0["usd_7d_spent"] == 0.0
    assert qest0["actual_spent_usd"] == 0.0
    assert qest0["usd_5h_inferred_total"] is None
    assert qest0["usd_7d_inferred_total"] is None

    # Test request_proxy_mode switching (WARP default vs 711 vs direct) + filter + batch
    assert test_client.patch(f"/api/pool/accounts/{pid}", json={"request_proxy_mode": "warp"}).status_code == 200
    assert len(test_client.get("/api/pool/accounts?proxy_mode=warp").json()) >= 1
    assert test_client.post("/api/pool/accounts/batch", json={"action": "set_proxy_711", "pool_account_ids": [pid]}).status_code == 200
    assert len(test_client.get("/api/pool/accounts?proxy_mode=account_711").json()) >= 1
    # Verify resolve_pool_request_proxy_context routes warp -> warp_proxy_url, account_711 -> 711, direct -> direct
    from backend.services.siwc_service import resolve_pool_request_proxy_context

    db_p = SessionLocal()
    try:
        acc_obj = db_p.get(SiwcPoolAccount, pid)
        acc_obj.request_proxy_mode = "warp"
        acc_obj.use_proxy = True
        use_p, ov, _h, _r, eff_m = resolve_pool_request_proxy_context(db_p, acc_obj, warp_proxy_url="socks5h://127.0.0.1:40000")
        assert use_p is True and ov == "socks5h://127.0.0.1:40000" and eff_m == "warp"
        acc_obj.request_proxy_mode = "account_711"
        use_p2, ov2, _h2, _r2, eff_m2 = resolve_pool_request_proxy_context(db_p, acc_obj, warp_proxy_url="socks5h://127.0.0.1:40000")
        assert use_p2 is True and ov2 is None and eff_m2 == "account_711"
        # Restore direct for mock gateway calls below
        acc_obj.request_proxy_mode = "direct"
        acc_obj.use_proxy = False
        db_p.commit()
    finally:
        db_p.close()

    # 2. Rotate IP increments session nonce (#6)
    r_rot1 = test_client.post(f"/api/pool/accounts/{pid}/rotate-ip")
    assert r_rot1.status_code == 200 and r_rot1.json()["session_nonce"] == 1
    r_rot2 = test_client.post(f"/api/pool/accounts/{pid}/rotate-ip")
    assert r_rot2.status_code == 200 and r_rot2.json()["session_nonce"] == 2

    # 3. Create API Key with allowed_models + total_token_limit guardrails (#2)
    k_res = test_client.post(
        "/api/pool/keys",
        json={
            "name": "Anthropic Guardrail Key",
            "group_name": "v4grp",
            "allowed_models": ["gpt-6.2-sol"],
            "total_token_limit": 5000,
            "use_account_proxy": False,
        },
    )
    assert k_res.status_code == 200
    raw_key = k_res.json()["api_key"]
    key_id = k_res.json()["key"]["id"]

    # Disallowed model -> 403
    r_deny = test_client.post(
        "/v1/messages",
        headers={"x-api-key": raw_key},
        json={"model": "gpt-5.4-mini", "max_tokens": 64, "messages": [{"role": "user", "content": "hi"}]},
    )
    assert r_deny.status_code == 403

    # Mock upstream returning cached_tokens + reasoning + tool_use (#1, #3)
    captured_payloads: list[dict] = []

    async def fake_open_anthropic(*, access_token, payload, proxy_url="", impersonate="chrome131"):
        captured_payloads.append(dict(payload))

        async def _gen():
            yield 'event: response.reasoning_summary_text.delta'
            yield 'data: {"type":"response.reasoning_summary_text.delta","delta":"Step 1"}'
            yield 'event: response.output_text.delta'
            yield 'data: {"type":"response.output_text.delta","delta":"Hello Claude"}'
            yield 'event: response.completed'
            yield (
                'data: {"type":"response.completed","response":{"id":"resp_ant_1","status":"completed",'
                '"output":[{"type":"message","content":[{"type":"output_text","text":"Hello Claude"}]}],'
                '"usage":{"input_tokens":1000,"input_tokens_details":{"cached_tokens":600},"output_tokens":200}}}'
            )

        return 200, {}, _gen(), None

    monkeypatch.setattr(gateway_service, "_open_upstream_responses_stream", fake_open_anthropic)

    # Non-streaming Anthropic /v1/messages
    r_ant = test_client.post(
        "/v1/messages",
        headers={"x-api-key": raw_key, "anthropic-version": "2023-06-01"},
        json={
            "model": "gpt-6.2-sol",
            "max_tokens": 256,
            "system": "Be brief",
            "thinking": {"type": "enabled", "budget_tokens": 4096},
            "messages": [{"role": "user", "content": "Say hi"}],
        },
    )
    assert r_ant.status_code == 200
    body_ant = r_ant.json()
    assert body_ant["type"] == "message"
    assert body_ant["role"] == "assistant"
    assert any(b.get("type") == "text" and "Hello Claude" in b.get("text", "") for b in body_ant["content"])
    assert body_ant["usage"]["cache_read_input_tokens"] == 600
    assert body_ant["usage"]["input_tokens"] == 400
    assert body_ant["usage"]["output_tokens"] == 200
    assert captured_payloads[-1]["reasoning"]["effort"] == "medium"

    # Streaming Anthropic /v1/messages SSE
    r_ant_sse = test_client.post(
        "/v1/messages",
        headers={"x-api-key": raw_key},
        json={
            "model": "gpt-6.2-sol",
            "max_tokens": 256,
            "stream": True,
            "messages": [{"role": "user", "content": "Stream hi"}],
        },
    )
    assert r_ant_sse.status_code == 200
    assert "event: message_start" in r_ant_sse.text
    assert "event: content_block_delta" in r_ant_sse.text
    assert "Hello Claude" in r_ant_sse.text
    assert "event: message_stop" in r_ant_sse.text

    # /v1/messages/count_tokens
    r_cnt = test_client.post(
        "/v1/messages/count_tokens",
        headers={"x-api-key": raw_key},
        json={"model": "gpt-6.2-sol", "messages": [{"role": "user", "content": "Count these words please"}]},
    )
    assert r_cnt.status_code == 200 and r_cnt.json()["input_tokens"] >= 1

    # Verify Prompt Cache hit rate, real spend USD & empirically inferred capacity in Health (#1, #8, #9)
    # 2 requests × (400 uncached * $2/M + 600 cached * $0.2/M + 200 out * $10/M) = 2 * $0.00292 = $0.00584
    hd = test_client.get("/api/pool/health").json()
    assert hd["performance_24h"]["cached_tokens"] >= 1200
    assert hd["performance_24h"]["cache_hit_rate_pct"] > 0
    assert hd["headroom"]["usd_5h_spent_total"] > 0
    assert hd["headroom"]["usd_7d_spent_total"] >= hd["headroom"]["usd_5h_spent_total"]
    assert hd["headroom"]["total_spent_usd"] > 0
    assert hd["headroom"]["usd_5h_inferred_capacity_total"] is not None
    assert len(hd["daily_trend_7d"]) == 7

    accs_after = {a["id"]: a for a in test_client.get("/api/pool/accounts").json()}
    qest_after = accs_after[pid]["quota_estimate"]
    assert qest_after["usd_5h_spent"] > 0
    assert qest_after["usd_5h_inferred_total"] is not None
    assert qest_after["usd_5h_inferred_total"] >= qest_after["usd_5h_spent"]

    # Enhanced logs filter & CSV export (#8)
    logs_filtered = test_client.get(f"/api/pool/logs?api_key_id={key_id}&model=gpt-6.2").json()
    assert len(logs_filtered) >= 2
    assert logs_filtered[0]["cached_tokens"] == 600
    csv_resp = test_client.get(f"/api/pool/logs/export.csv?api_key_id={key_id}")
    assert csv_resp.status_code == 200
    assert "cached_tokens" in csv_resp.text and "gpt-6.2-sol" in csv_resp.text

    # Guardrail total_token_limit exceeded -> 429 (#2)
    assert test_client.patch(f"/api/pool/keys/{key_id}", json={"total_token_limit": 100}).status_code == 200
    r_lim = test_client.post(
        "/v1/messages",
        headers={"x-api-key": raw_key},
        json={"model": "gpt-6.2-sol", "max_tokens": 64, "messages": [{"role": "user", "content": "over"}]},
    )
    assert r_lim.status_code == 429

    # Guardrail expired key -> 401/403
    past = (now - timedelta(hours=1)).isoformat() + "Z"
    assert test_client.patch(f"/api/pool/keys/{key_id}", json={"total_token_limit": 0, "expires_at": past}).status_code == 200
    r_exp = test_client.post(
        "/v1/messages",
        headers={"x-api-key": raw_key},
        json={"model": "gpt-6.2-sol", "max_tokens": 64, "messages": [{"role": "user", "content": "expired"}]},
    )
    assert r_exp.status_code in {401, 403}

    # 4. Encrypted Pool Backup Export / Import round-trip (#10)
    b_exp = test_client.post("/api/pool/backup/export", json={"passphrase": "my-secret-passphrase"})
    assert b_exp.status_code == 200
    blob = b_exp.json()["encrypted_blob"]
    assert b_exp.json()["accounts_count"] >= 1

    # Wrong passphrase fails with 400
    b_bad = test_client.post("/api/pool/backup/import", json={"encrypted_blob": blob, "passphrase": "wrong"})
    assert b_bad.status_code == 400

    # Delete account then restore cleanly from encrypted backup
    assert test_client.delete(f"/api/pool/accounts/{pid}?revoke=false").status_code == 200
    b_ok = test_client.post("/api/pool/backup/import", json={"encrypted_blob": blob, "passphrase": "my-secret-passphrase"})
    assert b_ok.status_code == 200
    assert b_ok.json()["created"] >= 1


def test_v4_dedicated_share_grant_strict_isolation(test_client, monkeypatch: pytest.MonkeyPatch):
    from backend.crypto import get_crypto
    from backend.database import SessionLocal
    from backend.models import SiwcPoolAccount

    gateway_service.scheduler_state.reset()
    crypto = get_crypto()
    models_json = json.dumps([
        {"slug": "gpt-6.2-sol", "display_name": "GPT-6.2-Sol", "visibility": "list", "context_window": 400000},
        {"slug": "gpt-5.4-mini", "display_name": "GPT-5.4-Mini", "visibility": "list", "context_window": 200000},
    ])

    db = SessionLocal()
    try:
        acc_pub = SiwcPoolAccount(
            label="Public Node",
            siwc_email="public-node@example.com",
            group_name="default",
            client_id="oaiapp_iso_pub",
            access_token_enc=crypto.encrypt(_make_siwc_jwt("public-node@example.com", client_id="oaiapp_iso_pub")),
            refresh_token_enc=crypto.encrypt("rt_iso_pub"),
            cached_models_json=models_json,
            use_proxy=False,
            allow_fast_mode=True,
            quota_primary_used_pct=20,
            quota_secondary_used_pct=20,
            status="ready",
        )
        acc_ded = SiwcPoolAccount(
            label="Alice Dedicated",
            siwc_email="secret-alice@example.com",
            group_name="default",
            client_id="oaiapp_iso_ded",
            access_token_enc=crypto.encrypt(_make_siwc_jwt("secret-alice@example.com", client_id="oaiapp_iso_ded")),
            refresh_token_enc=crypto.encrypt("rt_iso_ded"),
            cached_models_json=models_json,
            use_proxy=False,
            allow_fast_mode=True,
            quota_primary_used_pct=10,
            quota_secondary_used_pct=10,
            status="ready",
        )
        db.add_all([acc_pub, acc_ded])
        db.commit()
        db.refresh(acc_pub)
        db.refresh(acc_ded)
        pub_id, ded_id = acc_pub.id, acc_ded.id
    finally:
        db.close()

    # 1. Admin creates Share Grant assigning acc_ded exclusively to Alice
    g_res = test_client.post(
        "/api/pool/grants",
        json={
            "name": "Alice 专属池",
            "pool_account_ids": [ded_id],
            "locked_strategy": "quota_aware",
            "locked_service_tier": "default",  # Admin locks Fast OFF
            "locked_expose_fast_models": False,
            "locked_use_account_proxy": False,
            "locked_allowed_models": ["gpt-6.2-sol"],
            "max_api_keys": 2,
            "notes": "仅供个人开发",
        },
    )
    assert g_res.status_code == 200
    g_data = g_res.json()
    grant_id = g_data["grant"]["id"]
    share_token = g_data["share_token"]
    assert share_token.startswith("sh-tr-")
    assert g_data["grant"]["assigned_account_ids"] == [ded_id]
    assert g_data["grant"]["share_path"] == f"/share?token={share_token}"
    # Admin GET /api/pool/grants persists encrypted share_path for 1-click re-copy
    listed_grants = test_client.get("/api/pool/grants").json()
    assert any(g["id"] == grant_id and g["share_path"] == f"/share?token={share_token}" for g in listed_grants)

    # Verify scope filter in /api/pool/accounts
    pub_list = test_client.get("/api/pool/accounts?scope=public").json()
    sh_list = test_client.get("/api/pool/accounts?scope=shared").json()
    assert pub_id in [a["id"] for a in pub_list]
    assert ded_id not in [a["id"] for a in pub_list]
    assert [a["id"] for a in sh_list] == [ded_id]

    # 2. Unauthenticated /api/share/me returns 401
    assert test_client.get("/api/share/me").status_code == 401

    # 3. Alice authenticates via /api/share/auth -> sees strictly redacted account view
    s_hdr = {"X-Share-Token": share_token}
    me = test_client.get("/api/share/me", headers=s_hdr)
    assert me.status_code == 200
    me_data = me.json()
    assert len(me_data["accounts"]) == 1
    assert me_data["accounts"][0]["id"] == ded_id
    assert me_data["accounts"][0]["masked_email"] == "se***@example.com"
    assert "secret-alice@example.com" not in me.text
    assert "access_token" not in me.text
    assert "refresh_token" not in me.text
    assert [m["id"] for m in me_data["models"]] == ["gpt-6.2-sol"]

    # 4. Alice creates personal API keys (enforces max_api_keys=2)
    sk1 = test_client.post("/api/share/keys", headers=s_hdr, json={"name": "Alice Laptop", "sticky_ttl_seconds": 300})
    assert sk1.status_code == 200
    alice_api_key = sk1.json()["api_key"]
    sk2 = test_client.post("/api/share/keys", headers=s_hdr, json={"name": "Alice Desktop"})
    assert sk2.status_code == 200
    sk3 = test_client.post("/api/share/keys", headers=s_hdr, json={"name": "Alice Overflow"})
    assert sk3.status_code == 400  # Exceeds max_api_keys=2

    # 5. Admin creates a Public Pool API Key
    pk_res = test_client.post("/api/pool/keys", json={"name": "Public Pool Key", "use_account_proxy": False})
    assert pk_res.status_code == 200
    pub_api_key = pk_res.json()["api_key"]

    captured_tiers: list[str | None] = []

    async def fake_open_iso(*, access_token, payload, proxy_url="", impersonate="chrome131"):
        captured_tiers.append(payload.get("service_tier"))

        async def _gen():
            yield 'event: response.output_text.delta'
            yield 'data: {"type":"response.output_text.delta","delta":"ISO OK"}'
            yield 'event: response.completed'
            yield 'data: {"type":"response.completed","response":{"id":"resp_iso","status":"completed","usage":{"input_tokens":10,"output_tokens":5}}}'

        return 200, {}, _gen(), None

    monkeypatch.setattr(gateway_service, "_open_upstream_responses_stream", fake_open_iso)

    # Public key hits ONLY acc_pub (never acc_ded)
    r_pub = test_client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {pub_api_key}"},
        json={"model": "gpt-6.2-sol", "messages": [{"role": "user", "content": "pub"}]},
    )
    assert r_pub.status_code == 200
    assert r_pub.headers.get("X-Pool-Account-Id") == str(pub_id)

    # Alice's key hits ONLY acc_ded, obeys locked_service_tier="default" (even if she passes -fast!)
    r_alice = test_client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {alice_api_key}"},
        json={"model": "gpt-6.2-sol-fast", "messages": [{"role": "user", "content": "alice"}]},
    )
    assert r_alice.status_code == 200
    assert r_alice.headers.get("X-Pool-Account-Id") == str(ded_id)
    assert r_alice.headers.get("X-Service-Tier") == "default"
    assert captured_tiers[-1] is None  # Fast blocked by admin locked_service_tier="default"

    # Alice's key is blocked on disallowed model
    r_alice_bad = test_client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {alice_api_key}"},
        json={"model": "gpt-5.4-mini", "messages": [{"role": "user", "content": "nope"}]},
    )
    assert r_alice_bad.status_code == 403

    # Disable acc_pub -> Public key MUST NOT leak into acc_ded (returns 503!)
    assert test_client.patch(f"/api/pool/accounts/{pub_id}", json={"status": "disabled"}).status_code == 200
    r_pub_no_leak = test_client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {pub_api_key}"},
        json={"model": "gpt-6.2-sol", "messages": [{"role": "user", "content": "pub2"}]},
    )
    assert r_pub_no_leak.status_code == 503

    # Alice can run her own /api/share/playground/stream (e.g. Pelican SVG test), strictly locked to her grant!
    r_sh_pg_deny = test_client.post(
        "/api/share/playground/stream",
        headers=s_hdr,
        json={"model": "gpt-5.4-mini", "prompt": "pelican"},
    )
    assert r_sh_pg_deny.status_code == 403  # Disallowed by locked_allowed_models
    r_sh_pg_wrong_acc = test_client.post(
        "/api/share/playground/stream",
        headers=s_hdr,
        json={"model": "gpt-6.2-sol", "prompt": "pelican", "pool_account_id": pub_id},
    )
    assert r_sh_pg_wrong_acc.status_code == 403  # Cannot target public account!
    r_sh_pg_ok = test_client.post(
        "/api/share/playground/stream",
        headers=s_hdr,
        json={"model": "gpt-6.2-sol", "prompt": "Generate SVG pelican", "fast_mode": True},
    )
    assert r_sh_pg_ok.status_code == 200
    assert "event: meta" in r_sh_pg_ok.text
    assert "ISO OK" in r_sh_pg_ok.text
    assert "event: done" in r_sh_pg_ok.text
    assert captured_tiers[-1] is None  # Locked service_tier="default" enforced on personal playground too!

    # Alice can see both her API key and personal playground logs in /api/share/logs
    s_logs = test_client.get("/api/share/logs", headers=s_hdr).json()
    assert len(s_logs) >= 2 and s_logs[0]["pool_label"] == "Alice Dedicated"
    assert s_logs[0]["api_key_name"] == "专属测试台"

    # Admin running /api/pool/playground against Alice's dedicated account MUST NOT leak into Alice's /api/share/logs
    r_adm_pg = test_client.post(
        "/api/pool/playground",
        json={"model": "gpt-6.2-sol", "prompt": "admin check", "pool_account_id": ded_id},
    )
    assert r_adm_pg.status_code == 200
    assert r_adm_pg.json()["tokens_per_sec"] is not None
    s_logs_after = test_client.get("/api/share/logs", headers=s_hdr).json()
    assert len(s_logs_after) == len(s_logs)

    # Admin /api/pool/logs annotates scope & grant_name and supports scope / grant_id filters
    adm_shared_logs = test_client.get(f"/api/pool/logs?grant_id={grant_id}").json()
    assert len(adm_shared_logs) >= 2
    assert all(l["scope"] == "shared" and l["grant_name"] == "Alice 专属池" for l in adm_shared_logs)
    adm_pub_logs = test_client.get("/api/pool/logs?scope=public").json()
    assert all(l["scope"] == "public" and l["grant_id"] is None for l in adm_pub_logs)

    # 6. Admin resets token -> old token fails (401), new token succeeds
    rst = test_client.post(f"/api/pool/grants/{grant_id}/reset-token")
    assert rst.status_code == 200
    new_token = rst.json()["share_token"]
    assert test_client.get("/api/share/me", headers=s_hdr).status_code == 401
    assert test_client.get("/api/share/me", headers={"X-Share-Token": new_token}).status_code == 200

    # 7. Admin deletes grant -> acc_ded released back to public pool!
    del_res = test_client.delete(f"/api/pool/grants/{grant_id}")
    assert del_res.status_code == 200 and del_res.json()["released_accounts"] == 1
    r_pub_reclaimed = test_client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {pub_api_key}"},
        json={"model": "gpt-6.2-sol", "messages": [{"role": "user", "content": "pub3"}]},
    )
    assert r_pub_reclaimed.status_code == 200
    assert r_pub_reclaimed.headers.get("X-Pool-Account-Id") == str(ded_id)


def test_siwc_tool_search_and_unsupported_tools_sanitized():
    # 1. /v1/responses payload with tool_search, file_search, web_search_preview, defer_loading & namespace
    resp_body = {
        "model": "gpt-6.2-sol",
        "input": [
            {"role": "user", "content": "check files"},
            {"type": "tool_search_call", "id": "ts_1", "arguments": "{}"},
            {"type": "tool_search_output", "call_id": "ts_1", "output": "[]"},
        ],
        "tools": [
            {"type": "tool_search"},
            {"type": "file_search", "vector_store_ids": ["vs_1"]},
            {"type": "web_search_preview", "search_context_size": "medium"},
            {"type": "function", "name": "read_file", "defer_loading": True, "parameters": {"type": "object"}},
            {"type": "custom", "name": "apply_patch", "description": "patch"},
            {
                "type": "namespace",
                "name": "fs",
                "tools": [
                    {"type": "function", "name": "ls", "defer_loading": True, "parameters": {"type": "object"}},
                    {"type": "tool_search"},
                ],
            },
        ],
        "tool_choice": {"type": "tool_search"},
    }
    norm = gateway_service.normalize_responses_payload(resp_body, "gpt-6.2-sol")
    tool_types = [t["type"] for t in norm["tools"]]
    assert tool_types == ["web_search", "function", "custom", "namespace"]
    assert "defer_loading" not in norm["tools"][1]
    assert len(norm["tools"][3]["tools"]) == 1
    assert "defer_loading" not in norm["tools"][3]["tools"][0]
    assert norm["tool_choice"] == "auto"
    assert len(norm["input"]) == 1

    # 2. /v1/chat/completions strips unsupported tools when mixed with function tools
    chat_p = gateway_service.chat_completions_to_responses_payload(
        {
            "model": "gpt-6.2-sol",
            "messages": [{"role": "user", "content": "hi"}],
            "tools": [
                {"type": "tool_search"},
                {"type": "function", "function": {"name": "get_weather", "parameters": {"type": "object"}}},
            ],
        },
        "gpt-6.2-sol",
    )
    assert [t["type"] for t in chat_p["tools"]] == ["function"]
    assert chat_p["tools"][0]["name"] == "get_weather"

    # 3. /v1/messages (Claude Code) drops server tool_search_tool_regex, maps web_search, keeps custom function
    ant_p = gateway_service.anthropic_messages_to_responses_payload(
        {
            "model": "gpt-6.2-sol",
            "max_tokens": 512,
            "messages": [{"role": "user", "content": "hi"}],
            "tools": [
                {"type": "tool_search_tool_regex_20251119", "name": "tool_search_tool_regex"},
                {"type": "web_search_20250305", "name": "web_search"},
                {"name": "Bash", "description": "run cmd", "input_schema": {"type": "object", "properties": {}}},
            ],
        },
        "gpt-6.2-sol",
    )
    assert [t["type"] for t in ant_p["tools"]] == ["web_search", "function"]
    assert ant_p["tools"][1]["name"] == "Bash"


def test_calc_tokens_per_sec_and_share_dom_ids():
    # Pure decode speed (subtracting TTFT) for streaming logs
    assert gateway_service.calc_tokens_per_sec(100, 2500, 500, stream=True) == 50.0
    # Fallback to total latency for non-streaming or missing TTFT
    assert gateway_service.calc_tokens_per_sec(100, 2000, None, stream=True) == 50.0
    assert gateway_service.calc_tokens_per_sec(100, 2000, 500, stream=False) == 50.0
    assert gateway_service.calc_tokens_per_sec(0, 1500, 200, stream=True) is None

    # Verify share.js DOM IDs exist in share.html as well
    root = Path(__file__).resolve().parent.parent
    html = (root / "frontend" / "share.html").read_text(encoding="utf-8")
    js = (root / "frontend" / "share.js").read_text(encoding="utf-8")
    html_ids = set(re.findall(r'\bid="([^"]+)"', html))
    js_ids = set(re.findall(r'\$\("([^"]+)"\)', js))
    assert sorted(js_ids - html_ids) == []


def test_v5_maintenance_share_sync_logs_cleanup_and_usd_budget(test_client, monkeypatch: pytest.MonkeyPatch):
    import asyncio
    from datetime import timedelta
    from backend.crypto import get_crypto, utcnow
    from backend.database import SessionLocal
    from backend.models import GatewayRequestLog, SiwcPoolAccount
    from backend.routers import share as share_router
    from backend.services.scheduler import refresh_scheduler

    gateway_service.scheduler_state.reset()
    share_router._SHARE_QUOTA_SYNC_LAST_TS.clear()
    crypto = get_crypto()

    # 1. Policy supports auto_quota_sync_minutes
    pol_res = test_client.put("/api/pool/policy", json={"auto_quota_sync_minutes": 20})
    assert pol_res.status_code == 200
    assert pol_res.json()["auto_quota_sync_minutes"] == 20

    # 2. Seed an expired cooling account -> run_siwc_pool_maintenance() auto-recovers it to ready!
    db = SessionLocal()
    try:
        acc = SiwcPoolAccount(
            label="Maint Node",
            siwc_email="maint@example.com",
            group_name="default",
            client_id="oaiapp_v5_maint",
            access_token_enc=crypto.encrypt(_make_siwc_jwt("maint@example.com", client_id="oaiapp_v5_maint")),
            refresh_token_enc=crypto.encrypt("rt_v5_maint"),
            cached_models_json=json.dumps([{"slug": "gpt-6.2-sol", "display_name": "GPT-6.2-Sol", "visibility": "list"}]),
            use_proxy=False,
            status="cooling",
            cooldown_until=utcnow() - timedelta(minutes=2),
            consecutive_errors=3,
        )
        db.add(acc)
        db.commit()
        db.refresh(acc)
        acc_id = acc.id
    finally:
        db.close()

    maint = asyncio.run(refresh_scheduler.run_siwc_pool_maintenance(force_quota=False))
    assert maint["recovered"] >= 1
    accs_now = {a["id"]: a for a in test_client.get("/api/pool/accounts").json()}
    assert accs_now[acc_id]["status"] == "ready"

    # 3. Create ShareGrant with a strict $0.05 daily USD budget & test /api/share/sync-quota cooldown
    g_res = test_client.post(
        "/api/pool/grants",
        json={
            "name": "Budget User",
            "pool_account_ids": [acc_id],
            "locked_daily_usd_limit": 0.05,
            "locked_total_usd_limit": 0.50,
            "locked_use_account_proxy": False,
        },
    )
    assert g_res.status_code == 200
    g_data = g_res.json()
    grant_id = g_data["grant"]["id"]
    s_hdr = {"X-Share-Token": g_data["share_token"]}
    assert g_data["grant"]["locked_daily_usd_limit"] == 0.05
    assert g_data["grant"]["locked_total_usd_limit"] == 0.50

    # /api/share/sync-quota works first time, then returns 429 within 60s cooldown
    sq1 = test_client.post("/api/share/sync-quota", headers=s_hdr)
    assert sq1.status_code == 200 and sq1.json()["ok"] is True
    sq2 = test_client.post("/api/share/sync-quota", headers=s_hdr)
    assert sq2.status_code == 429

    # Create personal API key and seed a $0.06 log today -> both personal API key & /share/playground get 429!
    sk_res = test_client.post("/api/share/keys", headers=s_hdr, json={"name": "Budget Key"})
    assert sk_res.status_code == 200
    sk_raw = sk_res.json()["api_key"]
    sk_id = sk_res.json()["key"]["id"]

    db = SessionLocal()
    try:
        db.add_all([
            GatewayRequestLog(
                api_key_id=sk_id,
                pool_account_id=acc_id,
                endpoint="/v1/responses",
                requested_model="gpt-6.2-sol",
                upstream_model="gpt-6.2-sol",
                stream=True,
                status_code=200,
                latency_ms=1000,
                ttft_ms=200,
                input_tokens=1000,
                output_tokens=100,
                est_cost_usd_micros=60_000,  # $0.06 > $0.05 daily limit!
            ),
            GatewayRequestLog(
                api_key_id=sk_id,
                pool_account_id=acc_id,
                endpoint="/v1/responses",
                requested_model="gpt-6.2-sol",
                status_code=400,
                latency_ms=300,
                error_code="bad_request",
                error_message="sample error",
            ),
        ])
        db.commit()
    finally:
        db.close()

    # Personal API key blocked by daily USD budget (429)
    r_blk_key = test_client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {sk_raw}"},
        json={"model": "gpt-6.2-sol", "messages": [{"role": "user", "content": "hi"}]},
    )
    assert r_blk_key.status_code == 429
    blk_body = r_blk_key.json()
    err_obj = blk_body.get("error") or (blk_body.get("detail") or {}).get("error") or {}
    assert err_obj.get("code") == "grant_daily_usd_limit_exceeded"

    # Personal playground ALSO blocked by daily USD budget (429)
    r_blk_pg = test_client.post(
        "/api/share/playground/stream",
        headers=s_hdr,
        json={"model": "gpt-6.2-sol", "prompt": "hi"},
    )
    assert r_blk_pg.status_code == 429

    # 4. Logs pagination (X-Total-Count + offset) & DELETE /api/pool/logs?mode=errors
    p1 = test_client.get("/api/pool/logs?limit=1&offset=0")
    assert p1.status_code == 200
    assert int(p1.headers.get("X-Total-Count", "0")) >= 2
    assert len(p1.json()) == 1

    clr = test_client.delete("/api/pool/logs?mode=errors")
    assert clr.status_code == 200 and clr.json()["deleted"] >= 1
    rem_err = test_client.get("/api/pool/logs?status_filter=error").json()
    assert rem_err == []


def test_quota_auto_relogin_ban_detection_and_adaptive_scheduler(test_client, monkeypatch) -> None:
    """Verify auto-relogin on quota sync failure (with 6h anti-loop), ban propagation, adaptive scheduler, and 429 debounced sync."""
    from datetime import timedelta
    from backend.crypto import get_crypto, utcnow
    from backend.database import SessionLocal
    from backend.models import Account, LoginTask, SiwcPoolAccount
    from backend.services import gateway_service, siwc_service
    from backend.services.scheduler import RefreshScheduler

    # 1. Policy boolean toggle persists cleanly (must not collide with isinstance(bool, int))
    r_off = test_client.put("/api/pool/policy", json={"auto_relogin_on_quota_fail": False})
    assert r_off.status_code == 200 and r_off.json()["auto_relogin_on_quota_fail"] is False
    r_on = test_client.put("/api/pool/policy", json={"auto_relogin_on_quota_fail": True})
    assert r_on.status_code == 200 and r_on.json()["auto_relogin_on_quota_fail"] is True

    # Reset in-memory cooldown maps for deterministic test run
    siwc_service._AUTO_RELOGIN_LAST_TS.clear()
    gateway_service._RATE_LIMIT_QUOTA_SYNC_LAST_TS.clear()

    # Prevent login_queue.notify() from actually launching Playwright during unit test
    from backend.services import login_worker as lw_mod

    monkeypatch.setattr(lw_mod.login_queue, "notify", lambda: None)

    crypto = get_crypto()
    db = SessionLocal()
    try:
        # Account A: expired web AT, has password -> should auto-enqueue relogin once, then block duplicate/cooldown
        acc_a = Account(
            email="relogin-test@example.com",
            password_enc=crypto.encrypt("secret-pass-123"),
            auth_status="expired",
        )
        # Account B: banned account -> must short-circuit and NEVER auto-relogin
        acc_b = Account(
            email="banned-test@example.com",
            password_enc=crypto.encrypt("secret-pass-456"),
            auth_status="banned",
        )
        # Account C: active web AT, but wham returns account_deactivated -> must mark both Account and Pool banned
        acc_c = Account(
            email="ban-live-test@example.com",
            password_enc=crypto.encrypt("secret-pass-789"),
            access_token_enc=crypto.encrypt("web-at-c"),
            auth_status="active",
        )
        db.add_all([acc_a, acc_b, acc_c])
        db.flush()

        p_a = SiwcPoolAccount(
            account_id=acc_a.id,
            label="Relogin Pool",
            siwc_email=acc_a.email,
            client_id="app_relogin_a",
            status="ready",
            use_proxy=False,
        )
        p_b = SiwcPoolAccount(
            account_id=acc_b.id,
            label="Banned Pool",
            siwc_email=acc_b.email,
            client_id="app_banned_b",
            status="ready",
            use_proxy=False,
        )
        p_c = SiwcPoolAccount(
            account_id=acc_c.id,
            label="Live Ban Pool",
            siwc_email=acc_c.email,
            client_id="app_liveban_c",
            status="ready",
            use_proxy=False,
        )
        db.add_all([p_a, p_b, p_c])
        db.commit()
        pa_id, pb_id, pc_id = p_a.id, p_b.id, p_c.id
        acca_id, accc_id = acc_a.id, acc_c.id
    finally:
        db.close()

    # 2a. Account A sync-quota -> auto-enqueues session_only force_relogin task
    res_a1 = test_client.post(f"/api/pool/accounts/{pa_id}/sync-quota")
    assert res_a1.status_code == 200
    body_a1 = res_a1.json()
    assert body_a1["ok"] is False
    assert body_a1["auto_relogin_enqueued"] is True

    db = SessionLocal()
    try:
        tasks_a = db.query(LoginTask).filter(LoginTask.account_id == acca_id).all()
        assert len(tasks_a) == 1
        assert tasks_a[0].mode == "session_only"
        assert tasks_a[0].force_relogin is True
        # Mark task finished to test 6-hour anti-loop cooldown
        tasks_a[0].status = "failed"
        db.commit()
    finally:
        db.close()

    # 2b. Second sync-quota immediately after -> blocked by 6h anti-loop cooldown
    res_a2 = test_client.post(f"/api/pool/accounts/{pa_id}/sync-quota")
    assert res_a2.status_code == 200
    assert res_a2.json()["auto_relogin_enqueued"] is False
    assert "6 小时内已自动尝试重登" in res_a2.json()["reason"]

    # 3a. Account B (already banned) -> marks pool ineligible + account_banned, never enqueues login task
    res_b = test_client.post(f"/api/pool/accounts/{pb_id}/sync-quota")
    assert res_b.status_code == 200
    body_b = res_b.json()
    assert body_b["ok"] is False and body_b["banned"] is True
    assert body_b["account"]["status"] == "ineligible"
    assert body_b["account"]["last_error_code"] == "account_banned"

    # 3b. Account C (wham returns account_deactivated) -> detects ban & propagates to both Account and Pool
    def fake_wham_banned(**_kw):
        raise siwc_service.SiwcUpstreamError(
            status_code=403,
            code="account_deactivated",
            category="ineligible",
            message="Your OpenAI account has been deactivated",
            raw_body='{"error":{"code":"account_deactivated"}}',
        )

    monkeypatch.setattr(siwc_service, "fetch_wham_usage_sync", fake_wham_banned)
    res_c = test_client.post(f"/api/pool/accounts/{pc_id}/sync-quota")
    assert res_c.status_code == 200
    body_c = res_c.json()
    assert body_c["ok"] is False and body_c["banned"] is True
    assert body_c["account"]["last_error_code"] == "account_banned"
    assert body_c["account"]["linked_auth_status"] == "banned"
    db = SessionLocal()
    try:
        assert db.get(Account, accc_id).auth_status == "banned"
    finally:
        db.close()

    # 4. classify_siwc_error recognizes ban phrases directly
    err_b = siwc_service.classify_siwc_error(403, '{"error":{"code":"account_deactivated","message":"Account suspended"}}')
    assert err_b.category == "ineligible" and err_b.code == "account_banned"

    # 5. Smart adaptive scheduler cadence (30m active vs 6h idle vs immediate reset-cross vs skip banned)
    now = utcnow()
    p_idle = SiwcPoolAccount(
        account_id=1,
        label="idle",
        client_id="c1",
        status="ready",
        quota_synced_at=now - timedelta(hours=2),
        last_used_at=now - timedelta(hours=5),
        quota_primary_used_pct=10,
        quota_primary_reset_at=now + timedelta(hours=3),
    )
    assert RefreshScheduler.should_sync_pool_account_quota(p_idle, now=now, active_interval_mins=30) is False

    p_idle_old = SiwcPoolAccount(
        account_id=1,
        label="idle_old",
        client_id="c2",
        status="ready",
        quota_synced_at=now - timedelta(hours=6, minutes=5),
        last_used_at=now - timedelta(hours=10),
    )
    assert RefreshScheduler.should_sync_pool_account_quota(p_idle_old, now=now, active_interval_mins=30) is True

    p_active = SiwcPoolAccount(
        account_id=1,
        label="active",
        client_id="c3",
        status="ready",
        quota_synced_at=now - timedelta(minutes=35),
        last_used_at=now - timedelta(minutes=5),
    )
    assert RefreshScheduler.should_sync_pool_account_quota(p_active, now=now, active_interval_mins=30) is True

    p_reset_due = SiwcPoolAccount(
        account_id=1,
        label="reset_due",
        client_id="c4",
        status="ready",
        quota_synced_at=now - timedelta(minutes=10),
        last_used_at=now - timedelta(minutes=20),
        quota_primary_used_pct=80,
        quota_primary_reset_at=now - timedelta(minutes=1),
    )
    assert RefreshScheduler.should_sync_pool_account_quota(p_reset_due, now=now, active_interval_mins=30) is True

    assert (
        RefreshScheduler.should_sync_pool_account_quota(
            p_active, now=now, active_interval_mins=30, linked_auth_status="banned"
        )
        is False
    )

    # 6. 429 rate_limit failure sets >=15m cooldown and invokes debounced background sync hook
    sync_calls: list[int] = []
    monkeypatch.setattr(gateway_service, "_schedule_debounced_quota_sync_on_429", lambda pid: sync_calls.append(pid) or True)
    rl_err = siwc_service.SiwcUpstreamError(
        status_code=429,
        code="subscription_sharing_usage_limit_exceeded",
        category="rate_limit",
        message="Usage limit exceeded",
    )
    gateway_service._apply_account_failure(pa_id, rl_err)
    assert sync_calls == [pa_id]
    db = SessionLocal()
    try:
        pa_after = db.get(SiwcPoolAccount, pa_id)
        assert pa_after.status == "cooling"
        assert pa_after.cooldown_until is not None
        assert (pa_after.cooldown_until - utcnow()).total_seconds() >= 800
    finally:
        db.close()







