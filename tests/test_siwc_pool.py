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


