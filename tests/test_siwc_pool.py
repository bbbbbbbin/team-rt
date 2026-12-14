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
