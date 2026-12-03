from __future__ import annotations

import base64
import json
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.config import get_settings
from backend.crypto import reset_crypto
from backend.database import init_db, reset_engine
from backend.main import create_app


def make_fake_jwt(
    email: str,
    account_id: str = "acct_test_team_123",
    user_id: str = "user_test_456",
    plan_type: str = "team",
    exp_offset: int = 3600,
) -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    payload_dict = {
        "email": email,
        "sub": user_id,
        "exp": int(time.time()) + exp_offset,
        "https://api.openai.com/auth": {
            "chatgpt_account_id": account_id,
            "chatgpt_user_id": user_id,
            "chatgpt_plan_type": plan_type,
        },
        "https://api.openai.com/profile": {"email": email},
    }
    payload = base64.urlsafe_b64encode(json.dumps(payload_dict).encode()).decode().rstrip("=")
    return f"{header}.{payload}.fakesig"


@pytest.fixture()
def test_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("APP_SECRET_KEY", "test-unit-passphrase-key-123456")
    monkeypatch.setenv("ADMIN_PASSWORD", "")
    get_settings.cache_clear()

    db_url = f"sqlite:///{(tmp_path / 'test.db').as_posix()}"
    reset_engine(db_url)
    reset_crypto("test-unit-passphrase-key-123456")
    init_db()

    app = create_app()
    with TestClient(app) as client:
        yield client

    get_settings.cache_clear()
