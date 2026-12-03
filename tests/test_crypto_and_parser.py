from __future__ import annotations

import json

import pyotp

from backend.crypto import (
    CryptoManager,
    extract_openai_claims,
    generate_totp,
    normalize_totp_secret,
    parse_batch_accounts,
)
from tests.conftest import make_fake_jwt


def test_crypto_roundtrip_with_passphrase():
    cm = CryptoManager("my-custom-passphrase")
    enc = cm.encrypt("super-secret-rt-token")
    assert enc is not None and enc != "super-secret-rt-token"
    assert cm.decrypt(enc) == "super-secret-rt-token"
    assert cm.encrypt("") is None
    assert cm.decrypt(None) is None


def test_totp_normalization_and_generation():
    raw_secret = "jbsw-y3dp ehpk 3pxp"
    assert normalize_totp_secret(raw_secret) == "JBSWY3DPEHPK3PXP"

    uri = "otpauth://totp/OpenAI:test@example.com?secret=JBSWY3DPEHPK3PXP&issuer=OpenAI"
    assert normalize_totp_secret(uri) == "JBSWY3DPEHPK3PXP"

    # Test classic 16-char (80-bit) secret
    info = generate_totp(uri)
    assert len(info["code"]) == 6
    assert info["code"].isdigit()
    assert 1 <= info["remaining"] <= 30

    # Test 32-char (160-bit) secret matching pyotp strict default
    long_secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
    info_long = generate_totp(long_secret)
    assert info_long["code"] == pyotp.TOTP(long_secret).now()


def test_jwt_claims_extraction():
    tok = make_fake_jwt("owner@example.com", account_id="acct_999", user_id="usr_111", plan_type="team")
    claims = extract_openai_claims(tok)
    assert claims["email"] == "owner@example.com"
    assert claims["chatgpt_account_id"] == "acct_999"
    assert claims["chatgpt_user_id"] == "usr_111"
    assert claims["plan_type"] == "team"
    assert claims["expires_at"] is not None


def test_parse_batch_accounts_multiformat():
    raw = """
    # comment line
    owner1@example.com----Pass123----JBSWY3DPEHPK3PXP
    sub1@example.com----SubPass!----JBSWY3DPEHPK3PXP----socks5://user:pw@127.0.0.1:1080
    sub2@example.com:Pass2:JBSWY3DPEHPK3PXP:http://127.0.0.1:7890
    sub3@example.com----Pass3----rt_abcdef1234567890abcdef1234567890
    sub4@example.com----Pass4----JBSWY3DPEHPK3PXP----https://inbox.example.com/m/mbx_12345
    invalid-line-no-email
    """
    items, errors = parse_batch_accounts(raw)
    assert len(items) == 5
    assert len(errors) == 1

    assert items[0]["email"] == "owner1@example.com"
    assert items[0]["password"] == "Pass123"
    assert items[0]["totp_secret"] == "JBSWY3DPEHPK3PXP"

    assert items[1]["proxy_url"] == "socks5://user:pw@127.0.0.1:1080"
    assert items[2]["proxy_url"] == "http://127.0.0.1:7890"
    assert items[2]["totp_secret"] == "JBSWY3DPEHPK3PXP"
    assert items[3]["refresh_token"] == "rt_abcdef1234567890abcdef1234567890"
    # Webmail inbox URL must go to notes, NOT proxy_url!
    assert "proxy_url" not in items[4]
    assert items[4]["notes"] == "https://inbox.example.com/m/mbx_12345"


def test_parse_batch_accounts_json():
    cpa = [
        {
            "type": "codex",
            "email": "sub-json@example.com",
            "account_id": "acct_abc",
            "access_token": make_fake_jwt("sub-json@example.com"),
            "refresh_token": "rt_json_token_1234567890",
        }
    ]
    items, errors = parse_batch_accounts(json.dumps(cpa))
    assert not errors
    assert len(items) == 1
    assert items[0]["email"] == "sub-json@example.com"
    assert items[0]["refresh_token"] == "rt_json_token_1234567890"
    assert items[0]["chatgpt_account_id"] == "acct_abc"
