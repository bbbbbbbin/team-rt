from __future__ import annotations

import asyncio
import io
import json
import zipfile

import pytest

from backend.crypto import get_crypto
from backend.database import SessionLocal
from backend.models import Account
from backend.schemas import ExportRequest
from backend.services.export_service import render_export
from backend.services.login_worker import LoginQueueManager, parse_playwright_proxy
from backend.services.token_service import (
    _decode_session_cookies,
    apply_token_bundle,
    build_oauth_authorize_url,
    encode_session_cookies,
    generate_pkce_pair,
    refresh_account_token,
)
from tests.conftest import make_fake_jwt


def test_pkce_and_authorize_url():
    verifier, challenge = generate_pkce_pair()
    assert len(verifier) >= 43
    assert "=" not in challenge
    url = build_oauth_authorize_url(state="st_123", code_challenge=challenge)
    assert "auth.openai.com/oauth/authorize" in url
    assert "app_EMoamEEZ73f0CkXaXp7hrann" in url
    assert "codex_cli_simplified_flow=true" in url
    assert "id_token_add_organizations=true" in url


def test_parse_playwright_proxy():
    assert parse_playwright_proxy("") is None
    assert parse_playwright_proxy("http://127.0.0.1:7890") == {
        "server": "http://127.0.0.1:7890",
        "bypass": "localhost,127.0.0.1,::1",
    }
    assert parse_playwright_proxy("socks5h://alice:sec@proxy.local:1080") == {
        "server": "socks5://proxy.local:1080",
        "bypass": "localhost,127.0.0.1,::1",
        "username": "alice",
        "password": "sec",
    }


def test_rt_rotation_and_st_fallback(test_client, monkeypatch: pytest.MonkeyPatch):
    db = SessionLocal()
    try:
        acc = Account(email="rot@example.com", role="member")
        db.add(acc)
        db.flush()
        apply_token_bundle(db, acc, refresh_token="rt_old_111", session_token="st_backup_111", commit=True)
        acc_id = acc.id
    finally:
        db.close()

    new_at = make_fake_jwt("rot@example.com", account_id="acct_new_team")
    monkeypatch.setattr(
        "backend.services.token_service.verify_access_token_sync",
        lambda *args, **kwargs: (True, "ok"),
    )
    monkeypatch.setattr(
        "backend.services.token_service.refresh_with_rt_sync",
        lambda rt, cid, proxy, imp: {
            "access_token": new_at,
            "refresh_token": "rt_rotated_222",
            "id_token": new_at,
            "expires_in": 3600,
        },
    )

    db = SessionLocal()
    try:
        res = asyncio.run(refresh_account_token(db, acc_id, prefer="auto", force=True))
        assert res["method"] == "rt"
        acc = db.get(Account, acc_id)
        crypto = get_crypto()
        assert crypto.decrypt(acc.refresh_token_enc) == "rt_rotated_222"
        assert crypto.decrypt(acc.access_token_enc) == new_at
        assert acc.chatgpt_account_id == "acct_new_team"
    finally:
        db.close()

    # Now simulate RT failure -> automatic ST fallback
    st_at = make_fake_jwt("rot@example.com", account_id="acct_st_team")

    def _fail_rt(*args, **kwargs):
        raise RuntimeError("invalid_grant")

    monkeypatch.setattr("backend.services.token_service.refresh_with_rt_sync", _fail_rt)
    monkeypatch.setattr(
        "backend.services.token_service.refresh_with_st_sync",
        lambda st, proxy, imp: {"access_token": st_at, "session_token": "st_backup_222"},
    )

    db = SessionLocal()
    try:
        res2 = asyncio.run(refresh_account_token(db, acc_id, prefer="auto", force=True))
        assert res2["method"] == "st"
        acc = db.get(Account, acc_id)
        assert get_crypto().decrypt(acc.access_token_enc) == st_at
        assert get_crypto().decrypt(acc.session_token_enc) == "st_backup_222"
    finally:
        db.close()


def test_export_formats_and_cpa_zip(test_client):
    db = SessionLocal()
    try:
        a1 = Account(email="owner@example.com", role="owner")
        a2 = Account(email="sub1@example.com", role="member")
        a3 = Account(email="sub2@example.com", role="member")
        db.add_all([a1, a2, a3])
        db.flush()
        apply_token_bundle(db, a1, access_token=make_fake_jwt("owner@example.com"), refresh_token="rt_owner_1", commit=False)
        apply_token_bundle(db, a2, access_token=make_fake_jwt("sub1@example.com", account_id="acct_team_a"), refresh_token="rt_sub_1", commit=False)
        # a3 has no RT
        db.commit()

        # Member only + only_with_rt -> should export only sub1
        raw, mime, fname, count = render_export(db, ExportRequest(format="email_rt", role="member", only_with_rt=True))
        assert count == 1
        assert raw.decode("utf-8") == "sub1@example.com----rt_sub_1"

        # CPA ZIP for all with RT -> 2 files
        zbytes, zmime, zname, zcount = render_export(db, ExportRequest(format="cpa_zip", role="all", only_with_rt=True))
        assert zcount == 2
        assert zmime == "application/zip"
        with zipfile.ZipFile(io.BytesIO(zbytes), "r") as zf:
            names = sorted(zf.namelist())
            assert names == ["codex-owner@example.com.json", "codex-sub1@example.com.json"]
            sub_doc = json.loads(zf.read("codex-sub1@example.com.json").decode("utf-8"))
            assert sub_doc["type"] == "codex"
            assert sub_doc["refresh_token"] == "rt_sub_1"
            assert sub_doc["chatgpt_account_id"] == "acct_team_a"
    finally:
        db.close()


def test_login_modal_submit_label_safety_and_button_detection():
    # Reject social / phone / secondary buttons
    assert not LoginQueueManager._is_safe_submit_label("Continue with Google")
    assert not LoginQueueManager._is_safe_submit_label("Continue with Apple")
    assert not LoginQueueManager._is_safe_submit_label("Continue with phone")
    assert not LoginQueueManager._is_safe_submit_label("Resend code")
    assert not LoginQueueManager._is_safe_submit_label("Edit")
    assert not LoginQueueManager._is_safe_submit_label("Sign up for free")

    # Accept primary Continue / Verify / Log in buttons
    assert LoginQueueManager._is_safe_submit_label("Continue")
    assert LoginQueueManager._is_safe_submit_label("继续")
    assert LoginQueueManager._is_safe_submit_label("Verify")
    assert LoginQueueManager._is_safe_submit_label("Log in")

    # Verify _find_chatgpt_login_button returns None when 'Log in or sign up' modal is open
    # (prevents infinite loop clicking occluded header 'Log in' behind modal backdrop)
    class _FakeBtn:
        def __init__(self, text: str, visible: bool = True, enabled: bool = True) -> None:
            self.text = text
            self._visible = visible
            self._enabled = enabled
            self.clicked = False

        async def is_visible(self) -> bool:
            return self._visible

        async def is_enabled(self) -> bool:
            return self._enabled

        async def inner_text(self, timeout: int = 1500) -> str:
            return self.text

        async def click(self, timeout: int = 4000) -> None:
            self.clicked = True

    class _FakeLocator:
        def __init__(self, items: list) -> None:
            self._items = items

        async def count(self) -> int:
            return len(self._items)

        def nth(self, idx: int):
            return self._items[idx]

        @property
        def first(self):
            return self._items[0]

        def filter(self, has_text=None):
            if has_text is None:
                return self
            return _FakeLocator([b for b in self._items if has_text.search(b.text)])

    class _FakeDialog:
        def __init__(self, buttons: list[_FakeBtn]) -> None:
            self._buttons = buttons

        async def is_visible(self) -> bool:
            return True

        def get_by_role(self, role: str, name=None):
            if role != "button":
                return _FakeLocator([])
            matched = [b for b in self._buttons if name is None or name.search(b.text)]
            return _FakeLocator(matched)

        def locator(self, sel: str):
            return _FakeLocator(self._buttons)

    class _FakePage:
        def __init__(self, dialog: _FakeDialog | None, header_buttons: list[_FakeBtn]) -> None:
            self._dialog = dialog
            self._header_buttons = header_buttons

        def locator(self, sel: str):
            if "dialog" in sel or "aria-modal" in sel:
                return _FakeLocator([self._dialog] if self._dialog else [])
            return _FakeLocator(self._header_buttons)

        def get_by_role(self, role: str, name=None):
            if role != "button":
                return _FakeLocator([])
            matched = [b for b in self._header_buttons if name is None or name.search(b.text)]
            return _FakeLocator(matched)

    async def _run_modal_checks():
        btn_google = _FakeBtn("Continue with Google")
        btn_apple = _FakeBtn("Continue with Apple")
        btn_phone = _FakeBtn("Continue with phone")
        btn_continue = _FakeBtn("Continue")
        header_login = _FakeBtn("Log in")

        modal = _FakeDialog([btn_google, btn_apple, btn_phone, btn_continue])
        page_with_modal = _FakePage(modal, [header_login])

        # Must NOT return the occluded header Log in button while modal is open
        assert await LoginQueueManager._find_chatgpt_login_button(page_with_modal) is None

        # Must click exact 'Continue' inside dialog, NEVER 'Continue with Google/Apple/phone'
        ok = await LoginQueueManager._click_continue(page_with_modal)
        assert ok is True
        assert btn_continue.clicked is True
        assert btn_google.clicked is False
        assert btn_apple.clicked is False
        assert btn_phone.clicked is False
        assert header_login.clicked is False

        # When NO modal is open, should find the header 'Log in' button
        page_no_modal = _FakePage(None, [header_login])
        found = await LoginQueueManager._find_chatgpt_login_button(page_no_modal)
        assert found is header_login

    asyncio.run(_run_modal_checks())


def test_chunked_session_cookie_roundtrip():
    # Single cookie
    single = encode_session_cookies({"__Secure-next-auth.session-token": "tok_abc"})
    assert single == "tok_abc"
    assert _decode_session_cookies(single) == {"__Secure-next-auth.session-token": "tok_abc"}

    # Chunked NextAuth v4 cookies (.0, .1)
    chunked = encode_session_cookies(
        {
            "__Secure-next-auth.session-token.1": "part_1",
            "__Secure-next-auth.session-token.0": "part_0",
        }
    )
    assert chunked is not None and "__chunked_st__" in chunked
    assert _decode_session_cookies(chunked) == {
        "__Secure-next-auth.session-token.0": "part_0",
        "__Secure-next-auth.session-token.1": "part_1",
    }


def test_login_step_disambiguation_email_otp_vs_password_vs_workspace():
    class _EmptyLoc:
        async def count(self) -> int:
            return 0

    class _RadioLoc:
        def __init__(self, n: int) -> None:
            self._n = n

        async def count(self) -> int:
            return self._n

    class _StubPage:
        def __init__(self, url: str, body: str, radios: int = 0) -> None:
            self.url = url
            self._body = body
            self._radios = radios

        async def title(self) -> str:
            return "OpenAI"

        async def inner_text(self, sel: str, timeout: int = 3000) -> str:
            return self._body

        def locator(self, sel: str):
            if "radio" in sel:
                return _RadioLoc(self._radios)
            return _EmptyLoc()

        def get_by_role(self, role: str, name=None):
            return _EmptyLoc()

    async def _run_checks():
        # 1. Password page offering "Log in with a one-time code" must NOT trigger TOTP step
        pwd_page = _StubPage(
            "https://auth.openai.com/log-in/password",
            "Enter your password\nForgot password?\nLog in with a one-time code",
        )
        assert await LoginQueueManager._is_authenticator_totp_step(pwd_page) is False
        assert await LoginQueueManager._detect_human_gate(pwd_page) is None

        # 2. Email OTP page ("Check your email / temporary login code") MUST trigger human gate
        email_otp_page = _StubPage(
            "https://auth.openai.com/email-verification",
            "Check your email\nWe've sent a temporary login code to user@icloud.com",
        )
        gate = await LoginQueueManager._detect_human_gate(email_otp_page)
        assert gate is not None and "邮箱" in gate
        assert await LoginQueueManager._is_authenticator_totp_step(email_otp_page) is False

        # 3. Codex OAuth page with workspace choices MUST pause when auto-select is disabled
        ws_page = _StubPage(
            "https://auth.openai.com/oauth/consent",
            "Sign in to Codex with ChatGPT\nPersonal account\nMy Team Workspace",
            radios=2,
        )
        ws_hint = await LoginQueueManager._detect_workspace_or_consent(ws_page)
        assert ws_hint is not None and "工作空间" in ws_hint

    asyncio.run(_run_checks())


def test_workspace_auto_selection_prefers_db_team_and_skips_personal():
    class _Opt:
        def __init__(self, text: str) -> None:
            self.text = text
            self.clicked = False

        async def is_visible(self) -> bool:
            return True

        async def is_enabled(self) -> bool:
            return True

        async def inner_text(self, timeout: int = 1200) -> str:
            return self.text

        async def click(self, timeout: int = 4000) -> None:
            self.clicked = True

    class _Loc:
        def __init__(self, items: list[_Opt]) -> None:
            self._items = items

        async def count(self) -> int:
            return len(self._items)

        def nth(self, idx: int) -> _Opt:
            return self._items[idx]

        @property
        def first(self) -> _Opt:
            return self._items[0]

    class _WsPage:
        def __init__(self, body: str, radios: list[_Opt], buttons: list[_Opt]) -> None:
            self.url = "https://auth.openai.com/oauth/consent"
            self._body = body
            self._radios = radios
            self._buttons = buttons

        async def inner_text(self, sel: str, timeout: int = 3000) -> str:
            return self._body

        def locator(self, sel: str):
            if "radio" in sel:
                return _Loc(self._radios)
            return _Loc(self._buttons)

        def get_by_role(self, role: str, name=None):
            if role != "button":
                return _Loc([])
            return _Loc([b for b in self._buttons if name is None or name.search(b.text)])

        def get_by_text(self, text: str, exact: bool = False):
            pool = self._radios + self._buttons
            matched = [o for o in pool if text.lower() in o.text.lower()]
            return _Loc(matched)

    async def _run():
        # Case 1: Radio list with Personal + 2 Teams -> exact DB target name picks Team B + clicks Continue
        opt_personal = _Opt("Personal account")
        opt_team_a = _Opt("Team1795622670")
        opt_team_b = _Opt("Team1796039990")
        btn_cont = _Opt("Continue")
        p1 = _WsPage(
            "Sign in to Codex with ChatGPT\nSelect a workspace\nPersonal account\nTeam1795622670\nTeam1796039990",
            radios=[opt_personal, opt_team_a, opt_team_b],
            buttons=[btn_cont],
        )
        auto_msg, hint = await LoginQueueManager._handle_workspace_or_consent(
            p1, target_team_names=["Team1796039990"], allow_auto_select=True
        )
        assert hint is None and auto_msg is not None and "Team1796039990" in auto_msg
        assert opt_team_b.clicked is True
        assert btn_cont.clicked is True
        assert opt_personal.clicked is False
        assert opt_team_a.clicked is False

        # Case 2: Button cards (Personal + single Team) with no DB name -> auto-picks the sole Team
        b_personal = _Opt("Personal account")
        b_team = _Opt("Workspace")
        p2 = _WsPage(
            "Choose a workspace\nPersonal account\nWorkspace",
            radios=[],
            buttons=[b_personal, b_team],
        )
        auto_msg2, hint2 = await LoginQueueManager._handle_workspace_or_consent(
            p2, target_team_names=[], allow_auto_select=True
        )
        assert hint2 is None and auto_msg2 is not None
        assert b_team.clicked is True
        assert b_personal.clicked is False

        # Case 3: Ambiguous 2 Teams with no DB match -> safely pauses in needs_human
        r_p = _Opt("Personal account")
        r_1 = _Opt("Alpha Team")
        r_2 = _Opt("Beta Team")
        p3 = _WsPage(
            "Select a workspace\nPersonal account\nAlpha Team\nBeta Team",
            radios=[r_p, r_1, r_2],
            buttons=[_Opt("Continue")],
        )
        auto_msg3, hint3 = await LoginQueueManager._handle_workspace_or_consent(
            p3, target_team_names=[], allow_auto_select=True
        )
        assert auto_msg3 is None and hint3 is not None
        assert r_p.clicked is False and r_1.clicked is False and r_2.clicked is False

    asyncio.run(_run())


def test_prune_profile_cache_keeps_auth_and_removes_bloat(tmp_path):
    from backend.services.profile_service import SLIM_BROWSER_ARGS, prune_profile_cache

    assert "--disable-component-update" in SLIM_BROWSER_ARGS
    assert "--disable-background-networking" in SLIM_BROWSER_ARGS
    assert any(a.startswith("--disk-cache-size=") for a in SLIM_BROWSER_ARGS)

    prof = tmp_path / "acc_99"
    # Auth / fingerprint essential files that MUST be preserved
    (prof / "Default" / "Local Storage" / "leveldb").mkdir(parents=True)
    (prof / "Default" / "IndexedDB").mkdir(parents=True)
    (prof / "Default" / "Service Worker" / "Database").mkdir(parents=True)
    (prof / "Local State").write_bytes(b'{"os_crypt":{"encrypted_key":"keep"}}')
    (prof / "Default" / "Cookies").write_bytes(b"sqlite-cookies-keep")
    (prof / "Default" / "Preferences").write_bytes(b'{"profile":{"name":"keep"}}')
    (prof / "Default" / "Local Storage" / "leveldb" / "000001.ldb").write_bytes(b"ls-keep")
    (prof / "Default" / "IndexedDB" / "data.bin").write_bytes(b"idb-keep")
    (prof / "Default" / "Service Worker" / "Database" / "0001.ldb").write_bytes(b"sw-db-keep")

    # Expendable Chrome bloat that MUST be removed
    for bloat_path in (
        prof / "optimization_guide_model_store" / "model.tflite",
        prof / "component_crx_cache" / "pkg.crx",
        prof / "WasmTtsEngine" / "tts.wasm",
        prof / "BrowserMetrics" / "m.pma",
        prof / "BrowserMetrics-spare.pma",
        prof / "Default" / "Code Cache" / "js" / "bundle.bin",
        prof / "Default" / "Cache" / "Cache_Data" / "f_000001",
        prof / "Default" / "GPUCache" / "data_0",
        prof / "Default" / "Service Worker" / "CacheStorage" / "blob.bin",
        prof / "Default" / "Service Worker" / "ScriptCache" / "s.bin",
        prof / "SingletonLock",
    ):
        bloat_path.parent.mkdir(parents=True, exist_ok=True)
        bloat_path.write_bytes(b"x" * (200 * 1024))

    res = prune_profile_cache(prof)
    assert res["freed_mb"] >= 2.0
    assert res["after_mb"] < 0.1
    assert res["removed_items"] >= 10

    # Essential auth & state files MUST still exist intact
    assert (prof / "Local State").read_bytes() == b'{"os_crypt":{"encrypted_key":"keep"}}'
    assert (prof / "Default" / "Cookies").read_bytes() == b"sqlite-cookies-keep"
    assert (prof / "Default" / "Preferences").read_bytes() == b'{"profile":{"name":"keep"}}'
    assert (prof / "Default" / "Local Storage" / "leveldb" / "000001.ldb").read_bytes() == b"ls-keep"
    assert (prof / "Default" / "IndexedDB" / "data.bin").read_bytes() == b"idb-keep"
    assert (prof / "Default" / "Service Worker" / "Database" / "0001.ldb").read_bytes() == b"sw-db-keep"

    # Expendable caches MUST be gone
    assert not (prof / "optimization_guide_model_store").exists()
    assert not (prof / "component_crx_cache").exists()
    assert not (prof / "Default" / "Code Cache").exists()
    assert not (prof / "Default" / "Cache").exists()
    assert not (prof / "Default" / "Service Worker" / "CacheStorage").exists()
    assert not (prof / "SingletonLock").exists()


def test_parse_mfa_state_v2_and_legacy():
    from backend.services.totp_rotation import parse_mfa_state

    # Real ChatGPT v2 payload with TOTP enrolled
    s1 = parse_mfa_state(
        {
            "mfa_enabled": True,
            "mfa_enabled_v2": True,
            "factors": {
                "totp": [{"id": "fac_123", "factor_type": "totp", "is_recovery": False}],
                "passkeys": [],
                "sms": [],
            },
        }
    )
    assert s1["known"] is True and s1["mfa_enabled"] is True and s1["has_totp"] is True
    assert s1["totp_ids"] == ["fac_123"]

    # MFA enabled via SMS only (no TOTP factor) -> has_totp is False
    s2 = parse_mfa_state({"mfa_enabled": True, "factors": {"totp": [], "sms": [{"id": "s1"}]}})
    assert s2["known"] is True and s2["mfa_enabled"] is True and s2["has_totp"] is False

    # Legacy payload without factors dict
    s3 = parse_mfa_state({"mfa_enabled": True})
    assert s3["known"] is True and s3["has_totp"] is True

    # Unknown / None
    s4 = parse_mfa_state(None)
    assert s4["known"] is False and s4["has_totp"] is False


def test_save_and_clear_rotated_totp_secret(test_client):
    from backend.database import SessionLocal
    from backend.models import OperationLog
    from backend.services.totp_rotation import (
        clear_stale_totp_secret_after_remote_disable,
        save_rotated_totp_secret,
    )

    crypto = get_crypto()
    db = SessionLocal()
    try:
        acc = Account(
            email="totp-save@example.com",
            role="member",
            totp_secret_enc=crypto.encrypt("JBSWY3DPEHPK3PXP"),
            access_token_enc=crypto.encrypt("eyJ.oauth_codex_team.at"),
            refresh_token_enc=crypto.encrypt("rt_keep_me_safe_1234567890"),
            token_source="oauth",
        )
        db.add(acc)
        db.commit()
        db.refresh(acc)

        new_secret = "NB2HI4DTHIXS653XO4XHS33VOJ2W2ZLP"
        saved = save_rotated_totp_secret(
            db,
            acc.id,
            f"otpauth://totp/ChatGPT:totp-save@example.com?secret={new_secret}&issuer=OpenAI",
            fresh_session={"access_token": "eyJ.web_session.at", "session_token": "st_fresh_999"},
            had_existing=True,
        )
        assert saved == new_secret

        db.refresh(acc)
        assert crypto.decrypt(acc.totp_secret_enc) == new_secret
        # Existing OAuth Codex AT, RT and oauth token_source MUST remain intact (never overwritten by web AT)
        assert crypto.decrypt(acc.access_token_enc) == "eyJ.oauth_codex_team.at"
        assert crypto.decrypt(acc.refresh_token_enc) == "rt_keep_me_safe_1234567890"
        assert acc.token_source == "oauth"
        assert crypto.decrypt(acc.session_token_enc) == "st_fresh_999"

        # For non-OAuth (session_only) owner account, fresh web AT + ST SHOULD be updated
        owner_acc = Account(
            email="owner-session@example.com",
            role="owner",
            totp_secret_enc=crypto.encrypt("JBSWY3DPEHPK3PXP"),
            access_token_enc=crypto.encrypt("eyJ.old_web.at"),
            token_source="session",
        )
        db.add(owner_acc)
        db.commit()
        db.refresh(owner_acc)
        save_rotated_totp_secret(
            db,
            owner_acc.id,
            new_secret,
            fresh_session={"access_token": "eyJ.new_web.at", "session_token": "st_owner_new"},
            had_existing=True,
        )
        db.refresh(owner_acc)
        assert crypto.decrypt(owner_acc.access_token_enc) == "eyJ.new_web.at"
        assert crypto.decrypt(owner_acc.session_token_enc) == "st_owner_new"

        # Audit log must NOT store full plaintext secret
        log = db.query(OperationLog).order_by(OperationLog.id.desc()).first()
        assert log is not None
        assert new_secret not in log.message
        assert "NB2H...2ZLP" in log.message

        # Invalid secret must fail without overwriting existing valid secret
        try:
            save_rotated_totp_secret(db, acc.id, "!!!not-base32!!!")
            assert False, "expected ValueError"
        except Exception:
            pass
        db.refresh(acc)
        assert crypto.decrypt(acc.totp_secret_enc) == new_secret

        # Clearing after confirmed remote disable wipes stale local secret cleanly
        clear_stale_totp_secret_after_remote_disable(db, acc.id, "remote disabled before fail")
        db.refresh(acc)
        assert acc.totp_secret_enc is None
        assert "remote disabled" in (acc.last_error or "")
    finally:
        db.close()


def test_rotate_account_2fa_end_to_end_flows():
    from backend.crypto import generate_totp
    from backend.services import totp_rotation

    new_secret_1 = "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U"
    new_secret_2 = "KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TF"

    class _FakeWorker:
        def __init__(self, sess_provider):
            self._sess_provider = sess_provider

        async def _try_capture_web_session(self, page, context):
            return self._sess_provider()

        async def _detect_human_gate(self, page):
            return None

        async def _is_authenticator_totp_step(self, page):
            return False

        async def _find_password_input(self, page):
            return None

        async def _find_email_input(self, page):
            return None

        async def _find_chatgpt_login_button(self, page):
            return None

        async def _handle_workspace_or_consent(self, page, **kwargs):
            return None, None

    class _FakePage:
        def __init__(
            self,
            *,
            has_initial_totp: bool,
            require_reauth_once: bool,
            target_secret: str,
            disable_api_mode: str = "ok",  # ok | reauth_once | not_found
        ):
            self.url = "https://chatgpt.com/"
            self.has_totp = has_initial_totp
            self.require_reauth_once = require_reauth_once
            self.disable_api_mode = disable_api_mode
            self.reauthed = False
            self.target_secret = target_secret
            self.activated_codes: list[str] = []
            self.disabled_factor_ids: list[str] = []
            self.visited_urls: list[str] = []
            self._listeners: list = []

        def on(self, event: str, fn):
            self._listeners.append((event, fn))

        def remove_listener(self, event: str, fn):
            self._listeners = [x for x in self._listeners if x != (event, fn)]

        async def goto(self, url: str, **kwargs):
            self.visited_urls.append(url)
            if "auth.openai.com" in url:
                # Simulate instant re-auth completion back to chatgpt.com
                self.reauthed = True
                self.url = "https://chatgpt.com/"
            else:
                self.url = url

        def locator(self, sel: str):
            class _Empty:
                async def count(self):
                    return 0

            return _Empty()

        async def inner_text(self, sel: str, timeout: int = 1500):
            return "Multi-factor authentication Authenticator app"

        async def evaluate(self, script: str, arg=None):
            # Security UI disable click script (called with no arg)
            if arg is None:
                if self.has_totp:
                    self.has_totp = False
                    return "已点击关闭旧 2FA 开关"
                return None

            url, method, _headers, body = arg
            if url.endswith("/accounts/mfa_info"):
                factors = {"totp": [{"id": "old_1", "factor_type": "totp"}]} if self.has_totp else {"totp": []}
                return {"status": 200, "ok": True, "data": {"mfa_enabled": self.has_totp, "factors": factors}, "text": ""}
            if url.endswith("/accounts/mfa/user/disable_in_house"):
                import json as _json

                parsed = _json.loads(body)
                if self.disable_api_mode == "not_found":
                    return {"status": 404, "ok": False, "data": None, "text": "not found"}
                if self.disable_api_mode == "reauth_once" and not self.reauthed:
                    return {"status": 401, "ok": False, "data": {"detail": "reauth_required"}, "text": "reauth_required"}
                self.disabled_factor_ids.append(parsed["factor_id"])
                self.has_totp = False
                return {
                    "status": 200,
                    "ok": True,
                    "data": {"message": "disabled", "passkey_credential_manager_sync": False},
                    "text": "",
                }
            if url.endswith("/api/auth/csrf"):
                return {"status": 200, "ok": True, "data": {"csrfToken": "csrf_abc"}, "text": ""}
            if "/api/auth/signin/openai" in url:
                return {"status": 200, "ok": True, "data": {"url": "https://auth.openai.com/authorize?reauth=1"}, "text": ""}
            if url.endswith("/accounts/mfa/enroll"):
                if self.require_reauth_once and not self.reauthed:
                    return {"status": 401, "ok": False, "data": {"detail": "reauth_required"}, "text": "reauth_required"}
                return {
                    "status": 200,
                    "ok": True,
                    "data": {"secret": self.target_secret, "session_id": "sid_999"},
                    "text": "",
                }
            if url.endswith("/accounts/mfa/user/activate_enrollment"):
                import json as _json

                parsed = _json.loads(body)
                expected = generate_totp(self.target_secret)["code"]
                assert parsed["code"] == expected
                assert parsed["session_id"] == "sid_999"
                self.activated_codes.append(parsed["code"])
                self.has_totp = True
                return {"status": 200, "ok": True, "data": {"success": True, "recovery_codes": ["REC-1"]}, "text": ""}
            return {"status": 404, "ok": False, "data": None, "text": "not found"}

    async def _run():
        # Flow 1: Account has NO 2FA yet, enroll returns 401 -> triggers reauth -> enrolls + activates
        p1 = _FakePage(has_initial_totp=False, require_reauth_once=True, target_secret=new_secret_1)
        w1 = _FakeWorker(lambda: {"access_token": "at_fresh_1", "oai_device_id": "did_1", "session_token": "st_1"})
        res1 = await totp_rotation.rotate_account_2fa(
            p1,
            None,
            w1,
            email="u1@example.com",
            password="pwd",
            old_totp_secret=None,
            target_team_names=[],
            cancel_event=asyncio.Event(),
            set_ui=lambda *a, **kw: None,
            timeout_seconds=30,
        )
        assert res1.ok is True
        assert res1.status == "enrolled"
        assert res1.new_secret == new_secret_1
        assert p1.reauthed is True
        assert len(p1.activated_codes) == 1

        # Flow 2: Account ALREADY has 2FA -> pure API disable_in_house (NO #settings/Security nav!) -> enroll + activate
        p2 = _FakePage(has_initial_totp=True, require_reauth_once=False, target_secret=new_secret_2, disable_api_mode="ok")
        w2 = _FakeWorker(lambda: {"access_token": "at_fresh_2", "oai_device_id": "did_2", "session_token": "st_2"})
        res2 = await totp_rotation.rotate_account_2fa(
            p2,
            None,
            w2,
            email="u2@example.com",
            password="pwd",
            old_totp_secret="JBSWY3DPEHPK3PXP",
            target_team_names=[],
            cancel_event=asyncio.Event(),
            set_ui=lambda *a, **kw: None,
            timeout_seconds=30,
        )
        assert res2.ok is True
        assert res2.status == "rotated"
        assert res2.new_secret == new_secret_2
        assert res2.recovery_codes_count == 1
        assert p2.disabled_factor_ids == ["old_1"]
        assert not any("#settings/Security" in u for u in p2.visited_urls)

        # Flow 2b: disable_in_house returns 401 -> auto-reauth -> retry disable_in_house -> enroll + activate
        p2b = _FakePage(
            has_initial_totp=True,
            require_reauth_once=False,
            target_secret=new_secret_1,
            disable_api_mode="reauth_once",
        )
        w2b = _FakeWorker(lambda: {"access_token": "at_fresh_2b", "oai_device_id": "did_2b", "session_token": "st_2b"})
        res2b = await totp_rotation.rotate_account_2fa(
            p2b,
            None,
            w2b,
            email="u2b@example.com",
            password="pwd",
            old_totp_secret="JBSWY3DPEHPK3PXP",
            target_team_names=[],
            cancel_event=asyncio.Event(),
            set_ui=lambda *a, **kw: None,
            timeout_seconds=30,
        )
        assert res2b.ok is True
        assert res2b.status == "rotated"
        assert res2b.new_secret == new_secret_1
        assert p2b.reauthed is True
        assert p2b.disabled_factor_ids == ["old_1"]

        # Flow 3: disable_in_house returns 404 AND Security UI unclickable -> falls back & escalates to needs_human
        class _UnclickablePage(_FakePage):
            async def evaluate(self, script: str, arg=None):
                if arg is None:
                    return None
                return await super().evaluate(script, arg)

        p3 = _UnclickablePage(
            has_initial_totp=True,
            require_reauth_once=False,
            target_secret=new_secret_2,
            disable_api_mode="not_found",
        )
        w3 = _FakeWorker(lambda: {"access_token": "at_fresh_3", "oai_device_id": "did_3", "session_token": "st_3"})
        ui_events: list[tuple[str, str]] = []
        cancel_ev = asyncio.Event()

        def _capture_ui(status, step, msg, **kw):
            ui_events.append((status, step))
            if status == "needs_human":
                cancel_ev.set()

        res3 = await totp_rotation.rotate_account_2fa(
            p3,
            None,
            w3,
            email="u3@example.com",
            password="pwd",
            old_totp_secret="JBSWY3DPEHPK3PXP",
            target_team_names=[],
            cancel_event=cancel_ev,
            set_ui=_capture_ui,
            timeout_seconds=15,
        )
        assert any(st == "needs_human" and step == "rotating_2fa_disable_human" for st, step in ui_events)
        assert res3.ok is False
        assert res3.remote_mfa_disabled is False

    asyncio.run(_run())


def test_schema_compat_adds_rotate_2fa_column(tmp_path):
    import sqlite3
    from sqlalchemy import inspect as sa_inspect
    from backend.database import _ensure_schema_compat, reset_engine

    legacy_db = tmp_path / "legacy.db"
    conn = sqlite3.connect(legacy_db)
    try:
        conn.execute(
            "CREATE TABLE login_tasks (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL, mode VARCHAR(32) NOT NULL)"
        )
        conn.commit()
    finally:
        conn.close()

    eng = reset_engine(f"sqlite:///{legacy_db.as_posix()}")
    _ensure_schema_compat()
    cols = {c["name"] for c in sa_inspect(eng).get_columns("login_tasks")}
    assert "rotate_2fa" in cols
    assert "force_relogin" in cols
    # Idempotent second call must not raise
    _ensure_schema_compat()


def test_format_sanitized_mfa_trace_never_leaks_secrets():
    from backend.services.totp_rotation import format_sanitized_mfa_trace

    line1 = format_sanitized_mfa_trace(
        method="DELETE",
        url="https://chatgpt.com/backend-api/accounts/mfa/factors/6af35f68da148191be46a1cd60216c93?code=123456&factor=totp",
        status=200,
        post_data='{"secret":"SUPERSECRETBASE32","code":"654321","factor_type":"totp"}',
        resp_json={"success": True, "secret": "NEWSECRETVALUE", "recovery_code": "REC-9999"},
    )
    assert "DELETE chatgpt.com/backend-api/accounts/mfa/factors/<id>?factor=totp" in line1
    assert "status=200" in line1
    assert "json_keys=['code', 'factor_type', 'secret']" in line1
    assert "resp_keys=['recovery_code', 'secret', 'success']" in line1
    for sensitive in ("SUPERSECRETBASE32", "654321", "123456", "NEWSECRETVALUE", "REC-9999", "6af35f68da148191be46a1cd60216c93"):
        assert sensitive not in line1

    line2 = format_sanitized_mfa_trace(
        method="POST",
        url="https://chatgpt.com/api/auth/signin/openai?connection=password&reauth=password&max_age=0&login_hint=user@example.com",
        status=200,
        post_data="callbackUrl=https%3A%2F%2Fchatgpt.com%2F%3Faction%3Ddisable%26factor%3Dtotp&csrfToken=SECRET_CSRF_TOKEN&json=true",
        resp_json={"url": "https://auth.openai.com/authorize?state=SECRET_STATE"},
    )
    assert "reauth=password" in line2
    assert "callback=/?action=disable&factor=totp" in line2
    for sensitive in ("user@example.com", "SECRET_CSRF_TOKEN", "SECRET_STATE"):
        assert sensitive not in line2


def test_inline_chatgpt_check_your_inbox_modal_switches_to_password():
    class _StubEl:
        def __init__(self, text: str = "", *, visible: bool = True, enabled: bool = True, editable: bool = False) -> None:
            self.text = text
            self._visible = visible
            self._enabled = enabled
            self._editable = editable
            self.clicked = False

        async def is_visible(self) -> bool:
            return self._visible

        async def is_enabled(self) -> bool:
            return self._enabled

        async def is_editable(self) -> bool:
            return self._editable

        async def inner_text(self, timeout: int = 1500) -> str:
            return self.text

        async def click(self, timeout: int = 4000) -> None:
            self.clicked = True

    class _StubLoc:
        def __init__(self, items: list) -> None:
            self._items = items

        async def count(self) -> int:
            return len(self._items)

        def nth(self, idx: int):
            return self._items[idx]

        @property
        def first(self):
            return self._items[0]

        def filter(self, has_text=None):
            if has_text is None:
                return self
            return _StubLoc([i for i in self._items if has_text.search(getattr(i, "text", ""))])

    class _StubDialog:
        def __init__(self, text: str, buttons: list[_StubEl], code_inputs: list[_StubEl] | None = None) -> None:
            self.text = text
            self._buttons = buttons
            self._code_inputs = code_inputs or []

        async def is_visible(self) -> bool:
            return True

        async def inner_text(self, timeout: int = 1500) -> str:
            return self.text

        def get_by_role(self, role: str, name=None):
            if role not in ("button", "link"):
                return _StubLoc([])
            return _StubLoc([b for b in self._buttons if name is None or name.search(b.text)])

        def locator(self, sel: str):
            if "has-text('Continue with password')" in sel:
                return _StubLoc([b for b in self._buttons if "continue with password" in b.text.lower()])
            if "button" in sel and "input" not in sel:
                return _StubLoc(self._buttons)
            if "input" in sel and ("code" in sel.lower() or "type='text'" in sel or "placeholder" in sel.lower()):
                return _StubLoc(self._code_inputs)
            if "input:visible" in sel:
                return _StubLoc(self._code_inputs or self._buttons)
            return _StubLoc([])

    class _StubChatGPTPage:
        def __init__(self, dialog: _StubDialog, *, url: str = "https://chatgpt.com/") -> None:
            self.url = url
            self._dialog = dialog
            self.goto_calls: list[str] = []

        async def title(self) -> str:
            return "ChatGPT"

        async def inner_text(self, sel: str, timeout: int = 3000) -> str:
            # Simulate a large chatgpt.com landing page where modal portal sits past char 1800
            return ("ChatGPT landing copy " * 140) + "\n" + self._dialog.text

        async def goto(self, url: str, **kwargs) -> None:
            self.goto_calls.append(url)

        def locator(self, sel: str):
            if "[role='dialog']" in sel and "input" in sel:
                if "password" in sel.lower():
                    return _StubLoc([])
                if "code" in sel.lower() or "one-time-code" in sel.lower() or "numeric" in sel.lower():
                    return _StubLoc(self._dialog._code_inputs)
                return _StubLoc([])
            if "[role='dialog']" in sel or "aria-modal" in sel:
                return _StubLoc([self._dialog])
            return _StubLoc([])

        def get_by_role(self, role: str, name=None):
            return _StubLoc([])

        def get_by_label(self, pat):
            return _StubLoc([])

        def get_by_placeholder(self, pat):
            return _StubLoc([])

    async def _run():
        # 1. Inline chatgpt.com "Check your inbox" modal WITH "Continue with password" button
        btn_continue = _StubEl("Continue")
        btn_pwd = _StubEl("Continue with password")
        modal = _StubDialog(
            "Check your inbox\nEnter the verification code we just sent to test@icloud.com\nContinue\nResend code\nOR\nContinue with password",
            buttons=[btn_continue, btn_pwd],
        )
        page = _StubChatGPTPage(modal)

        assert await LoginQueueManager._is_email_otp_step(page) is True
        assert await LoginQueueManager._is_authenticator_totp_step(page) is False
        # Human gate also sees the modal even though body landing text > 1800 chars
        gate = await LoginQueueManager._detect_human_gate(page)
        assert gate is not None and "邮箱" in gate

        switched = await LoginQueueManager._switch_to_password_login(page, timeout_seconds=1.5)
        assert switched is True
        assert btn_pwd.clicked is True
        assert btn_continue.clicked is False
        assert page.goto_calls == []

        # 2. Inline chatgpt.com "Check your inbox" modal WITHOUT a password option -> MUST NOT blind-goto auth.openai.com
        modal_no_pwd = _StubDialog(
            "Check your inbox\nEnter the verification code we just sent to test@icloud.com\nContinue\nResend code",
            buttons=[_StubEl("Continue"), _StubEl("Resend code")],
        )
        page_no_pwd = _StubChatGPTPage(modal_no_pwd)
        switched2 = await LoginQueueManager._switch_to_password_login(page_no_pwd, timeout_seconds=1.0)
        assert switched2 is False
        assert page_no_pwd.goto_calls == []

        # 3. Inline chatgpt.com Authenticator 2FA modal with placeholder="Code" input
        code_el = _StubEl("", visible=True, enabled=True, editable=True)
        mfa_modal = _StubDialog(
            "Verify your identity\nEnter the 6-digit code from your authenticator app",
            buttons=[_StubEl("Continue")],
            code_inputs=[code_el],
        )
        mfa_page = _StubChatGPTPage(mfa_modal)
        assert await LoginQueueManager._is_email_otp_step(mfa_page) is False
        assert await LoginQueueManager._is_authenticator_totp_step(mfa_page) is True
        assert await LoginQueueManager._find_totp_code_input(mfa_page) is code_el

    asyncio.run(_run())


def test_preview_single_seat_billing_and_currency_formatting(monkeypatch: pytest.MonkeyPatch):
    from datetime import datetime
    from backend.services.team_client import (
        ChatGPTTeamClient,
        format_currency_display,
        parse_preview_amount,
    )

    assert parse_preview_amount({"total_amount": 2463, "currency": "usd"}) == ("24.63", "USD", "$24.63")
    assert parse_preview_amount({"amount_due": {"amount": 3600}, "currency": "jpy"}) == ("3600", "JPY", "¥3,600")
    assert parse_preview_amount({"amount_due": {"amount": 7500}, "currency": "kwd"}) == ("7.500", "KWD", "KWD 7.500")
    assert parse_preview_amount({"amount_due": {"amount": 12345}, "currency": "clf"}) == ("1.2345", "CLF", "CLF 1.2345")
    assert format_currency_display("25.00", "EUR") == "€25.00"

    requested_seats: list[int] = []

    def _fake_preview(self, account_id: str, updated_seats: int):
        requested_seats.append(updated_seats)
        return {
            "total_amount": 2463,
            "amount_due": {"amount": 2463, "tax_amount": 0, "amount_excluding_tax": 2463},
            "currency": "usd",
            "renewal_date": "2027-01-07T05:45:01Z",
            "current_seat_quantity": 5,
            "default_payment_method": {"card_brand": "mastercard", "card_last4": "9013"},
        }

    monkeypatch.setattr(ChatGPTTeamClient, "preview_subscription_update", _fake_preview)
    client = ChatGPTTeamClient(access_token="at_test")
    res = client.preview_single_seat_billing("acct_test_1", known_seats=0)
    assert requested_seats == [3, 6]
    assert res["current_seats"] == 5
    assert res["updated_seats"] == 6
    assert res["renewal_date"] == datetime(2027, 1, 7, 5, 45, 1)
    assert res["seat_price_amount"] == "24.63"
    assert res["seat_price_currency"] == "USD"
    assert res["seat_price_formatted"] == "$24.63"
    assert res["payment_card"] == "mastercard •••• 9013"


def test_schema_compat_adds_team_billing_columns(tmp_path):
    import sqlite3
    from sqlalchemy import inspect as sa_inspect
    from backend.database import _ensure_schema_compat, reset_engine

    legacy_db = tmp_path / "legacy_teams.db"
    conn = sqlite3.connect(legacy_db)
    try:
        conn.execute(
            "CREATE TABLE teams (id INTEGER PRIMARY KEY, owner_account_id INTEGER NOT NULL, account_id VARCHAR(128) NOT NULL, name VARCHAR(255) NOT NULL)"
        )
        conn.commit()
    finally:
        conn.close()

    eng = reset_engine(f"sqlite:///{legacy_db.as_posix()}")
    _ensure_schema_compat()
    cols = {c["name"] for c in sa_inspect(eng).get_columns("teams")}
    assert {"renewal_date", "remote_created_at", "seat_price_amount", "seat_price_currency"}.issubset(cols)
    # Idempotent second call must not raise
    _ensure_schema_compat()


def test_ban_detection_distinguishes_account_vs_workspace_vs_revoked():
    from backend.services.ban_detection import (
        detect_account_banned_reason,
        detect_workspace_banned_reason,
    )

    # Definite account bans
    assert detect_account_banned_reason("You do not have an account because it has been deleted or deactivated.")
    assert detect_account_banned_reason("HTTP 401: account_deactivated: Your OpenAI account has been deactivated")
    assert detect_account_banned_reason("user_deactivated")
    assert detect_account_banned_reason("HTTP 403: account_suspended")

    # Normal session/token revocations MUST NOT be misclassified as banned
    assert detect_account_banned_reason("HTTP 401: Encountered invalidated oauth token for user, failing request") is None
    assert detect_account_banned_reason("HTTP 401: token_revoked") is None
    assert detect_account_banned_reason("invalid_grant: refresh_token_reused") is None
    assert detect_workspace_banned_reason("HTTP 401: token_revoked") is None

    # Workspace bans MUST be detected as workspace ban and NOT wrongly flag personal account as banned
    assert detect_workspace_banned_reason("HTTP 403: deactivated_workspace")
    assert detect_workspace_banned_reason("This workspace has been deactivated")
    assert detect_account_banned_reason("HTTP 403: deactivated_workspace") is None
    assert detect_account_banned_reason("This workspace has been deactivated") is None


def test_login_worker_detects_banned_account_page():
    class _Empty:
        async def count(self) -> int:
            return 0

    class _BannedPage:
        url = "https://auth.openai.com/error"

        async def inner_text(self, sel: str, timeout: int = 3000) -> str:
            return "Oops!\nYou do not have an account because it has been deleted or deactivated."

        def locator(self, sel: str):
            return _Empty()

    reason = asyncio.run(LoginQueueManager._detect_account_banned_page(_BannedPage()))
    assert reason is not None


def test_clear_auth_cookies_preserves_device_and_cloudflare_cookies():
    class _StubContext:
        def __init__(self):
            self.store = [
                {"name": "oai-did", "value": "did-123", "domain": ".chatgpt.com", "path": "/", "secure": True},
                {"name": "cf_clearance", "value": "cf-xyz", "domain": ".chatgpt.com", "path": "/", "httpOnly": True},
                {"name": "__Secure-next-auth.session-token", "value": "st-old", "domain": "chatgpt.com", "path": "/"},
                {"name": "login_session", "value": "auth-old", "domain": "auth.openai.com", "path": "/"},
            ]

        async def cookies(self):
            return list(self.store)

        async def clear_cookies(self):
            self.store = []

        async def add_cookies(self, items):
            self.store.extend(items)

    ctx = _StubContext()
    asyncio.run(LoginQueueManager._clear_auth_cookies_preserving_device(ctx))
    remaining_names = {c["name"] for c in ctx.store}
    assert remaining_names == {"oai-did", "cf_clearance"}


def test_sqlite_file_engine_uses_nullpool_for_high_concurrency(tmp_path):
    from sqlalchemy import text
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import NullPool

    from backend.database import build_engine

    db_file = tmp_path / "concurrency.db"
    eng = build_engine(f"sqlite:///{db_file.as_posix()}")
    try:
        assert isinstance(eng.pool, NullPool)
        SessionMaker = sessionmaker(bind=eng)
        # Previously QueuePool(5, 10) crashed at 16 simultaneous sessions; verify 25 hold cleanly
        sessions = [SessionMaker() for _ in range(25)]
        try:
            for s in sessions:
                assert s.execute(text("SELECT 1")).scalar() == 1
        finally:
            for s in sessions:
                s.close()
    finally:
        eng.dispose()


def test_login_worker_survives_claim_error_and_revives_from_thread(tmp_path, monkeypatch):
    import threading
    from backend.database import init_db, reset_engine
    from backend.services import login_worker as lw

    reset_engine(f"sqlite:///{(tmp_path / 'worker_resilience.db').as_posix()}")
    init_db()

    async def _run():
        mgr = LoginQueueManager()
        monkeypatch.setattr(mgr, "_mark_stale_tasks", lambda: None)

        # Speed up retry sleep inside _run_loop for unit test
        real_sleep = asyncio.sleep

        async def _fast_sleep(_sec):
            await real_sleep(0.01)

        monkeypatch.setattr(lw.asyncio, "sleep", _fast_sleep)

        calls = {"claim": 0, "executed": []}

        def _flaky_claim():
            calls["claim"] += 1
            if calls["claim"] == 1:
                raise RuntimeError("transient sqlite pool error")
            if calls["claim"] == 2:
                return 999
            return None

        async def _fake_exec(task_id, cancel_ev):
            calls["executed"].append(task_id)

        monkeypatch.setattr(mgr, "_claim_next_task_id", _flaky_claim)
        monkeypatch.setattr(mgr, "_execute_task", _fake_exec)

        mgr.start()
        try:
            assert mgr.is_alive() is True
            for _ in range(50):
                if 999 in calls["executed"]:
                    break
                await real_sleep(0.02)
            assert calls["executed"] == [999]
            assert mgr.is_alive() is True

            # Simulate worker task unexpectedly finishing -> cross-thread notify() revives it
            mgr._worker_task.cancel()
            try:
                await mgr._worker_task
            except asyncio.CancelledError:
                pass
            assert mgr.is_alive() is False

            t = threading.Thread(target=mgr.notify)
            t.start()
            t.join()
            for _ in range(30):
                if mgr.is_alive():
                    break
                await real_sleep(0.02)
            assert mgr.is_alive() is True
        finally:
            await mgr.stop()

    asyncio.run(_run())


def test_schema_compat_backfills_totp_rotated_at(tmp_path):
    import sqlite3
    from sqlalchemy import inspect as sa_inspect, text
    from backend.database import _ensure_schema_compat, reset_engine

    legacy_db = tmp_path / "legacy_totp_rot.db"
    conn = sqlite3.connect(legacy_db)
    try:
        conn.execute(
            """
            CREATE TABLE accounts (
                id INTEGER PRIMARY KEY,
                email VARCHAR(255) UNIQUE NOT NULL,
                totp_secret_enc TEXT,
                updated_at DATETIME
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE login_tasks (
                id INTEGER PRIMARY KEY,
                account_id INTEGER NOT NULL,
                rotate_2fa BOOLEAN NOT NULL DEFAULT 0,
                status VARCHAR(32) NOT NULL,
                created_at DATETIME,
                finished_at DATETIME
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE operation_logs (
                id INTEGER PRIMARY KEY,
                target VARCHAR(255),
                message TEXT,
                created_at DATETIME
            )
            """
        )
        conn.execute("INSERT INTO accounts VALUES (1, 'rot-task@example.com', 'enc1', '2026-12-07 01:00:00')")
        conn.execute("INSERT INTO accounts VALUES (2, 'rot-log@example.com', 'enc2', '2026-12-07 01:00:00')")
        conn.execute("INSERT INTO accounts VALUES (3, 'unrotated@example.com', 'enc3', '2026-12-07 01:00:00')")
        conn.execute(
            "INSERT INTO login_tasks VALUES (10, 1, 1, 'succeeded', '2026-12-07 02:00:00', '2026-12-07 02:05:00')"
        )
        conn.execute(
            "INSERT INTO operation_logs VALUES (20, 'rot-log@example.com', '2FA 已更换并覆盖账号密钥（新密钥: NB2H...2ZLP）', '2026-12-07 03:00:00')"
        )
        conn.commit()
    finally:
        conn.close()

    eng = reset_engine(f"sqlite:///{legacy_db.as_posix()}")
    _ensure_schema_compat()
    cols = {c["name"] for c in sa_inspect(eng).get_columns("accounts")}
    assert "totp_rotated_at" in cols

    with eng.connect() as c:
        rows = {r[0]: r[1] for r in c.execute(text("SELECT email, totp_rotated_at FROM accounts")).fetchall()}
    assert rows["rot-task@example.com"] == "2026-12-07 02:05:00"
    assert rows["rot-log@example.com"] == "2026-12-07 03:00:00"
    assert rows["unrotated@example.com"] is None


def test_backup_service_online_backup_compression_and_pruning(tmp_path):
    import gzip
    import sqlite3
    import time
    from backend.services.backup_service import create_sqlite_backup, list_backups

    src_dir = tmp_path / "data"
    src_dir.mkdir()
    src_db = src_dir / "team_rt.db"
    (src_dir / ".secret_key").write_text("dummy-fernet-key-for-backup-test", encoding="utf-8")

    conn = sqlite3.connect(src_db)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("CREATE TABLE demo (id INTEGER PRIMARY KEY, val TEXT)")
        conn.execute("INSERT INTO demo VALUES (1, 'hello-backup')")
        conn.commit()
    finally:
        conn.close()

    bak_dir = tmp_path / "backups"
    b1 = create_sqlite_backup(backup_dir=bak_dir, db_path=src_db, keep=2, compress=True)
    time.sleep(0.05)
    b2 = create_sqlite_backup(backup_dir=bak_dir, db_path=src_db, keep=2, compress=True)
    time.sleep(0.05)
    b3 = create_sqlite_backup(backup_dir=bak_dir, db_path=src_db, keep=2, compress=True)

    assert b1["secret_key_backed_up"] is True
    assert (bak_dir / ".secret_key").read_text(encoding="utf-8") == "dummy-fernet-key-for-backup-test"
    assert b3["retained_count"] == 2
    assert b3["pruned_count"] == 1
    listed = list_backups(bak_dir)
    assert len(listed) == 2

    # Verify latest compressed backup decompresses to a valid intact SQLite DB
    restored_db = tmp_path / "restored.db"
    with gzip.open(bak_dir / listed[0]["filename"], "rb") as gz:
        restored_db.write_bytes(gz.read())
    rconn = sqlite3.connect(restored_db)
    try:
        assert rconn.execute("SELECT val FROM demo WHERE id=1").fetchone() == ("hello-backup",)
    finally:
        rconn.close()









