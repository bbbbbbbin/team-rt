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
