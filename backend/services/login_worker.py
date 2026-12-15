from __future__ import annotations

import asyncio
import logging
from pathlib import Path
import re
import secrets
from typing import Any
from urllib.parse import parse_qs, urlparse

from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.crypto import generate_totp, get_crypto, utcnow
from backend.database import SessionLocal
from backend.models import Account, BrowserProfile, LoginTask, SiwcPoolAccount, Team, TeamInvite, TeamMember
from backend.services.ban_detection import detect_account_banned_reason
from backend.services.browser_engine import launch_cloak_context, use_cloak_browser
from backend.services.profile_service import (
    SLIM_BROWSER_ARGS,
    WEBGL_BROWSER_ARGS,
    apply_geo_to_profile,
    clean_singleton_locks,
    detect_chrome_executable,
    get_or_create_profile,
    get_profile_dir,
    probe_exit_health,
    profile_browser_manager,
    prune_profile_cache,
)
from backend.services.proxy_chain import ProxyChainError, is_proxy_network_error
from backend.services.settings_service import (
    build_account_proxy_hint,
    can_rotate_account_proxy,
    get_runtime_settings,
    open_runtime_proxy,
    write_log,
)
from backend.services.sync_service import sync_account_invited_teams, sync_owner_account
from backend.services.team_client import TeamAPIError
from backend.services.token_service import (
    apply_token_bundle,
    build_oauth_authorize_url,
    encode_session_cookies,
    exchange_code_for_tokens_sync,
    generate_pkce_pair,
    verify_access_token_sync,
)
from backend.services.totp_rotation import (
    clear_stale_totp_secret_after_remote_disable,
    rotate_account_2fa,
    save_rotated_totp_secret,
)

logger = logging.getLogger(__name__)


def parse_playwright_proxy(proxy_url: str | None) -> dict[str, str] | None:
    """Parse HTTP/SOCKS5 proxy URL into Playwright's {server, username, password} dict."""
    if not proxy_url or not proxy_url.strip():
        return None
    parsed = urlparse(proxy_url.strip())
    if not parsed.scheme or not parsed.hostname:
        return None
    scheme = parsed.scheme.lower()
    if scheme == "socks5h":
        scheme = "socks5"
    server = f"{scheme}://{parsed.hostname}"
    if parsed.port:
        server = f"{server}:{parsed.port}"
    cfg: dict[str, str] = {
        "server": server,
        "bypass": "localhost,127.0.0.1,::1",
    }
    if parsed.username:
        cfg["username"] = parsed.username
    if parsed.password:
        cfg["password"] = parsed.password
    return cfg


class _OAuthCallbackServer:
    """Minimal asyncio HTTP loopback listener for OpenAI OAuth PKCE callback."""

    def __init__(self, host: str, port: int, expected_state: str) -> None:
        self.host = host
        self.port = port
        self.expected_state = expected_state
        self.server: asyncio.AbstractServer | None = None
        self.result_future: asyncio.Future[dict[str, str]] = asyncio.get_running_loop().create_future()

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._handle_client, self.host, self.port)

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            try:
                await self.server.wait_closed()
            except Exception:
                pass
            self.server = None

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.read(8192), timeout=5)
            request_line = raw.decode("utf-8", errors="ignore").splitlines()[0] if raw else ""
            parts = request_line.split(" ")
            path = parts[1] if len(parts) >= 2 else "/"
            parsed = urlparse(path)

            if parsed.path.startswith("/auth/callback"):
                qs = parse_qs(parsed.query)
                code = (qs.get("code") or [""])[0]
                state = (qs.get("state") or [""])[0]
                error = (qs.get("error") or [""])[0]
                error_desc = (qs.get("error_description") or [""])[0]

                if error:
                    body = f"<html><body style='font-family:sans-serif;padding:24px'><h3>授权失败: {error}</h3><p>{error_desc}</p></body></html>"
                    if not self.result_future.done():
                        self.result_future.set_result({"error": f"{error}: {error_desc}"})
                elif code and (not self.expected_state or state == self.expected_state):
                    body = "<html><body style='font-family:sans-serif;padding:24px;background:#0d1117;color:#e6edf3'><h3>授权成功</h3><p>Team-RT 已捕获 OAuth 回调，正在保存 AT &amp; RT，可关闭窗口。</p></body></html>"
                    if not self.result_future.done():
                        self.result_future.set_result({"code": code, "state": state})
                else:
                    body = "<html><body style='font-family:sans-serif;padding:24px'><h3>State 校验失败</h3></body></html>"
                    if not self.result_future.done():
                        self.result_future.set_result({"error": "OAuth state mismatch or missing code"})
            else:
                body = "<html><body>OK</body></html>"

            body_bytes = body.encode("utf-8")
            response = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/html; charset=utf-8\r\n"
                f"Content-Length: {len(body_bytes)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii") + body_bytes
            writer.write(response)
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


class LoginQueueManager:
    """
    Sequential Playwright login worker (concurrency = 1).
    Ensures clean noVNC screen ownership and conflict-free OAuth callback port 1455.
    """

    def __init__(self) -> None:
        self._worker_task: asyncio.Task[None] | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._wake_event: asyncio.Event | None = None
        self._shutdown = False
        self._active_task_id: int | None = None
        self._cancel_active_event: asyncio.Event | None = None

    def is_alive(self) -> bool:
        return self._worker_task is not None and not self._worker_task.done()

    def start(self) -> None:
        if self.is_alive():
            return
        self._shutdown = False
        self._loop = asyncio.get_running_loop()
        self._wake_event = asyncio.Event()
        self._mark_stale_tasks()
        self._worker_task = asyncio.create_task(self._run_loop(), name="team-rt-login-worker")

    async def stop(self) -> None:
        self._shutdown = True
        if self._cancel_active_event is not None:
            self._cancel_active_event.set()
        if self._wake_event is not None:
            self._wake_event.set()
        if self._worker_task is not None:
            self._worker_task.cancel()
            try:
                await self._worker_task
            except asyncio.CancelledError:
                pass
            self._worker_task = None
        self._wake_event = None
        self._loop = None

    def _wake_on_loop(self) -> None:
        if not self._shutdown and not self.is_alive():
            logger.warning("login worker task was not alive; restarting worker")
            self.start()
        if self._wake_event is not None:
            self._wake_event.set()

    def notify(self) -> None:
        loop = self._loop
        if loop is not None and not loop.is_closed():
            try:
                running_loop = asyncio.get_running_loop()
            except RuntimeError:
                running_loop = None
            if running_loop is loop:
                self._wake_on_loop()
            else:
                loop.call_soon_threadsafe(self._wake_on_loop)
            return
        if self._wake_event is not None:
            self._wake_event.set()

    def ensure_alive_if_started(self) -> None:
        if self._loop is not None and not self._loop.is_closed() and not self._shutdown and not self.is_alive():
            self.notify()

    def cancel_task(self, task_id: int) -> bool:
        db = SessionLocal()
        try:
            task = db.get(LoginTask, task_id)
            if task is None:
                return False
            if task.status == "queued":
                task.status = "cancelled"
                task.step = "cancelled"
                task.message = "用户取消排队"
                task.finished_at = utcnow()
                db.commit()
                return True
            if task.status in {"running", "needs_human"} and self._active_task_id == task_id:
                if self._cancel_active_event is not None:
                    self._cancel_active_event.set()
                return True
            return False
        finally:
            db.close()

    def cancel_tasks_for_account(self, account_id: int) -> None:
        """Cancel any queued or active login task belonging to an account before deletion."""
        db = SessionLocal()
        try:
            tasks = (
                db.query(LoginTask)
                .filter(
                    LoginTask.account_id == account_id,
                    LoginTask.status.in_(["queued", "running", "needs_human"]),
                )
                .all()
            )
            now = utcnow()
            for t in tasks:
                if t.status == "queued":
                    t.status = "cancelled"
                    t.step = "cancelled"
                    t.message = "账号已删除，任务自动取消"
                    t.finished_at = now
                elif self._active_task_id == t.id and self._cancel_active_event is not None:
                    self._cancel_active_event.set()
            if tasks:
                db.commit()
        finally:
            db.close()

    def _mark_stale_tasks(self) -> None:
        db = SessionLocal()
        try:
            stale = (
                db.query(LoginTask)
                .filter(LoginTask.status.in_(["running", "needs_human"]))
                .all()
            )
            now = utcnow()
            for t in stale:
                t.status = "failed"
                t.step = "interrupted"
                t.error = "服务重启导致登录任务中断，请重新发起"
                t.finished_at = now
                acc = db.get(Account, t.account_id)
                if acc and acc.auth_status in {"logging_in", "needs_human"}:
                    acc.auth_status = "error"
            if stale:
                db.commit()
        finally:
            db.close()

    async def _run_loop(self) -> None:
        while not self._shutdown:
            try:
                next_id = self._claim_next_task_id()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("login worker failed to claim next task; retrying in 2s")
                await asyncio.sleep(2.0)
                continue

            if next_id is None:
                if self._wake_event is None:
                    self._wake_event = asyncio.Event()
                self._wake_event.clear()
                try:
                    await asyncio.wait_for(self._wake_event.wait(), timeout=5.0)
                except asyncio.TimeoutError:
                    pass
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception("login worker wait error; retrying in 2s")
                    await asyncio.sleep(2.0)
                continue

            self._active_task_id = next_id
            self._cancel_active_event = asyncio.Event()
            exec_task: asyncio.Task[None] | None = None
            try:
                # A crashed browser (or a wedged Playwright driver) can leave a
                # protocol await pending forever. The loop below only checks its
                # deadline between iterations, so a stuck await would block this
                # single-worker queue indefinitely. Bound the whole task.
                extra_2fa_budget = 0
                db_chk = SessionLocal()
                try:
                    t_chk = db_chk.get(LoginTask, next_id)
                    if t_chk is not None and getattr(t_chk, "rotate_2fa", False):
                        extra_2fa_budget = 270
                finally:
                    db_chk.close()
                hard_timeout = max(120, int(get_settings().playwright_timeout_seconds) + 90 + extra_2fa_budget)
                exec_task = asyncio.create_task(
                    self._execute_task(next_id, self._cancel_active_event),
                    name=f"team-rt-login-{next_id}",
                )
                done, _pending = await asyncio.wait({exec_task}, timeout=hard_timeout)
                if exec_task in done:
                    if exec_task.cancelled():
                        pass
                    else:
                        exc = exec_task.exception()
                        if exc is not None:
                            try:
                                self._fail_task(next_id, f"登录执行器异常: {exc}")
                            except Exception:
                                logger.exception("failed to mark login task %s as failed", next_id)
                else:
                    logger.error(
                        "login task %s exceeded hard timeout (%ss); killing browser",
                        next_id,
                        hard_timeout,
                    )
                    try:
                        self._fail_task(
                            next_id,
                            "登录超时（浏览器无响应），任务已中止，请重新发起",
                        )
                    except Exception:
                        logger.exception("failed to mark timed-out login task %s as failed", next_id)
                    await self._kill_task_browser(next_id)
                    exec_task.cancel()
                    try:
                        await asyncio.wait({exec_task}, timeout=15)
                    except Exception:
                        pass
                    if not exec_task.done():
                        logger.error(
                            "login task %s cleanup still pending; abandoning task", next_id
                        )
            except asyncio.CancelledError:
                if exec_task is not None:
                    exec_task.cancel()
                raise
            except Exception as exc:
                logger.exception("login worker loop error while running task %s", next_id)
                try:
                    self._fail_task(next_id, f"登录执行器异常: {exc}")
                except Exception:
                    logger.exception("failed to mark errored login task %s as failed", next_id)
            finally:
                self._active_task_id = None
                self._cancel_active_event = None

    async def _kill_task_browser(self, task_id: int) -> None:
        """Force-kill a wedged browser for the task's account so the queue can move on."""
        db = SessionLocal()
        try:
            task = db.get(LoginTask, task_id)
            account_id = task.account_id if task is not None else None
        finally:
            db.close()
        if account_id is None:
            return
        profile_dir = str(get_profile_dir(account_id))
        try:
            proc = await asyncio.create_subprocess_exec(
                "pkill",
                "-9",
                "-f",
                profile_dir,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.wait(), timeout=10)
        except Exception as exc:
            logger.warning("kill browser for login task %s failed: %s", task_id, exc)

    @staticmethod
    async def _dump_timeout_snapshot(page: Any, task_id: int) -> None:
        """Persist what the login page looked like when the loop timed out."""
        try:
            dump_dir = Path("/app/data/debug")
            dump_dir.mkdir(parents=True, exist_ok=True)
            base = dump_dir / f"login_timeout_{task_id}"
            try:
                await asyncio.wait_for(
                    page.screenshot(path=str(base) + ".png", full_page=False),
                    timeout=10,
                )
            except Exception as exc:
                logger.warning("login task %s timeout screenshot failed: %s", task_id, exc)
            try:
                info = await asyncio.wait_for(
                    page.evaluate(
                        """
                        () => {
                            const vis = (el) => {
                                const r = el.getBoundingClientRect();
                                const s = getComputedStyle(el);
                                return r.width > 0 && r.height > 0
                                    && s.visibility !== 'hidden' && s.display !== 'none';
                            };
                            return {
                                url: location.href,
                                title: document.title,
                                inputs: [...document.querySelectorAll('input')]
                                    .filter(vis)
                                    .map((i) => ({type: i.type, name: i.name,
                                                  ac: i.autocomplete, ph: i.placeholder})),
                                buttons: [...document.querySelectorAll('button,[role=button],a')]
                                    .filter(vis)
                                    .map((b) => (b.innerText || b.getAttribute('aria-label') || '').trim())
                                    .filter(Boolean)
                                    .slice(0, 30),
                            };
                        }
                        """
                    ),
                    timeout=8,
                )
                logger.warning("login task %s timeout page info: %s", task_id, info)
            except Exception as exc:
                logger.warning("login task %s timeout page info failed: %s", task_id, exc)
            try:
                text = await asyncio.wait_for(page.inner_text("body"), timeout=8)
                Path(str(base) + ".txt").write_text(text[:4000], encoding="utf-8")
                logger.warning(
                    "login task %s timeout page text: %s",
                    task_id,
                    text[:600].replace("\n", " | "),
                )
            except Exception as exc:
                logger.warning("login task %s timeout page text failed: %s", task_id, exc)
        except Exception as exc:
            logger.warning("login task %s timeout snapshot failed: %s", task_id, exc)

    def _claim_next_task_id(self) -> int | None:
        db = SessionLocal()
        try:
            task = (
                db.query(LoginTask)
                .filter(LoginTask.status == "queued")
                .order_by(LoginTask.created_at.asc(), LoginTask.id.asc())
                .first()
            )
            if task is None:
                return None
            task.status = "running"
            task.step = "starting_browser"
            task.message = "正在启动浏览器环境..."
            task.started_at = utcnow()
            acc = db.get(Account, task.account_id)
            if acc:
                acc.auth_status = "logging_in"
                acc.last_error = None
            db.commit()
            return task.id
        finally:
            db.close()

    def _update_task(
        self,
        task_id: int,
        *,
        status: str | None = None,
        step: str | None = None,
        message: str | None = None,
        error: str | None = None,
        account_status: str | None = None,
    ) -> None:
        db = SessionLocal()
        try:
            task = db.get(LoginTask, task_id)
            if task is None:
                return
            if status:
                task.status = status
            if step:
                task.step = step
            if message is not None:
                task.message = message
            if error is not None:
                task.error = error
            if status in {"succeeded", "failed", "cancelled"}:
                task.finished_at = utcnow()
            acc = db.get(Account, task.account_id)
            if acc and account_status:
                acc.auth_status = account_status
                if error:
                    acc.last_error = error
                elif status == "succeeded":
                    acc.last_error = None
            db.commit()
        finally:
            db.close()

    def _fail_task(self, task_id: int, error: str, *, account_status: str | None = None) -> None:
        db = SessionLocal()
        try:
            task = db.get(LoginTask, task_id)
            email = None
            resolved_status = account_status or ("banned" if detect_account_banned_reason(error) else "error")
            if task is not None:
                acc = db.get(Account, task.account_id)
                email = acc.email if acc else None
                task.status = "failed"
                task.step = "banned" if resolved_status == "banned" else "failed"
                task.error = error
                task.message = error
                task.finished_at = utcnow()
                if acc:
                    acc.auth_status = resolved_status
                    acc.last_error = error
                    if resolved_status == "banned":
                        now = utcnow()
                        linked_pools = (
                            db.query(SiwcPoolAccount)
                            .filter(SiwcPoolAccount.account_id == acc.id)
                            .all()
                        )
                        ban_note = f"🚫 关联主号已被 OpenAI 封禁/停用：{error[:300]}"
                        for p in linked_pools:
                            p.status = "ineligible"
                            p.cooldown_until = None
                            p.last_error_code = "account_banned"
                            p.last_error = ban_note
                            p.updated_at = now
                db.commit()
            write_log(
                db,
                "auth",
                f"{'自动登录检测到账号已封禁' if resolved_status == 'banned' else '自动登录失败'}: {error}",
                level="error",
                target=email,
            )
        finally:
            db.close()

    async def _execute_task(self, task_id: int, cancel_event: asyncio.Event) -> None:
        env = get_settings()
        crypto = get_crypto()

        db = SessionLocal()
        try:
            task = db.get(LoginTask, task_id)
            if task is None:
                return
            account = db.get(Account, task.account_id)
            if account is None:
                self._fail_task(task_id, "目标账号不存在")
                return
            runtime = get_runtime_settings(db)
            profile = get_or_create_profile(db, account, commit=True)
            profile.last_used_at = utcnow()
            db.commit()
            email = account.email
            password = crypto.decrypt(account.password_enc)
            totp_secret = crypto.decrypt(account.totp_secret_enc)
            account_proxy_override = (profile.proxy_override or "").strip() or account.proxy_url
            client_id = account.client_id or runtime.oauth_client_id
            impersonate = runtime.default_impersonate
            mode = task.mode
            rotate_2fa = bool(getattr(task, "rotate_2fa", False))
            force_relogin = bool(getattr(task, "force_relogin", False))
            previous_at = (crypto.decrypt(account.access_token_enc) or "").strip()
            account_id = account.id
            account_role = account.role
            target_team_names: list[str] = []
            if task.target_workspace_id:
                t_row = db.query(Team).filter(Team.account_id == task.target_workspace_id).first()
                if t_row and t_row.name and t_row.name.strip():
                    target_team_names.append(t_row.name.strip())
            email_low = email.strip().lower()
            inv_tids = [r[0] for r in db.query(TeamInvite.team_id).filter(TeamInvite.email == email_low).all()]
            has_local_pending_invites = bool(inv_tids)
            mem_tids = [r[0] for r in db.query(TeamMember.team_id).filter(TeamMember.email == email_low).all()]
            own_tids = [r[0] for r in db.query(Team.id).filter(Team.owner_account_id == account.id).all()]
            for tid in dict.fromkeys([*inv_tids, *mem_tids, *own_tids]):
                t_row = db.get(Team, tid)
                if t_row and t_row.name and t_row.name.strip() and t_row.name.strip() not in target_team_names:
                    target_team_names.append(t_row.name.strip())
            profile_name = profile.profile_name
            profile_engine = profile.engine
            profile_id = profile.id
            profile_cdp_url = (profile.cdp_url or "").strip()
            profile_vp_w = profile.viewport_width
            profile_vp_h = profile.viewport_height
            profile_dpr = profile.device_scale_factor
            profile_tz = (profile.timezone_id or "America/New_York").strip()
            profile_locale = (profile.locale or "en-US").strip()
            profile_exit_region = (profile.exit_region or "").strip() or None
            profile_session_nonce = int(getattr(profile, "proxy_session_nonce", 0) or 0)
            profile_color_scheme = profile.color_scheme if profile.color_scheme in {"light", "dark"} else "light"
        finally:
            db.close()

        try:
            from playwright.async_api import async_playwright
        except ImportError:
            self._fail_task(task_id, "未安装 playwright，请执行 pip install playwright && playwright install chromium")
            return

        redirect_uri = f"http://localhost:{env.oauth_callback_port}/auth/callback"
        state = secrets.token_urlsafe(24)
        code_verifier, code_challenge = generate_pkce_pair()
        use_oauth = mode in {"oauth_and_session", "oauth_only"}

        callback_server: _OAuthCallbackServer | None = None
        if use_oauth:
            callback_server = _OAuthCallbackServer(env.oauth_callback_host, env.oauth_callback_port, state)
            try:
                await callback_server.start()
            except OSError as exc:
                self._fail_task(task_id, f"无法监听 OAuth 回调端口 {env.oauth_callback_port}: {exc}")
                return

        # Ensure any standalone noVNC interactive Chrome window on this profile closes cleanly first
        await profile_browser_manager.close_active(only_account_id=account_id)

        can_rotate_proxy = can_rotate_account_proxy(runtime, account_proxy_override) and not (
            profile_engine == "cdp" and profile_cdp_url
        )
        max_session_attempts = 4 if can_rotate_proxy else 1

        try:
            for session_attempt in range(1, max_session_attempts + 1):
                if cancel_event.is_set() or self._shutdown:
                    self._update_task(
                        task_id,
                        status="cancelled",
                        step="cancelled",
                        message="登录任务已被用户取消",
                        account_status="unverified",
                    )
                    return
                try:
                    rotate_reason = await self._run_login_attempt(
                        task_id=task_id,
                        cancel_event=cancel_event,
                        env=env,
                        runtime=runtime,
                        async_playwright=async_playwright,
                        callback_server=callback_server,
                        redirect_uri=redirect_uri,
                        state=state,
                        code_verifier=code_verifier,
                        code_challenge=code_challenge,
                        use_oauth=use_oauth,
                        email=email,
                        password=password,
                        totp_secret=totp_secret,
                        account_proxy_override=account_proxy_override,
                        client_id=client_id,
                        impersonate=impersonate,
                        mode=mode,
                        rotate_2fa=rotate_2fa,
                        force_relogin=force_relogin,
                        previous_at=previous_at,
                        account_id=account_id,
                        account_role=account_role,
                        target_team_names=target_team_names,
                        has_local_pending_invites=has_local_pending_invites,
                        profile_name=profile_name,
                        profile_engine=profile_engine,
                        profile_id=profile_id,
                        profile_cdp_url=profile_cdp_url,
                        profile_vp_w=profile_vp_w,
                        profile_vp_h=profile_vp_h,
                        profile_dpr=profile_dpr,
                        profile_tz=profile_tz,
                        profile_locale=profile_locale,
                        profile_exit_region=profile_exit_region,
                        profile_color_scheme=profile_color_scheme,
                        profile_session_nonce=profile_session_nonce,
                        can_rotate_proxy=can_rotate_proxy,
                        session_attempt=session_attempt,
                        max_session_attempts=max_session_attempts,
                    )
                except ProxyChainError as exc:
                    if can_rotate_proxy and session_attempt < max_session_attempts:
                        rotate_reason = str(exc)
                    else:
                        raise

                if rotate_reason and can_rotate_proxy and session_attempt < max_session_attempts:
                    profile_session_nonce = self._rotate_task_proxy_session(
                        task_id=task_id,
                        profile_id=profile_id,
                        email=email,
                        reason=rotate_reason,
                        next_attempt=session_attempt + 1,
                        max_attempts=max_session_attempts,
                        fallback_nonce=profile_session_nonce,
                    )
                    await asyncio.sleep(1.2)
                    continue
                await self._sync_linked_pool_quotas_after_login(task_id, account_id, email)
                return
        finally:
            if callback_server is not None:
                await callback_server.stop()

    async def _sync_linked_pool_quotas_after_login(self, task_id: int, account_id: int, email: str) -> None:
        """Best-effort auto-sync 5h/7d quotas for linked SIWC pool accounts immediately after a successful login."""
        db = SessionLocal()
        try:
            t = db.get(LoginTask, task_id)
            if t is None or t.status != "succeeded":
                return
            pool_ids = [
                r[0]
                for r in db.query(SiwcPoolAccount.id)
                .filter(
                    SiwcPoolAccount.account_id == account_id,
                    SiwcPoolAccount.status != "disabled",
                )
                .all()
            ]
        finally:
            db.close()

        if not pool_ids:
            return

        from backend.services.siwc_service import sync_pool_account_quota

        ok_cnt = 0
        for pid in pool_ids:
            wdb = SessionLocal()
            try:
                res = await sync_pool_account_quota(wdb, pid, auto_relogin=False)
                if res.get("ok"):
                    ok_cnt += 1
            except Exception as exc:
                logger.debug("post-login quota sync failed for pool_acc=%s: %s", pid, exc)
            finally:
                wdb.close()

        if ok_cnt > 0:
            db = SessionLocal()
            try:
                write_log(
                    db,
                    "system",
                    f"主号登录后已自动同步关联 SIWC 号池额度：{ok_cnt}/{len(pool_ids)} 成功",
                    target=email,
                )
            finally:
                db.close()

    def _rotate_task_proxy_session(
        self,
        *,
        task_id: int,
        profile_id: int,
        email: str,
        reason: str,
        next_attempt: int,
        max_attempts: int,
        fallback_nonce: int,
    ) -> int:
        """Persist an incremented proxy_session_nonce for the profile so the next attempt gets a fresh 711 IP."""
        new_nonce = fallback_nonce + 1
        db_rot = SessionLocal()
        try:
            p_rot = db_rot.get(BrowserProfile, profile_id)
            if p_rot is not None:
                p_rot.proxy_session_nonce = int(getattr(p_rot, "proxy_session_nonce", 0) or 0) + 1
                p_rot.last_exit_ip = None
                p_rot.last_exit_location = None
                p_rot.last_exit_timezone = None
                p_rot.updated_at = utcnow()
                db_rot.commit()
                new_nonce = p_rot.proxy_session_nonce
            short_reason = " ".join((reason or "网络异常").split())[:150]
            msg = (
                f"当前代理 IP 网络异常（{short_reason}），已自动切换 711 Session "
                f"(#{new_nonce}) 重试（第 {next_attempt}/{max_attempts} 次）..."
            )
            write_log(db_rot, "auth", msg, level="warning", target=email)
        finally:
            db_rot.close()
        logger.warning("login task %s auto-rotated proxy session to #%d: %s", task_id, new_nonce, reason)
        self._update_task(
            task_id,
            status="running",
            step="rotating_proxy_session",
            message=msg,
            account_status="logging_in",
        )
        return new_nonce

    async def _run_login_attempt(
        self,
        *,
        task_id: int,
        cancel_event: asyncio.Event,
        env: Any,
        runtime: Any,
        async_playwright: Any,
        callback_server: _OAuthCallbackServer | None,
        redirect_uri: str,
        state: str,
        code_verifier: str,
        code_challenge: str,
        use_oauth: bool,
        email: str,
        password: str | None,
        totp_secret: str | None,
        account_proxy_override: str | None,
        client_id: str,
        impersonate: str,
        mode: str,
        rotate_2fa: bool,
        force_relogin: bool,
        previous_at: str,
        account_id: int,
        account_role: str,
        target_team_names: list[str],
        has_local_pending_invites: bool,
        profile_name: str,
        profile_engine: str,
        profile_id: int,
        profile_cdp_url: str,
        profile_vp_w: int,
        profile_vp_h: int,
        profile_dpr: int,
        profile_tz: str,
        profile_locale: str,
        profile_exit_region: str | None,
        profile_color_scheme: str,
        profile_session_nonce: int,
        can_rotate_proxy: bool,
        session_attempt: int,
        max_session_attempts: int,
    ) -> str | None:
        """Execute a single browser login attempt.

        Returns ``None`` when the attempt reached a terminal state (succeeded, failed, or cancelled),
        or a non-empty error reason string when a proxy/network failure should trigger automatic
        711Proxy session rotation and retry.
        """
        browser = None
        persistent_context = None
        cdp_owned_page = None
        is_external_cdp = False

        try:
            async with open_runtime_proxy(
                runtime,
                account_proxy_url=account_proxy_override,
                account_hint=build_account_proxy_hint(email, profile_session_nonce),
                region_override=profile_exit_region,
            ) as (proxy_url, chain_desc):
                # Check tunnel reachability & align browser timezone/locale with the real
                # exit IP BEFORE launching Chrome. Dead residential IPs rotate in seconds
                # instead of hanging Playwright for 60s on ERR_TUNNEL_CONNECTION_FAILED.
                geo: dict[str, Any] | None = None
                if proxy_url and not (profile_engine == "cdp" and profile_cdp_url):
                    health = await probe_exit_health(proxy_url, impersonate)
                    if not health.get("ok") and can_rotate_proxy and session_attempt < max_session_attempts:
                        return str(health.get("error") or "代理出口探测不可达")
                    raw_geo = health.get("geo")
                    geo = raw_geo if isinstance(raw_geo, dict) else None
                if geo:
                    db_geo = SessionLocal()
                    try:
                        p_geo = db_geo.get(BrowserProfile, profile_id)
                        if p_geo is not None:
                            apply_geo_to_profile(p_geo, geo)
                            p_geo.last_used_at = utcnow()
                            db_geo.commit()
                            profile_tz = (p_geo.timezone_id or profile_tz).strip()
                            profile_locale = (p_geo.locale or profile_locale).strip()
                    finally:
                        db_geo.close()

                proxy_cfg = parse_playwright_proxy(proxy_url)
                async with async_playwright() as pw:
                    common_args = [
                        f"--window-size={profile_vp_w},{profile_vp_h}",
                        "--window-position=0,0",
                        f"--lang={profile_locale}",
                        "--disable-blink-features=AutomationControlled",
                        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                        *WEBGL_BROWSER_ARGS,
                        *SLIM_BROWSER_ARGS,
                    ]
                    if get_settings().running_in_docker:
                        common_args[:0] = ["--no-sandbox", "--disable-dev-shm-usage"]
                    use_chrome_channel = profile_engine == "chrome" and bool(detect_chrome_executable())
                    actual_engine = (
                        "cdp"
                        if (profile_engine == "cdp" and profile_cdp_url)
                        else ("chrome" if use_chrome_channel else "chromium")
                    )

                    if actual_engine == "cdp":
                        is_external_cdp = True
                        browser = await pw.chromium.connect_over_cdp(profile_cdp_url)
                        context = browser.contexts[0] if browser.contexts else await browser.new_context()
                        page = await context.new_page()
                        cdp_owned_page = page
                    elif runtime.playwright_persist_profile:
                        profile_dir = get_profile_dir(account_id)
                        profile_dir.mkdir(parents=True, exist_ok=True)
                        clean_singleton_locks(profile_dir)

                        cloak_context = None
                        if use_cloak_browser():
                            # CloakBrowser carries the fingerprint in a patched
                            # Chromium binary (C++ level), not a JS shim. The seed
                            # lives in <profile>/.cloakbrowser-seed, so the same
                            # account keeps the same device identity across logins.
                            cloak_args = [
                                f"--window-size={profile_vp_w},{profile_vp_h}",
                                "--window-position=0,0",
                                *SLIM_BROWSER_ARGS,
                            ]
                            if geo and geo.get("ip"):
                                cloak_args.append(f"--fingerprint-webrtc-ip={geo['ip']}")
                            try:
                                cloak_context = await launch_cloak_context(
                                    str(profile_dir),
                                    headless=env.playwright_headless,
                                    proxy_url=proxy_url,
                                    args=cloak_args,
                                    timezone_id=profile_tz,
                                    locale=profile_locale,
                                    color_scheme=profile_color_scheme,
                                )
                                actual_engine = "cloak"
                            except Exception as exc:
                                logger.warning(
                                    "CloakBrowser 启动失败，回退原生 Chrome: %s", exc
                                )
                                self._update_task(
                                    task_id,
                                    message=f"CloakBrowser 启动失败，已回退原生 Chrome：{exc}",
                                )

                        if cloak_context is not None:
                            context = cloak_context
                        else:
                            ctx_kwargs: dict[str, Any] = {
                                "headless": env.playwright_headless,
                                "args": common_args,
                                "ignore_default_args": ["--enable-automation"],
                                "no_viewport": True,
                                "locale": profile_locale,
                                "timezone_id": profile_tz,
                                "color_scheme": profile_color_scheme,
                            }
                            if use_chrome_channel:
                                ctx_kwargs["channel"] = "chrome"
                            if proxy_cfg:
                                ctx_kwargs["proxy"] = proxy_cfg
                            context = await pw.chromium.launch_persistent_context(str(profile_dir), **ctx_kwargs)
                        persistent_context = context
                        page = context.pages[0] if context.pages else await context.new_page()
                    else:
                        launch_kwargs: dict[str, Any] = {
                            "headless": env.playwright_headless,
                            "args": common_args,
                            "ignore_default_args": ["--enable-automation"],
                        }
                        if use_chrome_channel:
                            launch_kwargs["channel"] = "chrome"
                        if proxy_cfg:
                            launch_kwargs["proxy"] = proxy_cfg
                        browser = await pw.chromium.launch(**launch_kwargs)
                        new_ctx_kwargs: dict[str, Any] = {
                            "no_viewport": True,
                            "locale": profile_locale,
                            "timezone_id": profile_tz,
                            "color_scheme": profile_color_scheme,
                        }
                        context = await browser.new_context(**new_ctx_kwargs)
                        page = await context.new_page()

                    # Intercept http://localhost:1455/auth/callback* directly inside Playwright!
                    # Crucial because Playwright forces localhost through configured upstream proxies
                    # (Chromium <-loopback>), which would otherwise fail with ERR_EMPTY_RESPONSE.
                    intercepted_oauth: asyncio.Future[dict[str, str]] = asyncio.get_running_loop().create_future()

                    def _capture_callback_url(raw_url: str) -> dict[str, str] | None:
                        if "/auth/callback" not in raw_url:
                            return None
                        parsed_cb = urlparse(raw_url)
                        qs = parse_qs(parsed_cb.query)
                        if qs.get("error"):
                            return {
                                "error": f"{(qs.get('error') or [''])[0]}: {(qs.get('error_description') or [''])[0]}"
                            }
                        cb_code = (qs.get("code") or [""])[0]
                        cb_state = (qs.get("state") or [""])[0]
                        if cb_code:
                            if state and cb_state and cb_state != state:
                                return {"error": "OAuth state mismatch"}
                            return {"code": cb_code, "state": cb_state}
                        return None

                    if use_oauth:
                        async def _route_oauth_callback(route: Any) -> None:
                            req_url = route.request.url
                            res = _capture_callback_url(req_url)
                            if res is not None and not intercepted_oauth.done():
                                intercepted_oauth.set_result(res)
                            html = (
                                "<html><body style='font-family:sans-serif;padding:32px;background:#090c10;color:#10b981'>"
                                "<h2>✓ OAuth 回调已捕获</h2>"
                                "<p style='color:#9aa7b8'>Team-RT 正在换取并保存 AT &amp; RT，请稍候片刻，无需操作...</p>"
                                "</body></html>"
                            )
                            await route.fulfill(status=200, content_type="text/html; charset=utf-8", body=html)

                        await context.route("**/auth/callback*", _route_oauth_callback)

                        def _on_request(req: Any) -> None:
                            res = _capture_callback_url(req.url)
                            if res is not None and not intercepted_oauth.done():
                                intercepted_oauth.set_result(res)

                        context.on("request", _on_request)

                    if force_relogin or has_local_pending_invites:
                        def _on_invite_response(resp: Any) -> None:
                            try:
                                rurl = resp.url or ""
                                if "chatgpt.com/backend-api/accounts/" not in rurl or "invite" not in rurl.lower():
                                    return
                                rpath = urlparse(rurl).path
                                rmethod = resp.request.method if getattr(resp, "request", None) else "GET"
                                logger.info(
                                    "[INVITE-TRACE] task=%s %s %s status=%s",
                                    task_id,
                                    rmethod,
                                    rpath,
                                    resp.status,
                                )
                            except Exception:
                                pass

                        page.on("response", _on_invite_response)

                    if force_relogin:
                        self._update_task(
                            task_id,
                            status="running",
                            step="clearing_session_for_relogin",
                            message="重登接邀模式：正在清空旧会话 Cookie（保留设备 ID 与过盾凭证）...",
                        )
                        await self._clear_auth_cookies_preserving_device(context)

                    target_url = (
                        build_oauth_authorize_url(state, code_challenge, client_id=client_id, redirect_uri=redirect_uri)
                        if use_oauth
                        else "https://chatgpt.com/"
                    )
                    session_badge = f" · S#{profile_session_nonce}" if profile_session_nonce > 0 else ""
                    self._update_task(
                        task_id,
                        status="running",
                        step="navigating",
                        message=f"正在打开 OpenAI 登录页（{'OAuth PKCE 拿 RT+AT' if use_oauth else 'Web 网页登录拿 AT+ST'}{' · 强制重登接邀' if force_relogin else ''} · 环境: {profile_name} [{actual_engine}]{session_badge} · 通道: {chain_desc}）...",
                    )
                    # A crashed/wedged browser driver can leave goto() pending forever.
                    # Bound it; on proxy/tunnel failures with a rotatable proxy (e.g. 711Proxy),
                    # immediately rotate to a fresh session instead of retrying the same dead IP.
                    can_retry_new_session = can_rotate_proxy and session_attempt < max_session_attempts
                    nav_timeout_ms = 45000 if can_retry_new_session else 60000
                    nav_outer_timeout = 75 if can_retry_new_session else 90
                    nav_attempts = (1,) if can_retry_new_session else (1, 2)
                    last_nav_error: BaseException | None = None
                    for nav_attempt in nav_attempts:
                        try:
                            await asyncio.wait_for(
                                page.goto(
                                    target_url,
                                    wait_until="domcontentloaded",
                                    timeout=nav_timeout_ms,
                                ),
                                timeout=nav_outer_timeout,
                            )
                            last_nav_error = None
                            break
                        except asyncio.CancelledError:
                            raise
                        except Exception as exc:
                            if "is interrupted by another navigation" in str(exc).lower():
                                await asyncio.sleep(1.2)
                                cur_after_int = (page.url or "").lower()
                                if cur_after_int.startswith(("https://chatgpt.com", "https://auth.openai.com")) and not cur_after_int.startswith("chrome-error://"):
                                    logger.info(
                                        "login task %s goto interrupted by in-site redirect to %s; continuing",
                                        task_id,
                                        cur_after_int[:140],
                                    )
                                    last_nav_error = None
                                    break
                            last_nav_error = exc
                            logger.warning(
                                "login task %s navigation attempt %d (session %d/%d) failed: %s",
                                task_id,
                                nav_attempt,
                                session_attempt,
                                max_session_attempts,
                                exc,
                            )
                            if can_retry_new_session and is_proxy_network_error(exc):
                                return str(exc)
                            if nav_attempt < nav_attempts[-1]:
                                await asyncio.sleep(3)
                    if last_nav_error is not None:
                        if can_retry_new_session and is_proxy_network_error(last_nav_error):
                            return str(last_nav_error)
                        rot_note = f"（已自动切换 {session_attempt - 1} 次代理 Session）" if session_attempt > 1 else ""
                        raise RuntimeError(f"打开 OpenAI 登录页失败{rot_note}: {last_nav_error}")

                    async def _detect_chrome_network_error_page() -> str | None:
                        cur_u = (page.url or "").lower()
                        if not cur_u.startswith("chrome-error://"):
                            return None
                        try:
                            err_txt = await asyncio.wait_for(page.inner_text("body"), timeout=4)
                        except Exception:
                            err_txt = ""
                        clean_txt = " ".join((err_txt or "").split())[:220]
                        if is_proxy_network_error(clean_txt) or not clean_txt:
                            return clean_txt or "浏览器显示网络错误页 (chrome-error://)"
                        return None

                    if can_retry_new_session:
                        nav_err_page = await _detect_chrome_network_error_page()
                        if nav_err_page:
                            return nav_err_page
                    if force_relogin and not use_oauth:
                        try:
                            cur_after_nav = (page.url or "").lower()
                            if cur_after_nav.startswith("https://chatgpt.com") and await self._detect_human_gate(page) is None:
                                await page.evaluate(
                                    "() => { try { localStorage.clear(); sessionStorage.clear(); } catch (e) {} }"
                                )
                                residual_cks = await asyncio.wait_for(
                                    context.cookies(["https://chatgpt.com"]), timeout=6
                                )
                                has_residual_st = any(
                                    (c.get("name") or "").startswith("__Secure-next-auth.session-token") and c.get("value")
                                    for c in residual_cks
                                )
                                if has_residual_st:
                                    await self._clear_auth_cookies_preserving_device(context)
                                    await asyncio.wait_for(
                                        page.reload(wait_until="domcontentloaded", timeout=30000),
                                        timeout=45,
                                    )
                        except Exception:
                            pass
                    logger.info("login task %s page loaded url=%s force_relogin=%s", task_id, (page.url or "")[:140], force_relogin)

                    email_attempts = 0
                    last_email_url = ""
                    last_email_ts = 0.0
                    pwd_attempts = 0
                    last_pwd_url = ""
                    last_pwd_ts = 0.0
                    totp_attempts = 0
                    last_totp_code = ""
                    ws_attempts = 0
                    last_ws_ts = 0.0
                    last_login_btn_ts = 0.0
                    last_session_check_ts = 0.0
                    pwd_switch_attempts = 0
                    last_captured_at = ""
                    stale_session_cleared = False
                    must_complete_fresh_auth = force_relogin
                    visited_auth_host = False
                    in_human_gate = False
                    last_ui_key: tuple[str, str, str, str | None] | None = None
                    last_loop_log = 0.0

                    def _set_ui(
                        status: str,
                        step: str,
                        message: str,
                        *,
                        account_status: str | None = None,
                    ) -> None:
                        nonlocal last_ui_key
                        key = (status, step, message, account_status)
                        if key != last_ui_key:
                            last_ui_key = key
                            self._update_task(
                                task_id,
                                status=status,
                                step=step,
                                message=message,
                                account_status=account_status,
                            )

                    deadline = asyncio.get_running_loop().time() + max(60, env.playwright_timeout_seconds)

                    oauth_result: dict[str, str] | None = None
                    session_bundle: dict[str, Any] | None = None

                    while asyncio.get_running_loop().time() < deadline:
                        now = asyncio.get_running_loop().time()
                        if now - last_loop_log >= 15:
                            last_loop_log = now
                            logger.info(
                                "login task %s loop url=%s engine=%s email_att=%d pwd_att=%d totp_att=%d ws_att=%d",
                                task_id,
                                (page.url or "")[:140],
                                actual_engine,
                                email_attempts,
                                pwd_attempts,
                                totp_attempts,
                                ws_attempts,
                            )
                        if cancel_event.is_set() or self._shutdown:
                            self._update_task(
                                task_id,
                                status="cancelled",
                                step="cancelled",
                                message="登录任务已被用户取消",
                                account_status="unverified",
                            )
                            return

                        # 1. Check OAuth callback completion (Playwright route/request interceptor OR loopback server OR page.url)
                        if use_oauth:
                            if intercepted_oauth.done():
                                oauth_result = intercepted_oauth.result()
                                break
                            if callback_server and callback_server.result_future.done():
                                oauth_result = callback_server.result_future.result()
                                break
                            direct_res = _capture_callback_url(page.url or "")
                            if direct_res is not None:
                                oauth_result = direct_res
                                break

                        # 2. Inspect page for human verification / phone / email OTP challenges FIRST
                        # IMPORTANT: Never attempt to solve or bypass CAPTCHA/Turnstile; pause for human completion.
                        # Running this before _try_capture_web_session avoids sending /api/auth/session fetches
                        # while the page is sitting on a Cloudflare challenge.
                        current_url = page.url or ""
                        if current_url.lower().startswith("chrome-error://") and can_retry_new_session:
                            mid_err_page = await _detect_chrome_network_error_page()
                            if mid_err_page:
                                return mid_err_page
                        if "auth.openai.com" in current_url or "/auth/" in current_url:
                            visited_auth_host = True

                        banned_reason = await self._detect_account_banned_page(page)
                        if banned_reason:
                            self._fail_task(
                                task_id,
                                f"账号已被 OpenAI 封禁/停用：{banned_reason}",
                                account_status="banned",
                            )
                            return

                        # Owners/members should log in with password + TOTP whenever a
                        # password is stored. OpenAI's flow can show "Check your inbox"
                        # either on auth.openai.com/email-verification OR inside an
                        # inline modal directly on https://chatgpt.com/ with a
                        # "Continue with password" button. Click it before the human
                        # gate fires so we fill the stored password automatically.
                        if (
                            password
                            and pwd_attempts == 0
                            and pwd_switch_attempts < 3
                            and await self._is_email_otp_step(page)
                        ):
                            pwd_switch_attempts += 1
                            _set_ui(
                                "running",
                                "switching_to_password",
                                "检测到邮箱验证码弹窗/页面，正在切换为密码登录...",
                                account_status="logging_in",
                            )
                            if await self._switch_to_password_login(page):
                                await asyncio.sleep(0.5)
                                continue

                        human_reason = await self._detect_human_gate(page)
                        if human_reason:
                            in_human_gate = True
                            _set_ui(
                                "needs_human",
                                "waiting_human_verification",
                                human_reason,
                                account_status="needs_human",
                            )
                            await asyncio.sleep(1.2)
                            continue

                        # 3. Check Web Session completion (for session_only mode, only when NOT on a human gate)
                        if not use_oauth and current_url.startswith("https://chatgpt.com") and "/auth/" not in current_url:
                            has_st_cookie = False
                            try:
                                ck_list = await asyncio.wait_for(
                                    context.cookies(["https://chatgpt.com"]), timeout=8
                                )
                                has_st_cookie = any(
                                    (c.get("name") or "").startswith("__Secure-next-auth.session-token") and c.get("value")
                                    for c in ck_list
                                )
                            except Exception:
                                has_st_cookie = False

                            auth_progressed = visited_auth_host or email_attempts > 0 or pwd_attempts > 0
                            if must_complete_fresh_auth and not auth_progressed and not has_st_cookie:
                                pass
                            elif has_st_cookie or visited_auth_host or (now - last_session_check_ts >= 3.5):
                                last_session_check_ts = now
                                session_bundle = await self._try_capture_web_session(page, context)
                                if session_bundle and session_bundle.get("access_token"):
                                    cand_at = session_bundle.get("access_token")
                                    if (
                                        must_complete_fresh_auth
                                        and not auth_progressed
                                        and previous_at
                                        and cand_at == previous_at
                                    ):
                                        if not stale_session_cleared:
                                            stale_session_cleared = True
                                            await self._clear_web_session(page, context)
                                        session_bundle = None
                                        await asyncio.sleep(1.0)
                                        continue
                                    if cand_at != last_captured_at:
                                        last_captured_at = cand_at
                                        verdict, _vdetail = await asyncio.to_thread(
                                            verify_access_token_sync,
                                            cand_at,
                                            proxy_url,
                                            impersonate,
                                            session_bundle.get("oai_device_id"),
                                        )
                                        if verdict is False and not stale_session_cleared:
                                            # The persistent profile still holds a
                                            # __Secure-next-auth.session-token cookie whose
                                            # embedded AT has been revoked/rotated, so
                                            # /api/auth/session keeps returning a dead token.
                                            # Wipe the stale session and force a real
                                            # email+password+TOTP login instead of failing.
                                            stale_session_cleared = True
                                            _set_ui(
                                                "running",
                                                "clearing_stale_session",
                                                "检测到缓存的登录会话已失效，正在清除并重新登录...",
                                                account_status="logging_in",
                                            )
                                            await self._clear_web_session(page, context)
                                            email_attempts = 0
                                            pwd_attempts = 0
                                            totp_attempts = 0
                                            pwd_switch_attempts = 0
                                            last_email_url = ""
                                            last_pwd_url = ""
                                            last_totp_code = ""
                                            last_email_ts = 0.0
                                            last_pwd_ts = 0.0
                                            last_login_btn_ts = 0.0
                                            visited_auth_host = False
                                            session_bundle = None
                                            await asyncio.sleep(1.5)
                                            continue
                                    break

                        # 4. Auto-fill in strict priority: 2FA -> Password -> Email -> Workspace/Consent -> Landing Log in
                        # Checking inputs BEFORE landing-page "Log in" prevents infinite loops when ChatGPT opens
                        # the "Log in or sign up" modal on top of chatgpt.com while the header button stays in DOM.
                        try:
                            if totp_secret and totp_attempts < 3:
                                is_mfa_page = await self._is_authenticator_totp_step(page)
                                if is_mfa_page:
                                    code_input = await self._find_totp_code_input(page)
                                    if code_input is not None:
                                        in_human_gate = False
                                        totp_info = generate_totp(totp_secret)
                                        if totp_info["remaining"] <= 3 or totp_info["code"] == last_totp_code:
                                            _set_ui(
                                                "running",
                                                "waiting_totp_window",
                                                "等待下一轮 2FA 验证码刷新窗口...",
                                                account_status="logging_in",
                                            )
                                            await asyncio.sleep(totp_info["remaining"] + 1)
                                            totp_info = generate_totp(totp_secret)
                                        code = totp_info["code"]
                                        last_totp_code = code
                                        totp_attempts += 1
                                        _set_ui(
                                            "running",
                                            "filling_2fa",
                                            "正在自动填入 2FA 验证码...",
                                            account_status="logging_in",
                                        )
                                        await code_input.fill(code, timeout=5000)
                                        await asyncio.sleep(0.4)
                                        await self._click_continue(page, input_loc=code_input)
                                        await asyncio.sleep(1.5)
                                        continue

                            if password and pwd_attempts < 3:
                                pwd_input = await self._find_password_input(page)
                                if pwd_input is not None and (current_url != last_pwd_url or (now - last_pwd_ts) > 8.0):
                                    in_human_gate = False
                                    _set_ui(
                                        "running",
                                        "filling_password",
                                        "正在填入账号密码...",
                                        account_status="logging_in",
                                    )
                                    await pwd_input.fill(password, timeout=5000)
                                    await asyncio.sleep(0.3)
                                    await self._click_continue(page, input_loc=pwd_input)
                                    pwd_attempts += 1
                                    last_pwd_url = current_url
                                    last_pwd_ts = now
                                    await asyncio.sleep(1.5)
                                    continue

                            if email_attempts < 3:
                                # Never re-submit the email on a post-email page or inline
                                # chatgpt.com modal (password / email OTP / 2FA). The password
                                # step can still render an "Email address" input, so without
                                # this guard the email branch would reset the flow.
                                email_stage_blocked = (
                                    any(
                                        key in current_url.lower()
                                        for key in ("/password", "/mfa", "mfa-challenge", "email-verification")
                                    )
                                    or await self._find_password_input(page) is not None
                                    or await self._is_email_otp_step(page)
                                    or await self._is_authenticator_totp_step(page)
                                )
                                email_input = (
                                    None if email_stage_blocked else await self._find_email_input(page)
                                )
                                if email_input is not None and (current_url != last_email_url or (now - last_email_ts) > 8.0):
                                    in_human_gate = False
                                    _set_ui(
                                        "running",
                                        "filling_email",
                                        f"正在填入邮箱 {email}...",
                                        account_status="logging_in",
                                    )
                                    await email_input.fill(email, timeout=5000)
                                    await asyncio.sleep(0.3)
                                    await self._click_continue(page, input_loc=email_input)
                                    email_attempts += 1
                                    last_email_url = current_url
                                    last_email_ts = now
                                    await asyncio.sleep(1.5)
                                    continue

                            ws_auto_msg, workspace_hint = await self._handle_workspace_or_consent(
                                page,
                                target_team_names=target_team_names,
                                allow_auto_select=(ws_attempts < 4 and (now - last_ws_ts) > 2.5),
                                fallback_first_team=(force_relogin and not use_oauth),
                            )
                            if ws_auto_msg:
                                in_human_gate = False
                                ws_attempts += 1
                                last_ws_ts = now
                                _set_ui(
                                    "running",
                                    "selecting_workspace",
                                    ws_auto_msg,
                                    account_status="logging_in",
                                )
                                await asyncio.sleep(1.8)
                                continue
                            if workspace_hint:
                                in_human_gate = True
                                _set_ui(
                                    "needs_human",
                                    "waiting_workspace_or_consent",
                                    workspace_hint,
                                    account_status="needs_human",
                                )
                                await asyncio.sleep(1.2)
                                continue

                            if "chatgpt.com" in current_url and email_attempts == 0 and (now - last_login_btn_ts) > 8.0:
                                login_btn = await self._find_chatgpt_login_button(page)
                                logger.debug(
                                    "login task %s landing login-btn found=%s url=%s",
                                    task_id,
                                    bool(login_btn),
                                    current_url[:120],
                                )
                                if login_btn is None:
                                    last_login_btn_ts = now
                                if login_btn is not None:
                                    in_human_gate = False
                                    _set_ui(
                                        "running",
                                        "clicking_login",
                                        "正在点击 ChatGPT 登录入口...",
                                        account_status="logging_in",
                                    )
                                    await login_btn.click(timeout=5000)
                                    last_login_btn_ts = now
                                    await asyncio.sleep(1.5)
                                    continue

                            if in_human_gate:
                                in_human_gate = False
                                _set_ui(
                                    "running",
                                    "waiting_redirect",
                                    "人工步骤已完成，正在等待页面跳转与捕获凭据...",
                                    account_status="logging_in",
                                )
                        except Exception:
                            logger.debug("login task %s auto-fill step error", task_id, exc_info=True)

                        await asyncio.sleep(0.8)

                    if use_oauth and oauth_result is None:
                        await self._dump_timeout_snapshot(page, task_id)
                        self._fail_task(task_id, f"登录超时（{env.playwright_timeout_seconds} 秒内未收到 OAuth 回调）")
                        return
                    if not use_oauth and (not session_bundle or not session_bundle.get("access_token")):
                        await self._dump_timeout_snapshot(page, task_id)
                        self._fail_task(task_id, f"登录超时（{env.playwright_timeout_seconds} 秒内未获取到 Web Session AT）")
                        return

                    at: str | None = None
                    rt: str | None = None
                    id_token: str | None = None
                    st: str | None = None
                    oai_device_id: str | None = None
                    expires_in: int | None = None
                    expires_iso: str | None = None
                    token_source = "oauth" if use_oauth else "session"

                    if use_oauth and oauth_result:
                        if oauth_result.get("error"):
                            self._fail_task(task_id, f"OAuth 授权返回错误: {oauth_result['error']}")
                            return
                        self._update_task(task_id, status="running", step="exchanging_token", message="已捕获回调，正在换取 AT & RT...")
                        token_data = await asyncio.to_thread(
                            exchange_code_for_tokens_sync,
                            oauth_result["code"],
                            code_verifier,
                            client_id,
                            redirect_uri,
                            proxy_url,
                            impersonate,
                        )
                        at = token_data.get("access_token")
                        rt = token_data.get("refresh_token")
                        id_token = token_data.get("id_token")
                        expires_in = token_data.get("expires_in")

                        # Persist OAuth AT/RT immediately so secondary ST capture can never jeopardize them
                        db = SessionLocal()
                        try:
                            acc = db.get(Account, account_id)
                            if acc is not None:
                                apply_token_bundle(
                                    db,
                                    acc,
                                    access_token=at,
                                    refresh_token=rt,
                                    id_token=id_token,
                                    token_source="oauth",
                                    expires_in=expires_in,
                                    commit=True,
                                )
                        finally:
                            db.close()

                        if mode == "oauth_and_session":
                            self._update_task(task_id, status="running", step="capturing_session", message="已保存 OAuth AT/RT，正在顺带提取 Web Session 备份...")
                            try:
                                await page.goto("https://chatgpt.com/", wait_until="domcontentloaded", timeout=15000)
                                await asyncio.sleep(1.2)
                                extra = await self._try_capture_web_session(page, context)
                                if extra:
                                    st = extra.get("session_token")
                                    oai_device_id = extra.get("oai_device_id")
                            except Exception:
                                pass
                    elif session_bundle:
                        at = session_bundle.get("access_token")
                        st = session_bundle.get("session_token")
                        oai_device_id = session_bundle.get("oai_device_id")
                        expires_iso = session_bundle.get("expires")

                    db = SessionLocal()
                    try:
                        acc = db.get(Account, account_id)
                        if acc is not None:
                            apply_token_bundle(
                                db,
                                acc,
                                access_token=at,
                                refresh_token=rt,
                                session_token=st,
                                id_token=id_token,
                                oai_device_id=oai_device_id,
                                token_source=token_source,
                                expires_in=expires_in,
                                expires_iso=expires_iso,
                                commit=True,
                            )
                            write_log(
                                db,
                                "auth",
                                f"浏览器登录：已捕获 {'RT + AT' if rt else 'AT'}{' + ST' if st else ''}，待校验 AT 有效性（通道: {chain_desc}）",
                                target=acc.email,
                            )
                    finally:
                        db.close()

                    # A web session cookie can stay valid while the AT embedded in it has
                    # been revoked/rotated, so /api/auth/session may still return a dead
                    # token (HTTP 401 token_revoked). Verify it against the real API before
                    # reporting success, otherwise the UI claims "登录成功" for a dead AT.
                    if at:
                        self._update_task(
                            task_id,
                            status="running",
                            step="verifying_token",
                            message="已获取 Token，正在校验 AT 是否可用...",
                        )
                        verdict, vdetail = await asyncio.to_thread(
                            verify_access_token_sync,
                            at,
                            proxy_url,
                            impersonate,
                            oai_device_id,
                        )
                        if verdict is False:
                            banned_why = detect_account_banned_reason(vdetail)
                            self._fail_task(
                                task_id,
                                (
                                    f"账号已被 OpenAI 封禁/停用（{vdetail}）"
                                    if banned_why
                                    else f"登录未成功：捕获到的 AT 已被服务端吊销/失效，无法访问 ChatGPT API（{vdetail}）"
                                ),
                                account_status="banned" if banned_why else None,
                            )
                            return

                    sync_note = ""
                    # When force_relogin finishes Web login on chatgpt.com, accept any pending
                    # invitation modals BEFORE syncing teams (covers both sub-accounts and owners
                    # invited as co-owners). Exits immediately in 0s if pending_invites is empty.
                    if force_relogin and not use_oauth and at:
                        self._update_task(
                            task_id,
                            status="running",
                            step="checking_pending_invites",
                            message="重登成功，正在核验并接受待处理空间邀请...",
                        )
                        inv_deadline = asyncio.get_running_loop().time() + 15.0
                        idle_rounds = 0
                        for _inv_round in range(12):
                            if cancel_event.is_set() or asyncio.get_running_loop().time() >= inv_deadline:
                                break
                            pending_left = await self._fetch_inpage_pending_invites_count(page, at)
                            if pending_left == 0:
                                break
                            clicked_msg = await self._try_click_accept_invite_modal(page)
                            if clicked_msg:
                                idle_rounds = 0
                                _set_ui(
                                    "running",
                                    "accepting_invite",
                                    clicked_msg,
                                    account_status="logging_in",
                                )
                                await asyncio.sleep(1.8)
                            else:
                                idle_rounds += 1
                                if idle_rounds >= 3:
                                    break
                                await asyncio.sleep(1.5)

                    if account_role == "owner":
                        self._update_task(task_id, status="running", step="syncing_teams", message="登录成功，正在同步母号 Team 席位信息...")
                        db = SessionLocal()
                        try:
                            info = await sync_owner_account(db, account_id)
                            sync_note = f" · 已同步 {len(info.get('synced_team_ids') or [])} 个 Team"
                        except Exception as exc:
                            if detect_account_banned_reason(str(exc)):
                                self._fail_task(
                                    task_id,
                                    f"账号已被 OpenAI 封禁/停用（{exc}）",
                                    account_status="banned",
                                )
                                return
                            # A 401 from the Team API means the just-saved AT is not usable,
                            # so this is a failed login rather than a "成功但同步失败".
                            if isinstance(exc, TeamAPIError) and exc.status_code == 401:
                                self._fail_task(
                                    task_id,
                                    f"登录未成功：AT 校验通过，但同步 Team 时仍返回 401（{exc}）",
                                )
                                return
                            sync_note = f" · Team 同步失败（可在账号池点「同步车」重试）: {exc}"
                        finally:
                            db.close()

                    if force_relogin or has_local_pending_invites:
                        self._update_task(
                            task_id,
                            status="running",
                            step="syncing_invited_teams",
                            message="正在核验远端待接邀并联动同步关联车队...",
                        )
                        db = SessionLocal()
                        try:
                            inv_sync = await sync_account_invited_teams(db, account_id)
                            synced_cnt = len(inv_sync.get("synced_team_ids") or [])
                            rem_pending = int(inv_sync.get("remote_pending_count") or 0)
                            ws_cnt = int(inv_sync.get("remote_workspaces_count") or 0)
                            if synced_cnt > 0 and rem_pending == 0:
                                sync_note += f" · 已同步 {synced_cnt} 个关联车队（待接邀已清空，共在 {ws_cnt} 个空间）"
                            elif synced_cnt > 0 and rem_pending > 0:
                                sync_note += f" · 已同步 {synced_cnt} 个关联车队（远端仍剩 {rem_pending} 条待接邀）"
                            elif rem_pending == 0 and (has_local_pending_invites or force_relogin):
                                sync_note += f" · 远端待接邀已清空（共在 {ws_cnt} 个空间）"
                            elif rem_pending > 0:
                                sync_note += f" · 远端仍剩 {rem_pending} 条待接邀（共在 {ws_cnt} 个空间）"
                        except Exception as exc:
                            if detect_account_banned_reason(str(exc)):
                                self._fail_task(
                                    task_id,
                                    f"账号已被 OpenAI 封禁/停用（{exc}）",
                                    account_status="banned",
                                )
                                return
                            sync_note += f" · 接邀核验失败（可点「核验接邀」重试）: {exc}"
                        finally:
                            db.close()

                    totp_note = ""
                    if rotate_2fa:
                        try:
                            rot_res = await rotate_account_2fa(
                                page,
                                context,
                                self.__class__,
                                email=email,
                                password=password,
                                old_totp_secret=totp_secret,
                                target_team_names=target_team_names,
                                cancel_event=cancel_event,
                                set_ui=_set_ui,
                                timeout_seconds=max(210, int(env.playwright_timeout_seconds)),
                            )
                        except asyncio.CancelledError:
                            raise
                        except Exception as exc:
                            err_msg = f"登录 Token 已保存，但更换 2FA 执行异常（原 2FA 保持不变）：{exc}"
                            db = SessionLocal()
                            try:
                                write_log(db, "auth", err_msg, level="error", target=email)
                            finally:
                                db.close()
                            self._update_task(
                                task_id,
                                status="failed",
                                step="rotate_2fa_failed",
                                message=err_msg,
                                error=err_msg,
                                account_status="active",
                            )
                            return
                        if rot_res.ok and rot_res.new_secret:
                            db = SessionLocal()
                            try:
                                save_rotated_totp_secret(
                                    db,
                                    account_id,
                                    rot_res.new_secret,
                                    fresh_session=rot_res.fresh_session,
                                    had_existing=(rot_res.status == "rotated"),
                                    recovery_codes=rot_res.recovery_codes,
                                )
                            finally:
                                db.close()
                            if rot_res.fresh_session and rot_res.fresh_session.get("session_token"):
                                st = rot_res.fresh_session.get("session_token")
                            totp_note = (
                                " · 🔐 2FA 已更换并覆盖保存"
                                if rot_res.status == "rotated"
                                else " · 🔐 已新绑定 2FA 并保存"
                            )
                        elif rot_res.status == "cancelled":
                            cancel_msg = "登录 Token 已保存，但用户取消了 2FA 更换"
                            if rot_res.remote_mfa_disabled:
                                cancel_msg = (
                                    "登录 Token 已保存；注意：远端旧 2FA 已关闭但新 2FA 未绑定，"
                                    "已清空本地旧密钥，请重新勾选「更换 2FA」登录完成绑定"
                                )
                                db = SessionLocal()
                                try:
                                    clear_stale_totp_secret_after_remote_disable(db, account_id, cancel_msg)
                                finally:
                                    db.close()
                            self._update_task(
                                task_id,
                                status="cancelled",
                                step="cancelled",
                                message=cancel_msg,
                                account_status="active",
                            )
                            return
                        else:
                            if rot_res.remote_mfa_disabled:
                                fail_msg = (
                                    f"登录 Token 已保存，但更换 2FA 未完成（远端旧 2FA 已关闭，已清空本地失效旧密钥，"
                                    f"请重新勾选「更换 2FA」登录完成绑定）：{rot_res.message}"
                                )
                                db = SessionLocal()
                                try:
                                    clear_stale_totp_secret_after_remote_disable(db, account_id, fail_msg)
                                finally:
                                    db.close()
                            else:
                                fail_msg = f"登录 Token 已保存，但更换 2FA 失败（原 2FA 保持不变）：{rot_res.message}"
                                db = SessionLocal()
                                try:
                                    write_log(db, "auth", fail_msg, level="error", target=email)
                                finally:
                                    db.close()
                            self._update_task(
                                task_id,
                                status="failed",
                                step="rotate_2fa_failed",
                                message=fail_msg,
                                error=fail_msg,
                                account_status="active",
                            )
                            return

                    self._update_task(
                        task_id,
                        status="succeeded",
                        step="completed",
                        message=f"登录成功（已获取 {'RT + AT' if rt else 'AT'}{' + ST' if st else ''}）{sync_note}{totp_note}",
                        account_status="active",
                    )
        finally:
            if cdp_owned_page is not None:
                try:
                    await cdp_owned_page.close()
                except Exception:
                    pass
            if persistent_context is not None:
                try:
                    await persistent_context.close()
                except Exception:
                    pass
                try:
                    await asyncio.to_thread(prune_profile_cache, get_profile_dir(account_id))
                except Exception:
                    pass
            if browser is not None and not is_external_cdp:
                try:
                    await browser.close()
                except Exception:
                    pass
        return None

    # Multilingual labels. The ChatGPT UI renders in the browser locale, so with a
    # non-English exit country (e.g. JP -> ja-JP) the buttons are localised. Match the
    # languages for the countries we expose: en / ja / de / fr / zh-Hans / zh-Hant.
    _LOGIN_LABEL_RE = re.compile(
        r"^\s*("
        r"log\s*in|sign\s*in|"
        r"登录|登入|登錄|登录/注册|登錄/註冊|登录或注册|登錄或註冊|"
        r"ログイン|サインイン|"
        r"anmelden|einloggen|"
        r"connexion|se\s+connecter|"
        r"iniciar\s+sesi[oó]n|entrar|"
        r"로그인"
        r")\s*$",
        re.I,
    )
    _PRIMARY_LABEL_RE = re.compile(
        r"^\s*("
        r"continue|next|submit|verify|confirm|"
        r"继续|繼續|下一步|确认|確認|提交|验证|驗證|"
        r"続行|次へ|次に進む|確認|続ける|送信|"
        r"weiter|fortfahren|bestätigen|absenden|"
        r"continuer|suivant|confirmer|envoyer|"
        r"continuar|siguiente|confirmar|"
        r"다음|계속|확인|"
        r"продолжить|далее|подтвердить"
        r")\s*$",
        re.I,
    )

    _EXCLUDED_SUBMIT_WORDS = (
        "google",
        "apple",
        "microsoft",
        "phone",
        "sso",
        "passkey",
        "resend",
        "back",
        "edit",
        "cancel",
        "sign up",
        "create",
        "forgot",
        "try another",
        "with password",
        "log out",
        "sign out",
        "キャンセル",
        "戻る",
        "新規登録",
        "ログアウト",
        "abbrechen",
        "zurück",
        "abmelden",
        "annuler",
        "retour",
        "déconnexion",
    )

    _PASSWORD_LINK_RE = re.compile(
        r"continue with (a )?password|use (a )?password|"
        r"パスワード(を)?(使用|で続行|でログイン)|"
        r"mit (dem )?passwort|"
        r"continuer avec (un )?mot de passe|"
        r"使用密码继续|使用密碼繼續|密码登录|密碼登入",
        re.I,
    )

    _EMAIL_OTP_PHRASES = (
        "check your inbox",
        "check your email",
        "enter the verification code we just sent",
        "enter the code we sent",
        "code we just sent",
        "we sent a code to",
        "sent a temporary",
        "sent a login code",
        "sent a verification code",
        "email verification",
        "受信トレイ",
        "メールを確認",
        "認証コードを送信",
        "一時的なコード",
        "posteingang",
        "e-mail überprüfen",
        "boîte de réception",
        "vérifiez votre e-mail",
        "检查您的收件箱",
        "查看您的收件箱",
        "检查你的收件箱",
        "查看你的收件箱",
        "查收您的邮箱",
        "输入我们刚发送到",
        "输入我们发送到",
    )

    @classmethod
    def _is_safe_submit_label(cls, text: str) -> bool:
        norm = " ".join((text or "").strip().lower().split())
        if not norm:
            return True
        return not any(w in norm for w in cls._EXCLUDED_SUBMIT_WORDS)

    @staticmethod
    async def _find_first_visible(
        page: Any,
        selectors: list[str],
        *,
        require_editable: bool = False,
    ) -> Any | None:
        for sel in selectors:
            try:
                loc = page.locator(sel)
                cnt = await loc.count()
                for idx in range(min(cnt, 4)):
                    el = loc.nth(idx)
                    if not await el.is_visible():
                        continue
                    if require_editable:
                        if not await el.is_enabled():
                            continue
                        if not await el.is_editable():
                            continue
                    return el
            except Exception:
                continue
        return None

    @staticmethod
    async def _first_editable_from_locator(loc: Any) -> Any | None:
        try:
            cnt = await loc.count()
            for idx in range(min(cnt, 4)):
                el = loc.nth(idx)
                if await el.is_visible() and await el.is_enabled() and await el.is_editable():
                    return el
        except Exception:
            pass
        return None

    @staticmethod
    async def _get_visible_dialog(page: Any) -> Any | None:
        try:
            dialogs = page.locator("[role='dialog'], dialog, [aria-modal='true']")
            cnt = await dialogs.count()
            visible: list[Any] = []
            for idx in range(min(cnt, 6)):
                dlg = dialogs.nth(idx)
                try:
                    if await dlg.is_visible():
                        visible.append(dlg)
                except Exception:
                    continue
            if not visible:
                return None
            if len(visible) == 1:
                return visible[0]
            # Prefer the topmost (last) visible dialog that actually contains
            # form fields or readable text (ChatGPT can keep a pre-rendered empty
            # dialog container alongside the real login/OTP portal modal).
            for dlg in reversed(visible):
                try:
                    if await dlg.locator("input:visible, button:visible, [role='button']:visible").count() > 0:
                        return dlg
                except Exception:
                    pass
                try:
                    txt = (await dlg.inner_text(timeout=1200) or "").strip()
                    if txt:
                        return dlg
                except Exception:
                    pass
            return visible[-1]
        except Exception:
            pass
        return None

    @classmethod
    async def _read_active_surface_text(cls, page: Any) -> tuple[str, str]:
        """
        Return (dialog_text_lower, combined_text_lower).
        Reads visible [role='dialog'] portals FIRST because on https://chatgpt.com/
        React modals are appended at the bottom of <body> and can fall past the
        1800-character body slice.
        """
        dialog_chunks: list[str] = []
        try:
            dialogs = page.locator("[role='dialog'], dialog, [aria-modal='true']")
            cnt = await dialogs.count()
            for idx in reversed(range(min(cnt, 6))):
                dlg = dialogs.nth(idx)
                try:
                    if not await dlg.is_visible():
                        continue
                    txt = (await dlg.inner_text(timeout=1500) or "").strip()
                    if txt:
                        dialog_chunks.append(txt[:2000])
                except Exception:
                    continue
        except Exception:
            pass

        dialog_text = "\n".join(dialog_chunks)[:2400].lower()
        body_text = ""
        try:
            body_text = (await page.inner_text("body", timeout=3000) or "")[:1800].lower()
        except Exception:
            body_text = ""

        combined = f"{dialog_text}\n{body_text}".strip() if dialog_text else body_text
        return dialog_text, combined

    @classmethod
    async def _find_totp_code_input(cls, page: Any) -> Any | None:
        el = await cls._find_first_visible(
            page,
            [
                "[role='dialog'] input[autocomplete='one-time-code']",
                "[role='dialog'] input[name='code']",
                "[role='dialog'] input[inputmode='numeric']",
                "[role='dialog'] input[placeholder*='Code' i]",
                "[role='dialog'] input[aria-label*='Code' i]",
                "dialog input[autocomplete='one-time-code']",
                "dialog input[name='code']",
                "dialog input[placeholder*='Code' i]",
                "[aria-modal='true'] input[autocomplete='one-time-code']",
                "[aria-modal='true'] input[name='code']",
                "[aria-modal='true'] input[placeholder*='Code' i]",
                "input[name='code']",
                "input[autocomplete='one-time-code']",
                "input[inputmode='numeric']",
                "input[placeholder*='Code' i]",
                "input[aria-label*='Code' i]",
            ],
            require_editable=True,
        )
        if el is not None:
            return el
        # Safe fallback inside an open 2FA dialog when ChatGPT renders a plain text input
        dialog = await cls._get_visible_dialog(page)
        if dialog is not None:
            try:
                inputs = dialog.locator("input[type='text'], input[type='tel'], input[type='number'], input:not([type])")
                if await inputs.count() == 1:
                    found = await cls._first_editable_from_locator(inputs)
                    if found is not None:
                        return found
            except Exception:
                pass
        return None

    @classmethod
    async def _is_email_otp_step(cls, page: Any) -> bool:
        """Detect OpenAI's 'Check your inbox' email-OTP step on either auth.openai.com or an inline chatgpt.com modal."""
        try:
            if await cls._find_password_input(page) is not None:
                return False
        except Exception:
            pass
        url = (page.url or "").lower()
        if "/email-verification" in url:
            return True
        _dialog_text, combined_text = await cls._read_active_surface_text(page)
        return any(phrase in combined_text for phrase in cls._EMAIL_OTP_PHRASES)

    @classmethod
    async def _find_password_input(cls, page: Any) -> Any | None:
        el = await cls._find_first_visible(
            page,
            [
                "[role='dialog'] input[type='password']",
                "dialog input[type='password']",
                "[aria-modal='true'] input[type='password']",
                "input[name='password']",
                "input[type='password']",
                "input[autocomplete='current-password']",
                "input[placeholder*='Password' i]",
            ],
            require_editable=True,
        )
        if el is not None:
            return el
        for method in ("get_by_label", "get_by_placeholder"):
            try:
                fn = getattr(page, method, None)
                if fn:
                    found = await cls._first_editable_from_locator(fn(re.compile(r"password|密码|密碼|パスワード|passwort|mot de passe", re.I)))
                    if found is not None:
                        return found
            except Exception:
                continue
        return None

    @classmethod
    async def _find_email_input(cls, page: Any) -> Any | None:
        dialog = await cls._get_visible_dialog(page)
        el = await cls._find_first_visible(
            page,
            [
                "[role='dialog'] input[type='email']",
                "dialog input[type='email']",
                "[aria-modal='true'] input[type='email']",
                "[role='dialog'] input[name='email']",
                "[role='dialog'] input[name='username']",
                "[role='dialog'] input[id='email-input']",
                "[role='dialog'] input[placeholder*='Email' i]",
                "[role='dialog'] input[aria-label*='Email' i]",
                "[role='dialog'] input[placeholder*='邮箱']",
                "input[name='email']",
                "input[name='username']",
                "input[id='email-input']",
                "input[type='email']",
                "input[autocomplete='username']",
                "input[autocomplete='email']",
                "input[placeholder*='Email' i]",
                "input[aria-label*='Email' i]",
                "input[placeholder*='邮箱']",
            ],
            require_editable=True,
        )
        if el is not None:
            return el

        scopes = [dialog, page] if dialog is not None else [page]
        email_re = re.compile(r"email|e-mail|邮箱|郵箱|メール|correo|adresse", re.I)
        for scope in scopes:
            for method in ("get_by_placeholder", "get_by_label"):
                try:
                    fn = getattr(scope, method, None)
                    if fn:
                        found = await cls._first_editable_from_locator(fn(email_re))
                        if found is not None:
                            return found
                except Exception:
                    continue

        # Fallback inside an open login dialog: single editable text input
        if dialog is not None:
            try:
                dlg_text = (await dialog.inner_text(timeout=1500)).lower()
                if any(w in dlg_text for w in ("log in", "sign up", "email", "登录", "登入", "邮箱", "メール", "ログイン", "anmelden", "connexion")):
                    txt_inputs = dialog.locator("input[type='text'], input:not([type])")
                    if await txt_inputs.count() == 1:
                        found = await cls._first_editable_from_locator(txt_inputs)
                        if found is not None:
                            return found
            except Exception:
                pass
        return None

    @classmethod
    async def _find_chatgpt_login_button(cls, page: Any) -> Any | None:
        """
        Locate the ChatGPT landing-page 'Log in' button safely.

        Prefer an exact 'Log in' button inside an open dialog (e.g. 'Log in or
        sign up'). ChatGPT also keeps an always-present, form-less dialog
        container on the public landing page, so a dialog that holds no login
        field is ignored and the page-wide header button is used instead.
        Labels are matched in every locale the app can set (see
        ``_LOGIN_LABEL_RE``), and finally by rendered text because localised
        controls can expose an empty accessible name.
        """
        exact_login_re = cls._LOGIN_LABEL_RE
        dialog = await cls._get_visible_dialog(page)
        if dialog is not None:
            try:
                in_dlg = dialog.get_by_role("button", name=exact_login_re)
                if await in_dlg.count() > 0 and await in_dlg.first.is_visible() and await in_dlg.first.is_enabled():
                    return in_dlg.first
            except Exception:
                pass
            # ChatGPT keeps an always-present dialog container (mobile sidebar /
            # pre-rendered login sheet) that reports as visible on the public
            # landing page. Returning None here used to skip the real header
            # button forever. Only bail out when the dialog actually holds a form
            # field (a genuine login modal is handled by the earlier branches);
            # otherwise fall through to the page-wide search below.
            try:
                login_fields = (
                    "input[type='email']:visible, "
                    "input[name='email']:visible, "
                    "input[autocomplete='username']:visible, "
                    "input[type='password']:visible, "
                    "input[name='password']:visible, "
                    "input[name='code']:visible, "
                    "input[autocomplete='one-time-code']:visible, "
                    "input[placeholder*='Code' i]:visible"
                )
                if await dialog.locator(login_fields).count() > 0:
                    return None
            except Exception:
                pass

        for sel in (
            "button[data-testid='login-button']",
            "a[href*='/auth/login']",
            "a[href*='login_with']",
            "a[href*='login']",
        ):
            try:
                loc = page.locator(sel)
                if await loc.count() > 0 and await loc.first.is_visible() and await loc.first.is_enabled():
                    return loc.first
            except Exception:
                continue

        try:
            btn = page.get_by_role("button", name=exact_login_re)
            if await btn.count() > 0 and await btn.first.is_visible() and await btn.first.is_enabled():
                return btn.first
        except Exception:
            pass

        try:
            link = page.get_by_role("link", name=exact_login_re)
            if await link.count() > 0 and await link.first.is_visible():
                return link.first
        except Exception:
            pass

        # Last resort: locate by visible text. On chatgpt.com the header login
        # control can expose an empty accessible name (localised label wrapped in
        # an aria-hidden span), so get_by_role/name misses it even though the text
        # is plainly "ログイン". has_text works on the rendered DOM text instead.
        try:
            by_text = page.locator(
                "button:visible, [role='button']:visible, a:visible"
            ).filter(has_text=exact_login_re)
            cnt = await by_text.count()
            for idx in range(min(cnt, 4)):
                el = by_text.nth(idx)
                if await el.is_visible() and await el.is_enabled():
                    return el
        except Exception:
            pass
        try:
            txt = page.get_by_text(exact_login_re)
            cnt = await txt.count()
            for idx in range(min(cnt, 4)):
                el = txt.nth(idx)
                if await el.is_visible():
                    return el
        except Exception:
            pass
        return None

    @classmethod
    async def _click_continue(cls, page: Any, input_loc: Any | None = None) -> bool:
        """
        Click the exact primary Continue/Submit button, scoped to an open dialog first.
        Explicitly refuses social/phone OAuth buttons like 'Continue with Google/Apple/phone'.
        """
        dialog = await cls._get_visible_dialog(page)
        scopes = [dialog, page] if dialog is not None else [page]
        primary_re = cls._PRIMARY_LABEL_RE
        login_re = cls._LOGIN_LABEL_RE

        async def _try_click(loc: Any) -> bool:
            try:
                cnt = await loc.count()
            except Exception:
                return False
            for idx in range(min(cnt, 6)):
                btn = loc.nth(idx)
                try:
                    if not await btn.is_visible() or not await btn.is_enabled():
                        continue
                    label = await btn.inner_text(timeout=1500)
                    if not cls._is_safe_submit_label(label):
                        continue
                    await btn.click(timeout=4000)
                    return True
                except Exception:
                    continue
            return False

        for scope in scopes:
            # 1. Exact Continue / Verify / Next / Submit button
            if await _try_click(scope.get_by_role("button", name=primary_re)):
                return True
            # 1b. Text-based fallback: localised buttons can expose an empty
            # accessible name, which get_by_role/name then misses.
            if await _try_click(
                scope.locator("button:visible, [role='button']:visible").filter(has_text=primary_re)
            ):
                return True
            # 2. Exact Log in / Sign in button inside a form or dialog
            if await _try_click(scope.locator("form button, [role='dialog'] button").filter(has_text=login_re)):
                return True
            # 3. Explicit form submit buttons (filtered against social providers)
            if await _try_click(
                scope.locator("button[type='submit'][name='action'], form button[type='submit'], [role='dialog'] button[type='submit']")
            ):
                return True
            if await _try_click(scope.locator("button[type='submit']")):
                return True

        # 4. Safe fallback: submit the active input with Enter
        if input_loc is not None:
            try:
                await input_loc.press("Enter", timeout=3000)
                return True
            except Exception:
                pass
        return False

    @classmethod
    async def _switch_to_password_login(cls, page: Any, timeout_seconds: float = 6.0) -> bool:
        """
        Switch OpenAI's email-OTP step ("Check your inbox") to password login by
        clicking "Continue with password", supporting both auth.openai.com pages
        and inline login modals rendered on https://chatgpt.com/.
        Falls back to direct /log-in/password navigation ONLY when already on
        auth.openai.com (never navigates away from chatgpt.com inline modals).
        """
        password_link_re = cls._PASSWORD_LINK_RE
        selectors = [
            "a[href='/log-in/password']",
            "a[href*='/log-in/password']",
            "button:has-text('Continue with password')",
            "a:has-text('Continue with password')",
            "[role='button']:has-text('Continue with password')",
            "[role='link']:has-text('Continue with password')",
        ]

        async def _wait_for_password_transition() -> None:
            for _ in range(8):
                await asyncio.sleep(0.3)
                try:
                    if "/password" in (page.url or "").lower():
                        return
                    if await cls._find_password_input(page) is not None:
                        return
                except Exception:
                    return

        async def _click_in_scope(scope: Any) -> bool:
            for sel in selectors:
                try:
                    loc = scope.locator(sel)
                    cnt = await loc.count()
                    for idx in range(min(cnt, 4)):
                        el = loc.nth(idx)
                        if await el.is_visible() and await el.is_enabled():
                            await el.click(timeout=4000)
                            await _wait_for_password_transition()
                            return True
                except Exception:
                    continue
            for role in ("button", "link"):
                try:
                    loc = scope.get_by_role(role, name=password_link_re)
                    cnt = await loc.count()
                    for idx in range(min(cnt, 4)):
                        el = loc.nth(idx)
                        if await el.is_visible() and await el.is_enabled():
                            await el.click(timeout=4000)
                            await _wait_for_password_transition()
                            return True
                except Exception:
                    continue
            try:
                loc = scope.locator(
                    "button:visible, [role='button']:visible, a:visible"
                ).filter(has_text=password_link_re)
                cnt = await loc.count()
                for idx in range(min(cnt, 4)):
                    el = loc.nth(idx)
                    if await el.is_visible() and await el.is_enabled():
                        await el.click(timeout=4000)
                        await _wait_for_password_transition()
                        return True
            except Exception:
                pass
            return False

        loop = asyncio.get_running_loop()
        end = loop.time() + max(1.0, timeout_seconds)
        while loop.time() < end:
            try:
                if "/password" in (page.url or "").lower() or await cls._find_password_input(page) is not None:
                    return True
            except Exception:
                pass

            dialog = await cls._get_visible_dialog(page)
            scopes = [dialog, page] if dialog is not None else [page]
            for scope in scopes:
                if await _click_in_scope(scope):
                    return True
            await asyncio.sleep(0.4)

        # Last resort: navigate directly ONLY when already on auth.openai.com
        # where auth transaction cookies are present. For inline chatgpt.com modals
        # without a password option, return False so the human gate handles it cleanly.
        if "auth.openai.com" in (page.url or "").lower():
            try:
                await page.goto(
                    "https://auth.openai.com/log-in/password",
                    wait_until="domcontentloaded",
                    timeout=30000,
                )
                return True
            except Exception:
                return False
        return False

    @classmethod
    async def _detect_account_banned_page(cls, page: Any) -> str | None:
        """Detect definite OpenAI account-banned / deactivated error pages during browser login."""
        url = (page.url or "").lower()
        if any(k in url for k in ("account-deactivated", "account_deactivated", "account-suspended")):
            return "登录跳转至账号已停用/封禁提示页"
        try:
            _dialog_text, surface_text = await cls._read_active_surface_text(page)
            return detect_account_banned_reason(surface_text)
        except Exception:
            return None

    @classmethod
    async def _detect_human_gate(cls, page: Any) -> str | None:
        url = (page.url or "").lower()
        try:
            title = (await asyncio.wait_for(page.title(), timeout=3.0) or "").lower()
        except Exception:
            title = ""

        if "just a moment" in title or "attention required" in title or "challenges.cloudflare.com" in url:
            return "检测到 Cloudflare 人机验证门禁，请手动完成验证；若服务器浏览器反复循环过不去，请取消任务，改用本地正常浏览器登录后通过「粘贴Token」(/api/auth/session) 或「🔗 OAuth」导入。"

        # Turnstile / Arkose / reCAPTCHA iframe detection (visible widgets only)
        try:
            cf_iframe = page.locator(
                "iframe[src*='challenges.cloudflare.com'], iframe[src*='arkoselabs'], iframe[src*='recaptcha'], iframe[title*='human']"
            )
            cnt = await cf_iframe.count()
            for idx in range(min(cnt, 5)):
                if await cf_iframe.nth(idx).is_visible():
                    return "页面出现安全验证组件，请手动完成验证；若服务器浏览器反复循环过不去，请取消任务，改用本地正常浏览器登录后通过「粘贴Token」或「🔗 OAuth」导入。"
        except Exception:
            pass

        # Phone number verification / Email OTP verification page (distinct from Authenticator TOTP)
        try:
            _dialog_text, surface_text = await cls._read_active_surface_text(page)
            if (
                "verify your phone" in surface_text
                or "enter your phone number" in surface_text
                or ("phone number" in surface_text and ("send code" in surface_text or "sms" in surface_text or "whatsapp" in surface_text))
                or "電話番号を確認" in surface_text
                or "電話番号を入力" in surface_text
                or "telefonnummer" in surface_text
                or "numéro de téléphone" in surface_text
            ):
                return "OpenAI 要求手机号验证（通常仅 Codex OAuth 新号触发；如该号为母号或只需网页踢拉，可取消后改用「仅 Web 登录」拿 AT+ST）。"

            has_password_input = False
            try:
                has_password_input = await cls._find_password_input(page) is not None
            except Exception:
                has_password_input = False

            if not has_password_input and (
                "/email-verification" in url
                or any(phrase in surface_text for phrase in cls._EMAIL_OTP_PHRASES)
            ):
                return "OpenAI 要求输入邮箱一次性验证码，请在实时浏览器画面中填入验证码，完成后系统将自动捕获 Token。"
        except Exception:
            pass

        return None

    @classmethod
    async def _is_authenticator_totp_step(cls, page: Any) -> bool:
        url = (page.url or "").lower()
        if "/password" in url or "/email-verification" in url:
            return False
        # Never confuse the password page (which may show a 'Log in with a one-time code' link) with 2FA TOTP
        try:
            if await cls._find_password_input(page) is not None:
                return False
        except Exception:
            pass
        if any(k in url for k in ("mfa", "totp", "authenticator")) or (
            "otp" in url and "phone" not in url and "email" not in url
        ):
            return True
        try:
            dialog_text, combined_text = await cls._read_active_surface_text(page)
            surface = dialog_text or combined_text
            if any(
                phrase in surface
                for phrase in (
                    "authenticator app",
                    "enter the 6-digit code",
                    "6-digit code from",
                    "verification code from your authenticator",
                    "two-factor",
                    "multi-factor",
                    "認証アプリ",
                    "6桁のコード",
                    "認証コードを入力",
                    "2要素認証",
                    "二要素認証",
                    "authenticator-app",
                    "6-stelligen code",
                    "zwei-faktor",
                    "application d'authentification",
                    "code à 6 chiffres",
                    "deux facteurs",
                )
            ) and not any(
                neg in surface
                for neg in (
                    "inbox",
                    "sent to",
                    "sent a",
                    "受信トレイ",
                    "送信しました",
                    "posteingang",
                    "boîte de réception",
                    "收件箱",
                )
            ):
                return True
        except Exception:
            pass
        return False

    _WORKSPACE_UTILITY_EXACT = {
        "continue",
        "cancel",
        "back",
        "log out",
        "sign out",
        "switch account",
        "help",
        "privacy",
        "terms",
        "manage",
        "skip",
        "close",
        "edit",
        "allow",
        "authorize",
        "deny",
        "decline",
        "accept",
        "accept invitation",
        "join",
        "join workspace",
        "sign in",
        "log in",
        "sign up",
        "learn more",
        "继续",
        "繼續",
        "取消",
        "返回",
        "退出",
        "允许",
        "允許",
        "授权",
        "授權",
        "続行",
        "続ける",
        "許可",
        "許可する",
        "認可",
        "キャンセル",
        "戻る",
        "weiter",
        "fortfahren",
        "zulassen",
        "autorisieren",
        "abbrechen",
        "zurück",
        "continuer",
        "autoriser",
        "annuler",
        "retour",
    }

    @classmethod
    def _is_personal_workspace_label(cls, text: str) -> bool:
        norm = " ".join((text or "").strip().lower().split())
        if not norm:
            return False
        if "personal account" in norm or "personal workspace" in norm:
            return True
        if norm in {"personal", "个人", "个人账号", "个人账户", "个人空间", "個人", "個人用アカウント", "個人アカウント"}:
            return True
        return norm.startswith("personal ") or norm.startswith("个人")

    @classmethod
    def _is_workspace_utility_label(cls, text: str) -> bool:
        norm = " ".join((text or "").strip().lower().split())
        if not norm or len(norm) > 120:
            return True
        if norm in cls._WORKSPACE_UTILITY_EXACT:
            return True
        if any(
            norm.startswith(prefix)
            for prefix in (
                "continue with ",
                "sign in with ",
                "log in with ",
                "create ",
                "add ",
                "switch ",
                "log out",
                "sign out",
                "forgot ",
                "need help",
            )
        ):
            return True
        return False

    @classmethod
    async def _collect_workspace_options(cls, page: Any, selector: str) -> list[tuple[Any, str]]:
        out: list[tuple[Any, str]] = []
        seen_texts: set[str] = set()
        try:
            loc = page.locator(selector)
            cnt = await loc.count()
            for idx in range(min(cnt, 20)):
                el = loc.nth(idx)
                try:
                    if not await el.is_visible():
                        continue
                    if hasattr(el, "is_enabled") and not await el.is_enabled():
                        continue
                    txt = " ".join((await el.inner_text(timeout=1200) or "").strip().split())
                    if not txt or txt.lower() in seen_texts:
                        continue
                    seen_texts.add(txt.lower())
                    out.append((el, txt))
                except Exception:
                    continue
        except Exception:
            pass
        return out

    @classmethod
    async def _click_workspace_and_continue(cls, page: Any, option_el: Any) -> None:
        await option_el.click(timeout=4000)
        await asyncio.sleep(0.45)
        try:
            cont = page.get_by_role(
                "button",
                name=re.compile(
                    r"^\s*(continue|allow|authorize|继续|繼續|允许|允許|授权|授權|"
                    r"続行|続ける|許可|許可する|認可|"
                    r"weiter|fortfahren|zulassen|autorisieren|"
                    r"continuer|autoriser)\s*$",
                    re.I,
                ),
            )
            if await cont.count() > 0 and await cont.first.is_visible() and await cont.first.is_enabled():
                await cont.first.click(timeout=4000)
        except Exception:
            # Clicking the workspace card itself may already have triggered navigation
            pass

    @classmethod
    async def _handle_workspace_or_consent(
        cls,
        page: Any,
        *,
        target_team_names: list[str] | None = None,
        allow_auto_select: bool = True,
        fallback_first_team: bool = False,
    ) -> tuple[str | None, str | None]:
        """
        Inspect workspace selection / invite acceptance / OAuth consent pages.
        Returns (auto_action_message, human_handoff_reason).
        - Prefers exact match against known DB Team names (never selects Personal account).
        - Falls back to auto-selecting the sole non-Personal Team option when paired with Personal.
        - Pauses in needs_human only when multiple Teams are ambiguous or clicking fails.
        """
        url = (page.url or "").lower()
        if "auth.openai.com" not in url and "chatgpt.com" not in url:
            return None, None
        try:
            body_text = (await page.inner_text("body", timeout=3000))[:2500].lower()

            # 1. Explicit pending invite acceptance screen
            if allow_auto_select and any(
                k in body_text
                for k in (
                    "accept invitation",
                    "invited you to join",
                    "you've been invited",
                    "join workspace",
                    "接受邀请",
                    "加入工作空间",
                )
            ):
                accept_btn = page.get_by_role(
                    "button",
                    name=re.compile(
                        r"^\s*(accept(\s+invitation)?|join(\s+workspace)?|接受(邀请)?|加入(工作空间)?)\s*$",
                        re.I,
                    ),
                )
                if await accept_btn.count() > 0 and await accept_btn.first.is_visible() and await accept_btn.first.is_enabled():
                    await accept_btn.first.click(timeout=4000)
                    return "已自动点击接受 Team 邀请...", None

            radio_pool = await cls._collect_workspace_options(
                page,
                "[role='radio'], label:has(input[type='radio']), [role='option'], div:has(> input[type='radio'])",
            )
            has_workspace_choice = (
                any(
                    k in body_text
                    for k in (
                        "select a workspace",
                        "choose a workspace",
                        "select workspace",
                        "switch workspace",
                        "join workspace",
                        "choose an account",
                        "select an account",
                        "which workspace",
                        "accept invitation",
                    )
                )
                or ("personal account" in body_text and ("workspace" in body_text or "team" in body_text))
                or len(radio_pool) >= 2
            )

            if has_workspace_choice:
                if allow_auto_select:
                    button_pool = [
                        (el, txt)
                        for el, txt in await cls._collect_workspace_options(
                            page,
                            "form button, main button, [role='dialog'] button, button, [role='button']",
                        )
                        if not cls._is_workspace_utility_label(txt)
                    ]

                    # Priority A: Match known Team name from our DB (invites / memberships / target_workspace_id)
                    names = [n.strip() for n in (target_team_names or []) if n and n.strip()]
                    for tname in names:
                        tlow = tname.lower()
                        for pool in (radio_pool, button_pool):
                            for el, txt in pool:
                                if tlow in txt.lower() and not cls._is_personal_workspace_label(txt):
                                    await cls._click_workspace_and_continue(page, el)
                                    return f"已自动选择目标工作空间：{tname}", None
                        # Fallback for clickable <div> cards containing the exact Team name
                        try:
                            text_loc = page.get_by_text(tname, exact=False)
                            if await text_loc.count() > 0 and await text_loc.first.is_visible():
                                await cls._click_workspace_and_continue(page, text_loc.first)
                                return f"已自动选择目标工作空间：{tname}", None
                        except Exception:
                            pass

                    # Priority B: Exactly 1 non-Personal Team option alongside Personal account
                    candidate_pool: list[tuple[Any, str]] = []
                    if len(radio_pool) >= 2:
                        candidate_pool = radio_pool
                    elif any(cls._is_personal_workspace_label(txt) for _, txt in button_pool):
                        candidate_pool = button_pool

                    team_opts = [
                        (el, txt)
                        for el, txt in candidate_pool
                        if not cls._is_personal_workspace_label(txt) and not cls._is_workspace_utility_label(txt)
                    ]
                    if len(team_opts) == 1:
                        el, chosen_txt = team_opts[0]
                        await cls._click_workspace_and_continue(page, el)
                        return f"已自动选择 Team 工作空间：{chosen_txt[:48]}", None
                    if fallback_first_team and len(team_opts) >= 1:
                        el, chosen_txt = team_opts[0]
                        await cls._click_workspace_and_continue(page, el)
                        return f"重登接邀模式自动进入工作空间：{chosen_txt[:48]}", None

                return (
                    None,
                    "页面出现工作空间选择 / 接受 Team 邀请确认，请在实时浏览器画面中点击要绑定的 Team 工作空间。",
                )

            if "sign in to codex" in body_text or ("authorize" in body_text and "codex" in body_text):
                cont = page.get_by_role(
                    "button",
                    name=re.compile(r"^\s*(continue|allow|authorize|继续|允许|授权)\s*$", re.I),
                )
                if await cont.count() > 0 and await cont.first.is_visible() and await cont.first.is_enabled():
                    await cont.first.click(timeout=4000)
                    return "已自动确认 Codex OAuth 授权...", None
                return None, "请在实时浏览器画面中点击确认 OAuth 授权。"
        except Exception:
            pass
        return None, None

    @classmethod
    async def _detect_workspace_or_consent(cls, page: Any) -> str | None:
        _auto_msg, human_hint = await cls._handle_workspace_or_consent(page, allow_auto_select=False)
        return human_hint

    @staticmethod
    async def _fetch_inpage_pending_invites_count(page: Any, access_token: str) -> int | None:
        """Query ChatGPT's pending_invites endpoint inside the logged-in browser context."""
        try:
            count = await asyncio.wait_for(
                page.evaluate(
                    """
                    async (tok) => {
                        try {
                            const ctrl = new AbortController();
                            const t = setTimeout(() => ctrl.abort(), 6000);
                            const r = await fetch('https://chatgpt.com/backend-api/accounts/pending_invites', {
                                credentials: 'include',
                                headers: tok ? { Authorization: 'Bearer ' + tok } : {},
                                signal: ctrl.signal,
                            });
                            clearTimeout(t);
                            if (!r.ok) return null;
                            const d = await r.json();
                            return Array.isArray(d?.pending_invites) ? d.pending_invites.length : null;
                        } catch (e) {
                            return null;
                        }
                    }
                    """,
                    access_token,
                ),
                timeout=8,
            )
            return int(count) if isinstance(count, int) else None
        except Exception:
            return None

    @staticmethod
    async def _try_click_accept_invite_modal(page: Any) -> str | None:
        """Click an explicit 'Accept invitation' / 'Join workspace' button if displayed."""
        try:
            body_text = (await page.inner_text("body", timeout=2500))[:2500].lower()
            if not any(
                k in body_text
                for k in (
                    "accept invitation",
                    "invited you to join",
                    "you've been invited",
                    "join workspace",
                    "接受邀请",
                    "加入工作空间",
                )
            ):
                return None
            accept_btn = page.get_by_role(
                "button",
                name=re.compile(
                    r"^\s*(accept(\s+invitation)?|join(\s+workspace)?|接受(邀请)?|加入(工作空间)?)\s*$",
                    re.I,
                ),
            )
            if await accept_btn.count() > 0 and await accept_btn.first.is_visible() and await accept_btn.first.is_enabled():
                await accept_btn.first.click(timeout=4000)
                return "已自动点击接受 Team 邀请弹窗..."
        except Exception:
            pass
        return None

    _PRESERVED_DEVICE_COOKIES = frozenset({"oai-did", "cf_clearance"})

    @classmethod
    async def _clear_auth_cookies_preserving_device(cls, context: Any) -> None:
        """
        Clear OpenAI/NextAuth session cookies so a fresh login is forced, while keeping
        device identity (`oai-did`) and Cloudflare clearance (`cf_clearance`) intact.
        """
        preserved: list[dict[str, Any]] = []
        try:
            all_cookies = await asyncio.wait_for(context.cookies(), timeout=6)
            for ck in all_cookies or []:
                name = str(ck.get("name") or "")
                val = str(ck.get("value") or "")
                domain = str(ck.get("domain") or "")
                if name in cls._PRESERVED_DEVICE_COOKIES and val and domain:
                    item: dict[str, Any] = {
                        "name": name,
                        "value": val,
                        "domain": domain,
                        "path": str(ck.get("path") or "/"),
                    }
                    for opt_key in ("expires", "httpOnly", "secure", "sameSite"):
                        if ck.get(opt_key) is not None:
                            item[opt_key] = ck[opt_key]
                    preserved.append(item)
        except Exception:
            preserved = []
        try:
            await context.clear_cookies()
        except Exception:
            pass
        if preserved:
            try:
                await context.add_cookies(preserved)
            except Exception:
                pass

    @classmethod
    async def _clear_web_session(cls, page: Any, context: Any) -> None:
        """Drop a dead OpenAI web session so the login form is shown again."""
        await cls._clear_auth_cookies_preserving_device(context)
        try:
            await page.goto("https://chatgpt.com/", wait_until="domcontentloaded", timeout=60000)
        except Exception:
            pass
        try:
            await page.evaluate(
                "() => { try { localStorage.clear(); sessionStorage.clear(); } catch (e) {} }"
            )
        except Exception:
            pass

    @staticmethod
    async def _try_capture_web_session(page: Any, context: Any) -> dict[str, Any] | None:
        try:
            # An in-page fetch carries no timeout of its own. On a slow/distant
            # exit country the request can hang forever and freeze the whole login
            # loop at the initial "navigating" step, so bound it explicitly.
            session_json = await asyncio.wait_for(
                page.evaluate(
                    """
                    async () => {
                        try {
                            const ctrl = new AbortController();
                            const t = setTimeout(() => ctrl.abort(), 6000);
                            const r = await fetch('https://chatgpt.com/api/auth/session', {
                                credentials: 'include',
                                signal: ctrl.signal,
                            });
                            clearTimeout(t);
                            if (!r.ok) return null;
                            return await r.json();
                        } catch (e) {
                            return null;
                        }
                    }
                    """
                ),
                timeout=10,
            )
            cookies = await asyncio.wait_for(context.cookies(["https://chatgpt.com"]), timeout=6)
            st_cookies: dict[str, str] = {}
            did = None
            for c in cookies:
                cname = c.get("name") or ""
                cval = c.get("value") or ""
                if cname == "__Secure-next-auth.session-token" or cname.startswith("__Secure-next-auth.session-token."):
                    if cval:
                        st_cookies[cname] = cval
                elif cname == "oai-did" and cval:
                    did = cval
            st = encode_session_cookies(st_cookies)
            if isinstance(session_json, dict) and (session_json.get("accessToken") or st):
                return {
                    "access_token": session_json.get("accessToken"),
                    "expires": session_json.get("expires"),
                    "session_token": st,
                    "oai_device_id": did,
                }
            if st:
                return {"session_token": st, "oai_device_id": did}
        except Exception:
            pass
        return None


login_queue = LoginQueueManager()
