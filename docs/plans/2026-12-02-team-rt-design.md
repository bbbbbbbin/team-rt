# Team-RT: ChatGPT Team Seat & Token (AT/RT) Web Manager Design

Date: 2026-12-02
Workspace: `team-rt`

## 1. Goals & Scope

Build a self-hosted, Docker-ready **admin-only Web Manager** synthesizing the best capabilities of open-source ChatGPT Team management tools (`team-manage-refresh`, `chatgpt-team-invite`, `gpteam`, etc.):

1. **Unified Account Pool (Owner + Sub-account)**
   - Manage both **Team Owners (母号)** and **Self-owned Sub-accounts (自有子号)** in one unified account system.
   - Store credentials (`email`, `password`, `2FA TOTP secret`) encrypted at rest (`Fernet`).
   - Support batch import (`email----password----2fa`, `email:password:2fa`, tab/space/CSV) as well as manual paste of existing `AT`, `RT`, `ST`, or session JSON.
   - Display real-time 6-digit TOTP codes with countdown and one-click copy.
2. **Proxy Isolation**
   - Global default proxy (HTTP / HTTPS / SOCKS5) plus per-account proxy override.
   - Applied consistently to Playwright login sessions, OAuth token exchanges/refreshes, and `curl_cffi` OpenAI Team API requests.
3. **Browser-Assisted Login + Silent Token Refresh**
   - Playwright login engine auto-fills `email -> password -> 2FA TOTP` (guarding against TOTP window boundaries).
   - Captures **OAuth PKCE tokens (`AT` + `RT` + `id_token`)** via local loopback callback (`127.0.0.1:1455`) and optionally extracts **Web Session (`ST` + `oai-device-id`)** from the same authenticated browser context.
   - **Compliant Human-in-the-Loop**: If an anti-bot / human verification challenge, email code, or multi-workspace selection appears, the worker pauses in `needs_human` state and surfaces the live browser via embedded **noVNC** (in Docker) or native desktop window (on Windows/macOS) for manual completion; token capture resumes automatically once authenticated.
   - **Silent Refresh**: Periodic + manual refresh prioritizes `RT -> AT` (`POST https://auth.openai.com/oauth/token`) using per-account `asyncio.Lock` and atomic DB commit to prevent `invalid_grant` from concurrent token rotation; falls back to `ST -> AT` (`GET https://chatgpt.com/api/auth/session`).
4. **Manual Team Seat Management (No Auto-Kick Rules, No Public Storefront)**
   - One-click sync (single or all Team Owners): fetches workspaces, seat quota, active members, and pending invites.
   - **Invite**: Invite either by selecting owned sub-accounts directly from the sub-account pool or by manually entering email addresses.
   - **Kick**: Single or batch member removal (`DELETE /backend-api/accounts/{account_id}/users/{user_id}`) with hard-coded protection against removing `account-owner` roles and UI confirmation dialogs.
   - **Revoke Pending Invites**: Single or batch revocation (`DELETE /backend-api/accounts/{account_id}/invites`) to reclaim unaccepted seats.
5. **RT / AT / CPA Export**
   - Filterable export across Owner accounts, Sub-accounts, or a specific Team's members.
   - Formats: Plain `RT` list (`TXT`), `email----rt` (`TXT`), full JSON bundle, and **CPA (`CLIProxyAPI` `codex` auth JSON)** single file or multi-file `ZIP`.
6. **Optional Admin Gate**
   - Controlled by `ADMIN_PASSWORD` environment variable (empty = direct local access; non-empty = signed session cookie login).

## 2. Architecture

Single-container Docker architecture (`FastAPI` + embedded static Web UI + `Playwright` + `Xvfb/x11vnc/noVNC`), also runnable natively on Windows/Linux via `uvicorn`:

- `backend/config.py`: Environment settings (DB path, encryption key, OAuth client ID/callback port, admin password, noVNC URL).
- `backend/crypto.py`: Fernet encryption, JWT payload parser (`https://api.openai.com/auth` claims), TOTP code generator (`pyotp`), multi-format batch account parser.
- `backend/models.py`: SQLite schema via SQLAlchemy (`accounts`, `teams`, `team_members`, `team_invites`, `login_tasks`, `operation_logs`, `app_settings`).
- `backend/services/token_service.py`: OAuth PKCE challenge/state builder, code-to-token exchange, locked atomic `RT -> AT` rotation, `ST -> AT` fallback.
- `backend/services/team_client.py`: `curl_cffi` client for ChatGPT internal Team backend APIs (`check`, `users`, `invites`, `POST invites`, `DELETE invites`, `DELETE users`).
- `backend/services/login_worker.py`: Sequential Playwright task runner with loopback OAuth callback server (`127.0.0.1:1455`), proxy binding, 2FA autofill, human-handoff state tracking, and cancellation/skip controls.
- `backend/services/sync_service.py`: Syncs Team workspaces, members, and pending invites into local snapshots and cross-links owned sub-accounts by email.
- `backend/services/export_service.py`: Generates TXT, JSON, CPA JSON, and CPA ZIP archives.
- `backend/services/scheduler.py`: Background APScheduler job that pre-refreshes expiring ATs when `RT` or `ST` is available.
- `frontend/`: Zero-build dark operational console (HTML/CSS/ES6 JS) served directly by FastAPI, featuring Team Workspace Board, Unified Account Pool (Owners & Sub-accounts), Member/Invite Drawer, Live Login Queue + embedded noVNC modal, Export Studio, Proxy/Settings, and Audit Logs.

## 3. Security & Reliability Notes

- All secrets (`password`, `totp_secret`, `access_token`, `refresh_token`, `session_token`, `id_token`) are encrypted before writing to SQLite; API list endpoints mask sensitive values unless explicitly requested via copy/export actions.
- `RT` rotation acquires a per-account `asyncio.Lock` and writes the new `RT` + `AT` atomically in a single DB transaction.
- `account-owner` members cannot be removed via the kick endpoint (enforced in both UI and backend API).
- Playwright login tasks run sequentially (concurrency = 1) to guarantee clean noVNC screen ownership and conflict-free OAuth loopback callback capture on port `1455`.
