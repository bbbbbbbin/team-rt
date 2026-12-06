from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


AccountRole = Literal["owner", "member"]
LoginMode = Literal["auto", "oauth_and_session", "oauth_only", "session_only"]


class AccountCreate(BaseModel):
    email: str
    role: AccountRole = "member"
    password: str | None = None
    totp_secret: str | None = None
    proxy_url: str | None = None
    label: str | None = None
    notes: str | None = None
    access_token: str | None = None
    refresh_token: str | None = None
    session_token: str | None = None
    id_token: str | None = None
    oai_device_id: str | None = None
    client_id: str | None = None


class AccountUpdate(BaseModel):
    role: AccountRole | None = None
    password: str | None = None
    totp_secret: str | None = None
    proxy_url: str | None = None
    label: str | None = None
    notes: str | None = None
    client_id: str | None = None


class TokenImportRequest(BaseModel):
    access_token: str | None = None
    refresh_token: str | None = None
    session_token: str | None = None
    id_token: str | None = None
    oai_device_id: str | None = None
    client_id: str | None = None
    raw_json: str | None = None


class BatchImportRequest(BaseModel):
    raw_text: str
    role: AccountRole = "member"
    label: str | None = None
    default_proxy_url: str | None = None
    overwrite_existing: bool = True


class BatchImportResponse(BaseModel):
    created: int
    updated: int
    skipped: int
    errors: list[str] = Field(default_factory=list)
    account_ids: list[int] = Field(default_factory=list)


class AccountOut(BaseModel):
    id: int
    email: str
    role: str
    label: str | None = None
    notes: str | None = None
    has_password: bool = False
    has_totp: bool = False
    has_at: bool = False
    has_rt: bool = False
    has_st: bool = False
    has_id_token: bool = False
    at_preview: str | None = None
    rt_preview: str | None = None
    proxy_url: str | None = None
    effective_proxy: str | None = None
    token_source: str | None = None
    client_id: str
    chatgpt_user_id: str | None = None
    chatgpt_account_id: str | None = None
    plan_type: str | None = None
    at_expires_at: str | None = None
    at_is_expired: bool = False
    last_refresh_at: str | None = None
    auth_status: str
    last_error: str | None = None
    # Joined team memberships (for quick visibility of which Teams a sub-account is in)
    member_of_teams: list[dict[str, Any]] = Field(default_factory=list)
    pending_in_teams: list[dict[str, Any]] = Field(default_factory=list)
    owned_team_count: int = 0
    created_at: str
    updated_at: str


class AccountSecretsOut(BaseModel):
    id: int
    email: str
    role: str
    access_token: str | None = None
    refresh_token: str | None = None
    session_token: str | None = None
    id_token: str | None = None
    chatgpt_account_id: str | None = None
    chatgpt_user_id: str | None = None
    plan_type: str | None = None
    at_expires_at: str | None = None
    cpa_json: dict[str, Any]


class TotpCodeOut(BaseModel):
    account_id: int
    email: str
    code: str
    remaining: int
    period: int


class TeamMemberOut(BaseModel):
    id: int
    remote_user_id: str
    email: str
    name: str | None = None
    role: str
    seat_type: str | None = None
    created_time: str | None = None
    is_owner: bool = False
    # Linked local account info (if this member is one of our own managed accounts!)
    local_account_id: int | None = None
    local_account_role: str | None = None
    local_has_rt: bool = False
    local_has_at: bool = False
    local_auth_status: str | None = None


class TeamInviteOut(BaseModel):
    id: int
    remote_invite_id: str | None = None
    email: str
    role: str
    created_time: str | None = None
    local_account_id: int | None = None
    local_account_role: str | None = None
    local_has_rt: bool = False


class TeamOut(BaseModel):
    id: int
    owner_account_id: int
    owner_email: str
    owner_auth_status: str
    owner_has_at: bool
    owner_has_rt: bool
    account_id: str
    name: str
    plan_type: str
    subscription_status: str
    seats_entitled: int
    seats_in_use: int
    pending_invites_count: int
    seats_available: int
    active_until: str | None = None
    last_synced_at: str | None = None
    sync_error: str | None = None


class TeamDetailOut(TeamOut):
    members: list[TeamMemberOut] = Field(default_factory=list)
    invites: list[TeamInviteOut] = Field(default_factory=list)


class InviteMembersRequest(BaseModel):
    emails: list[str] = Field(default_factory=list)
    account_ids: list[int] = Field(default_factory=list)
    role: str = "standard-user"
    resend_emails: bool = True


class KickMembersRequest(BaseModel):
    remote_user_ids: list[str] = Field(min_length=1)


class RevokeInvitesRequest(BaseModel):
    emails: list[str] = Field(min_length=1)


class ActionItemResult(BaseModel):
    target: str
    ok: bool
    detail: str


class BatchActionResponse(BaseModel):
    total: int
    succeeded: int
    failed: int
    results: list[ActionItemResult] = Field(default_factory=list)


class LoginTaskCreateRequest(BaseModel):
    account_ids: list[int] = Field(min_length=1)
    mode: LoginMode = "auto"
    target_workspace_id: str | None = None


class LoginTaskOut(BaseModel):
    id: int
    account_id: int
    email: str
    account_role: str
    webmail_url: str | None = None
    mode: str
    target_workspace_id: str | None = None
    status: str
    step: str
    message: str | None = None
    error: str | None = None
    created_at: str
    started_at: str | None = None
    finished_at: str | None = None


class ExportRequest(BaseModel):
    format: Literal["rt_only", "email_rt", "json", "cpa_json", "cpa_zip"] = "rt_only"
    role: Literal["all", "owner", "member"] = "all"
    team_id: int | None = None
    account_ids: list[int] | None = None
    only_with_rt: bool = True


class SettingsPayload(BaseModel):
    global_proxy: str = "socks5://127.0.0.1:10808"
    dynamic_proxy_enabled: bool = False
    dynamic_proxy_mode: Literal["template", "api", "pool"] = "template"
    dynamic_proxy_template: str = ""
    dynamic_proxy_api_url: str = ""
    dynamic_proxy_api_scheme: Literal["http", "socks5"] = "http"
    dynamic_proxy_api_user: str = ""
    dynamic_proxy_api_pass: str = ""
    dynamic_proxy_api_via_base: bool = True
    dynamic_proxy_pool: str = ""
    dynamic_proxy_chain_via_base: bool = True
    chain_account_proxy_via_base: bool = False
    docker_rewrite_localhost: bool = True
    playwright_persist_profile: bool = True
    auto_refresh_enabled: bool = True
    refresh_interval_minutes: int = Field(default=15, ge=1, le=1440)
    refresh_ahead_minutes: int = Field(default=20, ge=1, le=720)
    oauth_client_id: str = "app_EMoamEEZ73f0CkXaXp7hrann"
    default_impersonate: str = "chrome152"
    novnc_url: str = ""


class ManualOAuthStartOut(BaseModel):
    session_id: str
    account_id: int
    email: str
    authorize_url: str
    redirect_uri: str
    expires_in: int = 900


class ManualOAuthCompleteRequest(BaseModel):
    session_id: str
    callback_url: str


class ProxyTestRequest(BaseModel):
    account_proxy_override: str | None = None
    settings_override: SettingsPayload | None = None
    test_url: str = "https://ipinfo.io/json"


class AdminLoginRequest(BaseModel):
    password: str


class OperationLogOut(BaseModel):
    id: int
    category: str
    level: str
    target: str | None = None
    message: str
    details: str | None = None
    created_at: str


BrowserEngine = Literal["chrome", "chromium", "cdp"]
ColorScheme = Literal["light", "dark"]


class BrowserProfileUpdate(BaseModel):
    profile_name: str | None = None
    engine: BrowserEngine | None = None
    cdp_url: str | None = None
    user_agent: str | None = None
    viewport_width: int | None = Field(default=None, ge=800, le=3840)
    viewport_height: int | None = Field(default=None, ge=600, le=2160)
    device_scale_factor: int | None = Field(default=None, ge=1, le=2)
    timezone_id: str | None = None
    locale: str | None = None
    color_scheme: ColorScheme | None = None
    proxy_override: str | None = None
    exit_region: str | None = None
    notes: str | None = None


class BrowserProfileOut(BaseModel):
    id: int
    account_id: int
    email: str
    account_role: str
    auth_status: str
    has_at: bool = False
    has_rt: bool = False
    has_st: bool = False
    profile_name: str
    engine: str
    cdp_url: str | None = None
    user_agent: str | None = None
    viewport_width: int
    viewport_height: int
    device_scale_factor: int
    timezone_id: str
    locale: str
    color_scheme: str
    proxy_override: str | None = None
    exit_region: str | None = None
    effective_proxy: str | None = None
    last_exit_ip: str | None = None
    last_exit_location: str | None = None
    last_exit_timezone: str | None = None
    last_used_at: str | None = None
    notes: str | None = None
    profile_dir: str
    cache_exists: bool = False
    cache_size_mb: float = 0.0
    is_open: bool = False


class BrowserProfileRandomizeRequest(BaseModel):
    region: str | None = None
    engine: BrowserEngine | None = None


class BrowserProfileBatchGenerateRequest(BaseModel):
    account_ids: list[int] | None = None
    region: str | None = None
    engine: BrowserEngine = "chrome"


class BrowserProfileOpenRequest(BaseModel):
    url: str = "https://chatgpt.com/"


class BrowserProfileProbeRequest(BaseModel):
    align_timezone: bool = True
