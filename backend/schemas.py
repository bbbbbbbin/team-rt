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
    force_overwrite_totp: bool = False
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
    protected_2fa: int = 0
    protected_2fa_emails: list[str] = Field(default_factory=list)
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
    totp_rotated: bool = False
    totp_rotated_at: str | None = None
    has_recovery_codes: bool = False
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
    owned_teams: list[dict[str, Any]] = Field(default_factory=list)
    owned_team_count: int = 0
    co_owner_emails: list[str] = Field(default_factory=list)
    team_member_emails: list[str] = Field(default_factory=list)
    active_space_count: int = 0
    dual_owner_status: str = "none"  # yes | no | none
    exit_region: str | None = None
    last_exit_ip: str | None = None
    proxy_session_nonce: int = 0
    nearest_team_expiry: str | None = None
    has_banned_team: bool = False
    created_at: str
    updated_at: str


class AccountSecretsOut(BaseModel):
    id: int
    email: str
    role: str
    totp_secret: str | None = None
    totp_recovery_codes: list[str] = Field(default_factory=list)
    access_token: str | None = None
    refresh_token: str | None = None
    session_token: str | None = None
    id_token: str | None = None
    chatgpt_account_id: str | None = None
    chatgpt_user_id: str | None = None
    plan_type: str | None = None
    at_expires_at: str | None = None
    cpa_json: dict[str, Any]


class DeletedAccountOut(BaseModel):
    id: int
    original_account_id: int | None = None
    email: str
    role: str
    label: str | None = None
    has_password: bool = False
    has_totp: bool = False
    totp_rotated: bool = False
    totp_rotated_at: str | None = None
    totp_preview: str | None = None
    has_recovery_codes: bool = False
    has_rt: bool = False
    has_at: bool = False
    deleted_reason: str | None = None
    deleted_at: str
    expires_at: str


class DeletedAccountSecretsOut(BaseModel):
    id: int
    email: str
    role: str
    password: str | None = None
    totp_secret: str | None = None
    totp_recovery_codes: list[str] = Field(default_factory=list)
    totp_rotated: bool = False
    deleted_at: str


class AccountInviteCheckOut(BaseModel):
    account_id: int
    email: str
    remote_pending_count: int = 0
    remote_pending_invites: list[dict[str, Any]] = Field(default_factory=list)
    remote_workspaces_count: int = 0
    synced_team_ids: list[int] = Field(default_factory=list)
    detail: str = ""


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
    is_primary_owner: bool = False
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
    owner_label: str | None = None
    owner_notes: str | None = None
    owner_has_totp: bool = False
    owner_totp_rotated: bool = False
    owner_has_recovery_codes: bool = False
    account_id: str
    name: str
    plan_type: str
    subscription_status: str
    seats_entitled: int
    seats_in_use: int
    pending_invites_count: int
    seats_available: int
    owners_count: int = 0
    pending_owner_invites_count: int = 0
    has_dual_owner: bool = False
    co_owner_emails: list[str] = Field(default_factory=list)
    pending_owner_emails: list[str] = Field(default_factory=list)
    member_emails: list[str] = Field(default_factory=list)
    pending_invite_emails: list[str] = Field(default_factory=list)
    active_until: str | None = None
    renewal_date: str | None = None
    workspace_created_at: str | None = None
    created_at: str | None = None
    seat_price_amount: str | None = None
    seat_price_currency: str | None = None
    seat_price_formatted: str | None = None
    last_synced_at: str | None = None
    sync_error: str | None = None


class TeamBillingPreviewOut(BaseModel):
    team_id: int
    account_id: str
    team_name: str
    renewal_date: str | None = None
    renewal_date_raw: str | None = None
    current_seats: int
    updated_seats: int
    seat_price_amount: str | None = None
    seat_price_currency: str | None = None
    seat_price_formatted: str | None = None
    payment_card: str | None = None


class CoOwnerSummaryOut(BaseModel):
    email: str
    joined_count: int = 0
    pending_count: int = 0
    active_team_count: int = 0
    total_count: int = 0
    is_local_account: bool = False
    local_account_id: int | None = None
    local_account_role: str | None = None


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


TeamMemberRole = Literal["account-owner", "account-admin", "standard-user"]


class UpdateMemberRoleRequest(BaseModel):
    role: TeamMemberRole


class SwitchTeamOwnerRequest(BaseModel):
    account_id: int


class BatchTeamInviteRequest(BaseModel):
    team_ids: list[int] = Field(min_length=1)
    mode: Literal["distribute", "broadcast", "balance"] = "distribute"
    account_ids: list[int] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)
    role: TeamMemberRole = "standard-user"
    resend_emails: bool = True
    skip_already_in_any_team: bool = True
    only_without_dual_owner: bool = False
    include_pending_owner_in_dual_check: bool = False
    max_per_team: int | None = Field(default=None, ge=1, le=500)
    max_teams_per_email: int | None = Field(default=None, ge=1, le=200)
    dry_run: bool = False


class BatchTeamInvitePlanItem(BaseModel):
    team_id: int
    team_name: str
    owner_email: str
    seats_available: int
    emails: list[str] = Field(default_factory=list)
    skipped_reason: str | None = None


class BatchTeamInviteResponse(BaseModel):
    dry_run: bool
    mode: str
    role: str
    total_teams: int
    total_planned: int
    succeeded: int
    failed: int
    skipped_emails: list[str] = Field(default_factory=list)
    unassigned_emails: list[str] = Field(default_factory=list)
    plan: list[BatchTeamInvitePlanItem] = Field(default_factory=list)
    results: list[ActionItemResult] = Field(default_factory=list)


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
    rotate_2fa: bool = False
    force_relogin: bool = False
    rotate_proxy_session: bool = False


class LoginTaskOut(BaseModel):
    id: int
    account_id: int
    email: str
    account_role: str
    webmail_url: str | None = None
    mode: str
    target_workspace_id: str | None = None
    rotate_2fa: bool = False
    force_relogin: bool = False
    status: str
    step: str
    message: str | None = None
    error: str | None = None
    created_at: str
    started_at: str | None = None
    finished_at: str | None = None


class ExportRequest(BaseModel):
    format: Literal[
        "rt_only",
        "email_rt",
        "email_pass_2fa",
        "email_only",
        "json",
        "cpa_json",
        "cpa_zip",
    ] = "rt_only"
    role: Literal["all", "owner", "member"] = "all"
    # Unified account-level filters
    account_search: str = ""
    auth_status: str = "all"
    totp_status: Literal["all", "rotated", "unrotated", "has", "none", "has_recovery"] = "all"
    label: str = "all"
    email_domain: str = "all"
    at_status: Literal["all", "valid", "expired", "missing"] = "all"
    has_st: bool | None = None
    created_from: str = ""
    created_to: str = ""
    # Unified team/space-level filters
    team_id: int | None = None
    team_ids: list[int] | None = None
    team_status: Literal["all", "active", "expired", "deactivated", "attention"] = "all"
    team_expiry: Literal["all", "expired", "3d", "7d", "15d", "30d", "missing"] = "all"
    expiry_from: str = ""
    expiry_to: str = ""
    team_created_from: str = ""
    team_created_to: str = ""
    team_search: str = ""
    co_owner_email: str = ""
    member_account_id: int | None = None
    has_seats: bool | None = None
    pending_invites: Literal["all", "yes", "no"] = "all"
    dual_owner: Literal["all", "yes", "no", "no_incl_pending"] = "all"
    space_count: Literal["all", "none", "single", "multi"] = "all"
    workspace_role: Literal[
        "all",
        "in_space",
        "not_in_space",
        "account-owner",
        "account-admin",
        "standard-user",
    ] = "all"
    sort_by: Literal["default", "created_desc", "email_asc", "team_exp_asc", "team_exp_desc"] = "default"
    exclude_banned: bool = False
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
    proxy_session_nonce: int | None = Field(default=None, ge=0)
    exit_region: str | None = None
    notes: str | None = None


class BrowserProfileOut(BaseModel):
    id: int
    account_id: int
    email: str
    account_role: str
    auth_status: str
    label: str | None = None
    has_totp: bool = False
    totp_rotated: bool = False
    owned_team_count: int = 0
    team_names: list[str] = Field(default_factory=list)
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
    proxy_session_nonce: int = 0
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


class BrowserProfileRotateSessionRequest(BaseModel):
    probe: bool = True
    align_timezone: bool = True
