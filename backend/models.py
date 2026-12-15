from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.crypto import utcnow
from backend.database import Base


class Account(Base):
    """Unified ChatGPT account model supporting both Team Owners (母号) and Sub-accounts (自有子号)."""

    __tablename__ = "accounts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    role: Mapped[str] = mapped_column(String(16), default="member", nullable=False, index=True)  # owner | member
    label: Mapped[str | None] = mapped_column(String(128), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Encrypted login credentials
    password_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    totp_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    totp_rotated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    totp_recovery_codes_enc: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Optional per-account proxy override (http:// or socks5://)
    proxy_url: Mapped[str | None] = mapped_column(String(512), nullable=True)

    # Encrypted tokens
    access_token_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    refresh_token_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    session_token_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    id_token_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    oai_device_id: Mapped[str | None] = mapped_column(String(128), nullable=True)

    # OAuth / identity metadata
    client_id: Mapped[str] = mapped_column(String(128), default="app_EMoamEEZ73f0CkXaXp7hrann", nullable=False)
    token_source: Mapped[str | None] = mapped_column(String(32), nullable=True)  # oauth | session | manual
    chatgpt_user_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    chatgpt_account_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    plan_type: Mapped[str | None] = mapped_column(String(64), nullable=True)

    at_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_refresh_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    auth_status: Mapped[str] = mapped_column(String(32), default="unverified", nullable=False)
    # unverified | logging_in | needs_human | active | expired | error
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    owned_teams: Mapped[list[Team]] = relationship(
        "Team", back_populates="owner_account", cascade="all, delete-orphan"
    )
    login_tasks: Mapped[list[LoginTask]] = relationship(
        "LoginTask", back_populates="account", cascade="all, delete-orphan"
    )
    browser_profile: Mapped[BrowserProfile | None] = relationship(
        "BrowserProfile", back_populates="account", cascade="all, delete-orphan", uselist=False
    )


class Team(Base):
    """ChatGPT Team Workspace synced from an Owner account."""

    __tablename__ = "teams"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    owner_account_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    account_id: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(255), default="ChatGPT Team", nullable=False)
    plan_type: Mapped[str] = mapped_column(String(64), default="team", nullable=False)
    subscription_status: Mapped[str] = mapped_column(String(64), default="active", nullable=False)

    seats_entitled: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    seats_in_use: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    pending_invites_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    active_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    renewal_date: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    remote_created_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    seat_price_amount: Mapped[str | None] = mapped_column(String(32), nullable=True)
    seat_price_currency: Mapped[str | None] = mapped_column(String(16), nullable=True)
    siwc_oss_enabled: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    siwc_oss_updated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    sync_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    owner_account: Mapped[Account] = relationship("Account", back_populates="owned_teams")
    members: Mapped[list[TeamMember]] = relationship(
        "TeamMember", back_populates="team", cascade="all, delete-orphan"
    )
    invites: Mapped[list[TeamInvite]] = relationship(
        "TeamInvite", back_populates="team", cascade="all, delete-orphan"
    )


class TeamMember(Base):
    __tablename__ = "team_members"
    __table_args__ = (UniqueConstraint("team_id", "remote_user_id", name="uq_team_member_uid"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    team_id: Mapped[int] = mapped_column(Integer, ForeignKey("teams.id", ondelete="CASCADE"), nullable=False, index=True)
    remote_user_id: Mapped[str] = mapped_column(String(128), nullable=False)
    email: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    role: Mapped[str] = mapped_column(String(64), default="standard-user", nullable=False)
    seat_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_time: Mapped[str | None] = mapped_column(String(64), nullable=True)
    synced_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    team: Mapped[Team] = relationship("Team", back_populates="members")


class TeamInvite(Base):
    __tablename__ = "team_invites"
    __table_args__ = (UniqueConstraint("team_id", "email", name="uq_team_invite_email"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    team_id: Mapped[int] = mapped_column(Integer, ForeignKey("teams.id", ondelete="CASCADE"), nullable=False, index=True)
    remote_invite_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    email: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    role: Mapped[str] = mapped_column(String(64), default="standard-user", nullable=False)
    created_time: Mapped[str | None] = mapped_column(String(64), nullable=True)
    synced_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    team: Mapped[Team] = relationship("Team", back_populates="invites")


class LoginTask(Base):
    __tablename__ = "login_tasks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    account_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    mode: Mapped[str] = mapped_column(String(32), default="oauth_and_session", nullable=False)
    target_workspace_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    rotate_2fa: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    force_relogin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="queued", nullable=False, index=True)
    # queued | running | needs_human | succeeded | failed | cancelled
    step: Mapped[str] = mapped_column(String(128), default="queued", nullable=False)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    account: Mapped[Account] = relationship("Account", back_populates="login_tasks")


class OperationLog(Base):
    __tablename__ = "operation_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    category: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    level: Mapped[str] = mapped_column(String(16), default="info", nullable=False)
    target: Mapped[str | None] = mapped_column(String(255), nullable=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    details: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False, index=True)


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class BrowserProfile(Base):
    """Per-account isolated browser environment profile (engine, viewport, timezone, locale, proxy, disk cache)."""

    __tablename__ = "browser_profiles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    account_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("accounts.id", ondelete="CASCADE"), unique=True, nullable=False, index=True
    )
    profile_name: Mapped[str] = mapped_column(String(128), default="Default Profile", nullable=False)
    engine: Mapped[str] = mapped_column(String(32), default="chrome", nullable=False)  # chrome | chromium | cdp
    cdp_url: Mapped[str | None] = mapped_column(String(512), nullable=True)

    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    viewport_width: Mapped[int] = mapped_column(Integer, default=1280, nullable=False)
    viewport_height: Mapped[int] = mapped_column(Integer, default=820, nullable=False)
    device_scale_factor: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    timezone_id: Mapped[str] = mapped_column(String(64), default="America/New_York", nullable=False)
    locale: Mapped[str] = mapped_column(String(32), default="en-US", nullable=False)
    color_scheme: Mapped[str] = mapped_column(String(16), default="light", nullable=False)  # light | dark

    proxy_override: Mapped[str | None] = mapped_column(String(512), nullable=True)
    # Incrementing salt mixed into {acct_session8} so auto-failover and manual
    # "换IP" immediately assign a fresh 711Proxy sticky session per account.
    proxy_session_nonce: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # Per-environment exit country (ISO-3166 alpha-2). When set, the proxy URL's
    # region-XX token is rewritten to this country at launch time.
    exit_region: Mapped[str | None] = mapped_column(String(8), nullable=True)
    last_exit_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_exit_location: Mapped[str | None] = mapped_column(String(128), nullable=True)
    last_exit_timezone: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    account: Mapped[Account] = relationship("Account", back_populates="browser_profile")


class DeletedAccount(Base):
    """Encrypted 30-day archive of deleted accounts so accidental deletion never loses 2FA or credentials."""

    __tablename__ = "deleted_accounts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    original_account_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    email: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    role: Mapped[str] = mapped_column(String(16), default="member", nullable=False)
    label: Mapped[str | None] = mapped_column(String(128), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    password_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    totp_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    totp_rotated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    totp_recovery_codes_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    proxy_url: Mapped[str | None] = mapped_column(String(512), nullable=True)

    access_token_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    refresh_token_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    session_token_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    id_token_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    oai_device_id: Mapped[str | None] = mapped_column(String(128), nullable=True)

    client_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    chatgpt_user_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    chatgpt_account_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    plan_type: Mapped[str | None] = mapped_column(String(64), nullable=True)

    deleted_reason: Mapped[str | None] = mapped_column(String(64), nullable=True)
    deleted_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False, index=True)


class SiwcPoolAccount(Base):
    """Official Sign-in-with-ChatGPT (SIWC) credential entry in the standalone /pool gateway."""

    __tablename__ = "siwc_pool_accounts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    account_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("accounts.id", ondelete="SET NULL"), nullable=True, index=True
    )
    assigned_grant_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("siwc_share_grants.id", ondelete="SET NULL"), nullable=True, index=True
    )
    label: Mapped[str] = mapped_column(String(160), default="", nullable=False)
    siwc_email: Mapped[str] = mapped_column(String(255), default="", nullable=False, index=True)
    workspace_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    subject: Mapped[str | None] = mapped_column(String(160), nullable=True, index=True)
    group_name: Mapped[str] = mapped_column(String(64), default="default", nullable=False, index=True)

    # Dynamic OAuth client registration identity (MUST reuse issued oaiapp_* client_id)
    client_id: Mapped[str] = mapped_column(String(160), nullable=False)
    ext_agent_host_id: Mapped[str | None] = mapped_column(String(160), nullable=True)
    scopes: Mapped[str | None] = mapped_column(String(512), nullable=True)

    # Fernet-encrypted SIWC token bundle
    access_token_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    refresh_token_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    id_token_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    at_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    earliest_refresh_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_refresh_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    # Live model catalog synced from GET https://api.openai.com/v1/models
    cached_models_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    models_synced_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    # Optional proxy isolation & Fast mode settings
    # request_proxy_mode: warp (default) | account_711 | custom | direct
    request_proxy_mode: Mapped[str] = mapped_column(String(24), default="warp", nullable=False)
    use_proxy: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    proxy_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    allow_fast_mode: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # Scheduling weights & health state
    weight: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    priority: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    max_concurrency: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    # ready | cooling | ineligible | reauth_required | disabled
    status: Mapped[str] = mapped_column(String(32), default="ready", nullable=False, index=True)
    cooldown_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    consecutive_errors: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_error_code: Mapped[str | None] = mapped_column(String(128), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    last_probe_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_probe_model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    last_probe_latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # Real-time ChatGPT plan quota windows (5h primary + 7d secondary from wham/usage & upstream headers)
    workspace_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    quota_primary_used_pct: Mapped[int | None] = mapped_column(Integer, nullable=True)
    quota_primary_reset_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    quota_secondary_used_pct: Mapped[int | None] = mapped_column(Integer, nullable=True)
    quota_secondary_reset_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    quota_limit_reached: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    quota_source: Mapped[str | None] = mapped_column(String(32), nullable=True)  # wham | headers | none
    quota_synced_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    upstream_ratelimit_json: Mapped[str | None] = mapped_column(Text, nullable=True)

    total_requests: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_errors: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_input_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_cached_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_output_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_cost_usd_micros: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class SiwcShareGrant(Base):
    """Dedicated user share token granting isolated access to assigned SIWC pool account(s)."""

    __tablename__ = "siwc_share_grants"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    token_prefix: Mapped[str] = mapped_column(String(32), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    token_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Admin-locked guardrails (cannot be overridden by the share recipient)
    locked_strategy: Mapped[str] = mapped_column(String(32), default="quota_aware", nullable=False)
    locked_service_tier: Mapped[str] = mapped_column(String(16), default="auto", nullable=False)
    locked_expose_fast_models: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    locked_use_account_proxy: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    locked_rpm_limit: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_tpm_limit: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_daily_token_limit: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_total_token_limit: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_daily_usd_limit: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    locked_total_usd_limit: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    locked_allowed_models_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    max_api_keys: Mapped[int] = mapped_column(Integer, default=3, nullable=False)

    last_accessed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class GatewayApiKey(Base):
    """Bearer API key (sk-tr-...) for calling the OpenAI/Anthropic-compatible SIWC gateway."""

    __tablename__ = "gateway_api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    grant_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("siwc_share_grants.id", ondelete="CASCADE"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(32), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    group_name: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    # least_inflight | round_robin | priority | quota_aware | soonest_reset
    strategy: Mapped[str] = mapped_column(String(32), default="least_inflight", nullable=False)
    sticky_ttl_seconds: Mapped[int] = mapped_column(Integer, default=600, nullable=False)
    use_account_proxy: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    # auto | priority | default
    default_service_tier: Mapped[str] = mapped_column(String(16), default="auto", nullable=False)
    expose_fast_models: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    model_aliases_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    allowed_models_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    rpm_limit: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    tpm_limit: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    daily_token_limit: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_token_limit: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)

    total_requests: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_input_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_cached_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_output_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_cost_usd_micros: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class GatewayRequestLog(Base):
    """Recent API gateway invocation audit log (non-sensitive metadata & token usage)."""

    __tablename__ = "gateway_request_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    api_key_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("gateway_api_keys.id", ondelete="SET NULL"), nullable=True, index=True
    )
    pool_account_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("siwc_pool_accounts.id", ondelete="SET NULL"), nullable=True, index=True
    )
    endpoint: Mapped[str] = mapped_column(String(64), nullable=False)
    requested_model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    upstream_model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    service_tier: Mapped[str | None] = mapped_column(String(16), nullable=True)
    stream: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status_code: Mapped[int] = mapped_column(Integer, default=200, nullable=False, index=True)
    error_code: Mapped[str | None] = mapped_column(String(128), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    failover_attempts: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    latency_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    ttft_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    input_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    cached_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    output_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    est_cost_usd_micros: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False, index=True)


class SiwcTask(Base):
    """Persistent sequential task queue for native CloakBrowser OSS toggle & SIWC onboarding."""

    __tablename__ = "siwc_tasks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    account_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    team_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("teams.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # oss_enable | siwc_auth | oss_and_siwc
    task_type: Mapped[str] = mapped_column(String(32), default="siwc_auth", nullable=False)
    workspace_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    group_name: Mapped[str] = mapped_column(String(64), default="default", nullable=False)
    label: Mapped[str | None] = mapped_column(String(160), nullable=True)
    agent_name_hint: Mapped[str] = mapped_column(String(64), default="Team-RT Pool", nullable=False)

    # queued | running | needs_human | succeeded | failed | cancelled
    status: Mapped[str] = mapped_column(String(32), default="queued", nullable=False, index=True)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    logs_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    result_pool_account_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    result_summary: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)
