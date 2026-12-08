from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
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
