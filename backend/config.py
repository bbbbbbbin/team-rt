from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from cryptography.fernet import Fernet
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    host: str = "0.0.0.0"
    port: int = 18765
    data_dir: str = "./data"
    database_url: str = ""
    app_secret_key: str = ""
    admin_password: str = ""
    global_proxy: str = "socks5://127.0.0.1:10808"

    running_in_docker: bool = False
    docker_rewrite_localhost: bool = True

    oauth_client_id: str = "app_EMoamEEZ73f0CkXaXp7hrann"
    oauth_callback_host: str = "127.0.0.1"
    oauth_callback_port: int = 1455
    oauth_authorize_url: str = "https://auth.openai.com/oauth/authorize"
    oauth_token_url: str = "https://auth.openai.com/oauth/token"

    playwright_headless: bool = False
    playwright_timeout_seconds: int = 300
    novnc_url: str = ""
    novnc_port: int = 18766
    default_impersonate: str = "chrome152"

    @property
    def data_path(self) -> Path:
        p = Path(self.data_dir).resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        db_file = self.data_path / "team_rt.db"
        return f"sqlite:///{db_file.as_posix()}"

    def resolve_secret_key(self) -> str:
        if self.app_secret_key.strip():
            return self.app_secret_key.strip()
        key_file = self.data_path / ".secret_key"
        if key_file.exists():
            stored = key_file.read_text(encoding="utf-8").strip()
            if stored:
                return stored
        generated = Fernet.generate_key().decode("ascii")
        key_file.write_text(generated, encoding="utf-8")
        try:
            os.chmod(key_file, 0o600)
        except OSError:
            pass
        return generated


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
