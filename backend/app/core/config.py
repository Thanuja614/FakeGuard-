"""Application configuration settings for FakeGuard."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables with safe local defaults."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="FAKEGUARD_",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "FakeGuard Fraud Intelligence Platform"
    app_version: str = "1.0.0"
    environment: str = "development"
    api_v1_prefix: str = "/api/v1"
    debug: bool = False

    # Database: defaults to local SQLite; supports PostgreSQL URI in production
    database_url: str = Field(
        default=f"sqlite:///{(BASE_DIR / 'fakeguard.db').as_posix()}"
    )
    sql_echo: bool = False

    # Security & JWT
    secret_key: str = Field(
        default_factory=lambda: os.environ.get(
            "FAKEGUARD_SECRET_KEY",
            "fakeguard-local-dev-secret-change-in-production-9f8e7d6c5b4a",
        )
    )
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 120
    refresh_token_expire_minutes: int = 60 * 24 * 7

    # Storage & uploads
    evidence_storage_dir: Path = BASE_DIR / "evidence_vault"
    models_storage_dir: Path = BASE_DIR / "models_store"
    datasets_dir: Path = BASE_DIR / "datasets"
    max_upload_bytes: int = 10 * 1024 * 1024  # 10 MB
    allowed_upload_extensions: tuple[str, ...] = (".pdf", ".png", ".jpg", ".jpeg", ".txt")

    # Optional Redis / Celery
    redis_url: str = ""
    celery_broker_url: str = ""

    # Rate limiting
    rate_limit_requests: int = 120
    rate_limit_window_seconds: int = 60

    # CORS
    cors_origins: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:4173",
    ]


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.evidence_storage_dir.mkdir(parents=True, exist_ok=True)
    settings.models_storage_dir.mkdir(parents=True, exist_ok=True)
    settings.datasets_dir.mkdir(parents=True, exist_ok=True)
    return settings
