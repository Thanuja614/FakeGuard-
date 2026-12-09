"""Shared Pytest fixtures using an isolated temporary SQLite database and FastAPI TestClient."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# Configure isolated test environment before importing app
TEST_DIR = Path(__file__).resolve().parent / ".tmp_test_env"
TEST_DIR.mkdir(parents=True, exist_ok=True)
os.environ["FAKEGUARD_DATABASE_URL"] = f"sqlite:///{(TEST_DIR / 'test_fakeguard.db').as_posix()}"
os.environ["FAKEGUARD_EVIDENCE_STORAGE_DIR"] = str(TEST_DIR / "evidence_vault")
os.environ["FAKEGUARD_MODELS_STORAGE_DIR"] = str(TEST_DIR / "models_store")
os.environ["FAKEGUARD_DATASETS_DIR"] = str(TEST_DIR / "datasets")
os.environ["FAKEGUARD_RATE_LIMIT_REQUESTS"] = "5000"

from app.core.config import get_settings  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import engine  # noqa: E402
from app.main import create_app  # noqa: E402


@pytest.fixture(scope="session")
def client() -> TestClient:
    get_settings.cache_clear()
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    app = create_app()
    with TestClient(app) as test_client:
        yield test_client


def register_and_login(
    client: TestClient,
    email: str,
    password: str = "StrongPass!23",
    role: str = "candidate",
    full_name: str = "Test User",
) -> tuple[str, dict]:
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "full_name": full_name,
            "password": password,
            "role": role,
            "privacy_consent": True,
        },
    )
    if resp.status_code == 400:
        resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code in (200, 201), resp.text
    data = resp.json()
    return data["access_token"], data["user"]
