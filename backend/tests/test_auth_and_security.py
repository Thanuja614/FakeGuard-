"""Tests for Authentication, RBAC, XSS sanitization, PII redaction, and Audit Logging."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import register_and_login


def test_first_user_admin_bootstrap_and_rbac(client: TestClient) -> None:
    admin_token, admin_user = register_and_login(
        client, email="admin@fakeguard.org", role="admin", full_name="SecOps Admin"
    )
    assert admin_user["role"] == "admin"

    # Subsequent public registration cannot escalate to admin
    cand_token, cand_user = register_and_login(
        client, email="candidate1@fakeguard.org", role="admin", full_name="Candidate One"
    )
    assert cand_user["role"] == "candidate"

    # Candidate is blocked from admin overview & audit logs
    denied = client.get("/api/v1/admin/overview", headers={"Authorization": f"Bearer {cand_token}"})
    assert denied.status_code == 403

    # Admin can access overview and audit logs
    ok_overview = client.get("/api/v1/admin/overview", headers={"Authorization": f"Bearer {admin_token}"})
    assert ok_overview.status_code == 200
    assert ok_overview.json()["total_users"] >= 2

    ok_logs = client.get("/api/v1/admin/audit-logs", headers={"Authorization": f"Bearer {admin_token}"})
    assert ok_logs.status_code == 200
    assert len(ok_logs.json()) >= 2


def test_invalid_login_rejected(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@fakeguard.org", "password": "WrongPassword!"},
    )
    assert resp.status_code == 401


def test_resume_pii_redaction(client: TestClient) -> None:
    token, _ = register_and_login(client, email="pii_tester@fakeguard.org")
    resp = client.post(
        "/api/v1/jobs/resume/protect",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "resume_text": (
                "Jane Doe\nEmail: jane.doe@example.com\nPhone: +1 415-555-0192\n"
                "SSN: 123-45-6789\nExperience: 6 years Python backend engineering."
            )
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "[REDACTED_EMAIL]" in body["redacted_text"]
    assert "[REDACTED_PHONE]" in body["redacted_text"]
    assert "[REDACTED_ID]" in body["redacted_text"]
    assert body["redaction_counts"]["emails_redacted"] == 1
