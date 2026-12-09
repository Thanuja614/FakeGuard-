"""Tests for Job Fraud Detection, Recruiter Verification, NLP Scam Channels, and ML Models."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import register_and_login


def test_ml_models_trained_and_evaluated(client: TestClient) -> None:
    resp = client.get("/api/v1/ml/models")
    assert resp.status_code == 200, resp.text
    models = resp.json()
    assert len(models) >= 7
    names = {m["model_name"] for m in models}
    assert {
        "logistic_regression",
        "random_forest",
        "decision_tree",
        "svm",
        "naive_bayes",
        "xgboost",
        "nlp_tfidf_classifier",
    }.issubset(names)
    for m in models:
        assert 0.0 <= m["accuracy"] <= 1.0
        assert 0.0 <= m["f1_score"] <= 1.0
        assert len(m["confusion_matrix"]) == 2


def test_fraudulent_vs_genuine_job_detection(client: TestClient) -> None:
    token, _ = register_and_login(client, email="analyst_job@fakeguard.org")

    scam_resp = client.post(
        "/api/v1/jobs/analyze",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "title": "Remote Data Entry Clerk - Earn $4,500 Weekly",
            "company_name": "Global Horizon Staffing",
            "location": "Remote",
            "employment_type": "remote",
            "salary_min": 180000,
            "salary_max": 240000,
            "description": (
                "No experience needed! Instant selection today only. Pay a refundable security deposit "
                "and registration fee via gift card or crypto on WhatsApp before midnight."
            ),
            "requirements": "Any graduate, no interview required.",
            "contact_email": "hr.fasttrack@gmail.com",
            "application_url": "http://bit.ly/claim-offer-fee",
        },
    )
    assert scam_resp.status_code == 200, scam_resp.text
    scam_data = scam_resp.json()
    assert scam_data["risk_label"] in ("fraudulent", "suspicious")
    assert scam_data["overall_risk_score"] >= 50.0
    assert len(scam_data["indicators"]) >= 3

    genuine_resp = client.post(
        "/api/v1/jobs/analyze",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "title": "Backend Python Software Engineer",
            "company_name": "Northstar Fintech",
            "location": "Austin, TX",
            "employment_type": "full_time",
            "salary_min": 130000,
            "salary_max": 160000,
            "description": (
                "Build and test FastAPI microservices and PostgreSQL data models with our platform engineering team. "
                "Includes technical phone screen, architecture discussion, and full health benefits."
            ),
            "requirements": "4+ years Python, SQLAlchemy, Pytest, REST API design.",
            "contact_email": "careers@northstarfintech.com",
            "company_website": "https://northstarfintech.com",
        },
    )
    assert genuine_resp.status_code == 200, genuine_resp.text
    genuine_data = genuine_resp.json()
    assert genuine_data["overall_risk_score"] < scam_data["overall_risk_score"]


def test_duplicate_scam_detection(client: TestClient) -> None:
    dup_payload = {
        "title": "Remote Data Entry Clerk - Earn $4,500 Weekly",
        "company_name": "Horizon Copycat Staffing",
        "location": "Remote",
        "description": (
            "No experience needed! Instant selection today only. Pay a refundable security deposit "
            "and registration fee via gift card on WhatsApp before midnight."
        ),
        "contact_email": "copycat.hr@gmail.com",
    }
    resp = client.post("/api/v1/jobs/analyze", json=dup_payload)
    assert resp.status_code == 200
    assert resp.json()["is_duplicate_scam"] is True


def test_recruiter_impersonation_and_channel_scam(client: TestClient) -> None:
    rec_resp = client.post(
        "/api/v1/recruiters/verify",
        json={
            "full_name": "Alex Mercer",
            "email": "alex.amazon.hr@gmail.com",
            "claimed_company_name": "Amazon",
            "company_website": "https://amazon.com",
        },
    )
    assert rec_resp.status_code == 200, rec_resp.text
    rec_data = rec_resp.json()
    assert rec_data["impersonation_detected"] is True
    assert rec_data["risk_label"] in ("suspicious", "fraudulent")

    msg_resp = client.post(
        "/api/v1/communications/analyze",
        json={
            "channel": "whatsapp",
            "sender": "recruiter@outlook.com",
            "content": "Urgent! Pay training fee via UPI within 24 hours at http://amazon-verify-kyc.xyz/pay",
        },
    )
    assert msg_resp.status_code == 200, msg_resp.text
    msg_data = msg_resp.json()
    assert msg_data["payment_request_detected"] is True
    assert msg_data["overall_risk_score"] >= 60.0
    assert len(msg_data["suspicious_urls"]) == 1
