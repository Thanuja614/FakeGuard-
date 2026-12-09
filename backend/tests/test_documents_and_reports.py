"""Tests for Document Forensics, Evidence Access Control, Fraud Reports, and Network Graph."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import register_and_login


def test_document_forensics_and_evidence_acl(client: TestClient) -> None:
    owner_token, _ = register_and_login(client, email="doc_owner@fakeguard.org")
    other_token, _ = register_and_login(client, email="other_user@fakeguard.org")

    fake_offer = (
        b"OFFICIAL APPOINTMENT LETTER\n"
        b"Company: Global Cloud Corp\n"
        b"Dear Candidate Name: John Smith\n"
        b"Salary: $240,000 per annum\n"
        b"Please pay a refundable security deposit and verification fee via gift card to hr.desk@gmail.com.\n"
    )
    upload_resp = client.post(
        "/api/v1/documents/analyze",
        headers={"Authorization": f"Bearer {owner_token}"},
        data={"document_category": "offer_letter", "claimed_company": "Microsoft"},
        files={"file": ("offer_letter.txt", fake_offer, "text/plain")},
    )
    assert upload_resp.status_code == 201, upload_resp.text
    doc_data = upload_resp.json()
    assert doc_data["authenticity_score"] < 75.0
    assert len(doc_data["inconsistencies"]) >= 1
    evidence_id = doc_data["evidence_id"]

    # Unauthorized second user cannot read private evidence record
    forbidden = client.get(
        f"/api/v1/documents/evidence/{evidence_id}",
        headers={"Authorization": f"Bearer {other_token}"},
    )
    assert forbidden.status_code == 403

    # Owner can access their own evidence record
    allowed = client.get(
        f"/api/v1/documents/evidence/{evidence_id}",
        headers={"Authorization": f"Bearer {owner_token}"},
    )
    assert allowed.status_code == 200
    assert allowed.json()["sha256_digest"] == doc_data["sha256_hash"]


def test_fraud_report_creates_case_and_network_link(client: TestClient) -> None:
    token, _ = register_and_login(client, email="reporter@fakeguard.org")
    rep = client.post(
        "/api/v1/reports",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "target_type": "recruiter",
            "target_name": "Fake Talent Desk",
            "company_name": "Apex Mirage Tech",
            "contact_email": "scammer.hr@gmail.com",
            "contact_phone": "+1-555-0199",
            "scam_channel": "whatsapp",
            "amount_demanded": 250.0,
            "description": "Demanded $250 refundable laptop deposit via WhatsApp before sending offer.",
            "severity": "high",
        },
    )
    assert rep.status_code == 201, rep.text

    net = client.get("/api/v1/reports/network")
    assert net.status_code == 200
    graph = net.json()
    assert graph["summary"]["total_nodes"] >= 2
    assert graph["summary"]["total_edges"] >= 1
