"""Module 3 APIs: Recruiter & Company Verification Dashboard."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.security import get_optional_user
from app.db.models import Company, DetectionHistory, Recruiter, User
from app.db.session import get_db
from app.schemas.recruiters import RecruiterVerifyRequest, RecruiterVerifyResponse
from app.services.audit_service import dispatch_fraud_alert_if_high_risk, log_audit_event
from app.services.recruiter_analyzer import evaluate_and_store_recruiter
from app.services.risk_scoring import EVIDENCE_DISCLAIMER

router = APIRouter(prefix="/recruiters", tags=["Recruiter & Company Verification"])


@router.post("/verify", response_model=RecruiterVerifyResponse)
def verify_recruiter_and_company(
    payload: RecruiterVerifyRequest,
    current_user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
) -> RecruiterVerifyResponse:
    recruiter, company, indicators = evaluate_and_store_recruiter(db, payload)
    user_id = current_user.id if current_user else None

    db.add(
        DetectionHistory(
            user_id=user_id,
            module_name="recruiter_verification",
            input_summary=f"{recruiter.full_name} ({recruiter.claimed_company_name})",
            overall_risk_score=recruiter.risk_score,
            risk_label=recruiter.risk_label,
            indicators=[ind.model_dump() for ind in indicators],
            raw_result={"recruiter_id": recruiter.id, "company_id": company.id},
        )
    )
    dispatch_fraud_alert_if_high_risk(
        db,
        submitter_user_id=user_id,
        entity_label=f"Recruiter {recruiter.full_name} @ {recruiter.claimed_company_name}",
        risk_score=recruiter.risk_score,
        risk_label=recruiter.risk_label,
        summary=f"Recruiter risk score {recruiter.risk_score}/100 (impersonation={recruiter.impersonation_detected}).",
    )
    log_audit_event(
        db,
        actor_user_id=user_id,
        action="verify_recruiter",
        resource_type="recruiter",
        resource_id=recruiter.id,
        details={"risk_label": recruiter.risk_label.value, "risk_score": recruiter.risk_score},
    )
    db.commit()

    return RecruiterVerifyResponse(
        recruiter_id=recruiter.id,
        company_id=company.id,
        full_name=recruiter.full_name,
        claimed_company_name=recruiter.claimed_company_name or "",
        email_domain=recruiter.email_domain,
        risk_score=recruiter.risk_score,
        risk_label=recruiter.risk_label,
        impersonation_detected=recruiter.impersonation_detected,
        company_reputation_score=company.reputation_score,
        indicators=indicators,
        evidence_disclaimer=EVIDENCE_DISCLAIMER,
    )


@router.get("", response_model=list[dict])
def list_verified_recruiters(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> list[dict]:
    rows = db.query(Recruiter).order_by(Recruiter.id.desc()).limit(limit).all()
    return [
        {
            "id": r.id,
            "full_name": r.full_name,
            "email": r.email,
            "email_domain": r.email_domain,
            "claimed_company_name": r.claimed_company_name,
            "risk_score": r.risk_score,
            "risk_label": r.risk_label.value,
            "impersonation_detected": r.impersonation_detected,
            "created_at": r.created_at,
        }
        for r in rows
    ]


@router.get("/companies", response_model=list[dict])
def list_companies(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> list[dict]:
    rows = db.query(Company).order_by(Company.reputation_score.asc()).limit(limit).all()
    return [
        {
            "id": c.id,
            "name": c.name,
            "official_domain": c.official_domain,
            "reputation_score": c.reputation_score,
            "verification_status": c.verification_status,
            "risk_flags": c.risk_flags,
        }
        for c in rows
    ]
