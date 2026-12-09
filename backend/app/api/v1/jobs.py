"""Module 1 & Resume Protection APIs: Job Analysis, Listings, Applications, and PII Redaction."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.core.exceptions import ResourceNotFoundError
from app.core.security import get_current_user, get_optional_user, redact_candidate_pii, sanitize_text_input
from app.db.models import JobApplication, JobListing, RiskLabel, User
from app.db.session import get_db
from app.schemas.jobs import (
    JobAnalysisRequest,
    JobAnalysisResponse,
    ResumeProtectRequest,
    ResumeProtectResponse,
)
from app.services.risk_scoring import run_multilayer_job_verification

router = APIRouter(prefix="/jobs", tags=["Job Offer Detection"])


@router.post("/analyze", response_model=JobAnalysisResponse)
def analyze_job_offer(
    payload: JobAnalysisRequest,
    request: Request,
    current_user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
) -> JobAnalysisResponse:
    sanitized = payload.model_copy(
        update={
            "title": sanitize_text_input(payload.title),
            "company_name": sanitize_text_input(payload.company_name),
            "description": sanitize_text_input(payload.description),
            "requirements": sanitize_text_input(payload.requirements) if payload.requirements else None,
        }
    )
    return run_multilayer_job_verification(
        db,
        sanitized,
        user_id=current_user.id if current_user else None,
        ip_address=request.client.host if request.client else None,
    )


@router.get("", response_model=list[dict])
def list_analyzed_jobs(
    risk_label: Optional[RiskLabel] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=120),
    internship_only: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> list[dict]:
    q = db.query(JobListing)
    if risk_label is not None:
        q = q.filter(JobListing.risk_label == risk_label)
    if internship_only:
        q = q.filter(JobListing.is_internship.is_(True))
    if search:
        pattern = f"%{search.strip()}%"
        q = q.filter(JobListing.title.ilike(pattern) | JobListing.company_name.ilike(pattern))

    rows = q.order_by(JobListing.id.desc()).limit(limit).all()
    return [
        {
            "id": j.id,
            "title": j.title,
            "company_name": j.company_name,
            "location": j.location,
            "is_internship": j.is_internship,
            "is_placement_drive": j.is_placement_drive,
            "salary_min": j.salary_min,
            "salary_max": j.salary_max,
            "currency": j.currency,
            "fraud_probability": j.fraud_probability,
            "risk_label": j.risk_label.value,
            "is_duplicate_scam": j.is_duplicate_scam,
            "summary": j.explanation.get("summary", ""),
            "created_at": j.created_at,
        }
        for j in rows
    ]


@router.post("/resume/protect", response_model=ResumeProtectResponse)
def protect_resume_pii(
    payload: ResumeProtectRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ResumeProtectResponse:
    """Redact candidate PII before sharing resumes with unverified recruiters."""
    redacted, counts = redact_candidate_pii(payload.resume_text)

    if payload.job_listing_id is not None:
        job = db.get(JobListing, payload.job_listing_id)
        if job is None:
            raise ResourceNotFoundError("JobListing", payload.job_listing_id)
        db.add(
            JobApplication(
                job_listing_id=job.id,
                applicant_user_id=current_user.id,
                status="protected_preview",
                resume_redacted_summary=redacted[:1500],
                pii_protection_applied=True,
                safety_warning_acknowledged=job.risk_label == RiskLabel.GENUINE,
            )
        )
        db.commit()

    return ResumeProtectResponse(
        redacted_text=redacted,
        redaction_counts=counts,
        safety_recommendation=(
            "Share the PII-redacted version during initial recruiter screening. "
            "Never transmit bank account numbers, government IDs, or upfront fees."
        ),
    )
