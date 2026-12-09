"""Community Fraud Reporting, Case Investigation, User Feedback, and Scam Network APIs."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.exceptions import ResourceNotFoundError
from app.core.security import get_current_user, require_roles, sanitize_text_input
from app.db.models import (
    CaseStatus,
    FraudReport,
    InvestigationCase,
    SuspiciousContact,
    User,
    UserFeedback,
    UserRole,
)
from app.db.session import get_db
from app.schemas.recruiters import (
    CaseUpdateRequest,
    FraudReportCreateRequest,
    FraudReportResponse,
    UserFeedbackRequest,
)
from app.services.audit_service import log_audit_event
from app.services.network_graph import build_scam_network_graph

router = APIRouter(prefix="/reports", tags=["Fraud Reports & Investigations"])


def _upsert_reported_contact(db: Session, contact_type: str, value: str, company: str | None) -> None:
    norm = value.lower().strip() if contact_type == "email" else value.strip()
    existing = (
        db.query(SuspiciousContact)
        .filter(SuspiciousContact.contact_type == contact_type, SuspiciousContact.contact_value == norm)
        .first()
    )
    if existing is None:
        db.add(
            SuspiciousContact(
                contact_type=contact_type,
                contact_value=norm,
                associated_company=company,
                report_count=1,
                risk_score=72.0,
                tags=["community_reported"],
            )
        )
    else:
        existing.report_count += 1
        existing.risk_score = min(100.0, existing.risk_score + 8.0)


@router.post("", response_model=FraudReportResponse, status_code=status.HTTP_201_CREATED)
def submit_fraud_report(
    payload: FraudReportCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FraudReportResponse:
    report = FraudReport(
        reporter_user_id=current_user.id,
        target_type=payload.target_type,
        target_name=sanitize_text_input(payload.target_name),
        company_name=sanitize_text_input(payload.company_name) if payload.company_name else None,
        contact_email=payload.contact_email.lower().strip() if payload.contact_email else None,
        contact_phone=payload.contact_phone.strip() if payload.contact_phone else None,
        suspicious_url=payload.suspicious_url,
        scam_channel=payload.scam_channel,
        amount_demanded=payload.amount_demanded,
        description=sanitize_text_input(payload.description),
        severity=payload.severity,
        status="under_investigation" if payload.severity in {"high", "critical"} else "submitted",
    )
    db.add(report)
    db.flush()

    if report.contact_email:
        _upsert_reported_contact(db, "email", report.contact_email, report.company_name)
    if report.contact_phone:
        _upsert_reported_contact(db, "phone", report.contact_phone, report.company_name)

    # Automatically create investigation case for community complaints
    case = InvestigationCase(
        case_code=f"FG-{uuid.uuid4().hex[:8].upper()}",
        title=f"[{payload.severity.upper()}] {report.target_type}: {report.target_name}",
        report_id=report.id,
        status=CaseStatus.OPEN,
        priority=payload.severity,
        linked_entities={
            "company": report.company_name,
            "email": report.contact_email,
            "phone": report.contact_phone,
            "url": report.suspicious_url,
        },
    )
    db.add(case)
    log_audit_event(
        db,
        actor_user_id=current_user.id,
        action="submit_fraud_report",
        resource_type="fraud_report",
        resource_id=report.id,
        details={"severity": payload.severity, "case_code": case.case_code},
    )
    db.commit()
    db.refresh(report)
    return FraudReportResponse.model_validate(report)


@router.get("", response_model=list[FraudReportResponse])
def list_fraud_reports(
    severity: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> list[FraudReportResponse]:
    q = db.query(FraudReport)
    if severity:
        q = q.filter(FraudReport.severity == severity)
    rows = q.order_by(FraudReport.id.desc()).limit(limit).all()
    return [FraudReportResponse.model_validate(r) for r in rows]


@router.get("/cases", response_model=list[dict])
def list_investigation_cases(
    status_filter: CaseStatus | None = Query(default=None),
    _staff: User = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST, UserRole.RECRUITER_VERIFIER)),
    db: Session = Depends(get_db),
) -> list[dict]:
    q = db.query(InvestigationCase)
    if status_filter:
        q = q.filter(InvestigationCase.status == status_filter)
    cases = q.order_by(InvestigationCase.id.desc()).limit(100).all()
    return [
        {
            "id": c.id,
            "case_code": c.case_code,
            "title": c.title,
            "status": c.status.value,
            "priority": c.priority,
            "findings": c.findings,
            "linked_entities": c.linked_entities,
            "created_at": c.created_at,
        }
        for c in cases
    ]


@router.patch("/cases/{case_id}", response_model=dict)
def update_investigation_case(
    case_id: int,
    payload: CaseUpdateRequest,
    staff: User = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST)),
    db: Session = Depends(get_db),
) -> dict:
    case = db.get(InvestigationCase, case_id)
    if case is None:
        raise ResourceNotFoundError("InvestigationCase", case_id)
    case.status = payload.status
    if payload.priority:
        case.priority = payload.priority
    if payload.findings is not None:
        case.findings = sanitize_text_input(payload.findings)
    case.assigned_analyst_id = staff.id

    log_audit_event(
        db,
        actor_user_id=staff.id,
        action="update_investigation_case",
        resource_type="investigation_case",
        resource_id=case.id,
        details={"status": payload.status.value},
    )
    db.commit()
    db.refresh(case)
    return {
        "id": case.id,
        "case_code": case.case_code,
        "status": case.status.value,
        "priority": case.priority,
        "findings": case.findings,
    }


@router.get("/network", response_model=dict)
def get_scam_network(db: Session = Depends(get_db)) -> dict:
    """Return node-link recruitment scam network graph."""
    return build_scam_network_graph(db)


@router.post("/feedback", status_code=status.HTTP_201_CREATED)
def submit_user_feedback(
    payload: UserFeedbackRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    fb = UserFeedback(
        user_id=current_user.id,
        detection_history_id=payload.detection_history_id,
        agreed_with_verdict=payload.agreed_with_verdict,
        actual_outcome=payload.actual_outcome,
        comments=sanitize_text_input(payload.comments) if payload.comments else None,
    )
    db.add(fb)
    db.commit()
    db.refresh(fb)
    return {"id": fb.id, "agreed_with_verdict": fb.agreed_with_verdict}
