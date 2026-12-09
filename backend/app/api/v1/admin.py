"""Admin Dashboard, Analytics, Pattern Intelligence, Audit Logs, and System Health APIs."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import require_roles
from app.core.tasks import task_manager
from app.db.models import (
    AuditLog,
    CaseStatus,
    DetectionHistory,
    FraudPattern,
    FraudReport,
    InvestigationCase,
    JobListing,
    MLModelVersion,
    RiskLabel,
    UploadedDocument,
    User,
    UserRole,
)
from app.db.session import get_db
from app.schemas.recruiters import AdminOverviewResponse

router = APIRouter(prefix="/admin", tags=["Admin, Analytics & System Monitoring"])


@router.get("/overview", response_model=AdminOverviewResponse)
def get_admin_overview(
    _staff: User = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST)),
    db: Session = Depends(get_db),
) -> AdminOverviewResponse:
    recent = (
        db.query(DetectionHistory)
        .filter(DetectionHistory.risk_label != RiskLabel.GENUINE)
        .order_by(DetectionHistory.id.desc())
        .limit(10)
        .all()
    )
    return AdminOverviewResponse(
        total_users=db.query(User).count(),
        total_jobs_analyzed=db.query(JobListing).count(),
        fraudulent_jobs_count=db.query(JobListing).filter(JobListing.risk_label == RiskLabel.FRAUDULENT).count(),
        suspicious_jobs_count=db.query(JobListing).filter(JobListing.risk_label == RiskLabel.SUSPICIOUS).count(),
        total_documents_verified=db.query(UploadedDocument).count(),
        total_reports=db.query(FraudReport).count(),
        open_cases=db.query(InvestigationCase)
        .filter(InvestigationCase.status.in_([CaseStatus.OPEN, CaseStatus.IN_REVIEW, CaseStatus.ESCALATED]))
        .count(),
        active_models=db.query(MLModelVersion).filter(MLModelVersion.is_active.is_(True)).count(),
        recent_alerts=[
            {
                "id": r.id,
                "module": r.module_name,
                "summary": r.input_summary,
                "risk_score": r.overall_risk_score,
                "risk_label": r.risk_label.value,
                "created_at": r.created_at,
            }
            for r in recent
        ],
    )


@router.get("/analytics", response_model=dict)
def get_public_analytics_summary(db: Session = Depends(get_db)) -> dict:
    """Platform-wide telemetry summary for the Fraud Intelligence dashboard."""
    jobs_total = db.query(JobListing).count()
    jobs_fraud = db.query(JobListing).filter(JobListing.risk_label == RiskLabel.FRAUDULENT).count()
    jobs_suspicious = db.query(JobListing).filter(JobListing.risk_label == RiskLabel.SUSPICIOUS).count()
    jobs_genuine = db.query(JobListing).filter(JobListing.risk_label == RiskLabel.GENUINE).count()

    history_rows = db.query(DetectionHistory).order_by(DetectionHistory.id.desc()).limit(100).all()
    by_module: dict[str, dict[str, int]] = {}
    for row in history_rows:
        bucket = by_module.setdefault(row.module_name, {"total": 0, "flagged": 0})
        bucket["total"] += 1
        if row.risk_label != RiskLabel.GENUINE:
            bucket["flagged"] += 1

    patterns = (
        db.query(FraudPattern)
        .order_by(FraudPattern.occurrence_count.desc())
        .limit(12)
        .all()
    )

    return {
        "totals": {
            "jobs_analyzed": jobs_total,
            "fraudulent": jobs_fraud,
            "suspicious": jobs_suspicious,
            "genuine": jobs_genuine,
            "documents_verified": db.query(UploadedDocument).count(),
            "community_reports": db.query(FraudReport).count(),
        },
        "module_breakdown": [
            {"module": k, "total": v["total"], "flagged": v["flagged"]} for k, v in by_module.items()
        ],
        "top_fraud_patterns": [
            {
                "pattern_key": p.pattern_key,
                "title": p.title,
                "category": p.category,
                "occurrence_count": p.occurrence_count,
                "severity_weight": p.severity_weight,
                "samples": p.sample_indicators,
            }
            for p in patterns
        ],
        "recent_detections": [
            {
                "id": h.id,
                "module": h.module_name,
                "summary": h.input_summary,
                "risk_score": h.overall_risk_score,
                "risk_label": h.risk_label.value,
                "created_at": h.created_at,
            }
            for h in history_rows[:15]
        ],
    }


@router.get("/audit-logs", response_model=list[dict])
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
    db: Session = Depends(get_db),
) -> list[dict]:
    logs = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(limit).all()
    return [
        {
            "id": a.id,
            "actor_user_id": a.actor_user_id,
            "action": a.action,
            "resource_type": a.resource_type,
            "resource_id": a.resource_id,
            "ip_address": a.ip_address,
            "outcome": a.outcome,
            "details": a.details,
            "created_at": a.created_at,
        }
        for a in logs
    ]


@router.get("/health", response_model=dict)
def system_health(db: Session = Depends(get_db)) -> dict:
    settings = get_settings()
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_ok = False

    return {
        "status": "healthy" if db_ok else "degraded",
        "service": settings.app_name,
        "version": settings.app_version,
        "database_connected": db_ok,
        "task_worker_mode": task_manager.backend_mode,
        "active_ml_models": db.query(MLModelVersion).filter(MLModelVersion.is_active.is_(True)).count(),
    }
