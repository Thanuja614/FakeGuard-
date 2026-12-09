"""Audit logging and real-time fraud alert notifications."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.db.models import AuditLog, Notification, RiskLabel, User, UserRole


def log_audit_event(
    db: Session,
    *,
    actor_user_id: int | None,
    action: str,
    resource_type: str,
    resource_id: str | int | None = None,
    ip_address: str | None = None,
    outcome: str = "success",
    details: dict[str, Any] | None = None,
) -> AuditLog:
    entry = AuditLog(
        actor_user_id=actor_user_id,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        ip_address=ip_address,
        outcome=outcome,
        details=details or {},
    )
    db.add(entry)
    return entry


def dispatch_fraud_alert_if_high_risk(
    db: Session,
    *,
    submitter_user_id: int | None,
    entity_label: str,
    risk_score: float,
    risk_label: RiskLabel,
    summary: str,
) -> None:
    """Feature 6: Generate real-time fraud alerts for submitter and Trust & Safety analysts."""
    if risk_label == RiskLabel.GENUINE and risk_score < 45.0:
        return

    severity = "critical" if risk_label == RiskLabel.FRAUDULENT else "warning"
    title = f"High-Risk Recruitment Alert: {entity_label} ({risk_score:.1f}/100)"

    recipient_ids: set[int] = set()
    if submitter_user_id is not None:
        recipient_ids.add(submitter_user_id)

    staff = (
        db.query(User.id)
        .filter(User.role.in_([UserRole.ADMIN, UserRole.ANALYST]), User.is_active.is_(True))
        .all()
    )
    for (uid,) in staff:
        recipient_ids.add(uid)

    for uid in recipient_ids:
        db.add(
            Notification(
                user_id=uid,
                title=title,
                message=summary,
                severity=severity,
                category="fraud_alert",
                is_read=False,
            )
        )
