"""Module 4 & Channel APIs: Email, SMS, WhatsApp, URL/Domain, and QR Scam Detection."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.core.security import get_optional_user, sanitize_text_input
from app.db.models import DetectionHistory, User
from app.db.session import get_db
from app.schemas.jobs import MessageScamRequest, MessageScamResponse, RiskIndicator
from app.services.audit_service import dispatch_fraud_alert_if_high_risk, log_audit_event
from app.services.job_detector import FREE_EMAIL_DOMAINS
from app.services.network_graph import record_fraud_patterns
from app.services.nlp_scam_engine import analyze_recruitment_text
from app.services.risk_scoring import EVIDENCE_DISCLAIMER, classify_score

router = APIRouter(prefix="/communications", tags=["Communication & URL Scam Detection"])


@router.post("/analyze", response_model=MessageScamResponse)
def analyze_recruitment_message(
    payload: MessageScamRequest,
    request: Request,
    current_user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
) -> MessageScamResponse:
    combined = f"{payload.subject or ''}\n{sanitize_text_input(payload.content)}".strip()
    nlp_res = analyze_recruitment_text(combined, channel=payload.channel, extra_urls=payload.urls)
    indicators = list(nlp_res.indicators)
    score = nlp_res.nlp_risk_score * 100.0

    if payload.sender and "@" in payload.sender:
        dom = payload.sender.split("@", 1)[1].lower().strip()
        if dom in FREE_EMAIL_DOMAINS:
            score += 18.0
            indicators.append(
                RiskIndicator(
                    code="SENDER_FREEMAIL_DOMAIN",
                    category="sender_validation",
                    severity="medium",
                    weight=0.18,
                    explanation=f"Sender '{payload.sender}' originates from free webmail '{dom}'.",
                    evidence=payload.sender,
                )
            )

    overall_score = round(min(100.0, score), 2)
    risk_label = classify_score(overall_score)
    summary = (
        f"{payload.channel.upper()} message classified as {risk_label.value.upper()} ({overall_score:.1f}/100). "
        f"Detected {len(indicators)} indicator(s); payment_request={nlp_res.payment_request_detected}."
    )

    user_id = current_user.id if current_user else None
    history = DetectionHistory(
        user_id=user_id,
        module_name=f"channel_{payload.channel}",
        input_summary=(payload.subject or payload.content)[:180],
        overall_risk_score=overall_score,
        risk_label=risk_label,
        indicators=[ind.model_dump() for ind in indicators],
        raw_result={
            "channel": payload.channel,
            "urgency_score": nlp_res.urgency_score,
            "payment_request_detected": nlp_res.payment_request_detected,
        },
    )
    db.add(history)
    db.flush()

    record_fraud_patterns(db, indicators)
    dispatch_fraud_alert_if_high_risk(
        db,
        submitter_user_id=user_id,
        entity_label=f"{payload.channel.upper()} Outreach",
        risk_score=overall_score,
        risk_label=risk_label,
        summary=summary,
    )
    log_audit_event(
        db,
        actor_user_id=user_id,
        action="analyze_communication",
        resource_type="detection_history",
        resource_id=history.id,
        ip_address=request.client.host if request.client else None,
        details={"channel": payload.channel, "overall_score": overall_score},
    )
    db.commit()
    db.refresh(history)

    return MessageScamResponse(
        history_id=history.id,
        channel=payload.channel,
        overall_risk_score=overall_score,
        risk_label=risk_label,
        urgency_score=nlp_res.urgency_score,
        payment_request_detected=nlp_res.payment_request_detected,
        suspicious_urls=nlp_res.suspicious_urls,
        indicators=indicators,
        explainable_summary=summary,
        evidence_disclaimer=EVIDENCE_DISCLAIMER,
    )
