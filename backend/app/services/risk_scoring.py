"""Features 1, 2 & 5: Multi-Layer Verification Engine, AI Fraud Intelligence Score, and Explainable AI."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.db.models import (
    DetectionHistory,
    FraudPrediction,
    JobListing,
    RiskLabel,
    RiskScore,
    SuspiciousContact,
)
from app.schemas.jobs import JobAnalysisRequest, JobAnalysisResponse, LayerBreakdown, RiskIndicator
from app.services.audit_service import dispatch_fraud_alert_if_high_risk, log_audit_event
from app.services.job_detector import evaluate_job_rules
from app.services.ml_pipeline import predict_job_fraud_probability
from app.services.network_graph import (
    compute_network_risk,
    find_similar_scam_postings,
    record_fraud_patterns,
)
from app.services.nlp_scam_engine import analyze_recruitment_text


EVIDENCE_DISCLAIMER = (
    "Assessment is derived from submitted text, structural heuristics, local ML/NLP models, "
    "and internal fraud reports without commercial third-party verification APIs; treat as decision support."
)


def classify_score(score_0_to_100: float) -> RiskLabel:
    if score_0_to_100 >= 62.0:
        return RiskLabel.FRAUDULENT
    if score_0_to_100 >= 32.0:
        return RiskLabel.SUSPICIOUS
    return RiskLabel.GENUINE


def _upsert_suspicious_contact(
    db: Session, contact_type: str, contact_value: str, company_name: str, risk_score: float
) -> None:
    norm = contact_value.lower().strip() if contact_type == "email" else contact_value.strip()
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
                associated_company=company_name,
                report_count=1,
                risk_score=risk_score,
                tags=["auto_flagged_job_analysis"],
            )
        )
    else:
        existing.report_count += 1
        existing.risk_score = max(existing.risk_score, risk_score)


def run_multilayer_job_verification(
    db: Session,
    payload: JobAnalysisRequest,
    user_id: int | None = None,
    ip_address: str | None = None,
) -> JobAnalysisResponse:
    """Execute 5-layer job fraud verification: ML + NLP + Rule Engine + Network + Duplicate Similarity."""
    combined_text = f"{payload.title}\n{payload.description}\n{payload.requirements or ''}"
    extra_urls = [u for u in (payload.application_url, payload.company_website) if u]

    # Layer 1: Rule & Salary/Contact Anomaly Engine
    rule_eval = evaluate_job_rules(payload)

    # Layer 2: NLP Scam & Urgency Engine
    nlp_eval = analyze_recruitment_text(combined_text, channel="job_posting", extra_urls=extra_urls)

    # Layer 3: Trained ML Prediction Engine
    ml_prob, model_ver, feature_contribs = predict_job_fraud_probability(
        db,
        title=payload.title,
        company_name=payload.company_name,
        description=payload.description,
        requirements=payload.requirements or "",
        salary_min=payload.salary_min,
        salary_max=payload.salary_max,
        telecommuting="remote" in (payload.location or "").lower() or payload.employment_type == "remote",
        has_company_logo=bool(payload.company_website),
        has_questions=bool(payload.requirements and len(payload.requirements) > 30),
        contact_domain_type=rule_eval.contact_domain_type,
    )

    # Layer 4: Scam Network Graph Linkage
    network_score, network_indicators = compute_network_risk(
        db,
        company_name=payload.company_name,
        contact_email=payload.contact_email,
        contact_phone=payload.contact_phone,
    )

    # Layer 5: Duplicate / Slightly Modified Scam Similarity
    is_dup, sim_matches = find_similar_scam_postings(db, payload.title, payload.description)

    all_indicators: list[RiskIndicator] = [*rule_eval.indicators, *nlp_eval.indicators, *network_indicators]
    if is_dup:
        all_indicators.append(
            RiskIndicator(
                code="DUPLICATE_SCAM_SIMILARITY",
                category="duplicate_detection",
                severity="high",
                weight=0.25,
                explanation=f"Posting closely matches {len(sim_matches)} previously flagged recruitment scam(s).",
                evidence=sim_matches[0]["title"],
            )
        )

    recruiter_signal_score = 0.25 if rule_eval.contact_domain_type in {"freemail", "lookalike"} else 0.0
    weighted_0_to_1 = (
        ml_prob * 0.34
        + nlp_eval.nlp_risk_score * 0.28
        + rule_eval.rule_score * 0.22
        + network_score * 0.10
        + recruiter_signal_score * 0.06
        + (0.12 if is_dup else 0.0)
    )
    overall_score = round(min(100.0, weighted_0_to_1 * 100.0), 2)
    risk_label = classify_score(overall_score)

    top_reasons = [ind.explanation for ind in sorted(all_indicators, key=lambda x: x.weight, reverse=True)[:3]]
    if top_reasons:
        explainable_summary = (
            f"Classified as {risk_label.value.upper()} ({overall_score:.1f}/100) using {model_ver.algorithm} "
            f"+ multi-layer NLP/rule verification. Key drivers: {' '.join(top_reasons)}"
        )
    else:
        explainable_summary = (
            f"Classified as {risk_label.value.upper()} ({overall_score:.1f}/100). "
            "No fee requests, urgency lures, or domain mismatches were detected in submitted evidence."
        )

    job_row = JobListing(
        submitted_by_user_id=user_id,
        title=payload.title,
        company_name=payload.company_name,
        location=payload.location,
        employment_type=payload.employment_type,
        is_internship=payload.is_internship,
        is_placement_drive=payload.is_placement_drive,
        salary_min=payload.salary_min,
        salary_max=payload.salary_max,
        currency=payload.currency,
        description=payload.description,
        requirements=payload.requirements,
        contact_email=payload.contact_email,
        contact_phone=payload.contact_phone,
        application_url=payload.application_url,
        text_fingerprint=rule_eval.text_fingerprint,
        fraud_probability=round(ml_prob, 4),
        risk_label=risk_label,
        is_duplicate_scam=is_dup,
        explanation={
            "summary": explainable_summary,
            "model_version": model_ver.version_tag,
            "indicators": [ind.model_dump() for ind in all_indicators],
        },
    )
    db.add(job_row)
    db.flush()

    db.add(
        FraudPrediction(
            entity_type="job_listing",
            entity_id=job_row.id,
            model_version_id=model_ver.id,
            predicted_label=risk_label,
            fraud_probability=ml_prob,
            feature_contributions=feature_contribs,
        )
    )
    db.add(
        RiskScore(
            entity_type="job_listing",
            entity_id=job_row.id,
            overall_score=overall_score,
            ml_component=round(ml_prob * 100.0, 2),
            nlp_component=round(nlp_eval.nlp_risk_score * 100.0, 2),
            rule_component=round(rule_eval.rule_score * 100.0, 2),
            network_component=round(network_score * 100.0, 2),
            risk_label=risk_label,
            evidence_disclaimer=EVIDENCE_DISCLAIMER,
            indicators=[ind.model_dump() for ind in all_indicators],
        )
    )
    db.add(
        DetectionHistory(
            user_id=user_id,
            module_name="job_offer_detection",
            input_summary=f"{payload.title} @ {payload.company_name}",
            overall_risk_score=overall_score,
            risk_label=risk_label,
            indicators=[ind.model_dump() for ind in all_indicators],
            raw_result={"job_id": job_row.id, "ml_probability": ml_prob},
        )
    )

    if risk_label == RiskLabel.FRAUDULENT:
        if payload.contact_email:
            _upsert_suspicious_contact(db, "email", payload.contact_email, payload.company_name, overall_score)
        if payload.contact_phone:
            _upsert_suspicious_contact(db, "phone", payload.contact_phone, payload.company_name, overall_score)

    record_fraud_patterns(db, all_indicators)
    dispatch_fraud_alert_if_high_risk(
        db,
        submitter_user_id=user_id,
        entity_label=f"{payload.title} ({payload.company_name})",
        risk_score=overall_score,
        risk_label=risk_label,
        summary=explainable_summary,
    )
    log_audit_event(
        db,
        actor_user_id=user_id,
        action="analyze_job_offer",
        resource_type="job_listing",
        resource_id=job_row.id,
        ip_address=ip_address,
        details={"risk_label": risk_label.value, "overall_score": overall_score},
    )

    db.commit()
    db.refresh(job_row)

    return JobAnalysisResponse(
        job_id=job_row.id,
        title=job_row.title,
        company_name=job_row.company_name,
        overall_risk_score=overall_score,
        fraud_probability=round(ml_prob, 4),
        risk_label=risk_label,
        is_duplicate_scam=is_dup,
        similar_scam_matches=sim_matches,
        layer_breakdown=LayerBreakdown(
            ml_probability=round(ml_prob * 100.0, 2),
            nlp_score=round(nlp_eval.nlp_risk_score * 100.0, 2),
            rule_score=round(rule_eval.rule_score * 100.0, 2),
            recruiter_score=round(recruiter_signal_score * 100.0, 2),
            network_score=round(network_score * 100.0, 2),
        ),
        indicators=all_indicators,
        explainable_summary=explainable_summary,
        evidence_disclaimer=EVIDENCE_DISCLAIMER,
        created_at=job_row.created_at,
    )
