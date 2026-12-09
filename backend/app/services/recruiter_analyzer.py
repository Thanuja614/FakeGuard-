"""Module 3: Fake Recruiter and Company Verification & Impersonation Detection."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.db.models import Company, FraudReport, Recruiter, RiskLabel, SuspiciousContact
from app.schemas.jobs import RiskIndicator
from app.schemas.recruiters import RecruiterVerifyRequest
from app.services.job_detector import FREE_EMAIL_DOMAINS
from app.services.nlp_scam_engine import IMPERSONATED_BRANDS


DISPOSABLE_DOMAINS = {
    "mailinator.com",
    "tempmail.com",
    "guerrillamail.com",
    "10minutemail.com",
    "yopmail.com",
    "trashmail.com",
    "sharklasers.com",
}


def _normalize_company_name(name: str) -> str:
    cleaned = re.sub(r"\b(inc|llc|ltd|limited|corp|corporation|pvt|gmbh)\b", "", name.lower())
    return re.sub(r"[^a-z0-9]", "", cleaned)


def _extract_host(url: str | None) -> str | None:
    if not url:
        return None
    raw = url if "://" in url else f"https://{url}"
    return (urlparse(raw).hostname or "").lower().lstrip("www.")


def evaluate_and_store_recruiter(db: Session, payload: RecruiterVerifyRequest) -> tuple[Recruiter, Company, list[RiskIndicator]]:
    """Analyze recruiter identity, email domain, impersonation cues, and company consistency."""
    indicators: list[RiskIndicator] = []
    risk_score = 0.0
    impersonation = False

    norm_company = _normalize_company_name(payload.claimed_company_name)
    website_host = _extract_host(payload.company_website)

    company = (
        db.query(Company).filter(Company.normalized_name == norm_company).first()
        if norm_company
        else None
    )
    if company is None:
        company = Company(
            name=payload.claimed_company_name.strip(),
            normalized_name=norm_company or payload.claimed_company_name.lower().strip(),
            official_domain=website_host,
            website_url=payload.company_website,
            registration_number=payload.company_registration_number,
            country=payload.company_country,
            reputation_score=62.0 if website_host else 42.0,
            verification_status="pending_review",
            risk_flags=[],
        )
        db.add(company)
        db.flush()
    else:
        if website_host and company.official_domain and website_host != company.official_domain:
            risk_score += 24.0
            indicators.append(
                RiskIndicator(
                    code="WEBSITE_MISMATCH_WITH_RECORD",
                    category="company_consistency",
                    severity="high",
                    weight=0.24,
                    explanation=f"Provided website '{website_host}' differs from recorded domain '{company.official_domain}'.",
                )
            )

    email_domain: str | None = None
    if payload.email and "@" in payload.email:
        email_domain = payload.email.split("@", 1)[1].lower().strip()
        if email_domain in DISPOSABLE_DOMAINS:
            risk_score += 40.0
            indicators.append(
                RiskIndicator(
                    code="DISPOSABLE_EMAIL_DOMAIN",
                    category="email_domain",
                    severity="high",
                    weight=0.40,
                    explanation=f"Recruiter email uses disposable domain '{email_domain}'.",
                    evidence=payload.email,
                )
            )
        elif email_domain in FREE_EMAIL_DOMAINS:
            risk_score += 28.0
            indicators.append(
                RiskIndicator(
                    code="FREEMAIL_DOMAIN",
                    category="email_domain",
                    severity="high",
                    weight=0.28,
                    explanation=f"Recruiter uses free webmail '{email_domain}' rather than an official corporate domain.",
                    evidence=payload.email,
                )
            )
        elif website_host and email_domain != website_host and not email_domain.endswith(f".{website_host}"):
            risk_score += 25.0
            impersonation = True
            indicators.append(
                RiskIndicator(
                    code="DOMAIN_WEBSITE_MISMATCH",
                    category="impersonation",
                    severity="high",
                    weight=0.25,
                    explanation=f"Recruiter email domain '{email_domain}' does not match company website '{website_host}'.",
                    evidence=payload.email,
                )
            )

        # Lookalike brand impersonation check
        for brand in IMPERSONATED_BRANDS:
            if brand in norm_company and email_domain != f"{brand}.com" and not email_domain.endswith(f".{brand}.com"):
                risk_score += 30.0
                impersonation = True
                indicators.append(
                    RiskIndicator(
                        code="BRAND_IMPERSONATION_INDICATOR",
                        category="impersonation",
                        severity="high",
                        weight=0.30,
                        explanation=f"Claims affiliation with '{brand}' while emailing from unverified domain '{email_domain}'.",
                        evidence=email_domain,
                    )
                )
                break

    # Check community fraud reports & suspicious contact blacklist
    if payload.email:
        prior_contact = (
            db.query(SuspiciousContact)
            .filter(
                SuspiciousContact.contact_type == "email",
                SuspiciousContact.contact_value == payload.email.lower().strip(),
            )
            .first()
        )
        if prior_contact is not None:
            risk_score += min(35.0, 15.0 + prior_contact.report_count * 5.0)
            indicators.append(
                RiskIndicator(
                    code="BLACKLISTED_RECRUITER_EMAIL",
                    category="scam_network",
                    severity="high",
                    weight=0.30,
                    explanation=f"Email appears in {prior_contact.report_count} prior suspicious activity record(s).",
                    evidence=payload.email,
                )
            )

    if payload.phone:
        prior_phone = (
            db.query(SuspiciousContact)
            .filter(
                SuspiciousContact.contact_type == "phone",
                SuspiciousContact.contact_value == payload.phone.strip(),
            )
            .first()
        )
        if prior_phone is not None:
            risk_score += min(30.0, 15.0 + prior_phone.report_count * 5.0)
            indicators.append(
                RiskIndicator(
                    code="BLACKLISTED_RECRUITER_PHONE",
                    category="scam_network",
                    severity="high",
                    weight=0.25,
                    explanation=f"Phone number matches {prior_phone.report_count} prior fraud report(s).",
                    evidence=payload.phone,
                )
            )

    prior_company_reports = (
        db.query(FraudReport)
        .filter(FraudReport.company_name.ilike(f"%{payload.claimed_company_name.strip()}%"))
        .count()
    )
    if prior_company_reports > 0:
        risk_score += min(25.0, prior_company_reports * 8.0)
        indicators.append(
            RiskIndicator(
                code="PRIOR_COMPANY_FRAUD_REPORTS",
                category="reputation",
                severity="medium",
                weight=0.20,
                explanation=f"Found {prior_company_reports} community fraud report(s) referencing this company name.",
            )
        )

    if payload.linkedin_url and "linkedin.com/in/" not in payload.linkedin_url.lower():
        risk_score += 12.0
        indicators.append(
            RiskIndicator(
                code="INVALID_LINKEDIN_PROFILE_FORMAT",
                category="profile_validation",
                severity="low",
                weight=0.12,
                explanation="Recruiter profile URL does not follow standard LinkedIn member format.",
                evidence=payload.linkedin_url,
            )
        )

    if not payload.company_website and not payload.company_registration_number:
        risk_score += 14.0
        indicators.append(
            RiskIndicator(
                code="INSUFFICIENT_COMPANY_METADATA",
                category="company_consistency",
                severity="medium",
                weight=0.14,
                explanation="No verifiable corporate website or registration identifier was supplied.",
            )
        )

    bounded_score = round(min(100.0, risk_score), 2)
    if bounded_score >= 60.0:
        label = RiskLabel.FRAUDULENT
    elif bounded_score >= 30.0:
        label = RiskLabel.SUSPICIOUS
    else:
        label = RiskLabel.GENUINE

    company.reputation_score = round(max(5.0, 100.0 - bounded_score * 0.85), 2)
    company.risk_flags = [ind.code for ind in indicators]

    recruiter = Recruiter(
        company_id=company.id,
        full_name=payload.full_name.strip(),
        email=payload.email.lower().strip() if payload.email else None,
        phone=payload.phone.strip() if payload.phone else None,
        linkedin_url=payload.linkedin_url,
        claimed_company_name=payload.claimed_company_name.strip(),
        email_domain=email_domain,
        risk_score=bounded_score,
        risk_label=label,
        impersonation_detected=impersonation,
        signals=[ind.model_dump() for ind in indicators],
    )
    db.add(recruiter)
    db.commit()
    db.refresh(recruiter)
    db.refresh(company)
    return recruiter, company, indicators
