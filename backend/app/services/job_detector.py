"""Module 1: Fake Job Offer, Internship, and Placement Drive Rule & Anomaly Engine."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

from app.schemas.jobs import JobAnalysisRequest, RiskIndicator
from app.services.nlp_scam_engine import analyze_recruitment_text


FREE_EMAIL_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "proton.me",
    "protonmail.com",
    "aol.com",
    "yandex.com",
    "zohomail.com",
}


@dataclass
class JobRuleEvaluation:
    rule_score: float
    contact_domain_type: str
    text_fingerprint: str
    indicators: list[RiskIndicator] = field(default_factory=list)


def compute_text_fingerprint(text: str) -> str:
    normalized = re.sub(r"\s+", " ", re.sub(r"[^a-z0-9\s]", "", text.lower())).strip()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def evaluate_job_rules(payload: JobAnalysisRequest) -> JobRuleEvaluation:
    """Evaluate salary anomalies, unrealistic requirements, contact emails, and internship/placement scams."""
    indicators: list[RiskIndicator] = []
    score = 0.0
    combined = f"{payload.title}\n{payload.description}\n{payload.requirements or ''}"
    fingerprint = compute_text_fingerprint(f"{payload.title} {payload.description}")

    # 1. Contact email domain check
    domain_type = "unknown"
    if payload.contact_email and "@" in payload.contact_email:
        domain = payload.contact_email.split("@", 1)[1].lower().strip()
        if domain in FREE_EMAIL_DOMAINS:
            domain_type = "freemail"
            score += 0.24
            indicators.append(
                RiskIndicator(
                    code="FREEMAIL_RECRUITER_CONTACT",
                    category="contact_validation",
                    severity="high",
                    weight=0.24,
                    explanation=f"Job contact uses free webmail domain '{domain}' instead of a corporate domain.",
                    evidence=payload.contact_email,
                )
            )
        else:
            company_slug = re.sub(r"[^a-z0-9]", "", payload.company_name.lower())
            domain_root = re.sub(r"[^a-z0-9]", "", domain.split(".")[0])
            if company_slug and domain_root and company_slug not in domain_root and domain_root not in company_slug:
                domain_type = "lookalike"
                score += 0.20
                indicators.append(
                    RiskIndicator(
                        code="COMPANY_EMAIL_DOMAIN_MISMATCH",
                        category="contact_validation",
                        severity="medium",
                        weight=0.20,
                        explanation=f"Contact domain '{domain}' does not match claimed company '{payload.company_name}'.",
                        evidence=payload.contact_email,
                    )
                )
            else:
                domain_type = "corporate"

    # 2. Unrealistic salary promises
    sal_max = payload.salary_max or payload.salary_min
    is_entry_or_intern = payload.is_internship or bool(
        re.search(r"\b(intern|trainee|fresher|entry[\s-]?level|data\s+entry|assistant)\b", payload.title, re.I)
    )
    if sal_max is not None:
        if is_entry_or_intern and sal_max > 130000:
            score += 0.30
            indicators.append(
                RiskIndicator(
                    code="UNREALISTIC_ENTRY_SALARY",
                    category="salary_anomaly",
                    severity="high",
                    weight=0.30,
                    explanation=f"Advertised compensation ({payload.currency} {sal_max:,.0f}) is anomalously high for an internship/entry role.",
                )
            )
        elif sal_max > 350000 and "vp" not in payload.title.lower() and "director" not in payload.title.lower():
            score += 0.22
            indicators.append(
                RiskIndicator(
                    code="EXTREME_SALARY_OUTLIER",
                    category="salary_anomaly",
                    severity="medium",
                    weight=0.22,
                    explanation=f"Salary ceiling ({payload.currency} {sal_max:,.0f}) significantly exceeds typical market bands.",
                )
            )

    if payload.salary_min and payload.salary_max and payload.salary_max > payload.salary_min * 3.5:
        score += 0.14
        indicators.append(
            RiskIndicator(
                code="SUSPICIOUS_SALARY_SPREAD",
                category="salary_anomaly",
                severity="low",
                weight=0.14,
                explanation="Unusually wide salary band (>3.5x spread) commonly used in clickbait job ads.",
            )
        )

    # 3. Unrealistic "no experience / no interview" requirements
    if re.search(r"\b(no\s+experience\s+needed|any\s+graduate|no\s+skills?\s+required)\b", combined, re.I) and (
        (sal_max or 0) >= 90000 or "weekly" in combined.lower() or "daily" in combined.lower()
    ):
        score += 0.22
        indicators.append(
            RiskIndicator(
                code="UNREALISTIC_QUALIFICATION_TO_PAY_RATIO",
                category="requirement_anomaly",
                severity="high",
                weight=0.22,
                explanation="Promises high earnings while explicitly requiring zero experience or screening.",
            )
        )

    # 4. Internship & Placement Drive specific checks
    if (payload.is_internship or payload.is_placement_drive) and re.search(
        r"\b(pay\s+for\s+certificate|training\s+fee|placement\s+fee|registration\s+fee|kit\s+fee)\b",
        combined,
        re.I,
    ):
        score += 0.35
        indicators.append(
            RiskIndicator(
                code="PAID_INTERNSHIP_OR_PLACEMENT_SCAM",
                category="internship_placement_fraud",
                severity="high",
                weight=0.35,
                explanation="Legitimate internships and campus placement drives do not charge candidates training or placement fees.",
            )
        )

    # 5. NLP cross-check on application URL if present
    if payload.application_url:
        nlp_url_check = analyze_recruitment_text(
            payload.application_url, channel="url", extra_urls=[payload.application_url]
        )
        for ind in nlp_url_check.indicators:
            score += ind.weight
            indicators.append(ind)

    return JobRuleEvaluation(
        rule_score=round(min(1.0, score), 3),
        contact_domain_type=domain_type,
        text_fingerprint=fingerprint,
        indicators=indicators,
    )
