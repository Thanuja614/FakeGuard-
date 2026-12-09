"""Module 4: NLP-based recruitment scam, urgency, payment, URL, and QR payload analysis."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from app.schemas.jobs import RiskIndicator


SCAM_PHRASE_PATTERNS: list[tuple[str, str, float, str]] = [
    (
        "FEE_REGISTRATION",
        r"\b(?:registration|processing|verification|training|onboarding|placement)\s+(?:fee|charge|charges|payment)\b",
        0.34,
        "Requests upfront registration, verification, or processing fees from job seekers.",
    ),
    (
        "SECURITY_DEPOSIT",
        r"\b(?:refundable\s+)?(?:security\s+deposit|equipment\s+deposit|laptop\s+deposit|caution\s+money)\b",
        0.36,
        "Requests a security or equipment deposit prior to employment.",
    ),
    (
        "PAYMENT_CHANNEL_RISK",
        r"\b(?:gift\s*card|itunes|steam\s*card|western\s*union|moneygram|crypto|usdt|bitcoin|zelle|cashapp|upi\s*id)\b",
        0.34,
        "References untraceable or high-risk payment rails (gift cards, crypto, peer transfer).",
    ),
    (
        "CHECK_CASHING_LURE",
        r"\b(?:cashier'?s?\s+check|mail\s+you\s+a\s+check|approved\s+vendor|package\s+forwarding)\b",
        0.35,
        "Matches known fake-check equipment reimbursement or reshipping scam patterns.",
    ),
    (
        "NO_INTERVIEW_SELECTION",
        r"\b(?:no\s+interview|instant\s+selection|direct\s+joining|guaranteed\s+placement|guaranteed\s+offer)\b",
        0.24,
        "Promises guaranteed job selection or placement without standard evaluation.",
    ),
    (
        "SENSITIVE_PII_HARVEST",
        r"\b(?:bank\s+account\s+(?:details|info|number)|routing\s+number|passport\s+photo|ssn|social\s+security|aadhaar|cvv)\b",
        0.28,
        "Solicits sensitive banking or identity documents in early recruitment messages.",
    ),
    (
        "OFF_PLATFORM_CHAT",
        r"\b(?:whatsapp|telegram|signal\s+app|hangouts)\b",
        0.18,
        "Redirects candidates to encrypted personal messaging apps outside corporate ATS channels.",
    ),
]

URGENCY_PATTERNS: list[tuple[str, str, float]] = [
    ("URGENT_DEADLINE", r"\b(?:within\s+\d+\s+hours?|before\s+midnight|today\s+only|expires?\s+soon)\b", 0.28),
    ("LIMITED_SLOTS", r"\b(?:limited\s+slots?|last\s+chance|act\s+now|immediate\s+joining|urgent\s+hiring)\b", 0.22),
    ("PRESSURE_TONE", r"\b(?:congratulations!?\s+you\s+(?:are|were)\s+(?:shortlisted|selected)|claim\s+your\s+offer)\b", 0.22),
]

URL_REGEX = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
SHORTENER_DOMAINS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "cutt.ly", "is.gd", "ow.ly"}
SUSPICIOUS_TLDS = (".xyz", ".top", ".click", ".loan", ".gq", ".tk", ".ml", ".cf", ".work", ".buzz")
IMPERSONATED_BRANDS = ("google", "microsoft", "amazon", "meta", "apple", "netflix", "ibm", "infosys", "tcs", "accenture")


@dataclass
class NLPAnalysisResult:
    nlp_risk_score: float
    urgency_score: float
    payment_request_detected: bool
    matched_keywords: list[str] = field(default_factory=list)
    suspicious_urls: list[dict] = field(default_factory=list)
    indicators: list[RiskIndicator] = field(default_factory=list)


def analyze_url(url: str) -> dict:
    """Inspect a recruitment or QR-decoded URL for phishing and domain-spoofing heuristics."""
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").lower()
    flags: list[str] = []
    risk = 0.0

    if parsed.scheme == "http":
        flags.append("unencrypted_http")
        risk += 0.18
    if host in SHORTENER_DOMAINS:
        flags.append("url_shortener_obfuscation")
        risk += 0.35
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        flags.append("high_risk_tld")
        risk += 0.30
    if host.count("-") >= 2:
        flags.append("hyphenated_lookalike_domain")
        risk += 0.20
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host):
        flags.append("raw_ip_address_host")
        risk += 0.45
    if any(brand in host for brand in IMPERSONATED_BRANDS) and not any(
        host == f"{brand}.com" or host.endswith(f".{brand}.com") for brand in IMPERSONATED_BRANDS
    ):
        flags.append("brand_impersonation_subdomain_or_lookalike")
        risk += 0.42
    if any(tok in parsed.path.lower() for tok in ("pay", "fee", "verify-kyc", "deposit", "claim-offer")):
        flags.append("suspicious_payment_or_kyc_path")
        risk += 0.25

    return {
        "url": url,
        "host": host,
        "flags": flags,
        "risk_score": round(min(1.0, risk), 3),
        "is_suspicious": risk >= 0.25,
    }


def analyze_recruitment_text(
    text: str,
    channel: str = "job_posting",
    extra_urls: list[str] | None = None,
) -> NLPAnalysisResult:
    """Run contextual NLP pattern extraction, urgency scoring, and URL analysis."""
    normalized = text.strip()
    indicators: list[RiskIndicator] = []
    matched_keywords: list[str] = []
    total_nlp = 0.0
    payment_detected = False

    for code, pattern, weight, explanation in SCAM_PHRASE_PATTERNS:
        match = re.search(pattern, normalized, re.IGNORECASE)
        if match:
            snippet = match.group(0)
            matched_keywords.append(snippet)
            total_nlp += weight
            if code in {"FEE_REGISTRATION", "SECURITY_DEPOSIT", "PAYMENT_CHANNEL_RISK", "CHECK_CASHING_LURE"}:
                payment_detected = True
            indicators.append(
                RiskIndicator(
                    code=code,
                    category="nlp_scam",
                    severity="high" if weight >= 0.3 else "medium",
                    weight=weight,
                    explanation=explanation,
                    evidence=snippet,
                )
            )

    urgency_total = 0.0
    for code, pattern, weight in URGENCY_PATTERNS:
        match = re.search(pattern, normalized, re.IGNORECASE)
        if match:
            urgency_total += weight
            matched_keywords.append(match.group(0))
            indicators.append(
                RiskIndicator(
                    code=code,
                    category="urgency_manipulation",
                    severity="medium",
                    weight=weight,
                    explanation="Uses artificial urgency or scarcity pressure typical of recruitment scams.",
                    evidence=match.group(0),
                )
            )

    # Channel-specific adjustments (SMS / WhatsApp / QR)
    if channel in {"sms", "whatsapp", "qr"} and re.search(
        r"\b(part[\s-]?time|daily\s+earn|work\s+from\s+phone|click\s+link|like\s+videos)\b",
        normalized,
        re.IGNORECASE,
    ):
        total_nlp += 0.30
        indicators.append(
            RiskIndicator(
                code="TASK_SCAM_CHANNEL_LURE",
                category="channel_nlp",
                severity="high",
                weight=0.30,
                explanation=f"Matches {channel.upper()} task-scam or fake part-time earning outreach pattern.",
            )
        )

    extracted_urls = list(dict.fromkeys(URL_REGEX.findall(normalized) + (extra_urls or [])))
    url_results = [analyze_url(u) for u in extracted_urls]
    for ur in url_results:
        if ur["is_suspicious"]:
            total_nlp += ur["risk_score"] * 0.55
            indicators.append(
                RiskIndicator(
                    code="SUSPICIOUS_URL_OR_QR",
                    category="url_analysis",
                    severity="high" if ur["risk_score"] >= 0.4 else "medium",
                    weight=round(ur["risk_score"] * 0.55, 3),
                    explanation=f"Suspicious URL detected ({', '.join(ur['flags'])}).",
                    evidence=ur["url"],
                )
            )

    # Excessive uppercase shouting or exclamation density
    exclamations = normalized.count("!")
    if exclamations >= 4:
        total_nlp += 0.08
        indicators.append(
            RiskIndicator(
                code="EXCESSIVE_PUNCTUATION",
                category="stylometry",
                severity="low",
                weight=0.08,
                explanation=f"Contains {exclamations} exclamation marks, common in promotional scam lures.",
            )
        )

    urgency_score = round(min(1.0, urgency_total), 3)
    nlp_score = round(min(1.0, total_nlp + urgency_score * 0.45), 3)
    return NLPAnalysisResult(
        nlp_risk_score=nlp_score,
        urgency_score=urgency_score,
        payment_request_detected=payment_detected,
        matched_keywords=matched_keywords,
        suspicious_urls=url_results,
        indicators=indicators,
    )
