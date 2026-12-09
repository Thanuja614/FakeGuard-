"""Schemas for job offer analysis, internship/placement checks, and communication scams."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field

from app.db.models import RiskLabel


class JobAnalysisRequest(BaseModel):
    title: str = Field(min_length=2, max_length=255)
    company_name: str = Field(min_length=2, max_length=255)
    location: Optional[str] = Field(default=None, max_length=255)
    employment_type: str = Field(default="full_time", max_length=64)
    is_internship: bool = False
    is_placement_drive: bool = False
    salary_min: Optional[float] = Field(default=None, ge=0)
    salary_max: Optional[float] = Field(default=None, ge=0)
    currency: str = Field(default="USD", max_length=12)
    description: str = Field(min_length=20, max_length=20000)
    requirements: Optional[str] = Field(default=None, max_length=10000)
    contact_email: Optional[str] = Field(default=None, max_length=255)
    contact_phone: Optional[str] = Field(default=None, max_length=64)
    application_url: Optional[str] = Field(default=None, max_length=1024)
    recruiter_name: Optional[str] = Field(default=None, max_length=180)
    company_website: Optional[str] = Field(default=None, max_length=512)


class RiskIndicator(BaseModel):
    code: str
    category: str
    severity: str
    weight: float
    explanation: str
    evidence: Optional[str] = None


class LayerBreakdown(BaseModel):
    ml_probability: float
    nlp_score: float
    rule_score: float
    recruiter_score: float
    network_score: float


class JobAnalysisResponse(BaseModel):
    job_id: int
    title: str
    company_name: str
    overall_risk_score: float
    fraud_probability: float
    risk_label: RiskLabel
    is_duplicate_scam: bool
    similar_scam_matches: list[dict[str, Any]]
    layer_breakdown: LayerBreakdown
    indicators: list[RiskIndicator]
    explainable_summary: str
    evidence_disclaimer: str
    created_at: datetime


class MessageScamRequest(BaseModel):
    channel: str = Field(default="email", pattern="^(email|sms|whatsapp|chat|qr|url)$")
    sender: Optional[str] = Field(default=None, max_length=255)
    subject: Optional[str] = Field(default=None, max_length=255)
    content: str = Field(min_length=5, max_length=20000)
    claimed_company: Optional[str] = Field(default=None, max_length=255)
    urls: list[str] = Field(default_factory=list)


class MessageScamResponse(BaseModel):
    history_id: int
    channel: str
    overall_risk_score: float
    risk_label: RiskLabel
    urgency_score: float
    payment_request_detected: bool
    suspicious_urls: list[dict[str, Any]]
    indicators: list[RiskIndicator]
    explainable_summary: str
    evidence_disclaimer: str


class ResumeProtectRequest(BaseModel):
    resume_text: str = Field(min_length=20, max_length=30000)
    job_listing_id: Optional[int] = None


class ResumeProtectResponse(BaseModel):
    redacted_text: str
    redaction_counts: dict[str, int]
    safety_recommendation: str
