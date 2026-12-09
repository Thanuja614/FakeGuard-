"""Schemas for recruiter and company verification, reporting, ML, and admin APIs."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field

from app.db.models import CaseStatus, RiskLabel
from app.schemas.jobs import RiskIndicator


class RecruiterVerifyRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=180)
    email: Optional[str] = Field(default=None, max_length=255)
    phone: Optional[str] = Field(default=None, max_length=64)
    linkedin_url: Optional[str] = Field(default=None, max_length=512)
    claimed_company_name: str = Field(min_length=2, max_length=255)
    company_website: Optional[str] = Field(default=None, max_length=512)
    company_registration_number: Optional[str] = Field(default=None, max_length=128)
    company_country: Optional[str] = Field(default=None, max_length=100)


class RecruiterVerifyResponse(BaseModel):
    recruiter_id: int
    company_id: int
    full_name: str
    claimed_company_name: str
    email_domain: Optional[str]
    risk_score: float
    risk_label: RiskLabel
    impersonation_detected: bool
    company_reputation_score: float
    indicators: list[RiskIndicator]
    evidence_disclaimer: str


class FraudReportCreateRequest(BaseModel):
    target_type: str = Field(pattern="^(job_posting|recruiter|company|document|url|payment)$")
    target_name: str = Field(min_length=2, max_length=255)
    company_name: Optional[str] = Field(default=None, max_length=255)
    contact_email: Optional[str] = Field(default=None, max_length=255)
    contact_phone: Optional[str] = Field(default=None, max_length=64)
    suspicious_url: Optional[str] = Field(default=None, max_length=1024)
    scam_channel: str = Field(default="job_portal", max_length=64)
    amount_demanded: Optional[float] = Field(default=None, ge=0)
    description: str = Field(min_length=15, max_length=10000)
    severity: str = Field(default="medium", pattern="^(low|medium|high|critical)$")


class FraudReportResponse(BaseModel):
    id: int
    target_type: str
    target_name: str
    company_name: Optional[str]
    contact_email: Optional[str]
    contact_phone: Optional[str]
    scam_channel: str
    amount_demanded: Optional[float]
    status: str
    severity: str
    created_at: datetime

    model_config = {"from_attributes": True}


class CaseUpdateRequest(BaseModel):
    status: CaseStatus
    priority: Optional[str] = Field(default=None, pattern="^(low|medium|high|critical)$")
    findings: Optional[str] = Field(default=None, max_length=10000)


class UserFeedbackRequest(BaseModel):
    detection_history_id: Optional[int] = None
    agreed_with_verdict: bool
    actual_outcome: Optional[str] = Field(default=None, max_length=64)
    comments: Optional[str] = Field(default=None, max_length=2000)


class TrainModelsRequest(BaseModel):
    dataset_name: str = Field(default="fakeguard_recruitment_corpus_v1", max_length=180)
    test_size: float = Field(default=0.2, ge=0.1, le=0.4)
    random_state: int = 42


class MLModelMetricsResponse(BaseModel):
    id: int
    model_name: str
    algorithm: str
    version_tag: str
    dataset_name: str
    training_samples: int
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    confusion_matrix: list[list[int]]
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class AdminOverviewResponse(BaseModel):
    total_users: int
    total_jobs_analyzed: int
    fraudulent_jobs_count: int
    suspicious_jobs_count: int
    total_documents_verified: int
    total_reports: int
    open_cases: int
    active_models: int
    recent_alerts: list[dict[str, Any]]
