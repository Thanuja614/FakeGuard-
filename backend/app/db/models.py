"""Relational database schema for the FakeGuard platform."""

from __future__ import annotations

import enum
from datetime import datetime
from typing import Optional

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, utc_now


class UserRole(str, enum.Enum):
    CANDIDATE = "candidate"
    ANALYST = "analyst"
    RECRUITER_VERIFIER = "recruiter_verifier"
    ADMIN = "admin"


class RiskLabel(str, enum.Enum):
    GENUINE = "genuine"
    SUSPICIOUS = "suspicious"
    FRAUDULENT = "fraudulent"


class CaseStatus(str, enum.Enum):
    OPEN = "open"
    IN_REVIEW = "in_review"
    ESCALATED = "escalated"
    RESOLVED_FRAUD = "resolved_fraud"
    RESOLVED_BENIGN = "resolved_benign"


class User(Base, TimestampMixin):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(180), nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[UserRole] = mapped_column(
        Enum(UserRole), default=UserRole.CANDIDATE, nullable=False, index=True
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    privacy_consent: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    admin_profile: Mapped[Optional["AdministratorProfile"]] = relationship(
        back_populates="user", uselist=False, cascade="all, delete-orphan"
    )
    documents: Mapped[list["UploadedDocument"]] = relationship(back_populates="owner")
    reports: Mapped[list["FraudReport"]] = relationship(back_populates="reporter")
    notifications: Mapped[list["Notification"]] = relationship(back_populates="user")


class AdministratorProfile(Base, TimestampMixin):
    __tablename__ = "administrators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    department: Mapped[str] = mapped_column(String(120), default="Trust & Safety")
    clearance_level: Mapped[int] = mapped_column(Integer, default=3)
    can_manage_models: Mapped[bool] = mapped_column(Boolean, default=True)
    can_export_evidence: Mapped[bool] = mapped_column(Boolean, default=True)

    user: Mapped["User"] = relationship(back_populates="admin_profile")


class Company(Base, TimestampMixin):
    __tablename__ = "companies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    normalized_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    official_domain: Mapped[Optional[str]] = mapped_column(String(255), index=True)
    website_url: Mapped[Optional[str]] = mapped_column(String(512))
    registration_number: Mapped[Optional[str]] = mapped_column(String(128))
    country: Mapped[Optional[str]] = mapped_column(String(100))
    industry: Mapped[Optional[str]] = mapped_column(String(120))
    reputation_score: Mapped[float] = mapped_column(Float, default=50.0, nullable=False)
    verification_status: Mapped[str] = mapped_column(
        String(50), default="unverified", nullable=False, index=True
    )
    risk_flags: Mapped[list] = mapped_column(JSON, default=list)

    recruiters: Mapped[list["Recruiter"]] = relationship(back_populates="company")
    job_listings: Mapped[list["JobListing"]] = relationship(back_populates="company")


class Recruiter(Base, TimestampMixin):
    __tablename__ = "recruiters"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    company_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("companies.id", ondelete="SET NULL"), index=True
    )
    full_name: Mapped[str] = mapped_column(String(180), nullable=False, index=True)
    email: Mapped[Optional[str]] = mapped_column(String(255), index=True)
    phone: Mapped[Optional[str]] = mapped_column(String(64), index=True)
    linkedin_url: Mapped[Optional[str]] = mapped_column(String(512))
    claimed_company_name: Mapped[Optional[str]] = mapped_column(String(255))
    email_domain: Mapped[Optional[str]] = mapped_column(String(255), index=True)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    risk_label: Mapped[RiskLabel] = mapped_column(
        Enum(RiskLabel), default=RiskLabel.GENUINE, nullable=False
    )
    impersonation_detected: Mapped[bool] = mapped_column(Boolean, default=False)
    verification_notes: Mapped[Optional[str]] = mapped_column(Text)
    signals: Mapped[list] = mapped_column(JSON, default=list)

    company: Mapped[Optional["Company"]] = relationship(back_populates="recruiters")
    job_listings: Mapped[list["JobListing"]] = relationship(back_populates="recruiter")


class JobListing(Base, TimestampMixin):
    __tablename__ = "job_listings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    submitted_by_user_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    company_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("companies.id", ondelete="SET NULL"), index=True
    )
    recruiter_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("recruiters.id", ondelete="SET NULL"), index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    company_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    location: Mapped[Optional[str]] = mapped_column(String(255))
    employment_type: Mapped[str] = mapped_column(String(64), default="full_time")
    is_internship: Mapped[bool] = mapped_column(Boolean, default=False)
    is_placement_drive: Mapped[bool] = mapped_column(Boolean, default=False)
    salary_min: Mapped[Optional[float]] = mapped_column(Float)
    salary_max: Mapped[Optional[float]] = mapped_column(Float)
    currency: Mapped[str] = mapped_column(String(12), default="USD")
    description: Mapped[str] = mapped_column(Text, nullable=False)
    requirements: Mapped[Optional[str]] = mapped_column(Text)
    contact_email: Mapped[Optional[str]] = mapped_column(String(255), index=True)
    contact_phone: Mapped[Optional[str]] = mapped_column(String(64), index=True)
    application_url: Mapped[Optional[str]] = mapped_column(String(1024))
    text_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    fraud_probability: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    risk_label: Mapped[RiskLabel] = mapped_column(
        Enum(RiskLabel), default=RiskLabel.GENUINE, nullable=False, index=True
    )
    is_duplicate_scam: Mapped[bool] = mapped_column(Boolean, default=False)
    explanation: Mapped[dict] = mapped_column(JSON, default=dict)

    company: Mapped[Optional["Company"]] = relationship(back_populates="job_listings")
    recruiter: Mapped[Optional["Recruiter"]] = relationship(back_populates="job_listings")
    applications: Mapped[list["JobApplication"]] = relationship(back_populates="job_listing")


class JobApplication(Base, TimestampMixin):
    __tablename__ = "job_applications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_listing_id: Mapped[int] = mapped_column(
        ForeignKey("job_listings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    applicant_user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(50), default="submitted", nullable=False)
    resume_redacted_summary: Mapped[Optional[str]] = mapped_column(Text)
    pii_protection_applied: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    safety_warning_acknowledged: Mapped[bool] = mapped_column(Boolean, default=False)

    job_listing: Mapped["JobListing"] = relationship(back_populates="applications")


class UploadedDocument(Base, TimestampMixin):
    __tablename__ = "uploaded_documents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    owner_user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    stored_filename: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    content_type: Mapped[str] = mapped_column(String(120), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    document_category: Mapped[str] = mapped_column(String(64), default="offer_letter")
    extracted_text: Mapped[Optional[str]] = mapped_column(Text)
    ocr_engine: Mapped[str] = mapped_column(String(64), default="pypdf-structural")
    forensics_metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    authenticity_score: Mapped[float] = mapped_column(Float, default=100.0, nullable=False)
    risk_label: Mapped[RiskLabel] = mapped_column(
        Enum(RiskLabel), default=RiskLabel.GENUINE, nullable=False
    )

    owner: Mapped["User"] = relationship(back_populates="documents")
    offer_letter: Mapped[Optional["OfferLetter"]] = relationship(
        back_populates="document", uselist=False
    )


class OfferLetter(Base, TimestampMixin):
    __tablename__ = "offer_letters"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    document_id: Mapped[int] = mapped_column(
        ForeignKey("uploaded_documents.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    candidate_name: Mapped[Optional[str]] = mapped_column(String(180))
    claimed_company: Mapped[Optional[str]] = mapped_column(String(255), index=True)
    claimed_salary: Mapped[Optional[str]] = mapped_column(String(120))
    issue_date_text: Mapped[Optional[str]] = mapped_column(String(64))
    joining_date_text: Mapped[Optional[str]] = mapped_column(String(64))
    signatory_name: Mapped[Optional[str]] = mapped_column(String(180))
    contact_email: Mapped[Optional[str]] = mapped_column(String(255))
    tampering_indicators: Mapped[list] = mapped_column(JSON, default=list)
    inconsistencies: Mapped[list] = mapped_column(JSON, default=list)
    authenticity_verdict: Mapped[RiskLabel] = mapped_column(
        Enum(RiskLabel), default=RiskLabel.GENUINE, nullable=False
    )

    document: Mapped["UploadedDocument"] = relationship(back_populates="offer_letter")


class SuspiciousContact(Base, TimestampMixin):
    __tablename__ = "suspicious_contacts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    contact_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    contact_value: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    associated_company: Mapped[Optional[str]] = mapped_column(String(255))
    report_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=50.0, nullable=False)
    tags: Mapped[list] = mapped_column(JSON, default=list)

    __table_args__ = (
        UniqueConstraint("contact_type", "contact_value", name="uq_contact_type_value"),
    )


class FraudReport(Base, TimestampMixin):
    __tablename__ = "fraud_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    reporter_user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target_name: Mapped[str] = mapped_column(String(255), nullable=False)
    company_name: Mapped[Optional[str]] = mapped_column(String(255), index=True)
    contact_email: Mapped[Optional[str]] = mapped_column(String(255), index=True)
    contact_phone: Mapped[Optional[str]] = mapped_column(String(64), index=True)
    suspicious_url: Mapped[Optional[str]] = mapped_column(String(1024))
    scam_channel: Mapped[str] = mapped_column(String(64), default="job_portal")
    amount_demanded: Mapped[Optional[float]] = mapped_column(Float)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(50), default="submitted", index=True)
    severity: Mapped[str] = mapped_column(String(32), default="medium", index=True)

    reporter: Mapped["User"] = relationship(back_populates="reports")


class MLModelVersion(Base, TimestampMixin):
    __tablename__ = "ml_model_versions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    model_name: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    algorithm: Mapped[str] = mapped_column(String(120), nullable=False)
    version_tag: Mapped[str] = mapped_column(String(64), nullable=False)
    dataset_name: Mapped[str] = mapped_column(String(180), nullable=False)
    training_samples: Mapped[int] = mapped_column(Integer, nullable=False)
    accuracy: Mapped[float] = mapped_column(Float, nullable=False)
    precision: Mapped[float] = mapped_column(Float, nullable=False)
    recall: Mapped[float] = mapped_column(Float, nullable=False)
    f1_score: Mapped[float] = mapped_column(Float, nullable=False)
    confusion_matrix: Mapped[list] = mapped_column(JSON, default=list)
    artifact_path: Mapped[str] = mapped_column(String(512), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, index=True)

    __table_args__ = (
        UniqueConstraint("model_name", "version_tag", name="uq_model_name_version"),
    )


class FraudPrediction(Base, TimestampMixin):
    __tablename__ = "fraud_predictions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    entity_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    entity_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    model_version_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("ml_model_versions.id", ondelete="SET NULL")
    )
    predicted_label: Mapped[RiskLabel] = mapped_column(Enum(RiskLabel), nullable=False)
    fraud_probability: Mapped[float] = mapped_column(Float, nullable=False)
    feature_contributions: Mapped[list] = mapped_column(JSON, default=list)


class RiskScore(Base, TimestampMixin):
    __tablename__ = "risk_scores"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    entity_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    entity_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    overall_score: Mapped[float] = mapped_column(Float, nullable=False)
    ml_component: Mapped[float] = mapped_column(Float, default=0.0)
    nlp_component: Mapped[float] = mapped_column(Float, default=0.0)
    rule_component: Mapped[float] = mapped_column(Float, default=0.0)
    document_component: Mapped[float] = mapped_column(Float, default=0.0)
    network_component: Mapped[float] = mapped_column(Float, default=0.0)
    risk_label: Mapped[RiskLabel] = mapped_column(Enum(RiskLabel), nullable=False)
    evidence_disclaimer: Mapped[str] = mapped_column(Text, nullable=False)
    indicators: Mapped[list] = mapped_column(JSON, default=list)


class DetectionHistory(Base, TimestampMixin):
    __tablename__ = "detection_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    module_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    input_summary: Mapped[str] = mapped_column(String(512), nullable=False)
    overall_risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_label: Mapped[RiskLabel] = mapped_column(Enum(RiskLabel), nullable=False, index=True)
    indicators: Mapped[list] = mapped_column(JSON, default=list)
    raw_result: Mapped[dict] = mapped_column(JSON, default=dict)


class Notification(Base, TimestampMixin):
    __tablename__ = "notifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="info", nullable=False)
    category: Mapped[str] = mapped_column(String(64), default="fraud_alert")
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, index=True)

    user: Mapped["User"] = relationship(back_populates="notifications")


class InvestigationCase(Base, TimestampMixin):
    __tablename__ = "investigation_cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    report_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("fraud_reports.id", ondelete="SET NULL"), index=True
    )
    assigned_analyst_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    status: Mapped[CaseStatus] = mapped_column(
        Enum(CaseStatus), default=CaseStatus.OPEN, nullable=False, index=True
    )
    priority: Mapped[str] = mapped_column(String(32), default="high", nullable=False)
    findings: Mapped[Optional[str]] = mapped_column(Text)
    linked_entities: Mapped[dict] = mapped_column(JSON, default=dict)


class EvidenceRecord(Base, TimestampMixin):
    __tablename__ = "evidence_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("investigation_cases.id", ondelete="SET NULL"), index=True
    )
    submitted_by_user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    document_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("uploaded_documents.id", ondelete="SET NULL")
    )
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False)
    sha256_digest: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    storage_uri: Mapped[str] = mapped_column(String(512), nullable=False)
    access_level: Mapped[str] = mapped_column(String(32), default="restricted", nullable=False)
    chain_of_custody: Mapped[list] = mapped_column(JSON, default=list)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    actor_user_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    action: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(80), nullable=False)
    resource_id: Mapped[Optional[str]] = mapped_column(String(80))
    ip_address: Mapped[Optional[str]] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(32), default="success", nullable=False)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False, index=True
    )


class UserFeedback(Base, TimestampMixin):
    __tablename__ = "user_feedback"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    detection_history_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("detection_history.id", ondelete="SET NULL"), index=True
    )
    agreed_with_verdict: Mapped[bool] = mapped_column(Boolean, nullable=False)
    actual_outcome: Mapped[Optional[str]] = mapped_column(String(64))
    comments: Mapped[Optional[str]] = mapped_column(Text)


class DatasetRecord(Base, TimestampMixin):
    __tablename__ = "datasets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(180), unique=True, nullable=False)
    source_description: Mapped[str] = mapped_column(Text, nullable=False)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    row_count: Mapped[int] = mapped_column(Integer, nullable=False)
    fraud_ratio: Mapped[float] = mapped_column(Float, nullable=False)
    schema_columns: Mapped[list] = mapped_column(JSON, default=list)


class FraudPattern(Base, TimestampMixin):
    __tablename__ = "fraud_patterns"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    pattern_key: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    severity_weight: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    sample_indicators: Mapped[list] = mapped_column(JSON, default=list)


Index("ix_risk_scores_entity", RiskScore.entity_type, RiskScore.entity_id)
Index("ix_predictions_entity", FraudPrediction.entity_type, FraudPrediction.entity_id)
