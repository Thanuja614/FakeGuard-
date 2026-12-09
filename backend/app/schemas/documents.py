"""Schemas for fraudulent document verification and forensics."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel

from app.db.models import RiskLabel
from app.schemas.jobs import RiskIndicator


class DocumentForensicsResponse(BaseModel):
    document_id: int
    evidence_id: int
    original_filename: str
    sha256_hash: str
    document_category: str
    ocr_engine: str
    extracted_text_preview: str
    authenticity_score: float
    risk_label: RiskLabel
    extracted_fields: dict[str, Optional[str]]
    tampering_indicators: list[str]
    inconsistencies: list[str]
    forensics_metadata: dict[str, Any]
    indicators: list[RiskIndicator]
    evidence_disclaimer: str
    created_at: datetime
