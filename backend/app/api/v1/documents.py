"""Module 2 APIs: Fraudulent Document Upload, OCR Extraction, Forensics, and Evidence Access."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.core.exceptions import ResourceNotFoundError
from app.core.security import get_current_user
from app.db.models import DetectionHistory, OfferLetter, UploadedDocument, User, UserRole
from app.db.session import get_db
from app.schemas.documents import DocumentForensicsResponse
from app.services.audit_service import dispatch_fraud_alert_if_high_risk, log_audit_event
from app.services.document_forensics import analyze_document_bytes
from app.services.evidence_vault import (
    create_evidence_record,
    get_authorized_evidence,
    validate_and_store_upload,
)
from app.services.risk_scoring import EVIDENCE_DISCLAIMER

router = APIRouter(prefix="/documents", tags=["Document Forensics & OCR"])


@router.post("/analyze", response_model=DocumentForensicsResponse, status_code=status.HTTP_201_CREATED)
async def upload_and_analyze_document(
    request: Request,
    file: UploadFile = File(...),
    document_category: str = Form(default="offer_letter"),
    claimed_company: Optional[str] = Form(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DocumentForensicsResponse:
    file_bytes = await file.read()
    original_name = file.filename or "document.txt"
    stored_name, sha256_digest, target_path = validate_and_store_upload(file_bytes, original_name)

    analysis = analyze_document_bytes(file_bytes, original_name, claimed_company_hint=claimed_company)

    doc_row = UploadedDocument(
        owner_user_id=current_user.id,
        original_filename=original_name,
        stored_filename=stored_name,
        content_type=file.content_type or "application/octet-stream",
        file_size_bytes=len(file_bytes),
        sha256_hash=sha256_digest,
        document_category=document_category,
        extracted_text=analysis.extracted_text,
        ocr_engine=analysis.ocr_engine,
        forensics_metadata=analysis.forensics_metadata,
        authenticity_score=analysis.authenticity_score,
        risk_label=analysis.risk_label,
    )
    db.add(doc_row)
    db.flush()

    db.add(
        OfferLetter(
            document_id=doc_row.id,
            candidate_name=analysis.extracted_fields.get("candidate_name"),
            claimed_company=analysis.extracted_fields.get("claimed_company") or claimed_company,
            claimed_salary=analysis.extracted_fields.get("claimed_salary"),
            issue_date_text=analysis.extracted_fields.get("issue_date"),
            joining_date_text=analysis.extracted_fields.get("joining_date"),
            signatory_name=analysis.extracted_fields.get("signatory_name"),
            contact_email=analysis.extracted_fields.get("contact_email"),
            tampering_indicators=analysis.tampering_indicators,
            inconsistencies=analysis.inconsistencies,
            authenticity_verdict=analysis.risk_label,
        )
    )

    evidence = create_evidence_record(
        db,
        submitted_by_user_id=current_user.id,
        evidence_type=document_category,
        sha256_digest=sha256_digest,
        storage_uri=str(target_path),
        document_id=doc_row.id,
    )

    risk_score = round(100.0 - analysis.authenticity_score, 2)
    db.add(
        DetectionHistory(
            user_id=current_user.id,
            module_name="document_forensics",
            input_summary=f"{original_name} ({document_category})",
            overall_risk_score=risk_score,
            risk_label=analysis.risk_label,
            indicators=[ind.model_dump() for ind in analysis.indicators],
            raw_result={"document_id": doc_row.id, "authenticity_score": analysis.authenticity_score},
        )
    )

    dispatch_fraud_alert_if_high_risk(
        db,
        submitter_user_id=current_user.id,
        entity_label=f"Document '{original_name}'",
        risk_score=risk_score,
        risk_label=analysis.risk_label,
        summary=f"Authenticity score {analysis.authenticity_score}/100 ({len(analysis.tampering_indicators)} tampering signals).",
    )
    log_audit_event(
        db,
        actor_user_id=current_user.id,
        action="analyze_document",
        resource_type="uploaded_document",
        resource_id=doc_row.id,
        ip_address=request.client.host if request.client else None,
        details={"sha256": sha256_digest, "authenticity_score": analysis.authenticity_score},
    )
    db.commit()
    db.refresh(doc_row)

    return DocumentForensicsResponse(
        document_id=doc_row.id,
        evidence_id=evidence.id,
        original_filename=doc_row.original_filename,
        sha256_hash=doc_row.sha256_hash,
        document_category=doc_row.document_category,
        ocr_engine=doc_row.ocr_engine,
        extracted_text_preview=analysis.extracted_text[:800],
        authenticity_score=doc_row.authenticity_score,
        risk_label=doc_row.risk_label,
        extracted_fields=analysis.extracted_fields,
        tampering_indicators=analysis.tampering_indicators,
        inconsistencies=analysis.inconsistencies,
        forensics_metadata=analysis.forensics_metadata,
        indicators=analysis.indicators,
        evidence_disclaimer=EVIDENCE_DISCLAIMER,
        created_at=doc_row.created_at,
    )


@router.get("", response_model=list[dict])
def list_my_documents(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict]:
    q = db.query(UploadedDocument)
    if current_user.role not in {UserRole.ADMIN, UserRole.ANALYST}:
        q = q.filter(UploadedDocument.owner_user_id == current_user.id)
    docs = q.order_by(UploadedDocument.id.desc()).limit(100).all()
    return [
        {
            "id": d.id,
            "original_filename": d.original_filename,
            "document_category": d.document_category,
            "sha256_hash": d.sha256_hash,
            "ocr_engine": d.ocr_engine,
            "authenticity_score": d.authenticity_score,
            "risk_label": d.risk_label.value,
            "created_at": d.created_at,
        }
        for d in docs
    ]


@router.get("/evidence/{evidence_id}", response_model=dict)
def get_evidence_record_detail(
    evidence_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    record = get_authorized_evidence(db, evidence_id, current_user)
    return {
        "id": record.id,
        "evidence_type": record.evidence_type,
        "sha256_digest": record.sha256_digest,
        "access_level": record.access_level,
        "chain_of_custody": record.chain_of_custody,
        "created_at": record.created_at,
    }
