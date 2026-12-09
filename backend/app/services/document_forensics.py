"""Module 2 & Feature 3: Fraudulent Document Detection, OCR Extraction, and Offer Letter Forensics."""

from __future__ import annotations

import io
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from PIL import Image, ExifTags
from pypdf import PdfReader

from app.db.models import RiskLabel
from app.schemas.jobs import RiskIndicator
from app.services.job_detector import FREE_EMAIL_DOMAINS
from app.services.nlp_scam_engine import analyze_recruitment_text


SUSPICIOUS_PRODUCERS = (
    "ilovepdf",
    "smallpdf",
    "sejda",
    "pdfescape",
    "canva",
    "photoshop",
    "gimp",
    "foxit phantom",
    "wps",
)


@dataclass
class DocumentAnalysisResult:
    extracted_text: str
    ocr_engine: str
    authenticity_score: float
    risk_label: RiskLabel
    extracted_fields: dict[str, Optional[str]]
    tampering_indicators: list[str]
    inconsistencies: list[str]
    forensics_metadata: dict[str, Any]
    indicators: list[RiskIndicator] = field(default_factory=list)


def _extract_pdf_text_and_meta(file_bytes: bytes) -> tuple[str, dict[str, Any]]:
    reader = PdfReader(io.BytesIO(file_bytes))
    pages_text = []
    for page in reader.pages:
        pages_text.append(page.extract_text() or "")
    raw_meta = reader.metadata or {}
    metadata = {
        "page_count": len(reader.pages),
        "producer": str(raw_meta.get("/Producer", "")),
        "creator": str(raw_meta.get("/Creator", "")),
        "author": str(raw_meta.get("/Author", "")),
        "creation_date": str(raw_meta.get("/CreationDate", "")),
        "mod_date": str(raw_meta.get("/ModDate", "")),
    }
    return "\n".join(pages_text).strip(), metadata


def _extract_image_text_and_meta(file_bytes: bytes) -> tuple[str, str, dict[str, Any]]:
    image = Image.open(io.BytesIO(file_bytes))
    exif_data: dict[str, str] = {}
    raw_exif = image.getexif()
    if raw_exif:
        for tag_id, val in raw_exif.items():
            tag_name = ExifTags.TAGS.get(tag_id, str(tag_id))
            exif_data[tag_name] = str(val)

    metadata = {
        "format": image.format,
        "width": image.width,
        "height": image.height,
        "mode": image.mode,
        "exif": exif_data,
    }

    # Attempt local Tesseract OCR binary if installed on host; otherwise report fallback cleanly
    tesseract_bin = shutil.which("tesseract")
    if tesseract_bin:
        try:
            proc = subprocess.run(
                [tesseract_bin, "stdin", "stdout"],
                input=file_bytes,
                capture_output=True,
                timeout=15,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                return proc.stdout.decode("utf-8", errors="ignore").strip(), "tesseract-cli", metadata
        except Exception:
            pass

    return "", "pillow-exif-fallback (tesseract-unavailable)", metadata


def _parse_offer_fields(text: str) -> dict[str, Optional[str]]:
    def _find(pattern: str) -> Optional[str]:
        m = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
        return m.group(1).strip() if m else None

    return {
        "candidate_name": _find(r"(?:dear|candidate\s+name\s*:)\s*([A-Z][a-zA-Z\s.]{2,40})"),
        "claimed_company": _find(r"(?:company|organization|from)\s*:\s*([^\n]{2,80})"),
        "claimed_salary": _find(r"(?:salary|compensation|ctc|stipend|package)\s*[:\-]?\s*([^\n]{3,50})"),
        "issue_date": _find(r"(?:issue\s+date|dated|date)\s*[:\-]?\s*([0-9]{1,4}[-/][0-9]{1,2}[-/][0-9]{2,4})"),
        "joining_date": _find(r"(?:joining\s+date|start\s+date)\s*[:\-]?\s*([0-9]{1,4}[-/][0-9]{1,2}[-/][0-9]{2,4})"),
        "signatory_name": _find(r"(?:authorized\s+signatory|hr\s+manager|sincerely,)\s*[:\-]?\s*([A-Za-z.\s]{3,60})"),
        "contact_email": _find(r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"),
    }


def analyze_document_bytes(
    file_bytes: bytes,
    filename: str,
    claimed_company_hint: str | None = None,
) -> DocumentAnalysisResult:
    """Extract text/metadata and perform offer-letter tampering & consistency forensics."""
    ext = Path(filename).suffix.lower()
    tampering: list[str] = []
    inconsistencies: list[str] = []
    indicators: list[RiskIndicator] = []
    risk_penalty = 0.0

    if ext == ".pdf":
        extracted_text, forensics_meta = _extract_pdf_text_and_meta(file_bytes)
        ocr_engine = "pypdf-text-layer"
        producer_lower = (forensics_meta.get("producer", "") + " " + forensics_meta.get("creator", "")).lower()
        for tool in SUSPICIOUS_PRODUCERS:
            if tool in producer_lower:
                msg = f"PDF metadata references post-editing software '{tool}'."
                tampering.append(msg)
                risk_penalty += 22.0
                indicators.append(
                    RiskIndicator(
                        code="PDF_EDITOR_METADATA_TRACE",
                        category="document_tampering",
                        severity="high",
                        weight=0.22,
                        explanation=msg,
                        evidence=producer_lower.strip(),
                    )
                )
                break

        c_date = forensics_meta.get("creation_date", "")
        m_date = forensics_meta.get("mod_date", "")
        if c_date and m_date and c_date != m_date:
            msg = "PDF modification timestamp differs from original creation timestamp."
            tampering.append(msg)
            risk_penalty += 12.0
            indicators.append(
                RiskIndicator(
                    code="PDF_TIMESTAMP_MODIFIED",
                    category="document_tampering",
                    severity="medium",
                    weight=0.12,
                    explanation=msg,
                )
            )
    elif ext in {".png", ".jpg", ".jpeg"}:
        extracted_text, ocr_engine, forensics_meta = _extract_image_text_and_meta(file_bytes)
        sw = str(forensics_meta.get("exif", {}).get("Software", "")).lower()
        if any(tool in sw for tool in ("photoshop", "gimp", "canva", "picsart")):
            msg = f"Image EXIF metadata indicates graphics manipulation software ({sw})."
            tampering.append(msg)
            risk_penalty += 28.0
            indicators.append(
                RiskIndicator(
                    code="IMAGE_EDITOR_EXIF_TRACE",
                    category="document_tampering",
                    severity="high",
                    weight=0.28,
                    explanation=msg,
                    evidence=sw,
                )
            )
    else:
        extracted_text = file_bytes.decode("utf-8", errors="ignore").strip()
        ocr_engine = "utf8-plaintext"
        forensics_meta = {"byte_length": len(file_bytes)}

    fields = _parse_offer_fields(extracted_text)

    if extracted_text:
        nlp_res = analyze_recruitment_text(extracted_text, channel="email")
        for ind in nlp_res.indicators:
            indicators.append(ind)
            risk_penalty += ind.weight * 45.0

        # Check freemail contact inside official offer document
        doc_email = fields.get("contact_email")
        if doc_email and "@" in doc_email:
            dom = doc_email.split("@", 1)[1].lower()
            if dom in FREE_EMAIL_DOMAINS:
                msg = f"Offer letter lists free webmail contact '{doc_email}' instead of a corporate domain."
                inconsistencies.append(msg)
                risk_penalty += 22.0
                indicators.append(
                    RiskIndicator(
                        code="OFFER_FREEMAIL_CONTACT",
                        category="document_consistency",
                        severity="high",
                        weight=0.22,
                        explanation=msg,
                        evidence=doc_email,
                    )
                )

        # Check company hint mismatch
        if claimed_company_hint and claimed_company_hint.lower() not in extracted_text.lower():
            msg = f"Expected company '{claimed_company_hint}' does not appear in extracted document text."
            inconsistencies.append(msg)
            risk_penalty += 18.0
            indicators.append(
                RiskIndicator(
                    code="COMPANY_NAME_MISSING_IN_DOCUMENT",
                    category="document_consistency",
                    severity="medium",
                    weight=0.18,
                    explanation=msg,
                )
            )

        # Check basic structural completeness of an offer letter
        if len(extracted_text) < 120:
            msg = "Document contains unusually sparse text for a formal employment offer."
            inconsistencies.append(msg)
            risk_penalty += 15.0
            indicators.append(
                RiskIndicator(
                    code="SPARSE_DOCUMENT_STRUCTURE",
                    category="document_structure",
                    severity="medium",
                    weight=0.15,
                    explanation=msg,
                )
            )
    else:
        inconsistencies.append(
            "No embedded text layer extracted (scanned image or Tesseract OCR binary unavailable locally)."
        )
        risk_penalty += 15.0

    authenticity = round(max(0.0, min(100.0, 100.0 - risk_penalty)), 2)
    if authenticity < 45.0:
        label = RiskLabel.FRAUDULENT
    elif authenticity < 75.0:
        label = RiskLabel.SUSPICIOUS
    else:
        label = RiskLabel.GENUINE

    return DocumentAnalysisResult(
        extracted_text=extracted_text,
        ocr_engine=ocr_engine,
        authenticity_score=authenticity,
        risk_label=label,
        extracted_fields=fields,
        tampering_indicators=tampering,
        inconsistencies=inconsistencies,
        forensics_metadata=forensics_meta,
        indicators=indicators,
    )
