"""Feature 10: Secure Evidence Management with SHA-256 Integrity & Chain-of-Custody Logging."""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.exceptions import AuthorizationError, FakeGuardError, ResourceNotFoundError
from app.db.models import EvidenceRecord, User, UserRole


def validate_and_store_upload(
    file_bytes: bytes,
    original_filename: str,
) -> tuple[str, str, Path]:
    """Validate upload extension/size, compute SHA-256 digest, and persist safely outside web root."""
    settings = get_settings()
    if len(file_bytes) == 0:
        raise FakeGuardError("Uploaded file is empty", error_code="EMPTY_UPLOAD")
    if len(file_bytes) > settings.max_upload_bytes:
        raise FakeGuardError(
            f"File exceeds maximum allowed size of {settings.max_upload_bytes // (1024 * 1024)} MB",
            error_code="FILE_TOO_LARGE",
        )

    ext = Path(original_filename).suffix.lower()
    if ext not in settings.allowed_upload_extensions:
        raise FakeGuardError(
            f"Unsupported file extension '{ext}'. Allowed: {', '.join(settings.allowed_upload_extensions)}",
            error_code="INVALID_FILE_TYPE",
        )

    sha256_digest = hashlib.sha256(file_bytes).hexdigest()
    stored_filename = f"{uuid.uuid4().hex}{ext}"
    target_path = settings.evidence_storage_dir / stored_filename
    target_path.write_bytes(file_bytes)
    return stored_filename, sha256_digest, target_path


def create_evidence_record(
    db: Session,
    *,
    submitted_by_user_id: int,
    evidence_type: str,
    sha256_digest: str,
    storage_uri: str,
    document_id: int | None = None,
    case_id: int | None = None,
) -> EvidenceRecord:
    record = EvidenceRecord(
        case_id=case_id,
        submitted_by_user_id=submitted_by_user_id,
        document_id=document_id,
        evidence_type=evidence_type,
        sha256_digest=sha256_digest,
        storage_uri=storage_uri,
        access_level="restricted",
        chain_of_custody=[
            {
                "event": "ingested",
                "actor_user_id": submitted_by_user_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "sha256": sha256_digest,
            }
        ],
    )
    db.add(record)
    db.flush()
    return record


def get_authorized_evidence(db: Session, evidence_id: int, current_user: User) -> EvidenceRecord:
    """Enforce owner or analyst/admin access control before returning private evidence."""
    record = db.get(EvidenceRecord, evidence_id)
    if record is None:
        raise ResourceNotFoundError("EvidenceRecord", evidence_id)

    is_privileged = current_user.role in {UserRole.ADMIN, UserRole.ANALYST}
    if not is_privileged and record.submitted_by_user_id != current_user.id:
        raise AuthorizationError("Access denied: private evidence record belongs to another user")
    return record
