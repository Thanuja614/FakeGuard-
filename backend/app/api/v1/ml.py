"""Module 5 APIs: ML Model Training, Evaluation Comparison, Versioning, and Datasets."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.exceptions import ResourceNotFoundError
from app.core.security import require_roles
from app.db.models import DatasetRecord, MLModelVersion, User, UserRole
from app.db.session import get_db
from app.schemas.recruiters import MLModelMetricsResponse, TrainModelsRequest
from app.services.audit_service import log_audit_event
from app.services.ml_pipeline import ensure_active_model, train_and_evaluate_all_models

router = APIRouter(prefix="/ml", tags=["ML Models & Datasets"])


@router.post("/train", response_model=list[MLModelMetricsResponse])
def train_model_suite(
    payload: TrainModelsRequest,
    staff: User = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST)),
    db: Session = Depends(get_db),
) -> list[MLModelMetricsResponse]:
    records = train_and_evaluate_all_models(
        db,
        dataset_name=payload.dataset_name,
        test_size=payload.test_size,
        random_state=payload.random_state,
    )
    log_audit_event(
        db,
        actor_user_id=staff.id,
        action="train_ml_suite",
        resource_type="ml_model_version",
        details={"dataset": payload.dataset_name, "models_trained": len(records)},
    )
    db.commit()
    return [MLModelMetricsResponse.model_validate(r) for r in records]


@router.get("/models", response_model=list[MLModelMetricsResponse])
def list_ml_models(db: Session = Depends(get_db)) -> list[MLModelMetricsResponse]:
    ensure_active_model(db)
    rows = db.query(MLModelVersion).order_by(MLModelVersion.id.desc()).limit(35).all()
    return [MLModelMetricsResponse.model_validate(r) for r in rows]


@router.post("/models/{model_id}/activate", response_model=MLModelMetricsResponse)
def activate_model_version(
    model_id: int,
    admin: User = Depends(require_roles(UserRole.ADMIN, UserRole.ANALYST)),
    db: Session = Depends(get_db),
) -> MLModelMetricsResponse:
    target = db.get(MLModelVersion, model_id)
    if target is None:
        raise ResourceNotFoundError("MLModelVersion", model_id)
    db.query(MLModelVersion).update({MLModelVersion.is_active: False})
    target.is_active = True
    log_audit_event(
        db,
        actor_user_id=admin.id,
        action="activate_ml_model",
        resource_type="ml_model_version",
        resource_id=target.id,
        details={"model_name": target.model_name, "version_tag": target.version_tag},
    )
    db.commit()
    db.refresh(target)
    return MLModelMetricsResponse.model_validate(target)


@router.get("/datasets", response_model=list[dict])
def list_datasets(db: Session = Depends(get_db)) -> list[dict]:
    ensure_active_model(db)
    rows = db.query(DatasetRecord).order_by(DatasetRecord.id.desc()).all()
    return [
        {
            "id": d.id,
            "name": d.name,
            "source_description": d.source_description,
            "row_count": d.row_count,
            "fraud_ratio": d.fraud_ratio,
            "schema_columns": d.schema_columns,
            "created_at": d.created_at,
        }
        for d in rows
    ]
