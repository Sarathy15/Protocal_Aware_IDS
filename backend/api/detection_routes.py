"""XGBoost intrusion detection routes (single, batch, history, model status)."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.database.database import get_db
from backend.database.models import DetectionResult
from backend.database.schemas import BatchPredictRequest, PredictRecordRequest
from backend.models.model_loader import ModelLoadError
from backend.services.container import get_container
from backend.services.detection_service import DetectionService

router = APIRouter(prefix="/api/detection", tags=["Intrusion Detection"])


@router.get("/model-info")
def get_model_info() -> dict:
    return get_container().model_manager.status()


@router.post("/predict")
def predict_single(body: PredictRecordRequest) -> dict:
    try:
        return DetectionService(get_container()).predict_record(body.record, source=body.source)
    except ModelLoadError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Prediction error: {exc}") from exc


@router.post("/batch")
def predict_batch(body: BatchPredictRequest) -> dict:
    try:
        return DetectionService(get_container()).predict_batch(body.records, source=body.source)
    except ModelLoadError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Batch prediction error: {exc}") from exc


@router.get("/history")
def get_detection_history(
    limit: int = Query(default=100, ge=1, le=500),
    label: Optional[str] = Query(default=None),
    source: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
) -> dict:
    c = get_container()
    if not c.db_connected:
        return {"detections": [], "total": 0, "database_connected": False, "error": c.db_error}

    q = db.query(DetectionResult)
    if label:
        q = q.filter(DetectionResult.label == label)
    if source:
        q = q.filter(DetectionResult.source == source)

    total = q.count()
    rows = q.order_by(DetectionResult.created_at.desc()).limit(limit).all()
    return {
        "database_connected": True,
        "total": total,
        "detections": [
            {
                "detection_id": r.detection_id,
                "source": r.source,
                "compatible": r.compatible,
                "compatibility_reason": r.compatibility_reason,
                "predicted_class": r.predicted_class,
                "label": r.label,
                "attack_probability": r.attack_probability,
                "normal_probability": r.normal_probability,
                "model_name": r.model_name,
                "model_version": r.model_version,
                "decision_threshold": r.decision_threshold,
                "input_features": r.input_features,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }

