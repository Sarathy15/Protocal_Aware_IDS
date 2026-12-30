"""Protocol constraint validation, controlled modification, and attribution verification routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.database.database import get_db
from backend.database.models import ModificationExperiment, VerificationResult
from backend.database.schemas import (
    ModifyFeatureRequest,
    ValidateConstraintRequest,
    VerificationRunRequest,
)
from backend.models.model_loader import ModelLoadError
from backend.services.container import get_container
from backend.services.detection_service import VerificationService

router = APIRouter(prefix="/api/verification", tags=["Attribution Verification"])


@router.get("/rules")
def list_constraint_rules() -> dict:
    return get_container().constraints.list_rules()


@router.post("/validate")
def validate_record(body: ValidateConstraintRequest) -> dict:
    report = get_container().constraints.validate(
        body.record, check_dependencies=body.check_dependencies
    )
    return report.to_dict()


@router.post("/modify")
def modify_feature(body: ModifyFeatureRequest) -> dict:
    try:
        engine = get_container().get_modification_engine()
        return engine.modify_feature(
            original_record=body.record,
            feature=body.feature,
            delta_fraction=body.delta_fraction,
            absolute_delta=body.absolute_delta,
            recalculate_dependencies=body.recalculate_dependencies,
            direction=body.direction,
        )
    except ModelLoadError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/run")
def run_verification(body: VerificationRunRequest) -> dict:
    try:
        return VerificationService(get_container()).run_and_save_verification(
            record=body.record,
            max_features=body.max_features,
            magnitudes=tuple(body.magnitudes),
            lime_num_samples=body.lime_num_samples,
        )
    except (ModelLoadError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Verification failed: {exc}") from exc


@router.get("/history")
def get_verification_history(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict:
    c = get_container()
    if not c.db_connected:
        return {"runs": [], "total": 0, "database_connected": False}
    q = db.query(VerificationResult)
    total = q.count()
    rows = q.order_by(VerificationResult.created_at.desc()).limit(limit).all()
    return {
        "database_connected": True,
        "total": total,
        "runs": [
            {
                "verification_id": r.verification_id,
                "outcome": r.outcome,
                "original_label": r.original_label,
                "original_attack_prob": r.original_attack_prob,
                "total_experiments": r.total_experiments,
                "valid_experiments": r.valid_experiments,
                "rejected_experiments": r.rejected_experiments,
                "directional_consistency": r.directional_consistency,
                "ranking_agreement_spearman": r.ranking_agreement_spearman,
                "shap_lime_top_k_overlap": r.shap_lime_top_k_overlap,
                "perturbation_stability": r.perturbation_stability,
                "created_at": r.created_at.isoformat(),
                "input_record": r.input_record,
            }
            for r in rows
        ],
    }


@router.get("/experiments")
def list_modification_experiments(
    limit: int = Query(default=100, ge=1, le=500),
    status: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> dict:
    c = get_container()
    if not c.db_connected:
        return {"experiments": [], "total": 0, "database_connected": False}
    q = db.query(ModificationExperiment)
    if status:
        q = q.filter(ModificationExperiment.constraint_status == status.upper())
    total = q.count()
    rows = q.order_by(ModificationExperiment.created_at.desc()).limit(limit).all()
    return {
        "database_connected": True,
        "total": total,
        "experiments": [
            {
                "id": r.id,
                "target_feature": r.target_feature,
                "direction": r.direction,
                "original_value": r.original_value,
                "modified_value": r.modified_value,
                "modification_magnitude": r.modification_magnitude,
                "constraint_status": r.constraint_status,
                "rejection_reasons": r.rejection_reasons,
                "original_label": r.original_label,
                "modified_label": r.modified_label,
                "original_prob": r.original_prob,
                "modified_prob": r.modified_prob,
                "probability_difference": r.probability_difference,
                "recalculated_features": r.recalculated_features,
                "is_experimental": r.is_experimental,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }

