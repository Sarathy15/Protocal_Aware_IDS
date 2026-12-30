"""SHAP, LIME, global summary, and explanation comparison routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from backend.database.schemas import ExplainRequest
from backend.explainability.explanation_comparison import compare_shap_and_lime
from backend.models.model_loader import ModelLoadError
from backend.services.container import get_container
from backend.services.detection_service import VerificationService

router = APIRouter(prefix="/api/explain", tags=["Explainable AI"])


@router.post("/shap")
def explain_shap(body: ExplainRequest) -> dict:
    c = get_container()
    try:
        res = c.get_shap().explain_local(body.record, top_k=body.top_k)
        VerificationService(c).save_explanation("shap", body.record, res)
        return res
    except ModelLoadError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"SHAP explanation failed: {exc}") from exc


@router.post("/lime")
def explain_lime(body: ExplainRequest) -> dict:
    c = get_container()
    try:
        res = c.get_lime().explain_local(
            body.record, num_features=body.top_k, num_samples=body.num_samples
        )
        VerificationService(c).save_explanation("lime", body.record, res)
        return res
    except (ModelLoadError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"LIME explanation failed: {exc}") from exc


@router.post("/comparison")
def explain_comparison_post(body: ExplainRequest) -> dict:
    c = get_container()
    try:
        shap_res = c.get_shap().explain_local(body.record, top_k=body.top_k)
        lime_res = c.get_lime().explain_local(
            body.record, num_features=body.top_k, num_samples=body.num_samples
        )
        comparison = compare_shap_and_lime(shap_res, lime_res, top_k=min(body.top_k, 5))
        payload = {"shap": shap_res, "lime": lime_res, "comparison": comparison}
        VerificationService(c).save_explanation("comparison", body.record, comparison)
        return payload
    except (ModelLoadError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Comparison failed: {exc}") from exc


@router.get("/comparison")
def explain_global_summary(max_samples: int = Query(default=60, ge=10, le=200)) -> dict:
    """Global SHAP summary computed dynamically across real held-out evaluation records."""
    c = get_container()
    samples = c.load_benchmark_samples(limit=max_samples)
    if not samples:
        raise HTTPException(
            status_code=404,
            detail="No held-out evaluation samples found. Train the model first.",
        )
    try:
        records = [s["features"] for s in samples]
        return c.get_shap().explain_global(records, max_samples=max_samples)
    except ModelLoadError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

