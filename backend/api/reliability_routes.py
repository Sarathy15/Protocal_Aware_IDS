"""Reliability assessment routes (prediction + explanation reliability)."""

from __future__ import annotations

from fastapi import APIRouter

from backend.services.container import get_container
from backend.services.detection_service import VerificationService

router = APIRouter(prefix="/api/reliability", tags=["Reliability Assessment"])


@router.get("/metrics")
def get_reliability_metrics() -> dict:
    return VerificationService(get_container()).compute_and_save_reliability(persist=False)


@router.post("/analyze")
def analyze_and_store_reliability() -> dict:
    return VerificationService(get_container()).compute_and_save_reliability(persist=True)

