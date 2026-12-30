"""Pydantic request/response schemas shared across FastAPI routes."""

from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, Field


class MonitoringStartRequest(BaseModel):
    interface: Optional[str] = Field(default=None, description="Authorized network interface name.")


class PredictRecordRequest(BaseModel):
    record: dict[str, Any] = Field(..., description="Network flow record with feature key-value pairs.")
    source: str = Field(default="api", description="Origin tag (e.g., api, benchmark).")


class BatchPredictRequest(BaseModel):
    records: list[dict[str, Any]] = Field(..., min_length=1, max_length=500)
    source: str = Field(default="batch")


class ExplainRequest(BaseModel):
    record: dict[str, Any]
    top_k: int = Field(default=12, ge=1, le=40)
    num_samples: int = Field(default=500, ge=100, le=3000)


class ThreatIpRequest(BaseModel):
    ip: str = Field(..., min_length=3, max_length=64)


class ThreatDomainRequest(BaseModel):
    indicator: str = Field(..., min_length=3, max_length=512)


class ValidateConstraintRequest(BaseModel):
    record: dict[str, Any]
    check_dependencies: bool = True


class ModifyFeatureRequest(BaseModel):
    record: dict[str, Any]
    feature: str
    delta_fraction: float = Field(default=0.25, gt=0.0, le=5.0)
    absolute_delta: Optional[float] = None
    direction: str = Field(default="increase", pattern="^(increase|decrease)$")
    recalculate_dependencies: bool = True


class VerificationRunRequest(BaseModel):
    record: dict[str, Any]
    max_features: int = Field(default=5, ge=1, le=10)
    magnitudes: list[float] = Field(default_factory=lambda: [0.15, 0.30, 0.50])
    lime_num_samples: int = Field(default=400, ge=100, le=2000)


class IngestReplayRequest(BaseModel):
    source: str = Field(..., pattern="^(zeek|suricata)$")
    content: str = Field(..., min_length=2, description="Raw newline-delimited JSON sensor log content.")

