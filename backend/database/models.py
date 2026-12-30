"""PostgreSQL ORM models for all 10 required tables.

Sensitive packet payloads are intentionally excluded. Experimental feature
modifications are strictly separated in `modification_experiments` with
`is_experimental=True`.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class MonitoringSession(Base):
    __tablename__ = "monitoring_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    interface: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    sensors_enabled: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(32), default="stopped", index=True)
    events_ingested: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    stopped_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)


class NetworkEvent(Base):
    __tablename__ = "network_events"
    __table_args__ = (
        Index("ix_network_events_src_dst_ts", "src_ip", "dst_ip", "timestamp"),
        Index("ix_network_events_source_type", "source", "event_type"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    source: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    event_type: Mapped[str] = mapped_column(String(32), default="conn", nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)
    src_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    dst_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    src_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    service: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    duration: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    orig_pkts: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    resp_pkts: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    orig_bytes: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    resp_bytes: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    conn_state: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    alert_signature: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    alert_category: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    alert_severity: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    domain_or_url: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    features_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    processing_status: Mapped[str] = mapped_column(String(64), default="ingested", index=True)
    is_experimental: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    detections: Mapped[list["DetectionResult"]] = relationship(
        back_populates="event", cascade="all, delete-orphan"
    )


class DetectionResult(Base):
    __tablename__ = "detection_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    detection_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    network_event_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("network_events.id", ondelete="SET NULL"), nullable=True, index=True
    )
    source: Mapped[str] = mapped_column(String(32), default="api", index=True)
    input_features: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    compatible: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    compatibility_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    predicted_class: Mapped[Optional[int]] = mapped_column(Integer, index=True, nullable=True)
    label: Mapped[str] = mapped_column(String(32), index=True, nullable=False)  # Normal | Attack | Unsupported
    attack_probability: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    normal_probability: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    model_name: Mapped[str] = mapped_column(String(64), default="XGBoost-IDS")
    model_version: Mapped[str] = mapped_column(String(32), default="unknown")
    decision_threshold: Mapped[float] = mapped_column(Float, default=0.5)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)

    event: Mapped[Optional[NetworkEvent]] = relationship(back_populates="detections")
    explanations: Mapped[list["ExplanationResult"]] = relationship(
        back_populates="detection", cascade="all, delete-orphan"
    )


class ThreatIntelligence(Base):
    __tablename__ = "threat_intelligence"
    __table_args__ = (Index("ix_threat_intel_indicator_type", "indicator", "indicator_type"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    indicator: Mapped[str] = mapped_column(String(512), index=True, nullable=False)
    indicator_type: Mapped[str] = mapped_column(String(16), nullable=False)  # ip | domain | url
    provider: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    reputation_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    response_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    is_private: Mapped[bool] = mapped_column(Boolean, default=False)
    cached: Mapped[bool] = mapped_column(Boolean, default=False)
    looked_up_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)


class ExplanationResult(Base):
    __tablename__ = "explanation_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    explanation_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    detection_result_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("detection_results.id", ondelete="SET NULL"), nullable=True, index=True
    )
    method: Mapped[str] = mapped_column(String(32), index=True, nullable=False)  # shap | lime | comparison
    input_features: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    result_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    top_feature: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)

    detection: Mapped[Optional[DetectionResult]] = relationship(back_populates="explanations")


class ConstraintRule(Base):
    __tablename__ = "constraint_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    category: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    feature_or_protocol: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    definition_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class VerificationResult(Base):
    __tablename__ = "verification_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    verification_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    original_label: Mapped[str] = mapped_column(String(32), nullable=False)
    original_attack_prob: Mapped[float] = mapped_column(Float, nullable=False)
    total_experiments: Mapped[int] = mapped_column(Integer, default=0)
    valid_experiments: Mapped[int] = mapped_column(Integer, default=0)
    rejected_experiments: Mapped[int] = mapped_column(Integer, default=0)
    directional_consistency: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    ranking_agreement_spearman: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    shap_lime_top_k_overlap: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    perturbation_stability: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    input_record: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    report_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)

    experiments: Mapped[list["ModificationExperiment"]] = relationship(
        back_populates="verification", cascade="all, delete-orphan"
    )


class ModificationExperiment(Base):
    __tablename__ = "modification_experiments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    verification_result_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("verification_results.id", ondelete="CASCADE"), nullable=True, index=True
    )
    target_feature: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    direction: Mapped[str] = mapped_column(String(16), nullable=False)
    original_value: Mapped[float] = mapped_column(Float, nullable=False)
    modified_value: Mapped[float] = mapped_column(Float, nullable=False)
    modification_magnitude: Mapped[float] = mapped_column(Float, nullable=False)
    constraint_status: Mapped[str] = mapped_column(String(16), index=True, nullable=False)  # ACCEPTED | REJECTED
    rejection_reasons: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    original_label: Mapped[str] = mapped_column(String(32), nullable=False)
    modified_label: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    original_prob: Mapped[float] = mapped_column(Float, nullable=False)
    modified_prob: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    probability_difference: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    recalculated_features: Mapped[list[str]] = mapped_column(JSON, default=list)
    is_experimental: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)

    verification: Mapped[Optional[VerificationResult]] = relationship(back_populates="experiments")


class ReliabilityResult(Base):
    __tablename__ = "reliability_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    assessment_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    prediction_status: Mapped[str] = mapped_column(String(32), nullable=False)
    explanation_status: Mapped[str] = mapped_column(String(32), nullable=False)
    brier_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    expected_calibration_error: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    verification_runs_count: Mapped[int] = mapped_column(Integer, default=0)
    report_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)


class SystemLog(Base):
    __tablename__ = "system_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    level: Mapped[str] = mapped_column(String(16), index=True, default="INFO")
    component: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)

