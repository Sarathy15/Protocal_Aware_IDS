"""Central application container managing shared services and WebSocket hub."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import numpy as np
from fastapi import WebSocket

from backend.config import PROJECT_ROOT, Settings, get_settings
from backend.database.database import SessionLocal
from backend.database.models import (
    ConstraintRule,
    DetectionResult,
    ExplanationResult,
    ModificationExperiment,
    MonitoringSession,
    NetworkEvent,
    ReliabilityResult,
    SystemLog,
    ThreatIntelligence,
    VerificationResult,
)
from backend.explainability.explanation_comparison import compare_shap_and_lime
from backend.explainability.lime_explainer import LimeExplainerService
from backend.explainability.shap_explainer import ShapExplainerService
from backend.feature_engineering.feature_extractor import FeatureExtractor
from backend.ingestion.event_normalizer import UnifiedEvent
from backend.ingestion.event_processor import EventProcessor
from backend.models.model_loader import ModelLoadError, ModelManager
from backend.models.prediction import IDSPredictor
from backend.monitoring.event_reader import JsonLogTailer
from backend.monitoring.suricata_monitor import SuricataMonitor
from backend.monitoring.zeek_monitor import ZeekMonitor
from backend.reliability.reliability_assessment import assess_reliability
from backend.threat_intelligence.threat_service import ThreatIntelService
from backend.verification.attribution_verification import AttributionVerificationEngine
from backend.verification.feature_modification import FeatureModificationEngine
from backend.verification.protocol_constraints import ProtocolConstraintEngine

logger = logging.getLogger(__name__)


class WebSocketHub:
    """Broadcasts real-time JSON notifications to connected dashboard clients."""

    def __init__(self) -> None:
        self._clients: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._clients.add(ws)

    async def disconnect(self, ws: WebSocket) -> None:
        async with self._lock:
            self._clients.discard(ws)

    async def broadcast(self, event_type: str, data: dict[str, Any]) -> None:
        if not self._clients:
            return
        message = json.dumps(
            {
                "type": event_type,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "data": data,
            },
            default=str,
        )
        dead: list[WebSocket] = []
        async with self._lock:
            clients = list(self._clients)
        for ws in clients:
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)
        if dead:
            async with self._lock:
                for ws in dead:
                    self._clients.discard(ws)


class AppContainer:
    """Holds singleton backend services initialized once on startup."""

    def __init__(self, settings: Optional[Settings] = None) -> None:
        self.settings = settings or get_settings()
        self.ws_hub = WebSocketHub()

        # Sensors & Ingestion
        self.zeek = ZeekMonitor(self.settings)
        self.suricata = SuricataMonitor(self.settings)
        self.zeek_tailer = JsonLogTailer(self.zeek.log_path, source="zeek", start_at_beginning=True)
        self.suricata_tailer = JsonLogTailer(
            self.suricata.log_path, source="suricata", start_at_beginning=True
        )
        self.processor = EventProcessor()
        self.monitoring_active = False
        self.active_session_id: Optional[str] = None
        self._monitor_task: Optional[asyncio.Task[None]] = None

        # Feature Engineering & Constraints
        self.feature_extractor = FeatureExtractor(
            self.settings.resolve_path(self.settings.feature_mapping_path)
        )
        self.constraints = ProtocolConstraintEngine(
            self.settings.resolve_path(self.settings.constraint_rules_path)
        )

        # ML & Explainability
        self.model_manager = ModelManager(self.settings)
        self._shap: Optional[ShapExplainerService] = None
        self._lime: Optional[LimeExplainerService] = None

        # Threat Intelligence
        self.threat_intel = ThreatIntelService(self.settings)

        # DB readiness flag (updated on startup)
        self.db_connected: bool = False
        self.db_error: Optional[str] = None

    def get_predictor(self) -> IDSPredictor:
        bundle = self.model_manager.load()
        return IDSPredictor(bundle)

    def get_shap(self) -> ShapExplainerService:
        bundle = self.model_manager.load()
        if self._shap is None:
            self._shap = ShapExplainerService(bundle)
        return self._shap

    def get_lime(self) -> LimeExplainerService:
        bundle = self.model_manager.load()
        if self._lime is None:
            bg_path = PROJECT_ROOT / "backend" / "models_storage" / "background_sample.npy"
            bg = np.load(bg_path) if bg_path.is_file() else None
            self._lime = LimeExplainerService(
                bundle, background_transformed=bg, random_seed=self.settings.random_seed
            )
        return self._lime

    def get_modification_engine(self) -> FeatureModificationEngine:
        return FeatureModificationEngine(
            constraint_engine=self.constraints,
            predictor=self.get_predictor(),
            random_seed=self.settings.random_seed,
        )

    def get_verification_engine(self) -> AttributionVerificationEngine:
        return AttributionVerificationEngine(
            shap_service=self.get_shap(),
            lime_service=self.get_lime(),
            modification_engine=self.get_modification_engine(),
            directional_threshold=self.settings.verification_directional_threshold,
            stability_threshold=self.settings.verification_stability_threshold,
        )

    def log_system(self, component: str, message: str, level: str = "INFO", details: Optional[dict[str, Any]] = None) -> None:
        if not self.db_connected:
            return
        try:
            with SessionLocal() as db:
                db.add(
                    SystemLog(
                        level=level,
                        component=component,
                        message=message,
                        details_json=details or {},
                    )
                )
                db.commit()
        except Exception:
            pass

    def sync_constraint_rules_to_db(self) -> None:
        if not self.db_connected:
            return
        rules = self.constraints.list_rules()
        try:
            with SessionLocal() as db:
                for feat, body in rules["numerical_bounds"].items():
                    rid = f"NUM_{feat.upper()}"
                    if not db.query(ConstraintRule).filter_by(rule_id=rid).first():
                        db.add(
                            ConstraintRule(
                                rule_id=rid,
                                category=body.get("category", "mathematical"),
                                feature_or_protocol=feat,
                                description=body.get("description", ""),
                                definition_json=body,
                            )
                        )
                for p_rule in rules["protocol_rules"]:
                    rid = p_rule["id"]
                    if not db.query(ConstraintRule).filter_by(rule_id=rid).first():
                        db.add(
                            ConstraintRule(
                                rule_id=rid,
                                category=p_rule.get("category", "protocol_semantic"),
                                feature_or_protocol=",".join(p_rule.get("protocols", [])),
                                description=p_rule.get("description", ""),
                                definition_json=p_rule,
                            )
                        )
                for d_rule in rules["dependency_rules"]:
                    rid = d_rule["id"]
                    if not db.query(ConstraintRule).filter_by(rule_id=rid).first():
                        db.add(
                            ConstraintRule(
                                rule_id=rid,
                                category="dependency",
                                feature_or_protocol=d_rule.get("target", ""),
                                description=d_rule.get("description", ""),
                                definition_json=d_rule,
                            )
                        )
                db.commit()
        except Exception as exc:
            logger.warning("Could not sync constraint rules to DB: %s", exc)

    def seed_fingerprints_from_db(self) -> None:
        if not self.db_connected:
            return
        try:
            with SessionLocal() as db:
                fps = [row[0] for row in db.query(NetworkEvent.fingerprint).limit(20000).all()]
                self.processor.preload_fingerprints(fps)
        except Exception:
            pass

    def load_benchmark_samples(self, limit: int = 100) -> list[dict[str, Any]]:
        """Load real held-out benchmark records saved during training for evaluation/demos."""
        sample_path = PROJECT_ROOT / "backend" / "models_storage" / "evaluation_samples.json"
        if not sample_path.is_file():
            return []
        try:
            with sample_path.open("r", encoding="utf-8") as fh:
                data = json.load(fh)
            return list(data[:limit]) if isinstance(data, list) else []
        except Exception:
            return []


_container: Optional[AppContainer] = None


def get_container() -> AppContainer:
    global _container
    if _container is None:
        _container = AppContainer()
    return _container

