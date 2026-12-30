"""Network monitoring and ingestion orchestration service."""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from backend.database.database import SessionLocal
from backend.database.models import DetectionResult, MonitoringSession, NetworkEvent
from backend.ingestion.event_normalizer import UnifiedEvent
from backend.models.model_loader import ModelLoadError
from backend.services.container import AppContainer

logger = logging.getLogger(__name__)


class NetworkService:
    """Coordinates Zeek/Suricata monitoring, log tailing, persistence, and live scoring."""

    def __init__(self, container: AppContainer) -> None:
        self.c = container

    def status(self) -> dict[str, Any]:
        return {
            "monitoring_active": self.c.monitoring_active,
            "active_session_id": self.c.active_session_id,
            "poll_interval_seconds": self.c.settings.poll_interval_seconds,
            "sensors": {
                "zeek": self.c.zeek.status().__dict__,
                "suricata": self.c.suricata.status().__dict__,
            },
            "ingestion_stats": {
                "accepted": self.c.processor.total_accepted,
                "duplicates_skipped": self.c.processor.total_duplicates,
                "invalid_skipped": self.c.processor.total_invalid,
                "zeek_reader": self.c.zeek_tailer.stats.__dict__,
                "suricata_reader": self.c.suricata_tailer.stats.__dict__,
            },
            "disclaimer": (
                "Monitor authorized interfaces only. Suricata alerts are informational "
                "security events and are not assumed to be confirmed malicious traffic."
            ),
        }

    async def start(self, interface: Optional[str] = None) -> dict[str, Any]:
        iface = (interface if interface is not None else self.c.settings.network_interface).strip()
        if iface:
            self.c.settings.network_interface = iface

        self.c.zeek.start(iface or None)
        self.c.suricata.start(iface or None)

        if not self.c.monitoring_active:
            self.c.monitoring_active = True
            self.c.active_session_id = str(uuid.uuid4())
            if self.c.db_connected:
                try:
                    with SessionLocal() as db:
                        db.add(
                            MonitoringSession(
                                session_id=self.c.active_session_id,
                                interface=iface or "passive-log-tail",
                                sensors_enabled={
                                    "zeek": self.c.settings.zeek_enabled,
                                    "suricata": self.c.settings.suricata_enabled,
                                },
                                status="running",
                                notes="Live process started where binary available; passive log tail active.",
                            )
                        )
                        db.commit()
                except Exception as exc:
                    logger.warning("Failed persisting monitoring session: %s", exc)

            loop = asyncio.get_running_loop()
            self.c._monitor_task = loop.create_task(self._poll_loop())
            self.c.log_system("monitoring", f"Monitoring started (session={self.c.active_session_id}, iface={iface or 'log-tail'}).")

        state = self.status()
        await self.c.ws_hub.broadcast("monitoring_status", state)
        return state

    async def stop(self) -> dict[str, Any]:
        self.c.monitoring_active = False
        if self.c._monitor_task is not None:
            self.c._monitor_task.cancel()
            try:
                await self.c._monitor_task
            except asyncio.CancelledError:
                pass
            self.c._monitor_task = None

        self.c.zeek.stop()
        self.c.suricata.stop()

        if self.c.db_connected and self.c.active_session_id:
            try:
                with SessionLocal() as db:
                    sess = (
                        db.query(MonitoringSession)
                        .filter_by(session_id=self.c.active_session_id)
                        .first()
                    )
                    if sess:
                        sess.status = "stopped"
                        sess.stopped_at = datetime.now(timezone.utc)
                        db.commit()
            except Exception as exc:
                logger.warning("Failed updating stopped session: %s", exc)

        self.c.log_system("monitoring", f"Monitoring stopped (session={self.c.active_session_id}).")
        state = self.status()
        await self.c.ws_hub.broadcast("monitoring_status", state)
        return state

    async def _poll_loop(self) -> None:
        while self.c.monitoring_active:
            try:
                await self.ingest_from_tailers()
            except Exception as exc:
                logger.error("Error in ingestion poll loop: %s", exc)
            await asyncio.sleep(self.c.settings.poll_interval_seconds)

    async def ingest_from_tailers(self) -> dict[str, Any]:
        """Read newly appended Zeek/Suricata JSON records and process them."""
        total_accepted = 0
        total_dups = 0
        total_invalid = 0
        emitted: list[dict[str, Any]] = []

        for source, tailer in (("zeek", self.c.zeek_tailer), ("suricata", self.c.suricata_tailer)):
            raw_records = tailer.read_new_records(max_records=200)
            if not raw_records:
                continue
            batch = self.c.processor.process_batch(source, raw_records)
            total_accepted += batch.accepted
            total_dups += batch.duplicates_skipped
            total_invalid += batch.invalid_skipped
            for ev in batch.events:
                payload = self._persist_and_score(ev)
                emitted.append(payload)

        if emitted:
            await self.c.ws_hub.broadcast("network_events", {"events": emitted[-25:]})

        return {
            "accepted": total_accepted,
            "duplicates_skipped": total_dups,
            "invalid_skipped": total_invalid,
        }

    async def ingest_replay(self, source: str, raw_content: str) -> dict[str, Any]:
        """Ingest uploaded/replayed JSONL content from genuine Zeek or Suricata logs."""
        from backend.monitoring.event_reader import JsonLogTailer

        records, malformed = JsonLogTailer.parse_json_lines(raw_content)
        batch = self.c.processor.process_batch(source, records)
        emitted = [self._persist_and_score(ev) for ev in batch.events]
        if emitted:
            await self.c.ws_hub.broadcast("network_events", {"events": emitted[-25:]})
        return {
            "source": source,
            "parsed_lines": len(records),
            "malformed_lines": malformed,
            "accepted": batch.accepted,
            "duplicates_skipped": batch.duplicates_skipped,
            "invalid_skipped": batch.invalid_skipped,
            "sample_errors": batch.errors[:10],
            "events": emitted[:50],
        }

    def _persist_and_score(self, ev: UnifiedEvent) -> dict[str, Any]:
        """Extract features, validate model compatibility, run XGBoost if compatible, and save."""
        try:
            bundle = self.c.model_manager.load()
            mapped = self.c.feature_extractor.extract_from_event(
                ev,
                required_features=bundle.required_features,
                numeric_features=bundle.numeric_features,
                categorical_features=bundle.categorical_features,
            )
        except ModelLoadError as exc:
            mapped = self.c.feature_extractor.extract_from_event(ev)
            mapped.compatible = False
            mapped.reason = str(exc)
            bundle = None

        pred_dict: Optional[dict[str, Any]] = None
        if bundle is not None and mapped.compatible:
            try:
                pred = self.c.get_predictor().predict_one(mapped.model_ready_features)
                pred_dict = pred.to_dict()
                ev.processing_status = "scored"
            except Exception as exc:
                ev.processing_status = "scoring_error"
                mapped.compatible = False
                mapped.reason = f"Inference error: {exc}"
        else:
            ev.processing_status = "unsupported_for_model"

        if self.c.db_connected:
            try:
                with SessionLocal() as db:
                    db_ev = NetworkEvent(
                        event_id=ev.event_id,
                        fingerprint=ev.fingerprint,
                        source=ev.source,
                        event_type=ev.event_type,
                        timestamp=ev.timestamp,
                        src_ip=ev.src_ip,
                        dst_ip=ev.dst_ip,
                        src_port=ev.src_port,
                        dst_port=ev.dst_port,
                        protocol=ev.protocol,
                        service=ev.service,
                        duration=ev.duration,
                        orig_pkts=ev.orig_pkts,
                        resp_pkts=ev.resp_pkts,
                        orig_bytes=ev.orig_bytes,
                        resp_bytes=ev.resp_bytes,
                        conn_state=ev.conn_state,
                        alert_signature=ev.alert_signature,
                        alert_category=ev.alert_category,
                        alert_severity=ev.alert_severity,
                        domain_or_url=ev.domain_or_url,
                        features_json=mapped.to_dict(),
                        processing_status=ev.processing_status,
                        is_experimental=False,
                    )
                    db.add(db_ev)
                    db.flush()

                    db.add(
                        DetectionResult(
                            detection_id=str(uuid.uuid4()),
                            network_event_id=db_ev.id,
                            source=ev.source,
                            input_features=mapped.model_ready_features,
                            compatible=mapped.compatible,
                            compatibility_reason=mapped.reason,
                            predicted_class=pred_dict["predicted_class"] if pred_dict else None,
                            label=pred_dict["label"] if pred_dict else "Unsupported",
                            attack_probability=pred_dict["attack_probability"] if pred_dict else None,
                            normal_probability=pred_dict["normal_probability"] if pred_dict else None,
                            model_name=pred_dict["model_name"] if pred_dict else "XGBoost-IDS",
                            model_version=pred_dict["model_version"] if pred_dict else "unavailable",
                            decision_threshold=pred_dict["decision_threshold"] if pred_dict else 0.5,
                        )
                    )

                    if self.c.active_session_id:
                        sess = (
                            db.query(MonitoringSession)
                            .filter_by(session_id=self.c.active_session_id)
                            .first()
                        )
                        if sess:
                            sess.events_ingested = (sess.events_ingested or 0) + 1

                    db.commit()
            except Exception as exc:
                logger.warning("DB persistence error for event %s: %s", ev.event_id, exc)

        return {
            **ev.to_dict(),
            "feature_mapping": mapped.to_dict(),
            "detection": pred_dict,
        }

