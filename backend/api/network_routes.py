"""Network monitoring, live event query, and log replay routes."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.database.database import get_db
from backend.database.models import NetworkEvent
from backend.database.schemas import IngestReplayRequest, MonitoringStartRequest
from backend.services.container import get_container
from backend.services.network_service import NetworkService

router = APIRouter(prefix="/api/network", tags=["Network Monitoring"])


@router.get("/status")
async def get_network_status() -> dict:
    return NetworkService(get_container()).status()


@router.post("/start")
async def start_monitoring(body: MonitoringStartRequest = MonitoringStartRequest()) -> dict:
    return await NetworkService(get_container()).start(interface=body.interface)


@router.post("/stop")
async def stop_monitoring() -> dict:
    return await NetworkService(get_container()).stop()


@router.post("/ingest-replay")
async def ingest_replay(body: IngestReplayRequest) -> dict:
    """Ingest genuine Zeek conn.log or Suricata eve.json JSONL lines."""
    return await NetworkService(get_container()).ingest_replay(body.source, body.content)


@router.get("/events")
def list_network_events(
    limit: int = Query(default=100, ge=1, le=500),
    source: Optional[str] = Query(default=None),
    protocol: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
) -> dict:
    c = get_container()
    if not c.db_connected:
        return {"events": [], "total": 0, "database_connected": False, "error": c.db_error}

    q = db.query(NetworkEvent)
    if source:
        q = q.filter(NetworkEvent.source == source.lower())
    if protocol:
        q = q.filter(NetworkEvent.protocol == protocol.lower())
    if search:
        pattern = f"%{search.strip()}%"
        q = q.filter(
            (NetworkEvent.src_ip.ilike(pattern))
            | (NetworkEvent.dst_ip.ilike(pattern))
            | (NetworkEvent.alert_signature.ilike(pattern))
        )

    total = q.count()
    rows = q.order_by(NetworkEvent.timestamp.desc()).limit(limit).all()
    return {
        "database_connected": True,
        "total": total,
        "events": [
            {
                "event_id": r.event_id,
                "source": r.source,
                "event_type": r.event_type,
                "timestamp": r.timestamp.isoformat(),
                "src_ip": r.src_ip,
                "dst_ip": r.dst_ip,
                "src_port": r.src_port,
                "dst_port": r.dst_port,
                "protocol": r.protocol,
                "service": r.service,
                "duration": r.duration,
                "orig_pkts": r.orig_pkts,
                "resp_pkts": r.resp_pkts,
                "orig_bytes": r.orig_bytes,
                "resp_bytes": r.resp_bytes,
                "conn_state": r.conn_state,
                "alert_signature": r.alert_signature,
                "alert_category": r.alert_category,
                "alert_severity": r.alert_severity,
                "domain_or_url": r.domain_or_url,
                "processing_status": r.processing_status,
                "feature_mapping": r.features_json,
                "detection": (
                    {
                        "label": r.detections[-1].label,
                        "attack_probability": r.detections[-1].attack_probability,
                        "compatible": r.detections[-1].compatible,
                    }
                    if r.detections
                    else None
                ),
            }
            for r in rows
        ],
    }


@router.get("/benchmark-samples")
def get_benchmark_samples(limit: int = Query(default=40, ge=1, le=80)) -> dict:
    """Return real held-out evaluation records saved during model training."""
    samples = get_container().load_benchmark_samples(limit=limit)
    if not samples:
        raise HTTPException(status_code=404, detail="No benchmark samples available yet. Train the model first.")
    return {"count": len(samples), "samples": samples}


@router.post("/capture-windows-sockets")
async def capture_windows_sockets(max_events: int = Query(default=30, ge=1, le=100)) -> dict:
    """Capture real active OS TCP/UDP connections via psutil (no WSL/Npcap needed).

    OS socket tables lack packet/byte counts, so XGBoost honestly marks them `Unsupported`
    while remote public IPs can be enriched via live Threat Intelligence APIs.
    """
    from backend.monitoring.windows_socket_monitor import capture_live_sockets

    c = get_container()
    svc = NetworkService(c)
    raw_events = capture_live_sockets(max_events=max_events)
    accepted = 0
    duplicates = 0
    emitted = []
    for ev in raw_events:
        if not c.processor._remember(ev.fingerprint):
            duplicates += 1
            continue
        c.processor.total_accepted += 1
        emitted.append(svc._persist_and_score(ev))
        accepted += 1

    if emitted:
        await c.ws_hub.broadcast("network_events", {"events": emitted[-25:]})

    return {
        "source": "windows_socket",
        "captured_sockets": len(raw_events),
        "accepted": accepted,
        "duplicates_skipped": duplicates,
        "note": (
            "Real live Windows TCP/UDP sockets captured via psutil. Missing packet/byte "
            "counts are intentionally NOT imputed, so records are flagged Unsupported for XGBoost."
        ),
        "events": emitted,
    }


@router.post("/ingest-benchmark-batch")
async def ingest_benchmark_batch(count: int = Query(default=10, ge=1, le=50)) -> dict:
    """Ingest real held-out UNSW-NB15 records through the full live pipeline (strictly labeled 'benchmark')."""
    import hashlib
    import uuid
    from datetime import datetime, timezone

    from backend.ingestion.event_normalizer import UnifiedEvent

    c = get_container()
    samples = c.load_benchmark_samples(limit=max(count * 3, 60))
    if not samples:
        raise HTTPException(status_code=404, detail="No benchmark samples available.")

    svc = NetworkService(c)
    rng_offset = c.processor.total_accepted % len(samples)
    rotated = samples[rng_offset:] + samples[:rng_offset]
    chosen = rotated[:count]

    now = datetime.now(timezone.utc)
    emitted = []
    for idx, item in enumerate(chosen):
        f = item["features"]
        uid = f"bench-{uuid.uuid4().hex[:10]}"
        fp = hashlib.sha256(f"{uid}:{now.isoformat()}:{idx}".encode("utf-8")).hexdigest()
        ev = UnifiedEvent(
            event_id=uid,
            fingerprint=fp,
            source="benchmark",
            event_type="unsw_nb15_flow",
            timestamp=now,
            src_ip="benchmark-src",
            dst_ip="benchmark-dst",
            src_port=None,
            dst_port=None,
            protocol=str(f.get("proto", "tcp")).lower(),
            service=None if f.get("service") == "-" else str(f.get("service")),
            duration=float(f.get("dur", 0.0)),
            orig_pkts=int(round(float(f.get("spkts", 0)))),
            resp_pkts=int(round(float(f.get("dpkts", 0)))),
            orig_bytes=int(round(float(f.get("sbytes", 0)))),
            resp_bytes=int(round(float(f.get("dbytes", 0)))),
            conn_state=str(f.get("state", "OTH")),
            raw_metadata={
                "dataset": "UNSW-NB15 official test split",
                "true_label": item.get("true_label"),
                "attack_cat": item.get("attack_cat"),
                "rate": f.get("rate"),
                "sload": f.get("sload"),
                "dload": f.get("dload"),
                "smean": f.get("smean"),
                "dmean": f.get("dmean"),
                "note": "Real held-out UNSW-NB15 benchmark record — NOT live captured network traffic.",
            },
        )
        emitted.append(svc._persist_and_score(ev))

    if emitted:
        await c.ws_hub.broadcast("network_events", {"events": emitted[-25:]})

    return {
        "source": "benchmark",
        "ingested": len(emitted),
        "note": "Real UNSW-NB15 held-out test records ingested through the live pipeline (clearly tagged 'benchmark').",
        "events": emitted,
    }

