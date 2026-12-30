"""External free Threat Intelligence API routes (OTX, AbuseIPDB, URLhaus, GreyNoise)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.database.database import get_db
from backend.database.models import ThreatIntelligence
from backend.database.schemas import ThreatDomainRequest, ThreatIpRequest
from backend.services.container import get_container

router = APIRouter(prefix="/api/threat-intelligence", tags=["Threat Intelligence"])


def _persist_lookup(db: Session, payload: dict) -> None:
    c = get_container()
    if not c.db_connected:
        return
    try:
        if payload.get("is_private"):
            db.add(
                ThreatIntelligence(
                    indicator=payload["indicator"],
                    indicator_type=payload["indicator_type"],
                    provider="policy_guard",
                    status="skipped_private_ip",
                    reputation_summary=payload.get("overall_note"),
                    response_json=payload,
                    is_private=True,
                    cached=False,
                )
            )
        else:
            for item in payload.get("results", []):
                summary = None
                if item.get("provider") == "abuseipdb" and item.get("status") == "ok":
                    summary = f"Abuse score {item.get('abuse_confidence_score')}% ({item.get('total_reports')} reports)"
                elif item.get("provider") == "otx" and item.get("status") == "ok":
                    summary = f"{item.get('pulse_count')} OTX pulse(s)"
                elif item.get("provider") == "urlhaus" and item.get("status") == "ok":
                    summary = f"status={item.get('query_status')}, urls={item.get('url_count')}"
                else:
                    summary = item.get("message")
                db.add(
                    ThreatIntelligence(
                        indicator=payload["indicator"],
                        indicator_type=payload["indicator_type"],
                        provider=item.get("provider", "unknown"),
                        status=item.get("status", "unknown"),
                        reputation_summary=summary,
                        response_json=item,
                        is_private=False,
                        cached=bool(payload.get("cached")),
                    )
                )
        db.commit()
    except Exception:
        db.rollback()


@router.get("/providers")
def get_provider_status() -> dict:
    return get_container().threat_intel.provider_status()


@router.post("/ip")
async def lookup_ip(body: ThreatIpRequest, db: Session = Depends(get_db)) -> dict:
    try:
        payload = await get_container().threat_intel.lookup_ip(body.ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _persist_lookup(db, payload)
    return payload


@router.post("/domain")
async def lookup_domain(body: ThreatDomainRequest, db: Session = Depends(get_db)) -> dict:
    try:
        payload = await get_container().threat_intel.lookup_domain_or_url(body.indicator)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _persist_lookup(db, payload)
    return payload


@router.get("/history")
def get_lookup_history(
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
) -> dict:
    c = get_container()
    if not c.db_connected:
        return {"history": [], "total": 0, "database_connected": False}
    q = db.query(ThreatIntelligence)
    total = q.count()
    rows = q.order_by(ThreatIntelligence.looked_up_at.desc()).limit(limit).all()
    return {
        "database_connected": True,
        "total": total,
        "history": [
            {
                "id": r.id,
                "indicator": r.indicator,
                "indicator_type": r.indicator_type,
                "provider": r.provider,
                "status": r.status,
                "reputation_summary": r.reputation_summary,
                "is_private": r.is_private,
                "cached": r.cached,
                "looked_up_at": r.looked_up_at.isoformat(),
                "details": r.response_json,
            }
            for r in rows
        ],
    }

