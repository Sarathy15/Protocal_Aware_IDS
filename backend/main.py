"""FastAPI application entrypoint for Protocol-Aware Explainable IDS."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from backend.api import (
    detection_routes,
    explanation_routes,
    network_routes,
    report_routes,
    reliability_routes,
    threat_routes,
    verification_routes,
)
from backend.config import get_settings
from backend.database.database import init_db
from backend.models.model_loader import ModelLoadError
from backend.services.container import get_container

settings = get_settings()
logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI):
    container = get_container()
    ok, err = init_db()
    container.db_connected = ok
    container.db_error = err
    if ok:
        logger.info("Database connected and schema verified.")
        container.sync_constraint_rules_to_db()
        container.seed_fingerprints_from_db()
    else:
        logger.warning("Database unavailable at startup: %s", err)

    try:
        container.model_manager.load()
    except ModelLoadError as exc:
        logger.warning("Model artifacts not loaded at startup: %s", exc)

    yield

    if container.monitoring_active:
        from backend.services.network_service import NetworkService

        await NetworkService(container).stop()


app = FastAPI(
    title="Protocol-Aware Explainable IDS API",
    version="1.0.0",
    description=(
        "Real-time protocol-aware explainable network intrusion detection and "
        "feature attribution verification backend."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(network_routes.router)
app.include_router(detection_routes.router)
app.include_router(explanation_routes.router)
app.include_router(threat_routes.router)
app.include_router(verification_routes.router)
app.include_router(reliability_routes.router)
app.include_router(report_routes.router)


@app.get("/api/health", tags=["Health"])
def health_check() -> dict:
    c = get_container()
    return {
        "status": "ok",
        "service": settings.app_name,
        "database_connected": c.db_connected,
        "database_error": c.db_error,
        "model_loaded": c.model_manager.bundle is not None,
        "monitoring_active": c.monitoring_active,
    }


@app.websocket("/ws/events")
async def websocket_events(ws: WebSocket) -> None:
    hub = get_container().ws_hub
    await hub.connect(ws)
    try:
        while True:
            # Keep connection alive; ignore client pings or send pong
            msg = await ws.receive_text()
            if msg == "ping":
                await ws.send_text('{"type":"pong"}')
    except WebSocketDisconnect:
        await hub.disconnect(ws)
    except Exception:
        await hub.disconnect(ws)

