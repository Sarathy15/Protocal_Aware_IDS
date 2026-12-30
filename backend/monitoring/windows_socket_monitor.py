"""Real live OS network connection collector (via psutil) for Windows/Linux/macOS.

Captures active TCP/UDP sockets without requiring WSL2, Npcap, or admin rights.
Honest limitation: OS socket tables do NOT expose per-flow packet counts, byte
counts, or duration — those records are explicitly tagged `source='windows_socket'`
and marked `Unsupported` by the 13-feature XGBoost compatibility validator.
Public remote IPs CAN be enriched directly using live Threat Intelligence APIs.
"""

from __future__ import annotations

import hashlib
import socket
import uuid
from datetime import datetime, timezone
from typing import Any

import psutil

from backend.ingestion.event_normalizer import UnifiedEvent


def _conn_state_str(conn: Any, proto: str) -> str:
    if proto == "udp":
        return "CON"
    status = getattr(conn, "status", "") or ""
    return str(status).upper() if status else "NONE"


def capture_live_sockets(max_events: int = 50) -> list[UnifiedEvent]:
    """Snapshot real active OS TCP/UDP connections as UnifiedEvent objects."""
    events: list[UnifiedEvent] = []
    seen_local: set[str] = set()
    now = datetime.now(timezone.utc)

    for conn in psutil.net_connections(kind="inet"):
        if len(events) >= max_events:
            break
        if not conn.laddr or not conn.raddr:
            continue  # Skip listening/unbound sockets with no remote endpoint

        src_ip = conn.laddr.ip
        src_port = conn.laddr.port
        dst_ip = conn.raddr.ip
        dst_port = conn.raddr.port

        # Normalize IPv4-mapped IPv6 addresses
        if src_ip.startswith("::ffff:"):
            src_ip = src_ip[7:]
        if dst_ip.startswith("::ffff:"):
            dst_ip = dst_ip[7:]

        proto = "tcp" if conn.type == socket.SOCK_STREAM else "udp"
        state = _conn_state_str(conn, proto)

        # Fingerprint includes 5-tuple + current minute bucket so periodic polls don't flood duplicates
        bucket = now.strftime("%Y%m%d%H%M")
        fp_src = f"winsock:{src_ip}:{src_port}:{dst_ip}:{dst_port}:{proto}:{state}:{bucket}"
        fp = hashlib.sha256(fp_src.encode("utf-8")).hexdigest()
        if fp in seen_local:
            continue
        seen_local.add(fp)

        events.append(
            UnifiedEvent(
                event_id=str(uuid.uuid4()),
                fingerprint=fp,
                source="windows_socket",
                event_type="socket",
                timestamp=now,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=int(src_port),
                dst_port=int(dst_port),
                protocol=proto,
                service=None,
                duration=None,
                orig_pkts=None,
                resp_pkts=None,
                orig_bytes=None,
                resp_bytes=None,
                conn_state=state,
                raw_metadata={
                    "collector": "psutil.net_connections",
                    "pid": conn.pid,
                    "note": "Real live OS socket; packet/byte counts unavailable without Npcap/Zeek.",
                },
            )
        )

    return events

