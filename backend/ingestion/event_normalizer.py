"""Normalize Zeek JSON and Suricata EVE JSON events into a unified representation.

Original sensor source metadata is preserved. No raw packet payloads are kept.
Suricata alerts are recorded as informational security events, never assumed to
be definitive proof of malicious activity.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional

from backend.ingestion.event_validator import (
    compute_event_fingerprint,
    parse_timestamp,
    safe_float,
    safe_int,
)

# Fields explicitly stripped from preserved metadata to avoid storing packet payloads
_SENSITIVE_FIELDS = frozenset(
    {"payload", "payload_printable", "packet", "http_body", "http_body_printable"}
)


@dataclass
class UnifiedEvent:
    """Canonical event representation across Zeek, Suricata, and benchmark inputs."""

    event_id: str
    fingerprint: str
    source: str  # "zeek", "suricata", "benchmark", "upload"
    event_type: str  # "conn", "alert", "flow", "dns", "http", "tls", etc.
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    service: Optional[str] = None
    duration: Optional[float] = None
    orig_pkts: Optional[int] = None
    resp_pkts: Optional[int] = None
    orig_bytes: Optional[int] = None
    resp_bytes: Optional[int] = None
    conn_state: Optional[str] = None
    alert_signature: Optional[str] = None
    alert_category: Optional[str] = None
    alert_severity: Optional[int] = None
    domain_or_url: Optional[str] = None
    is_experimental: bool = False
    processing_status: str = "ingested"
    raw_metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "fingerprint": self.fingerprint,
            "source": self.source,
            "event_type": self.event_type,
            "timestamp": self.timestamp.isoformat(),
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "service": self.service,
            "duration": self.duration,
            "orig_pkts": self.orig_pkts,
            "resp_pkts": self.resp_pkts,
            "orig_bytes": self.orig_bytes,
            "resp_bytes": self.resp_bytes,
            "conn_state": self.conn_state,
            "alert_signature": self.alert_signature,
            "alert_category": self.alert_category,
            "alert_severity": self.alert_severity,
            "domain_or_url": self.domain_or_url,
            "is_experimental": self.is_experimental,
            "processing_status": self.processing_status,
            "raw_metadata": self.raw_metadata,
        }


def _strip_sensitive(raw: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in raw.items() if k not in _SENSITIVE_FIELDS}


def normalize_zeek_event(record: dict[str, Any]) -> UnifiedEvent:
    """Convert a Zeek JSON conn.log record into a UnifiedEvent."""
    proto = str(record.get("proto", "unknown")).lower().strip()
    service_val = record.get("service")
    service = str(service_val).lower().strip() if service_val and service_val != "-" else None
    conn_state_val = record.get("conn_state")
    conn_state = str(conn_state_val).strip() if conn_state_val and conn_state_val != "-" else None

    return UnifiedEvent(
        event_id=str(uuid.uuid4()),
        fingerprint=compute_event_fingerprint("zeek", record),
        source="zeek",
        event_type="conn",
        timestamp=parse_timestamp(record.get("ts")),
        src_ip=str(record["id.orig_h"]).strip(),
        dst_ip=str(record["id.resp_h"]).strip(),
        src_port=safe_int(record.get("id.orig_p")),
        dst_port=safe_int(record.get("id.resp_p")),
        protocol=proto,
        service=service,
        duration=safe_float(record.get("duration")),
        orig_pkts=safe_int(record.get("orig_pkts")),
        resp_pkts=safe_int(record.get("resp_pkts")),
        orig_bytes=safe_int(record.get("orig_bytes")),
        resp_bytes=safe_int(record.get("resp_bytes")),
        conn_state=conn_state,
        raw_metadata=_strip_sensitive(record),
    )


def normalize_suricata_event(record: dict[str, Any]) -> UnifiedEvent:
    """Convert a Suricata EVE JSON event into a UnifiedEvent."""
    event_type = str(record.get("event_type", "unknown")).lower().strip()
    proto = str(record.get("proto", "unknown")).lower().strip()
    flow = record.get("flow") or {}
    alert = record.get("alert") or {}
    app_proto = record.get("app_proto")
    service = str(app_proto).lower().strip() if app_proto and app_proto != "failed" else None

    domain_or_url: Optional[str] = None
    if isinstance(record.get("dns"), dict):
        domain_or_url = record["dns"].get("rrname")
    elif isinstance(record.get("http"), dict):
        domain_or_url = record["http"].get("hostname") or record["http"].get("url")
    elif isinstance(record.get("tls"), dict):
        domain_or_url = record["tls"].get("sni")

    return UnifiedEvent(
        event_id=str(uuid.uuid4()),
        fingerprint=compute_event_fingerprint("suricata", record),
        source="suricata",
        event_type=event_type,
        timestamp=parse_timestamp(record.get("timestamp")),
        src_ip=str(record["src_ip"]).strip(),
        dst_ip=str(record["dest_ip"]).strip(),
        src_port=safe_int(record.get("src_port")),
        dst_port=safe_int(record.get("dest_port")),
        protocol=proto,
        service=service,
        duration=safe_float(flow.get("age")),
        orig_pkts=safe_int(flow.get("pkts_toserver")),
        resp_pkts=safe_int(flow.get("pkts_toclient")),
        orig_bytes=safe_int(flow.get("bytes_toserver")),
        resp_bytes=safe_int(flow.get("bytes_toclient")),
        conn_state=str(flow.get("state")) if flow.get("state") else None,
        alert_signature=str(alert.get("signature")) if alert.get("signature") else None,
        alert_category=str(alert.get("category")) if alert.get("category") else None,
        alert_severity=safe_int(alert.get("severity")),
        domain_or_url=str(domain_or_url) if domain_or_url else None,
        raw_metadata=_strip_sensitive(record),
    )


def normalize_event(source: str, record: dict[str, Any]) -> UnifiedEvent:
    """Dispatch normalization based on source tool."""
    if source == "zeek":
        return normalize_zeek_event(record)
    if source == "suricata":
        return normalize_suricata_event(record)
    raise ValueError(f"Unsupported event source: {source}")

