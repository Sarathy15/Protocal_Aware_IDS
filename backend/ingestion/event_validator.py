"""Unified event validation and SHA-256 duplicate detection."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import datetime, timezone
from typing import Any, Optional


def parse_timestamp(value: Any) -> datetime:
    """Parse ISO-8601 strings, Unix epoch floats/ints, or Suricata timestamps to UTC datetime."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (ValueError, OSError, OverflowError):
            return datetime.now(timezone.utc)
    if isinstance(value, str) and value.strip():
        text = value.strip()
        # Suricata often emits +0000 without colon; normalize for Python fromisoformat
        if len(text) >= 5 and (text[-5] in "+-") and text[-3] != ":":
            text = f"{text[:-2]}:{text[-2:]}"
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            try:
                return datetime.fromtimestamp(float(text), tz=timezone.utc)
            except (ValueError, OSError, OverflowError):
                pass
    return datetime.now(timezone.utc)


def is_valid_ip(value: Any) -> bool:
    """Return True if value parses as a valid IPv4 or IPv6 address."""
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def is_private_or_internal_ip(ip_str: str) -> bool:
    """Return True for private, loopback, link-local, multicast, or reserved IPs."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        )
    except ValueError:
        return True


def safe_int(value: Any) -> Optional[int]:
    """Convert value to non-negative int if possible, else None."""
    if value is None or value == "-" or value == "":
        return None
    if isinstance(value, bool):
        return None
    try:
        num = int(float(value))
        return num
    except (ValueError, TypeError, OverflowError):
        return None


def safe_float(value: Any) -> Optional[float]:
    """Convert value to finite float if possible, else None."""
    if value is None or value == "-" or value == "":
        return None
    if isinstance(value, bool):
        return None
    try:
        num = float(value)
        if num != num or num in (float("inf"), float("-inf")):
            return None
        return num
    except (ValueError, TypeError, OverflowError):
        return None


def compute_event_fingerprint(source: str, raw_record: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 fingerprint for deduplication."""
    # Prefer native unique IDs when available (Zeek uid, Suricata flow_id + timestamp + event_type)
    if source == "zeek" and raw_record.get("uid"):
        key_payload = {
            "source": source,
            "uid": str(raw_record.get("uid")),
            "ts": str(raw_record.get("ts", "")),
        }
    elif source == "suricata" and raw_record.get("flow_id") is not None:
        key_payload = {
            "source": source,
            "flow_id": str(raw_record.get("flow_id")),
            "event_type": str(raw_record.get("event_type", "")),
            "timestamp": str(raw_record.get("timestamp", "")),
            "signature_id": str((raw_record.get("alert") or {}).get("signature_id", "")),
        }
    else:
        key_payload = {"source": source, "raw": raw_record}

    canonical = json.dumps(key_payload, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_raw_event(source: str, record: dict[str, Any]) -> tuple[bool, Optional[str]]:
    """Validate minimal structural requirements of a raw Zeek or Suricata JSON record."""
    if not isinstance(record, dict) or not record:
        return False, "Record must be a non-empty JSON object."

    if source == "zeek":
        src_ip = record.get("id.orig_h")
        dst_ip = record.get("id.resp_h")
        if not src_ip or not dst_ip:
            return False, "Missing Zeek endpoints id.orig_h / id.resp_h."
        if not (is_valid_ip(src_ip) and is_valid_ip(dst_ip)):
            return False, f"Invalid IP address in Zeek record ({src_ip} -> {dst_ip})."
        return True, None

    if source == "suricata":
        if "event_type" not in record:
            return False, "Missing Suricata event_type field."
        # Some Suricata stats/engine events lack IPs; ignore cleanly rather than fabricating IPs
        src_ip = record.get("src_ip")
        dst_ip = record.get("dest_ip")
        if src_ip and dst_ip:
            if not (is_valid_ip(src_ip) and is_valid_ip(dst_ip)):
                return False, f"Invalid IP address in Suricata record ({src_ip} -> {dst_ip})."
        else:
            return False, f"Suricata event_type='{record.get('event_type')}' lacks IP flow endpoints."
        return True, None

    return False, f"Unsupported event source: {source}"

