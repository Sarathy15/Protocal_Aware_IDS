"""Aggregated threat intelligence service with TTL caching and private-IP guard."""

from __future__ import annotations

import logging
import re
import time
from datetime import datetime, timezone
from typing import Any, Optional

import httpx

from backend.config import Settings
from backend.ingestion.event_validator import is_private_or_internal_ip, is_valid_ip
from backend.threat_intelligence.abuseipdb_service import AbuseIPDBService
from backend.threat_intelligence.otx_service import OTXService
from backend.threat_intelligence.urlhaus_service import URLhausService

logger = logging.getLogger(__name__)

_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")


class _TTLCache:
    """In-memory TTL cache used when Redis is not configured."""

    def __init__(self, ttl_seconds: int = 3600, max_items: int = 2000) -> None:
        self.ttl = ttl_seconds
        self.max_items = max_items
        self._store: dict[str, tuple[float, dict[str, Any]]] = {}

    def get(self, key: str) -> Optional[dict[str, Any]]:
        entry = self._store.get(key)
        if not entry:
            return None
        expires_at, value = entry
        if time.monotonic() > expires_at:
            self._store.pop(key, None)
            return None
        return value

    def set(self, key: str, value: dict[str, Any]) -> None:
        if len(self._store) >= self.max_items:
            oldest_key = min(self._store.items(), key=lambda item: item[1][0])[0]
            self._store.pop(oldest_key, None)
        self._store[key] = (time.monotonic() + self.ttl, value)


class ThreatIntelService:
    """Orchestrates OTX, AbuseIPDB, URLhaus, and optional GreyNoise lookups."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        timeout = settings.threat_intel_timeout_seconds
        self.otx = OTXService(settings.otx_api_key, timeout=timeout)
        self.abuseipdb = AbuseIPDBService(settings.abuseipdb_api_key, timeout=timeout)
        self.urlhaus = URLhausService(settings.urlhaus_auth_key, timeout=timeout)
        self.greynoise_key = settings.greynoise_api_key.strip()
        self.timeout = timeout
        self._cache = _TTLCache(ttl_seconds=settings.threat_intel_cache_ttl_seconds)

    def provider_status(self) -> dict[str, Any]:
        return {
            "otx": {"configured": self.otx.configured, "tier": "free_key"},
            "abuseipdb": {"configured": self.abuseipdb.configured, "tier": "free_key"},
            "urlhaus": {"configured": True, "auth_key_set": bool(self.settings.urlhaus_auth_key), "tier": "free_optional_key"},
            "greynoise": {"configured": bool(self.greynoise_key), "tier": "optional_community"},
        }

    async def _lookup_greynoise(self, ip: str) -> dict[str, Any]:
        if not self.greynoise_key:
            return {
                "provider": "greynoise",
                "indicator": ip,
                "status": "not_configured",
                "message": "GREYNOISE_API_KEY not configured (optional).",
            }
        url = f"https://api.greynoise.io/v3/community/{ip}"
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(url, headers={"key": self.greynoise_key})
            if resp.status_code != 200:
                return {"provider": "greynoise", "indicator": ip, "status": "error", "http_status": resp.status_code, "message": resp.text[:200]}
            d = resp.json()
            return {
                "provider": "greynoise",
                "indicator": ip,
                "status": "ok",
                "noise": d.get("noise"),
                "riot": d.get("riot"),
                "classification": d.get("classification"),
                "name": d.get("name"),
                "last_seen": d.get("last_seen"),
            }
        except Exception as exc:
            return {"provider": "greynoise", "indicator": ip, "status": "error", "message": str(exc)[:200]}

    async def lookup_ip(self, ip: str) -> dict[str, Any]:
        ip = ip.strip()
        if not is_valid_ip(ip):
            raise ValueError(f"Invalid IP address: '{ip}'")

        if is_private_or_internal_ip(ip):
            return {
                "indicator": ip,
                "indicator_type": "ip",
                "lookup_timestamp": datetime.now(timezone.utc).isoformat(),
                "is_private": True,
                "cached": False,
                "overall_note": "Private/internal/reserved IP addresses are never sent to external threat intelligence services.",
                "results": [],
            }

        cache_key = f"ip:{ip}"
        cached = self._cache.get(cache_key)
        if cached is not None:
            return {**cached, "cached": True}

        results = [
            await self.otx.lookup_ip(ip),
            await self.abuseipdb.lookup_ip(ip),
            await self.urlhaus.lookup_host_or_url(ip),
        ]
        if self.greynoise_key:
            results.append(await self._lookup_greynoise(ip))

        payload = {
            "indicator": ip,
            "indicator_type": "ip",
            "lookup_timestamp": datetime.now(timezone.utc).isoformat(),
            "is_private": False,
            "cached": False,
            "overall_note": (
                "No external match is NOT proof of safety; a positive external report is "
                "NOT definitive proof of active malicious behavior on your network."
            ),
            "results": results,
        }
        self._cache.set(cache_key, payload)
        return payload

    async def lookup_domain_or_url(self, indicator: str) -> dict[str, Any]:
        raw = indicator.strip()
        is_url = raw.startswith("http://") or raw.startswith("https://")
        if not is_url and not _DOMAIN_RE.match(raw):
            raise ValueError(f"Invalid domain or URL indicator: '{raw}'")

        cache_key = f"domain:{raw.lower()}"
        cached = self._cache.get(cache_key)
        if cached is not None:
            return {**cached, "cached": True}

        results = [await self.urlhaus.lookup_host_or_url(raw)]
        if not is_url:
            results.append(await self.otx.lookup_domain(raw))

        payload = {
            "indicator": raw,
            "indicator_type": "url" if is_url else "domain",
            "lookup_timestamp": datetime.now(timezone.utc).isoformat(),
            "is_private": False,
            "cached": False,
            "overall_note": (
                "External URL/domain intelligence provides contextual threat evidence only. "
                "Absence from a feed does not guarantee safety."
            ),
            "results": results,
        }
        self._cache.set(cache_key, payload)
        return payload

