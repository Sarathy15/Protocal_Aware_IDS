"""AlienVault OTX free threat intelligence client (server-side only)."""

from __future__ import annotations

from typing import Any

import httpx


class OTXService:
    """Queries AlienVault OTX API v1 for IP and domain threat indicators."""

    BASE_URL = "https://otx.alienvault.com/api/v1/indicators"

    def __init__(self, api_key: str, timeout: float = 10.0) -> None:
        self.api_key = api_key.strip()
        self.timeout = timeout

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    async def lookup_ip(self, ip: str) -> dict[str, Any]:
        if not self.configured:
            return {
                "provider": "otx",
                "indicator": ip,
                "status": "not_configured",
                "message": "OTX_API_KEY not configured on backend.",
            }
        url = f"{self.BASE_URL}/IPv4/{ip}/general" if ":" not in ip else f"{self.BASE_URL}/IPv6/{ip}/general"
        headers = {"X-OTX-API-KEY": self.api_key}
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(url, headers=headers)
            if resp.status_code == 429:
                return {"provider": "otx", "indicator": ip, "status": "rate_limited", "message": "OTX rate limit exceeded."}
            if resp.status_code != 200:
                return {"provider": "otx", "indicator": ip, "status": "error", "http_status": resp.status_code, "message": resp.text[:200]}
            data = resp.json()
            pulses = data.get("pulse_info", {}).get("pulses", []) or []
            return {
                "provider": "otx",
                "indicator": ip,
                "status": "ok",
                "reputation": data.get("reputation"),
                "pulse_count": int(data.get("pulse_info", {}).get("count", 0)),
                "country_name": data.get("country_name"),
                "asn": data.get("asn"),
                "tags": sorted({t for p in pulses[:5] for t in p.get("tags", [])})[:12],
                "pulses": [{"name": p.get("name"), "created": p.get("created")} for p in pulses[:5]],
            }
        except httpx.TimeoutException:
            return {"provider": "otx", "indicator": ip, "status": "timeout", "message": "OTX request timed out."}
        except Exception as exc:
            return {"provider": "otx", "indicator": ip, "status": "error", "message": str(exc)[:200]}

    async def lookup_domain(self, domain: str) -> dict[str, Any]:
        if not self.configured:
            return {
                "provider": "otx",
                "indicator": domain,
                "status": "not_configured",
                "message": "OTX_API_KEY not configured on backend.",
            }
        url = f"{self.BASE_URL}/domain/{domain}/general"
        headers = {"X-OTX-API-KEY": self.api_key}
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(url, headers=headers)
            if resp.status_code == 429:
                return {"provider": "otx", "indicator": domain, "status": "rate_limited", "message": "OTX rate limit exceeded."}
            if resp.status_code != 200:
                return {"provider": "otx", "indicator": domain, "status": "error", "http_status": resp.status_code, "message": resp.text[:200]}
            data = resp.json()
            pulses = data.get("pulse_info", {}).get("pulses", []) or []
            return {
                "provider": "otx",
                "indicator": domain,
                "status": "ok",
                "pulse_count": int(data.get("pulse_info", {}).get("count", 0)),
                "alexa": data.get("alexa"),
                "tags": sorted({t for p in pulses[:5] for t in p.get("tags", [])})[:12],
                "pulses": [{"name": p.get("name"), "created": p.get("created")} for p in pulses[:5]],
            }
        except httpx.TimeoutException:
            return {"provider": "otx", "indicator": domain, "status": "timeout", "message": "OTX request timed out."}
        except Exception as exc:
            return {"provider": "otx", "indicator": domain, "status": "error", "message": str(exc)[:200]}

