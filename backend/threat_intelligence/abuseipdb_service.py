"""AbuseIPDB free threat intelligence client (server-side only)."""

from __future__ import annotations

from typing import Any

import httpx


class AbuseIPDBService:
    """Queries AbuseIPDB v2 check endpoint for public IP abuse reputation."""

    BASE_URL = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self, api_key: str, timeout: float = 10.0) -> None:
        self.api_key = api_key.strip()
        self.timeout = timeout

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    async def lookup_ip(self, ip: str, max_age_days: int = 90) -> dict[str, Any]:
        if not self.configured:
            return {
                "provider": "abuseipdb",
                "indicator": ip,
                "status": "not_configured",
                "message": "ABUSEIPDB_API_KEY not configured on backend.",
            }
        headers = {"Key": self.api_key, "Accept": "application/json"}
        params = {"ipAddress": ip, "maxAgeInDays": str(max_age_days)}
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(self.BASE_URL, headers=headers, params=params)
            if resp.status_code == 429:
                return {"provider": "abuseipdb", "indicator": ip, "status": "rate_limited", "message": "AbuseIPDB daily quota or rate limit exceeded."}
            if resp.status_code != 200:
                return {"provider": "abuseipdb", "indicator": ip, "status": "error", "http_status": resp.status_code, "message": resp.text[:200]}
            d = (resp.json() or {}).get("data", {})
            return {
                "provider": "abuseipdb",
                "indicator": ip,
                "status": "ok",
                "abuse_confidence_score": d.get("abuseConfidenceScore"),
                "total_reports": d.get("totalReports"),
                "num_distinct_users": d.get("numDistinctUsers"),
                "country_code": d.get("countryCode"),
                "isp": d.get("isp"),
                "usage_type": d.get("usageType"),
                "is_whitelisted": d.get("isWhitelisted"),
                "last_reported_at": d.get("lastReportedAt"),
            }
        except httpx.TimeoutException:
            return {"provider": "abuseipdb", "indicator": ip, "status": "timeout", "message": "AbuseIPDB request timed out."}
        except Exception as exc:
            return {"provider": "abuseipdb", "indicator": ip, "status": "error", "message": str(exc)[:200]}

