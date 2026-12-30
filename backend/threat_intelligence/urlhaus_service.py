"""URLhaus (abuse.ch) threat intelligence client (server-side only)."""

from __future__ import annotations

from typing import Any

import httpx


class URLhausService:
    """Queries abuse.ch URLhaus API for malicious URL and domain intelligence."""

    HOST_URL = "https://urlhaus-api.abuse.ch/v1/host/"
    URL_URL = "https://urlhaus-api.abuse.ch/v1/url/"

    def __init__(self, auth_key: str = "", timeout: float = 10.0) -> None:
        self.auth_key = auth_key.strip()
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        return {"Auth-Key": self.auth_key} if self.auth_key else {}

    async def lookup_host_or_url(self, indicator: str) -> dict[str, Any]:
        is_url = indicator.startswith("http://") or indicator.startswith("https://")
        endpoint = self.URL_URL if is_url else self.HOST_URL
        payload = {"url": indicator} if is_url else {"host": indicator}
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.post(endpoint, data=payload, headers=self._headers())
            if resp.status_code == 401:
                return {
                    "provider": "urlhaus",
                    "indicator": indicator,
                    "status": "auth_required",
                    "message": "URLhaus returned 401; configure URLHAUS_AUTH_KEY (free key from auth.abuse.ch).",
                }
            if resp.status_code == 429:
                return {"provider": "urlhaus", "indicator": indicator, "status": "rate_limited", "message": "URLhaus rate limit exceeded."}
            if resp.status_code != 200:
                return {"provider": "urlhaus", "indicator": indicator, "status": "error", "http_status": resp.status_code, "message": resp.text[:200]}
            data = resp.json()
            urls = data.get("urls") or []
            return {
                "provider": "urlhaus",
                "indicator": indicator,
                "status": "ok",
                "query_status": data.get("query_status"),
                "url_count": data.get("url_count", len(urls)),
                "threat": data.get("threat"),
                "blacklists": data.get("blacklists"),
                "tags": sorted({t for u in urls[:5] for t in (u.get("tags") or [])})[:12],
                "sample_urls": [
                    {"url": u.get("url"), "threat": u.get("threat"), "url_status": u.get("url_status")}
                    for u in urls[:5]
                ],
            }
        except httpx.TimeoutException:
            return {"provider": "urlhaus", "indicator": indicator, "status": "timeout", "message": "URLhaus request timed out."}
        except Exception as exc:
            return {"provider": "urlhaus", "indicator": indicator, "status": "error", "message": str(exc)[:200]}

