"""Thin async client for the Trust API."""
from __future__ import annotations

from typing import Any

import httpx

DEFAULT_URL = "https://trust-api-production-e5d50853.up.railway.app"   # hosted Trust API


class TrustApi:
    def __init__(self, api_key: str | None, base_url: str = DEFAULT_URL, timeout: float = 4.0,
                 http: httpx.AsyncClient | None = None):
        self.base = base_url.rstrip("/")
        self.headers = {"X-API-Key": api_key} if api_key else {}
        self.http = http or httpx.AsyncClient(timeout=timeout)
        self.timeout = timeout

    async def score(self, target: str, resource: str | None = None) -> dict[str, Any]:
        params = {"target": target}
        if resource:
            params["resource"] = resource
        r = await self.http.get(f"{self.base}/v1/score", params=params, headers=self.headers, timeout=self.timeout)
        r.raise_for_status()
        return r.json()

    async def report(self, log: dict[str, Any]) -> dict[str, Any]:
        r = await self.http.post(f"{self.base}/v1/telemetry/deal-log", json=log, headers=self.headers, timeout=10)
        r.raise_for_status()
        return r.json()

    async def block_signal(self, target: str, action: str, reason: str | None, related: list[str]) -> dict[str, Any]:
        r = await self.http.post(f"{self.base}/v1/signals/blocklist", headers=self.headers, timeout=10,
                                 json={"target": target, "action": action, "reason": reason, "related": related})
        r.raise_for_status()
        return r.json()

    async def me(self) -> dict[str, Any]:
        r = await self.http.get(f"{self.base}/v1/me", headers=self.headers, timeout=self.timeout)
        r.raise_for_status()
        return r.json()

    async def create_key(self, name: str | None = None) -> dict[str, Any]:
        r = await self.http.post(f"{self.base}/v1/keys", json={"name": name} if name else {}, timeout=15)
        r.raise_for_status()
        return r.json()

    async def aclose(self) -> None:
        await self.http.aclose()
