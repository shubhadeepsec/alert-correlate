"""Wazuh API client (async, httpx).

Supports two auth modes:
  - ``--api-key``: a pre-obtained JWT bearer token
  - ``--username``/``--password``: performs /security/user/authenticate

Polls ``GET /alerts`` with offset pagination and normalizes each document
into the internal Alert model.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any, AsyncIterator

import httpx

from .models import Alert


class WazuhClient:
    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        username: str | None = None,
        password: str | None = None,
        verify_ssl: bool = True,
        timeout: float = 30.0,
    ):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.username = username
        self.password = password
        self._token: str | None = api_key
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            verify=verify_ssl,
            timeout=timeout,
        )

    async def __aenter__(self) -> "WazuhClient":
        await self._authenticate()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    async def close(self) -> None:
        await self._client.aclose()

    async def _authenticate(self) -> None:
        if self._token or not (self.username and self.password):
            return
        resp = await self._client.post(
            "/security/user/authenticate",
            auth=(self.username, self.password),
        )
        resp.raise_for_status()
        self._token = resp.json().get("data", {}).get("token") or resp.json().get("token")

    def _headers(self) -> dict[str, str]:
        if not self._token:
            return {}
        return {"Authorization": f"Bearer {self._token}"}

    async def fetch_alerts(
        self,
        limit: int = 500,
        max_pages: int = 20,
        since: datetime | None = None,
        query: str = "",
    ) -> list[Alert]:
        """Fetch alerts via offset pagination (newest first)."""
        alerts: list[Alert] = []
        offset = 0
        for _ in range(max_pages):
            params: dict[str, Any] = {
                "limit": limit,
                "offset": offset,
                "sort": "-timestamp",
            }
            if query:
                params["search"] = query
            if since:
                params["search"] = (
                    f"{query} +timestamp>=\"{since.isoformat()}\"".strip()
                )
            resp = await self._client.get(
                "/alerts", params=params, headers=self._headers()
            )
            resp.raise_for_status()
            data = resp.json().get("data", {})
            items = data.get("affected_items", [])
            if not items:
                break
            for doc in items:
                alerts.append(Alert.from_wazuh(doc))
            total = data.get("total_affected_items", 0)
            offset += len(items)
            if offset >= total or len(items) < limit:
                break
        return alerts

    async def poll_once(
        self, since: datetime | None = None, query: str = ""
    ) -> list[Alert]:
        return await self.fetch_alerts(since=since, query=query)

    async def watch(
        self,
        interval: int = 60,
        window_minutes: int = 15,
        on_batch=None,
    ) -> AsyncIterator[list[Alert]]:
        """Poll /alerts every ``interval`` seconds, yielding sliding-window batches."""
        buffer: list[Alert] = []
        while True:
            try:
                await self._authenticate()
                batch = await self.poll_once()
                if batch:
                    buffer.extend(batch)
                    cutoff = datetime.now(timezone.utc).timestamp() - window_minutes * 60
                    buffer = [
                        a for a in buffer if a.timestamp.timestamp() >= cutoff
                    ]
                    if on_batch:
                        on_batch(buffer)
                    yield list(buffer)
            except httpx.HTTPError:
                # transient API errors shouldn't kill the watcher
                pass
            await asyncio.sleep(interval)
