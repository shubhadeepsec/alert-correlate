"""OpenSearch sink for correlated incidents.

Pushes incident documents to an ``incidents`` index (or ``incidents-YYYY.MM.DD``)
so Kibana can dashboard them alongside raw Wazuh alerts.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import httpx

from .models import Incident


class OpenSearchSink:
    def __init__(
        self,
        base_url: str = "http://localhost:9200",
        index: str = "incidents",
        username: str | None = None,
        password: str | None = None,
        verify_ssl: bool = True,
        api_key: str | None = None,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.index = index
        self._client = httpx.Client(
            base_url=self.base_url,
            verify=verify_ssl,
            timeout=timeout,
            auth=(username, password) if username and password else None,
            headers={"Authorization": f"ApiKey {api_key}"} if api_key else {},
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "OpenSearchSink":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def ensure_index(self) -> None:
        """Create the index with a reasonable mapping if it doesn't exist."""
        if self._client.head(f"/{self.index}").status_code == 200:
            return
        mapping = {
            "mappings": {
                "properties": {
                    "rule_id": {"type": "keyword"},
                    "name": {"type": "text"},
                    "severity": {"type": "keyword"},
                    "attck": {"type": "keyword"},
                    "never_suppress": {"type": "boolean"},
                    "alert_count": {"type": "integer"},
                    "entities": {"type": "keyword"},
                    "first_seen": {"type": "date"},
                    "last_seen": {"type": "date"},
                    "duration": {"type": "keyword"},
                    "generated": {"type": "date"},
                }
            }
        }
        resp = self._client.put(f"/{self.index}", json=mapping)
        resp.raise_for_status()

    def index_incident(self, incident: Incident) -> str:
        """Index one incident; returns the document _id."""
        doc = incident.to_dict()
        doc["generated"] = datetime.now(timezone.utc).isoformat()
        # Drop the bulky raw alert bodies; keep ids/rule metadata only.
        doc["alert_refs"] = [
            {
                "id": a.id,
                "timestamp": a.timestamp.isoformat(),
                "rule_id": a.rule_id,
                "level": a.level,
                "agent_name": a.agent_name,
            }
            for a in incident.alerts
        ]
        doc.pop("alerts", None)
        resp = self._client.post(
            f"/{self.index}/_doc",
            content=json.dumps(doc),
            headers={"Content-Type": "application/json"},
        )
        resp.raise_for_status()
        return resp.json().get("_id", "")

    def index_incidents(self, incidents: list[Incident]) -> int:
        self.ensure_index()
        count = 0
        for inc in incidents:
            try:
                self.index_incident(inc)
                count += 1
            except httpx.HTTPError:
                # never let a sink failure kill correlation output
                continue
        return count
