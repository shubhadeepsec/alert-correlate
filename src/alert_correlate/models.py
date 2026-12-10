"""Core data model: Alert and Incident.

Alerts are normalized once (from Wazuh JSON or a flat file) and carry a
``fields`` dict with a stable schema the rules rely on:

    src_ip, dst_ip, dst_port, user, hostname, process_name,
    parent_process, process_chain, dns_query, domain,
    file_path, file_size, bytes_out, bytes_in,
    registry_key, registry_value, url, auth_result
    ("success" | "failure" | ""),
    action ("create" | "modify" | "delete" | ...),
    token_type (e.g. "iam"), metadata_ip
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field

SEVERITIES = ("low", "medium", "high", "critical")


class Alert(BaseModel):
    """A single normalized security alert."""

    id: str = ""
    timestamp: datetime
    rule_id: str = ""
    description: str = ""
    level: int = 0  # Wazuh level 0-15
    agent_name: str = ""
    agent_id: str = ""
    category: str = ""
    fields: dict[str, Any] = Field(default_factory=dict)
    raw: dict[str, Any] = Field(default_factory=dict)

    def get(self, key: str, default: Any = None) -> Any:
        """Look up a field, falling back to the top-level agent name."""
        if key in self.fields and self.fields[key] not in (None, ""):
            return self.fields[key]
        if key == "hostname":
            return self.fields.get("hostname") or self.agent_name or default
        return self.fields.get(key, default)

    @classmethod
    def from_wazuh(cls, doc: dict[str, Any]) -> "Alert":
        """Normalize a Wazuh /alerts API document into an Alert."""
        data = doc.get("data", doc)
        agent = data.get("agent", {}) or {}
        rule = data.get("rule", {}) or {}
        fields = dict(data.get("data", {}) or {})
        # Flatten common nested Wazuh payloads into `fields`.
        for src_key in ("win", "syscheck", "dns", "web", "firewall"):
            sub = data.get(src_key)
            if isinstance(sub, dict):
                fields.setdefault(src_key, sub)

        ts_raw = data.get("timestamp") or rule.get("time") or ""
        try:
            ts = datetime.fromisoformat(str(ts_raw).replace("Z", "+00:00"))
        except ValueError:
            ts = datetime.now(timezone.utc)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)

        return cls(
            id=str(data.get("_id", "")),
            timestamp=ts,
            rule_id=str(rule.get("id", "")),
            description=str(rule.get("description", "")),
            level=int(rule.get("level", 0) or 0),
            agent_name=str(agent.get("name", "")),
            agent_id=str(agent.get("id", "")),
            category=_guess_category(fields, str(rule.get("groups", ""))),
            fields=fields,
            raw=doc,
        )


def _guess_category(fields: dict[str, Any], groups: str) -> str:
    g = groups.lower()
    if "authentication" in g or fields.get("auth_result"):
        return "auth"
    if "syscheck" in g or fields.get("file_path") or fields.get("registry_key"):
        return "file"
    if "web" in g or fields.get("url") or fields.get("dst_port") == "80":
        return "web"
    if fields.get("dns_query") or fields.get("domain"):
        return "dns"
    if fields.get("process_name") or fields.get("process_chain"):
        return "process"
    if fields.get("dst_ip") or fields.get("src_ip"):
        return "network"
    return ""


class Incident(BaseModel):
    """A correlated incident produced by a rule."""

    rule_id: str
    name: str
    severity: str
    attck: list[str] = Field(default_factory=list)
    never_suppress: bool = False
    alerts: list[Alert] = Field(default_factory=list)
    entities: set[str] = Field(default_factory=set)
    first_seen: datetime
    last_seen: datetime

    @property
    def duration(self) -> str:
        delta = self.last_seen - self.first_seen
        secs = int(delta.total_seconds())
        if secs < 60:
            return f"{secs}s"
        mins, secs = divmod(secs, 60)
        if mins < 60:
            return f"{mins}m {secs}s" if secs else f"{mins}m"
        hours, mins = divmod(mins, 60)
        return f"{hours}h {mins}m"

    @property
    def alert_count(self) -> int:
        return len(self.alerts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "severity": self.severity,
            "attck": self.attck,
            "never_suppress": self.never_suppress,
            "alert_count": self.alert_count,
            "entities": sorted(self.entities),
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "duration": self.duration,
            "alerts": [a.model_dump(mode="json") for a in self.alerts],
        }
