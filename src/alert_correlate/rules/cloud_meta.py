"""R010 - cloud_metadata_abuse (T1552.001)."""

from __future__ import annotations

from datetime import timedelta

from ..models import Alert, Incident
from .base import CorrelationRule, entities_for

METADATA_IP = "169.254.169.254"


def _is_metadata_request(a: Alert) -> bool:
    dst = str(a.get("dst_ip", ""))
    meta = str(a.get("metadata_ip", ""))
    url = str(a.get("url", ""))
    return dst == METADATA_IP or meta == METADATA_IP or METADATA_IP in url


def _is_token_use(a: Alert) -> bool:
    return bool(
        a.get("new_token")
        or a.get("token_type")
        or "token" in str(a.get("url", "")).lower()
        or "token" in str(a.description).lower()
    )


class CloudMetadataAbuse(CorrelationRule):
    """WHY: 169.254.169.254 hands out cloud credentials to anything that
    asks. A metadata hit followed by an API call bearing a fresh token is
    the SSRF-to-credential-theft chain that empties IAM accounts."""

    id = "R010"
    name = "cloud_metadata_abuse"
    attck = ["T1552.001"]
    severity = "critical"
    never_suppress = True
    window = timedelta(minutes=10)

    def match(self, alerts: list[Alert]) -> list[Incident]:
        incidents: list[Incident] = []
        ordered = sorted(alerts, key=lambda a: a.timestamp)
        used: set[int] = set()

        for i, meta in enumerate(ordered):
            if i in used or not _is_metadata_request(meta):
                continue
            host = meta.get("hostname")
            for j, tok in enumerate(ordered):
                if j in used or j == i or not _is_token_use(tok):
                    continue
                if host and tok.get("hostname") and tok.get("hostname") != host:
                    continue
                delta = (tok.timestamp - meta.timestamp).total_seconds()
                if 0 <= delta <= self.window.total_seconds():
                    incidents.append(self._incident([meta, tok]))
                    used.add(i)
                    used.add(j)
                    break
        return incidents
