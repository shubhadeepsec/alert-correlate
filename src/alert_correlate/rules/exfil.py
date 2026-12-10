"""R006 - data_staging_exfil (T1560, T1041)."""

from __future__ import annotations

from datetime import timedelta

from ..models import Alert, Incident
from .base import CorrelationRule, entities_for

EXFIL_THRESHOLD_BYTES = 10 * 1024 * 1024  # 10 MB


def _is_large_file_create(a: Alert) -> bool:
    if a.category != "file":
        return False
    if str(a.get("action", "")).lower() not in ("create", "added", "modified"):
        return False
    try:
        return int(a.get("file_size", 0) or 0) > EXFIL_THRESHOLD_BYTES
    except (TypeError, ValueError):
        return False


def _is_large_outbound(a: Alert) -> bool:
    try:
        return int(a.get("bytes_out", 0) or 0) > EXFIL_THRESHOLD_BYTES
    except (TypeError, ValueError):
        return False


class DataStagingExfil(CorrelationRule):
    """WHY: staging a large file and then pushing large bytes off the host
    within minutes is the exfiltration shape. Either signal alone is common
    (backups, updates); together on the same host they are not."""

    id = "R006"
    name = "data_staging_exfil"
    attck = ["T1560", "T1041"]
    severity = "critical"
    window = timedelta(minutes=10)

    def match(self, alerts: list[Alert]) -> list[Incident]:
        incidents: list[Incident] = []
        ordered = sorted(alerts, key=lambda a: a.timestamp)
        used: set[int] = set()

        for i, f in enumerate(ordered):
            if i in used or not _is_large_file_create(f):
                continue
            host = f.get("hostname")
            if not host:
                continue
            for j, n in enumerate(ordered):
                if j in used or j == i or not _is_large_outbound(n):
                    continue
                if n.get("hostname") and n.get("hostname") != host:
                    continue
                if 0 <= (n.timestamp - f.timestamp).total_seconds() <= self.window.total_seconds():
                    pair = [f, n]
                    incidents.append(self._incident(pair))
                    used.add(i)
                    used.add(j)
                    break
        return incidents
