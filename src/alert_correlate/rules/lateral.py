"""R003 - lateral_movement (T1021, T1570)."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from ..models import Alert, Incident
from .base import CorrelationRule, entities_for


class LateralMovement(CorrelationRule):
    """WHY: one user touching many distinct hosts in a short window is the
    textbook lateral-movement shape (psexec, RDP spraying, WinRM). A single
    host visit is normal; three or more is a campaign."""

    id = "R003"
    name = "lateral_movement"
    attck = ["T1021", "T1570"]
    severity = "high"
    window = timedelta(minutes=15)

    def match(self, alerts: list[Alert]) -> list[Incident]:
        incidents: list[Incident] = []
        groups: dict[str, list[Alert]] = defaultdict(list)
        for a in alerts:
            user = a.get("user")
            host = a.get("hostname")
            if user and host:
                groups[str(user)].append(a)

        for user, group in groups.items():
            group.sort(key=lambda a: a.timestamp)
            emitted_hosts: set[str] = set()
            # Sliding window over the user's alerts.
            for start in range(len(group)):
                window_alerts = []
                for a in group[start:]:
                    if (a.timestamp - group[start].timestamp) <= self.window:
                        window_alerts.append(a)
                    else:
                        break
                hosts = {
                    str(a.get("hostname"))
                    for a in window_alerts
                    if a.get("hostname")
                }
                new_hosts = hosts - emitted_hosts
                if len(hosts) >= 3 and new_hosts:
                    emitted_hosts |= hosts
                    incidents.append(
                        self._incident(
                            window_alerts,
                            entities=entities_for(
                                window_alerts, ("user", "hostname", "src_ip")
                            ),
                        )
                    )
                    break  # one incident per user per scan is enough
        return incidents
