"""R003 - lateral_movement (T1021, T1570)."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from ..models import Alert, Incident
from .base import CorrelationRule, entities_for


class LateralMovement(CorrelationRule):
    """WHY: one user touching many distinct hosts in a short window is the
    textbook lateral-movement shape (psexec, RDP spraying, WinRM). A single
    host visit is normal; three or more is a campaign.

    We group by (user, src_ip): lateral movement is typically *originated*
    from one compromised host, so requiring a consistent source IP kills most
    benign noise (a roaming admin authenticating from their laptop hits many
    hosts but each session has a different or no fixed src in the alert).
    Alerts without a src_ip fall back to a per-user "*" bucket."""

    id = "R003"
    name = "lateral_movement"
    attck = ["T1021", "T1570"]
    severity = "high"
    window = timedelta(minutes=15)

    def match(self, alerts: list[Alert]) -> list[Incident]:
        incidents: list[Incident] = []
        groups: dict[tuple[str, str], list[Alert]] = defaultdict(list)
        for a in alerts:
            user = a.get("user")
            host = a.get("hostname")
            if not (user and host):
                continue
            src = str(a.get("src_ip") or "*")
            groups[(str(user), src)].append(a)

        for (user, src), group in groups.items():
            group.sort(key=lambda a: a.timestamp)
            fired = False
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
                if len(hosts) >= 3 and not fired:
                    fired = True
                    incidents.append(
                        self._incident(
                            window_alerts,
                            entities=entities_for(
                                window_alerts, ("user", "hostname", "src_ip")
                            ),
                        )
                    )
                    break  # one incident per (user, src) per scan
        return incidents
