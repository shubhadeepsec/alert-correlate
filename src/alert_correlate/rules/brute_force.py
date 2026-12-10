"""R001 - brute_force_success (T1110, T1078)."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import timedelta

from ..models import Alert, Incident
from .base import CorrelationRule, entities_for


class BruteForceSuccess(CorrelationRule):
    """WHY: failed logins are noise; a success after a burst of failures from
    the same source is the moment an attacker gets in. SOCs triage the
    success, not the 400 preceding failures."""

    id = "R001"
    name = "brute_force_success"
    attck = ["T1110", "T1078"]
    severity = "high"
    window = timedelta(minutes=5)

    def match(self, alerts: list[Alert]) -> list[Incident]:
        incidents: list[Incident] = []
        groups: dict[str, list[Alert]] = defaultdict(list)
        for a in alerts:
            if a.category == "auth":
                src = a.get("src_ip")
                if src:
                    groups[str(src)].append(a)

        for src, group in groups.items():
            group.sort(key=lambda a: a.timestamp)
            buf: deque[Alert] = deque()
            fired = False
            for a in group:
                buf.append(a)
                while buf and a.timestamp - buf[0].timestamp > self.window:
                    buf.popleft()
                window_alerts = list(buf)
                failures = sum(
                    1 for x in window_alerts if x.get("auth_result") == "failure"
                )
                successes = [
                    x for x in window_alerts if x.get("auth_result") == "success"
                ]
                if failures >= 3 and successes and not fired:
                    incidents.append(
                        self._incident(
                            window_alerts,
                            entities={f"src_ip={src}"}
                            | entities_for(window_alerts, ("user", "dst_ip")),
                            severity="critical" if failures >= 10 else self.severity,
                        )
                    )
                    fired = True
                    buf.clear()
        return incidents
