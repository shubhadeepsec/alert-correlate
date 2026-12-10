"""R007 - dns_tunneling (T1071.004)."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from ..models import Alert, Incident
from .base import CorrelationRule, entities_for

MIN_QUERIES = 20
MIN_AVG_LABEL_LEN = 30


def _avg_label_length(query: str) -> float:
    labels = [p for p in str(query).split(".") if p]
    if not labels:
        return 0.0
    return sum(len(p) for p in labels) / len(labels)


class DNSTunneling(CorrelationRule):
    """WHY: DNS is almost never inspected, so it is the cheapest covert
    channel. A burst of queries with very long labels from one host in five
    minutes is data being smuggled out through DNS (dnscat, iodine)."""

    id = "R007"
    name = "dns_tunneling"
    attck = ["T1071.004"]
    severity = "high"
    window = timedelta(minutes=5)

    def match(self, alerts: list[Alert]) -> list[Incident]:
        incidents: list[Incident] = []
        groups: dict[str, list[Alert]] = defaultdict(list)
        for a in alerts:
            if a.category != "dns":
                continue
            q = a.get("dns_query") or a.get("domain")
            host = a.get("hostname")
            if q and host:
                groups[str(host)].append(a)

        for host, group in groups.items():
            group.sort(key=lambda a: a.timestamp)
            fired = False
            for start in range(len(group)):
                window_alerts = []
                for a in group[start:]:
                    if (a.timestamp - group[start].timestamp) <= self.window:
                        window_alerts.append(a)
                    else:
                        break
                if len(window_alerts) < MIN_QUERIES:
                    continue
                lengths = [
                    _avg_label_length(str(a.get("dns_query") or a.get("domain")))
                    for a in window_alerts
                ]
                if sum(lengths) / len(lengths) > MIN_AVG_LABEL_LEN:
                    incidents.append(
                        self._incident(
                            window_alerts,
                            entities=entities_for(window_alerts, ("hostname", "src_ip")),
                        )
                    )
                    fired = True
                    break
            _ = fired
        return incidents
