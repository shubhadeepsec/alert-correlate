"""R005 - c2_beacon (T1071, T1571)."""

from __future__ import annotations

import statistics
from collections import defaultdict
from datetime import timedelta

from ..models import Alert, Incident
from .base import CorrelationRule, entities_for


class C2Beacon(CorrelationRule):
    """WHY: malware beacons on a timer. Many connections to one destination
    with low jitter (stddev < 50% of the mean interval) is the signature of a
    scheduled C2 check-in, not human browsing."""

    id = "R005"
    name = "c2_beacon"
    attck = ["T1071", "T1571"]
    severity = "high"
    window = timedelta(minutes=30)

    def match(self, alerts: list[Alert]) -> list[Incident]:
        incidents: list[Incident] = []
        groups: dict[tuple[str, str], list[Alert]] = defaultdict(list)
        for a in alerts:
            dst = a.get("dst_ip")
            direction = str(a.get("direction", "")).lower()
            is_outbound = direction == "outbound" or (
                a.get("dst_port") and not a.get("src_port")
            )
            if dst and is_outbound:
                groups[(str(a.get("hostname") or a.agent_name), str(dst))].append(a)

        for (host, dst), group in groups.items():
            group.sort(key=lambda a: a.timestamp)
            if len(group) < 5:
                continue
            # Sliding window: look for any 5+ subset spanning <= window.
            for start in range(len(group)):
                subset = []
                for a in group[start:]:
                    if (a.timestamp - group[start].timestamp) <= self.window:
                        subset.append(a)
                    else:
                        break
                if len(subset) < 5:
                    continue
                gaps = [
                    (subset[i + 1].timestamp - subset[i].timestamp).total_seconds()
                    for i in range(len(subset) - 1)
                ]
                if len(gaps) < 4:
                    continue
                mean = statistics.fmean(gaps)
                if mean <= 0:
                    continue
                stdev = statistics.pstdev(gaps)
                if stdev / mean < 0.5:
                    incidents.append(
                        self._incident(
                            subset,
                            entities=entities_for(subset, ("hostname", "dst_ip", "src_ip", "dst_port")),
                            severity="critical" if len(subset) >= 10 else self.severity,
                        )
                    )
                    break
        return incidents
