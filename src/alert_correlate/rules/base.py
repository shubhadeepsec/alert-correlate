"""Base class and helpers for hand-written correlation rules.

Design rule: every rule is a readable Python class. No ML, no black box.
Each rule documents WHY the correlation matters in a real SOC.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import defaultdict, deque
from datetime import timedelta
from typing import Callable, Iterable, Iterator

from ..models import Alert, Incident

# Fields that can appear as "entity" strings in an Incident.
ENTITY_KEYS = (
    "src_ip",
    "dst_ip",
    "user",
    "hostname",
    "process_name",
    "domain",
    "file_path",
    "registry_key",
)


def entities_for(alerts: Iterable[Alert], keys: Iterable[str] | None = None) -> set[str]:
    """Build the ``key=value`` entity set for a group of alerts."""
    ents: set[str] = set()
    for a in alerts:
        for k in keys or ENTITY_KEYS:
            v = a.get(k)
            if v:
                ents.add(f"{k}={v}")
    return ents


def group_by(alerts: list[Alert], key: Callable[[Alert], str | None]) -> dict[str, list[Alert]]:
    """Group alerts by a key function; alerts with a None key are dropped."""
    groups: dict[str, list[Alert]] = defaultdict(list)
    for a in alerts:
        k = key(a)
        if k is not None:
            groups[k].append(a)
    for g in groups.values():
        g.sort(key=lambda x: x.timestamp)
    return groups


def sliding_windows(
    alerts: list[Alert], window: timedelta
) -> Iterator[list[Alert]]:
    """Yield maximal groups of alerts spanning at most ``window``.

    Alerts must be sorted by timestamp. Each yielded list is the largest
    contiguous set whose first-to-last span fits inside ``window``.
    """
    buf: deque[Alert] = deque()
    for a in alerts:
        buf.append(a)
        while buf and a.timestamp - buf[0].timestamp > window:
            buf.popleft()
        # Emit when the buffer covers the full window boundary we care about:
        # caller decides when to consume; we yield a snapshot each step only
        # when asked via take(). Simpler contract: this generator yields the
        # buffer contents whenever a new alert arrives and the span <= window.
        yield list(buf)


class CorrelationRule(ABC):
    """A hand-written correlation rule.

    Class attributes:
        id:            stable rule identifier (R001, ...)
        name:          short human-readable name
        attck:         MITRE ATT&CK technique IDs this rule maps to
        severity:      low | medium | high | critical
        never_suppress: if True the incident always surfaces in the report
        window:        correlation time window
    """

    id: str = ""
    name: str = ""
    attck: list[str] = []
    severity: str = "medium"
    never_suppress: bool = False
    window: timedelta = timedelta(minutes=15)

    @abstractmethod
    def match(self, alerts: list[Alert]) -> list[Incident]:
        """Return incidents found in ``alerts`` (unsorted, any order)."""
        ...

    # -- helpers ---------------------------------------------------------

    def _incident(
        self,
        alerts: list[Alert],
        entities: set[str] | None = None,
        severity: str | None = None,
    ) -> Incident:
        ordered = sorted(alerts, key=lambda a: a.timestamp)
        return Incident(
            rule_id=self.id,
            name=self.name,
            severity=severity or self.severity,
            attck=list(self.attck),
            never_suppress=self.never_suppress,
            alerts=ordered,
            entities=entities if entities is not None else entities_for(ordered),
            first_seen=ordered[0].timestamp,
            last_seen=ordered[-1].timestamp,
        )

    def _groups_with_window(
        self, alerts: list[Alert], key: Callable[[Alert], str | None]
    ) -> Iterator[tuple[str, list[Alert]]]:
        """Yield (key, alerts-in-window) for each group, windowed by self.window.

        For each key, alerts are processed in timestamp order; every time the
        trailing ``self.window`` slice is yielded the caller can test its
        condition. The caller is responsible for deduplication of emitted
        incidents.
        """
        for k, group in group_by(alerts, key).items():
            buf: deque[Alert] = deque()
            for a in group:
                buf.append(a)
                while buf and a.timestamp - buf[0].timestamp > self.window:
                    buf.popleft()
                yield k, list(buf)

    def _first_window_satisfying(
        self,
        alerts: list[Alert],
        predicate: Callable[[list[Alert]], bool],
    ) -> list[Alert] | None:
        """Return the first sliding-window slice that satisfies ``predicate``."""
        for _, window_alerts in self._groups_with_window(alerts, lambda a: "all"):
            if predicate(window_alerts):
                return window_alerts
        return None
