"""Correlation engine: runs all rules over a batch of alerts."""

from __future__ import annotations

from alert_correlate.models import Alert, Incident
from alert_correlate.rules import DEFAULT_RULES, CorrelationRule


class Correlator:
    """Runs a set of CorrelationRules over alerts and returns incidents."""

    def __init__(self, rules: list[CorrelationRule] | None = None):
        self.rules: list[CorrelationRule] = rules or [r() for r in DEFAULT_RULES]

    def correlate(self, alerts: list[Alert]) -> list[Incident]:
        incidents: list[Incident] = []
        for rule in self.rules:
            incidents.extend(rule.match(alerts))
        return self._dedupe(incidents)

    @staticmethod
    def _dedupe(incidents: list[Incident]) -> list[Incident]:
        """Drop exact duplicates (same rule + same alert id set)."""
        seen: set[tuple[str, frozenset[str]]] = set()
        out: list[Incident] = []
        for inc in incidents:
            key = (
                inc.rule_id,
                frozenset(a.id or f"{a.timestamp}:{a.description}" for a in inc.alerts),
            )
            if key not in seen:
                seen.add(key)
                out.append(inc)
        # Sort: never_suppress first, then severity, then alert count.
        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        out.sort(
            key=lambda i: (
                not i.never_suppress,
                sev_rank.get(i.severity, 9),
                -i.alert_count,
            )
        )
        return out

    @staticmethod
    def matched_alert_ids(incidents: list[Incident]) -> set[str]:
        ids: set[str] = set()
        for inc in incidents:
            for a in inc.alerts:
                ids.add(a.id or f"{a.timestamp}:{a.description}")
        return ids
