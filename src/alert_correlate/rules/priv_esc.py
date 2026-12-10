"""R002 - priv_escalation_chain (T1548, T1068)."""

from __future__ import annotations

from datetime import timedelta

from ..models import Alert, Incident
from .base import CorrelationRule


def _is_priv_esc(a: Alert) -> bool:
    if a.get("priv_esc"):
        return True
    text = f"{a.description} {a.rule_id}".lower()
    return any(k in text for k in ("sudo", "runas", "privilege", "setuid", "token_steal"))


def _is_auth_success(a: Alert) -> bool:
    return a.category == "auth" and a.get("auth_result") == "success"


class PrivilegeEscalationChain(CorrelationRule):
    """WHY: a privilege-escalation event alone may be an admin doing admin
    things. The same user authenticating successfully shortly before or after
    is the pattern of an attacker who just got a shell and is elevating."""

    id = "R002"
    name = "priv_escalation_chain"
    attck = ["T1548", "T1068"]
    severity = "critical"
    never_suppress = True
    window = timedelta(minutes=10)

    def match(self, alerts: list[Alert]) -> list[Incident]:
        incidents: list[Incident] = []
        candidates = sorted(alerts, key=lambda a: a.timestamp)
        used: set[int] = set()

        for i, esc in enumerate(candidates):
            if not _is_priv_esc(esc):
                continue
            user = esc.get("user")
            host = esc.get("hostname")
            for j, auth in enumerate(candidates):
                if j == i or j in used:
                    continue
                if not _is_auth_success(auth):
                    continue
                if user and auth.get("user") != user:
                    continue
                if host and auth.get("hostname") != host:
                    continue
                delta = abs((auth.timestamp - esc.timestamp).total_seconds())
                if delta <= self.window.total_seconds():
                    pair = sorted([esc, auth], key=lambda a: a.timestamp)
                    incidents.append(self._incident(pair))
                    used.add(j)
                    break
        return incidents
