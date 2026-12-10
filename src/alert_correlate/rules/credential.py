"""R009 - credential_access (T1003)."""

from __future__ import annotations

from datetime import timedelta

from ..models import Alert, Incident
from .base import CorrelationRule, entities_for


def _is_cred_access(a: Alert) -> bool:
    if a.get("credential_access"):
        return True
    text = f"{a.description} {a.rule_id} {a.get('target_process', '')}".lower()
    return any(k in text for k in ("lsass", "sam dump", "ntds", "credential"))


def _is_network_conn(a: Alert) -> bool:
    return bool(a.get("dst_ip")) and a.category in ("network", "web", "")


class CredentialAccess(CorrelationRule):
    """WHY: touching LSASS or dumping SAM is the credential-theft step of
    nearly every intrusion. Alone it might be EDR noise; followed immediately
    by an outbound connection it is exfil of the loot or C2 staging."""

    id = "R009"
    name = "credential_access"
    attck = ["T1003"]
    severity = "critical"
    never_suppress = True
    window = timedelta(minutes=5)

    def match(self, alerts: list[Alert]) -> list[Incident]:
        incidents: list[Incident] = []
        ordered = sorted(alerts, key=lambda a: a.timestamp)
        used: set[int] = set()

        for i, cred in enumerate(ordered):
            if i in used or not _is_cred_access(cred):
                continue
            host = cred.get("hostname")
            if not host:
                continue
            for j, net in enumerate(ordered):
                if j in used or j == i or not _is_network_conn(net):
                    continue
                if net.get("hostname") and net.get("hostname") != host:
                    continue
                delta = (net.timestamp - cred.timestamp).total_seconds()
                if 0 <= delta <= self.window.total_seconds():
                    incidents.append(
                        self._incident(
                            [cred, net],
                            entities=entities_for(
                                [cred, net], ("hostname", "user", "dst_ip", "src_ip", "process_name")
                            ),
                        )
                    )
                    used.add(i)
                    used.add(j)
                    break
        return incidents
