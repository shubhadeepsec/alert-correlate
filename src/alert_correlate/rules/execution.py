"""R004 - execution_chain (T1059, T1204)."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from ..models import Alert, Incident
from .base import CorrelationRule, entities_for


class ExecutionChain(CorrelationRule):
    """WHY: a single process start is noise. A -> B -> C parent-child chains
    (e.g. winword -> cmd -> powershell) are how document exploits and living-
    off-the-land binaries actually execute. Depth >= 3 within minutes is a
    strong execution signal."""

    id = "R004"
    name = "execution_chain"
    attck = ["T1059", "T1204"]
    severity = "high"
    window = timedelta(minutes=5)

    def match(self, alerts: list[Alert]) -> list[Incident]:
        incidents: list[Incident] = []
        groups: dict[str, list[Alert]] = defaultdict(list)
        for a in alerts:
            host = a.get("hostname")
            if host and a.get("process_name"):
                groups[str(host)].append(a)

        for host, group in groups.items():
            group.sort(key=lambda a: a.timestamp)
            chain: list[Alert] = []
            for a in group:
                if chain:
                    last_proc = str(chain[-1].get("process_name", "")).lower()
                    parent = str(a.get("parent_process", "")).lower()
                    within = (
                        a.timestamp - chain[-1].timestamp
                    ) <= self.window
                    if parent == last_proc and within:
                        chain.append(a)
                    else:
                        if len(chain) >= 3:
                            incidents.append(self._emit(chain))
                        chain = [a]
                else:
                    chain = [a]
            if len(chain) >= 3:
                incidents.append(self._emit(chain))
        return incidents

    def _emit(self, chain: list[Alert]) -> Incident:
        return self._incident(
            chain,
            entities=entities_for(chain, ("hostname", "user", "process_name")),
        )
