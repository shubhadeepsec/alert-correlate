"""R008 - registry_persistence (T1547.001)."""

from __future__ import annotations

from datetime import timedelta

from ..models import Alert, Incident
from .base import CorrelationRule, entities_for

RUN_KEY_FRAGMENTS = ("\\run", "\\runonce", "currentversion\\run")


def _is_run_key_write(a: Alert) -> bool:
    key = str(a.get("registry_key", "")).lower()
    action = str(a.get("action", a.get("registry_action", ""))).lower()
    if not any(frag in key for frag in RUN_KEY_FRAGMENTS):
        return False
    return action in ("", "write", "create", "set", "add", "modify")


class RegistryPersistence(CorrelationRule):
    """WHY: writing to a Run/RunOnce key is how malware survives reboots.
    The write itself is suspicious but not proof; a process starting on the
    same host right after is the implant activating."""

    id = "R008"
    name = "registry_persistence"
    attck = ["T1547.001"]
    severity = "high"
    window = timedelta(minutes=10)

    def match(self, alerts: list[Alert]) -> list[Incident]:
        incidents: list[Incident] = []
        ordered = sorted(alerts, key=lambda a: a.timestamp)
        used: set[int] = set()

        for i, reg in enumerate(ordered):
            if i in used or not _is_run_key_write(reg):
                continue
            host = reg.get("hostname")
            if not host:
                continue
            for j, proc in enumerate(ordered):
                if j in used or j == i:
                    continue
                if proc.get("hostname") != host:
                    continue
                is_process_start = (
                    proc.category == "process"
                    or proc.get("process_name")
                    or "start" in str(proc.description).lower()
                )
                if not is_process_start:
                    continue
                delta = (proc.timestamp - reg.timestamp).total_seconds()
                if 0 <= delta <= self.window.total_seconds():
                    incidents.append(self._incident([reg, proc]))
                    used.add(i)
                    used.add(j)
                    break
        return incidents
