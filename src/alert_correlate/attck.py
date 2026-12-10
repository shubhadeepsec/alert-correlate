"""ATT&CK STIX 2.1 loader.

Loads a STIX bundle (the bundled ``data/attck-stix.json`` by default, which
can be replaced with the full MITRE enterprise-attack export) and provides
technique-id -> name lookup for reports.
"""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from pathlib import Path


def _bundled_path() -> Path:
    return Path(str(resources.files("alert_correlate").joinpath("data/attck-stix.json")))


@lru_cache(maxsize=4)
def load_bundle(path: str | Path | None = None) -> dict:
    p = Path(path) if path else _bundled_path()
    with open(p, encoding="utf-8") as f:
        return json.load(f)


@lru_cache(maxsize=4)
def technique_names(path: str | Path | None = None) -> dict[str, str]:
    """Map ATT&CK technique IDs (e.g. 'T1110', 'T1071.004') to names."""
    bundle = load_bundle(path)
    names: dict[str, str] = {}
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        ext = obj.get("external_references", [])
        for ref in ext:
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                names[ref["external_id"]] = obj.get("name", ref["external_id"])
    return names


def describe(technique_id: str, path: str | Path | None = None) -> str:
    """Return 'T1110 - Brute Force' style label, or the bare ID if unknown."""
    names = technique_names(path)
    name = names.get(technique_id)
    return f"{technique_id} - {name}" if name else technique_id
