"""Report generator: Markdown (human) + JSON (machine-readable)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .attck import describe
from .models import Alert, Incident

SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def reduction_stats(total: int, incidents: int, matched: int) -> dict:
    matched_or_incident = max(matched, incidents)
    pct = (1 - matched_or_incident / total) * 100 if total else 0.0
    return {
        "raw_alerts": total,
        "correlated_incidents": incidents,
        "unmatched": max(total - matched, 0),
        "reduction_pct": round(pct, 1),
    }


def render_markdown(
    alerts: list[Alert],
    incidents: list[Incident],
    matched_ids: set[str] | None = None,
) -> str:
    total = len(alerts)
    matched = len(matched_ids) if matched_ids is not None else sum(
        i.alert_count for i in incidents
    )
    stats = reduction_stats(total, len(incidents), matched)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    lines = [
        "# Alert Correlation Report",
        "",
        f"**Generated:** {now}",
        f"**Raw alerts:** {stats['raw_alerts']:,}",
        f"**Correlated incidents:** {stats['correlated_incidents']}",
        f"**Unmatched:** {stats['unmatched']:,}",
        f"**Reduction:** {stats['raw_alerts']:,} → {stats['correlated_incidents']} "
        f"incidents ({stats['reduction_pct']}%)",
        "",
    ]

    for idx, inc in enumerate(incidents, 1):
        tag = " [NEVER SUPPRESS]" if inc.never_suppress else ""
        lines += [
            f"## Incident #{idx}: {inc.rule_id} - {inc.name}{tag}",
            "",
            "| Field | Value |",
            "|---|---|",
            f"| Severity | {inc.severity.upper()} |",
            f"| ATT&CK | {', '.join(describe(t) for t in inc.attck)} |",
            f"| Alerts | {inc.alert_count} |",
            f"| Duration | {inc.duration} |",
            f"| Entities | {', '.join(sorted(inc.entities)) or '-'} |",
            f"| First seen | {inc.first_seen.isoformat()} |",
            f"| Last seen | {inc.last_seen.isoformat()} |",
            "",
            "### Alerts",
            "",
            "| Time | Rule | Level | Agent | Description |",
            "|---|---|---|---|---|",
        ]
        for a in inc.alerts:
            desc = a.description.replace("|", "\\|")[:120]
            lines.append(
                f"| {a.timestamp.isoformat()} | {a.rule_id} | {a.level} "
                f"| {a.agent_name} | {desc} |"
            )
        lines.append("")

    return "\n".join(lines)


def write_outputs(
    outdir: str | Path,
    alerts: list[Alert],
    incidents: list[Incident],
    matched_ids: set[str] | None = None,
) -> tuple[Path, Path]:
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    md_path = out / "report.md"
    json_path = out / "incidents.json"

    md_path.write_text(render_markdown(alerts, incidents, matched_ids), encoding="utf-8")

    total = len(alerts)
    matched = len(matched_ids) if matched_ids is not None else sum(
        i.alert_count for i in incidents
    )
    payload = {
        "generated": datetime.now(timezone.utc).isoformat(),
        "stats": reduction_stats(total, len(incidents), matched),
        "incidents": [i.to_dict() for i in incidents],
    }
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return md_path, json_path
