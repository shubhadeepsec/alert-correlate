"""alertcorrelate - CLI entry point.

    alertcorrelate scan --input alerts.json --output incidents/
    alertcorrelate scan --wazuh-api http://localhost:55000 --api-key --output incidents/
    alertcorrelate watch --wazuh-api http://localhost:55000 --api-key --interval 60
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from .engine import Correlator
from .models import Alert
from .report import write_outputs


def _load_alerts(path: str) -> list[Alert]:
    """Load alerts from JSON. Accepts a list, or {"alerts": [...]} / Wazuh-style docs."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        items = data.get("alerts") or data.get("data", {}).get("affected_items") or []
    else:
        items = data
    alerts: list[Alert] = []
    for item in items:
        if isinstance(item, dict) and ("timestamp" in item or "data" in item):
            if "data" in item and "rule" in item.get("data", {}):
                alerts.append(Alert.from_wazuh(item))
            elif "timestamp" in item:
                alerts.append(_alert_from_flat(item))
        else:
            alerts.append(Alert.model_validate(item))
    return alerts


def _alert_from_flat(d: dict) -> Alert:
    """Build an Alert from a flat dict, treating unknown keys as fields."""
    fields = {k: v for k, v in d.items() if k not in {
        "id", "timestamp", "rule_id", "description", "level",
        "agent_name", "agent_id", "category", "fields", "raw",
    }}
    fields.update(d.get("fields", {}))
    data = dict(d)
    data["fields"] = fields
    return Alert.model_validate(data)


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="alertcorrelate",
        description="Correlate raw alerts into actionable incidents. "
                    "3,247 alerts in. 47 incidents out.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    def _common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--output", "-o", default="incidents",
                        help="output directory for report.md + incidents.json")
        sp.add_argument("--rules", nargs="*", default=None,
                        help="limit to specific rule IDs (e.g. R001 R005)")

    scan = sub.add_parser("scan", help="one-shot correlation over a file or Wazuh API")
    src = scan.add_mutually_exclusive_group(required=True)
    src.add_argument("--input", "-i", help="path to alerts JSON file")
    src.add_argument("--wazuh-api", help="Wazuh API base URL")
    scan.add_argument("--api-key", help="Wazuh JWT/API key")
    scan.add_argument("--username", help="Wazuh username (with --password)")
    scan.add_argument("--password", help="Wazuh password")
    scan.add_argument("--since", help="ISO timestamp; only alerts after this")
    scan.add_argument("--query", default="", help="Wazuh API search query")
    scan.add_argument("--limit", type=int, default=500, help="page size for API fetch")
    scan.add_argument("--insecure", action="store_true", help="disable TLS verify")
    scan.add_argument("--opensearch", help="OpenSearch base URL to push incidents to")
    scan.add_argument("--os-user", help="OpenSearch username")
    scan.add_argument("--os-password", help="OpenSearch password")
    scan.add_argument("--os-api-key", help="OpenSearch API key")
    _common(scan)

    watch = sub.add_parser("watch", help="continuously poll Wazuh and correlate")
    watch.add_argument("--wazuh-api", required=True)
    watch.add_argument("--api-key")
    watch.add_argument("--username")
    watch.add_argument("--password")
    watch.add_argument("--interval", type=int, default=60, help="poll interval seconds")
    watch.add_argument("--window", type=int, default=15, help="sliding window minutes")
    watch.add_argument("--query", default="")
    watch.add_argument("--insecure", action="store_true")
    watch.add_argument("--opensearch", help="OpenSearch base URL to push incidents to")
    watch.add_argument("--os-user")
    watch.add_argument("--os-password")
    watch.add_argument("--os-api-key")
    _common(watch)

    graph = sub.add_parser("graph", help="show entity graph for an incidents.json")
    graph.add_argument("--input", "-i", required=True, help="incidents.json or alerts json")
    graph.add_argument("--entity", help="print neighbors for one entity")

    return p


def _select_rules(rule_ids: list[str] | None):
    from .rules import DEFAULT_RULES
    classes = DEFAULT_RULES
    if rule_ids:
        wanted = set(rule_ids)
        classes = [r for r in classes if r.id in wanted]
    return classes


def _run_scan(args: argparse.Namespace) -> int:
    from .wazuh import WazuhClient

    if args.input:
        alerts = _load_alerts(args.input)
    else:
        async def _fetch() -> list[Alert]:
            async with WazuhClient(
                args.wazuh_api,
                api_key=args.api_key,
                username=args.username,
                password=args.password,
                verify_ssl=not args.insecure,
            ) as client:
                from datetime import datetime
                since = None
                if args.since:
                    since = datetime.fromisoformat(args.since.replace("Z", "+00:00"))
                return await client.fetch_alerts(limit=args.limit, since=since, query=args.query)
        alerts = asyncio.run(_fetch())

    correlator = Correlator([r() for r in _select_rules(args.rules)])
    incidents = correlator.correlate(alerts)
    matched = correlator.matched_alert_ids(incidents)
    md, js = write_outputs(args.output, alerts, incidents, matched)
    _maybe_push(args, incidents)

    print(f"Raw alerts:     {len(alerts):,}")
    print(f"Incidents:      {len(incidents)}")
    print(f"Report:         {md}")
    print(f"Machine output: {js}")
    return 0


def _run_watch(args: argparse.Namespace) -> int:
    from .wazuh import WazuhClient

    async def _main() -> None:
        correlator = Correlator([r() for r in _select_rules(args.rules)])
        async with WazuhClient(
            args.wazuh_api,
            api_key=args.api_key,
            username=args.username,
            password=args.password,
            verify_ssl=not args.insecure,
        ) as client:
            async for batch in client.watch(
                interval=args.interval,
                window_minutes=args.window,
                on_batch=lambda b: _emit(correlator, b, args),
            ):
                pass  # on_batch already emitted

    asyncio.run(_main())
    return 0


def _emit(correlator: Correlator, alerts: list[Alert], args: argparse.Namespace) -> None:
    incidents = correlator.correlate(alerts)
    matched = correlator.matched_alert_ids(incidents)
    md, js = write_outputs(args.output, alerts, incidents, matched)
    _maybe_push(args, incidents)
    print(f"[{len(alerts)} alerts in window] -> {len(incidents)} incidents "
          f"(report: {md})", flush=True)


def _maybe_push(args: argparse.Namespace, incidents) -> None:
    """Push incidents to OpenSearch when --opensearch was given."""
    if not getattr(args, "opensearch", None):
        return
    from .opensearch import OpenSearchSink

    try:
        with OpenSearchSink(
            args.opensearch,
            username=args.os_user,
            password=args.os_password,
            api_key=args.os_api_key,
            verify_ssl=not args.insecure,
        ) as sink:
            n = sink.index_incidents(incidents)
        print(f"Pushed {n}/{len(incidents)} incidents to {args.opensearch}")
    except Exception as e:  # sink must never break the CLI
        print(f"OpenSearch push failed: {e}", file=sys.stderr)


def _run_graph(args: argparse.Namespace) -> int:
    import networkx as nx  # noqa: F401  (ensures dep present for --entity)
    from .graph import build_graph, entity_summary, incidents_for_entity
    from .models import Incident

    with open(args.input, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict) and "incidents" in data:
        incidents = [Incident.model_validate(i) for i in data["incidents"]]
    else:
        # treat as alerts file: correlate first
        correlator = Correlator()
        alerts = _load_alerts(args.input)
        incidents = correlator.correlate(alerts)

    g = build_graph(incidents)
    print(f"Graph: {g.number_of_nodes()} entities, {g.number_of_edges()} edges "
          f"from {len(incidents)} incidents")
    if args.entity:
        incs = incidents_for_entity(incidents, args.entity)
        print(f"Incidents involving {args.entity}: {len(incs)}")
        print(json.dumps(entity_summary(g, args.entity), indent=2))
        for i in incs:
            print(f"  - {i.rule_id} {i.name} ({i.severity})")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "scan":
        return _run_scan(args)
    if args.command == "watch":
        return _run_watch(args)
    if args.command == "graph":
        return _run_graph(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
