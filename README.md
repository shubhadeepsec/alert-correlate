# alert-correlate

[![CI](https://github.com/shubhadeepsec/alert-correlate/actions/workflows/ci.yml/badge.svg)](https://github.com/shubhadeepsec/alert-correlate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)

**3,247 alerts in. 47 incidents out. The real attack is incident #12.**

`alert-correlate` is a lightweight, deterministic alert correlation engine
built for [Wazuh](https://wazuh.com). It ingests raw security alerts —
from a JSON export or live from the Wazuh API — and reduces thousands of
noisy events into a small set of actionable, ATT&CK-mapped incidents.

No machine learning. No LLM. No black box. Every correlation is a readable
Python class you can audit line by line.

---

## Table of Contents

- [Why alert-correlate](#why-alert-correlate)
- [Features](#features)
- [Architecture](#architecture)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [CLI Reference](#cli-reference)
- [Correlation Rules](#correlation-rules)
- [Alert Data Model](#alert-data-model)
- [Output Formats](#output-formats)
- [ATT&CK Mapping](#attack-mapping)
- [Wazuh Integration](#wazuh-integration)
- [Docker Deployment](#docker-deployment)
- [Test Data & CI](#test-data--ci)
- [Development](#development)
- [Design Principles](#design-principles)
- [Roadmap](#roadmap)
- [License](#license)

---

## Why alert-correlate

A production Wazuh manager emits thousands of alerts per day. Most are
noise: failed SSH attempts, routine process starts, health-check traffic.
Burying the five alerts that matter inside that firehose is how real
intrusions get missed for weeks.

Traditional options are heavy: Elasticsearch detection rules, Sigma +
backends, or ML anomaly detection that nobody can explain to an auditor.
`alert-correlate` takes the opposite approach:

- **Deterministic rules** — each correlation is explicit Python code with a
  docstring explaining *why* it matters in a real SOC.
- **ATT&CK-native** — every incident carries the MITRE ATT&CK technique IDs
  it maps to, resolved to human-readable names from bundled STIX data.
- **Zero infrastructure for file mode** — scan a JSON export and get a
  Markdown report + machine-readable JSON. No database required.
- **Wazuh-native for live mode** — poll `/alerts` on a schedule, correlate
  a sliding window, optionally push incidents to OpenSearch/Kibana.

## Features

- **10 hand-written correlation rules** covering the highest-value kill-chain
  stages: brute force → valid account, privilege escalation, lateral
  movement, execution chains, C2 beacons, data staging/exfiltration, DNS
  tunneling, registry persistence, credential access, and cloud metadata
  abuse (SSRF → IAM theft).
- **`never_suppress` policy** — critical incident classes (privilege
  escalation, credential access, cloud metadata abuse) always surface in the
  report. Hard-coded, not a tunable.
- **Entity correlation graph** — NetworkX graph linking IPs, users,
  hostnames, and processes across incidents for pivot analysis
  (`alertcorrelate graph --entity src_ip=10.0.0.50`).
- **Dual output** — human-readable `report.md` plus `incidents.json` shaped
  for OpenSearch ingestion.
- **OpenSearch sink** — optional live push of incidents to an index with an
  auto-created mapping.
- **Async Wazuh client** — httpx + asyncio polling with JWT or basic auth,
  offset pagination, TLS verification controls.
- **Sliding-window watch mode** — continuously correlate the trailing N
  minutes of alerts.
- **Synthetic data generator** — produces ~10k realistic alerts with 5
  embedded attack patterns for testing and demos.
- **Fully tested** — 20 unit tests, CI that regenerates the dataset and
  asserts every embedded attack is detected.

## Architecture

```
alerts (JSON file | Wazuh /alerts API)
        │
        ▼
   Alert.from_wazuh() / _load_alerts()      ← normalization layer
        │
        ▼
   Correlator.correlate()                   ← engine.py: dispatch + dedupe
        │
        ├── rules/R001..R010                ← CorrelationRule subclasses
        │      match(alerts) -> list[Incident]
        │
        ▼
   report.py  →  report.md + incidents.json
   graph.py   →  NetworkX entity graph
   opensearch.py → incidents index (optional)
   attck.py   →  STIX 2.1 technique lookup
```

Each rule receives the full alert batch and returns zero or more
`Incident` objects. Rules never mutate alerts and never talk to each other —
the engine handles dispatch, deduplication, and severity ordering.

### Project layout

```
alert-correlate/
├── pyproject.toml
├── README.md
├── LICENSE                          # MIT
├── src/alert_correlate/
│   ├── __init__.py
│   ├── cli.py                       # argparse CLI: scan | watch | graph
│   ├── models.py                    # Alert, Incident (Pydantic v2)
│   ├── engine.py                    # Correlator: dispatch, dedupe, sort
│   ├── attck.py                     # STIX 2.1 bundle loader
│   ├── data/attck-stix.json         # MITRE techniques used by the rules
│   ├── graph.py                     # NetworkX entity correlation graph
│   ├── report.py                    # Markdown + JSON report generator
│   ├── opensearch.py                # OpenSearch incident sink
│   ├── wazuh.py                     # async Wazuh API client
│   └── rules/
│       ├── base.py                  # CorrelationRule ABC + helpers
│       ├── brute_force.py           # R001
│       ├── priv_esc.py              # R002
│       ├── lateral.py               # R003
│       ├── execution.py             # R004
│       ├── c2_beacon.py             # R005
│       ├── exfil.py                 # R006
│       ├── dns_tunnel.py            # R007
│       ├── registry.py              # R008
│       ├── credential.py            # R009
│       └── cloud_meta.py            # R010
├── scripts/generate_alerts.py       # synthetic test data generator
├── test_data/alerts_10k.json        # generated corpus (committed for CI)
├── tests/
│   ├── test_rules.py                # one test per rule + engine/report/graph
│   └── test_opensearch.py           # sink tests via httpx MockTransport
├── docker/
│   ├── Dockerfile
│   ├── docker-compose.yml           # Wazuh + correlator + OpenSearch + Kibana
│   └── opensearch/incidents-template.json
├── .github/workflows/ci.yml
└── examples/
    ├── sample_alerts.json           # 16-alert demo exercising 4 rules
    └── sample_report.md             # expected report output
```

## Installation

Requires **Python 3.11+**.

```bash
# from source (editable, includes dev deps for testing)
git clone https://github.com/shubhadeepsec/alert-correlate.git
cd alert-correlate
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# or straight from PyPI once published
pip install alert-correlate
```

Runtime dependencies are deliberately small: `pydantic`, `networkx`, `httpx`.

Verify the install:

```bash
alertcorrelate --help
pytest -q
```

## Quick Start

### Scan a file

```bash
alertcorrelate scan \
    --input examples/sample_alerts.json \
    --output incidents/
```

Output:

```
Raw alerts:     16
Incidents:      4
Report:         incidents/report.md
Machine output: incidents/incidents.json
```

Open `incidents/report.md` — you'll see one section per incident with
severity, ATT&CK techniques, entities, duration, and the contributing alerts.

### Scan the 10k synthetic corpus

```bash
python scripts/generate_alerts.py --count 10000 --out /tmp/alerts.json
alertcorrelate scan --input /tmp/alerts.json --output /tmp/incidents/
```

Expect roughly **10,090 alerts → ~15 incidents (98.9% reduction)** with all
five embedded attack patterns detected.

### Live Wazuh polling

```bash
# one-shot pull of recent alerts
alertcorrelate scan \
    --wazuh-api https://localhost:55000 \
    --api-key "$WAZUH_API_TOKEN" \
    --insecure \
    --output incidents/

# or HTTP basic auth against the Wazuh API
alertcorrelate scan \
    --wazuh-api https://wazuh.manager:55000 \
    --username wazuh-wui --password "$WAZUH_API_PASSWORD" \
    --output incidents/

# continuous watch: poll every 60s, correlate trailing 15 minutes
alertcorrelate watch \
    --wazuh-api https://localhost:55000 \
    --api-key "$WAZUH_API_TOKEN" \
    --interval 60 --window 15 \
    --output incidents/
```

### Push incidents to OpenSearch/Kibana

Add `--opensearch` to `scan` or `watch`:

```bash
alertcorrelate scan --input alerts.json --output incidents/ \
    --opensearch https://localhost:9201 \
    --os-user admin --os-password "$OS_PASSWORD"
```

The sink auto-creates an `incidents` index and stores one document per
incident (compact `alert_refs` rather than full alert bodies). A ready-made
index-template for richer mappings ships at
`docker/opensearch/incidents-template.json`. Sink failures are logged and
never break correlation.

### Entity graph pivoting

```bash
# what incidents touched this IP?
alertcorrelate graph \
    --input incidents/incidents.json \
    --entity src_ip=10.0.0.50
```

```
Graph: 12 entities, 22 edges from 4 incidents
Incidents involving src_ip=10.0.0.50: 2
{
  "entity": "src_ip=10.0.0.50",
  "neighbors": { "dst_ip=10.0.0.10": 2, "user=admin": 2, ... }
}
  - R002 priv_escalation_chain (critical)
  - R001 brute_force_success (high)
```

Point `--input` at an alerts JSON file instead and it correlates first.

## CLI Reference

```
alertcorrelate [-h] {scan,watch,graph} ...
```

### `scan` — one-shot correlation

| Flag | Description |
|---|---|
| `--input, -i PATH` | Alerts JSON file (mutually exclusive with `--wazuh-api`) |
| `--wazuh-api URL` | Wazuh API base URL, e.g. `https://localhost:55000` |
| `--api-key KEY` | Pre-obtained Wazuh JWT bearer token |
| `--username / --password` | Wazuh API credentials (alternative to `--api-key`) |
| `--since ISO` | Only fetch alerts after this timestamp |
| `--query Q` | Wazuh API `search` query DSL string |
| `--limit N` | Page size for API fetches (default 500) |
| `--insecure` | Disable TLS certificate verification |
| `--opensearch URL` | Push incidents to this OpenSearch instance |
| `--os-user / --os-password / --os-api-key` | OpenSearch credentials |
| `--output, -o DIR` | Output directory (default `incidents/`) |
| `--rules R001 R005 ...` | Restrict correlation to specific rule IDs |

### `watch` — continuous polling

Same Wazuh/OpenSearch flags as `scan`, plus:

| Flag | Description |
|---|---|
| `--interval N` | Poll interval in seconds (default 60) |
| `--window N` | Sliding correlation window in minutes (default 15) |

Each cycle rewrites `report.md` and `incidents.json` for the current window.

### `graph` — entity graph inspection

| Flag | Description |
|---|---|
| `--input, -i PATH` | `incidents.json` or an alerts JSON file |
| `--entity STR` | Print neighbors + matching incidents for one entity |

## Correlation Rules

All rules live in `src/alert_correlate/rules/` as subclasses of
`CorrelationRule`. Each declares `id`, `name`, `attck`, `severity`,
`never_suppress`, and a `window`, and implements `match(alerts)`.

| ID | Name | ATT&CK | Logic |
|----|------|--------|-------|
| R001 | `brute_force_success` | T1110, T1078 | ≥3 auth failures + 1 success, same `src_ip`, ≤5 min |
| R002 | `priv_escalation_chain` | T1548, T1068 | priv-esc event + auth success, same user/host, ≤10 min — **never suppress** |
| R003 | `lateral_movement` | T1021, T1570 | same user + `src_ip`, ≥3 distinct hostnames, ≤15 min |
| R004 | `execution_chain` | T1059, T1204 | parent→child process chain depth ≥3, same host, ≤5 min |
| R005 | `c2_beacon` | T1071, T1571 | ≥5 outbound conns to same `dst_ip`, interval stddev <50% of mean, ≤30 min |
| R006 | `data_staging_exfil` | T1560, T1041 | file >10 MB created + outbound >10 MB, same host, ≤10 min |
| R007 | `dns_tunneling` | T1071.004 | ≥20 DNS queries, avg label length >30 chars, same host, ≤5 min |
| R008 | `registry_persistence` | T1547.001 | Run/RunOnce key write + process start, same host, ≤10 min |
| R009 | `credential_access` | T1003 | LSASS/SAM/NTDS access + outbound connection, same host, ≤5 min — **never suppress** |
| R010 | `cloud_metadata_abuse` | T1552.001 | request to 169.254.169.254 + API call with new token, ≤10 min — **never suppress** |

### Adding a rule

```python
# src/alert_correlate/rules/my_rule.py
from datetime import timedelta
from ..models import Alert, Incident
from .base import CorrelationRule

class MyRule(CorrelationRule):
    """WHY this correlation matters in a real SOC."""
    id = "R011"
    name = "my_rule"
    attck = ["T1059"]
    severity = "medium"
    window = timedelta(minutes=10)

    def match(self, alerts: list[Alert]) -> list[Incident]:
        ...
        return [self._incident(matched_alerts)]
```

Then register the class in `rules/__init__.py::DEFAULT_RULES`.

## Alert Data Model

Alerts normalize into a Pydantic `Alert`:

| Field | Type | Notes |
|---|---|---|
| `id` | str | Document ID (from Wazuh `_id` when available) |
| `timestamp` | datetime | Alert time, UTC-normalized |
| `rule_id` / `description` / `level` | str/int | Wazuh rule metadata |
| `agent_name` / `agent_id` | str | Reporting agent |
| `category` | str | Best-effort bucket: `auth`, `process`, `network`, `dns`, `file`, `web` |
| `fields` | dict | Normalized event fields (see below) |
| `raw` | dict | Original document, preserved for forensics |

### `fields` schema used by rules

```
src_ip, dst_ip, dst_port, direction ("outbound"),
user, hostname, process_name, parent_process,
dns_query, domain, file_path, file_size, action,
bytes_out, bytes_in, registry_key, registry_action,
url, token_type, new_token, metadata_ip,
auth_result ("success" | "failure"),
priv_esc, credential_access
```

`Alert.get("hostname")` falls back to `agent_name` when no explicit hostname
field exists, so Wazuh agent names double as host identifiers.

Input files accept three shapes:

1. **Flat list** — `[{"timestamp": ..., "rule_id": ..., "src_ip": ...}, ...]`;
   unknown top-level keys are folded into `fields`.
2. **Wrapped** — `{"alerts": [...]}`.
3. **Raw Wazuh `/alerts` documents** — detected and normalized via
   `Alert.from_wazuh()`.

## Output Formats

### `report.md`

```markdown
# Alert Correlation Report
**Generated:** 2026-12-10T20:25:50Z
**Raw alerts:** 16
**Correlated incidents:** 4
**Unmatched:** 2
**Reduction:** 16 → 4 incidents (12.5%)

## Incident #1: R002 - priv_escalation_chain [NEVER SUPPRESS]
| Field | Value |
|---|---|
| Severity | CRITICAL |
| ATT&CK | T1548 - Abuse Elevation Control Mechanism, ... |
| Alerts | 2 | Duration | 25s | Entities | ... |
```

Incidents are ordered: `never_suppress` first, then severity, then alert
count.

### `incidents.json`

Machine-readable envelope for ingestion pipelines:

```json
{
  "generated": "...",
  "stats": { "raw_alerts": 16, "correlated_incidents": 4,
             "unmatched": 2, "reduction_pct": 12.5 },
  "incidents": [ { "rule_id": "R002", "name": "...", "severity": "critical",
                   "attck": ["T1548", "T1068"], "entities": [...],
                   "first_seen": "...", "last_seen": "...",
                   "duration": "25s", "alerts": [...] } ]
}
```

## ATT&CK Mapping

`src/alert_correlate/data/attck-stix.json` is a STIX 2.1 bundle containing
the 16 `attack-pattern` objects referenced by the built-in rules, extracted
from the MITRE `enterprise-attack` export. Reports render IDs as
`T1110 - Brute Force`.

To use the full MITRE dataset instead, download
`enterprise-attack.json` from
<https://github.com/mitre/cti> and pass its path where supported, or replace
the bundled file.

## Wazuh Integration

`src/alert_correlate/wazuh.py` implements an async client:

- **Auth**: `Authorization: Bearer <jwt>` via `--api-key`, or HTTP basic
  auth via `--username`/`--password` (auto-authenticates against
  `/security/user/authenticate`).
- **Fetch**: `GET /alerts` with `limit`/`offset`/`sort=-timestamp`
  pagination and an optional `search` query; `--since` appends a
  `timestamp>=` clause.
- **Normalization**: each document becomes an `Alert` via `from_wazuh`,
  which flattens `data.*`, `win.*`, `syscheck.*`, `dns.*`, `web.*` payloads
  into `fields`.
- **Watch**: polls on `--interval`, retains a sliding `--window`, invokes
  the correlator, and rewrites outputs each cycle. Transient HTTP errors
  are swallowed so the watcher survives API blips.

For alert ingestion coverage, the Docker stack below wires the correlator
to a single-node Wazuh deployment.

## Docker Deployment

`docker/docker-compose.yml` brings up:

| Service | Image | Purpose |
|---|---|---|
| `wazuh.manager` | `wazuh/wazuh-manager:4.8.2` | Manager + API on `:55000` |
| `wazuh.indexer` | `wazuh/wazuh-indexer:4.8.2` | Alert storage on `:9200` |
| `wazuh.dashboard` | `wazuh/wazuh-dashboard:4.8.2` | Wazuh UI on `:443` |
| `correlator` | built from `docker/Dockerfile` | CLI container (profile `cli`) |
| `opensearch` | `opensearchproject/opensearch:2.13.0` | Incident store on `:9201` |
| `kibana` | `opensearchproject/opensearch-dashboards:2.13.0` | Incident dashboards on `:5601` |

```bash
cd docker
# set passwords in .env first (see compose comments)
docker compose up -d

# one-shot scan against the manager API
docker compose run --rm correlator scan \
    --wazuh-api https://wazuh.manager:55000 \
    --api-key "$WAZUH_API_KEY" --insecure \
    --output /out
```

> **Resource note**: the full stack wants ~4 GB+ RAM. On smaller hosts,
> drop the standalone `opensearch`/`kibana` services — Wazuh's own indexer
> and dashboard already cover alert storage and visualization.

The correlator image is minimal (`python:3.12-slim` + the package) and can
also scan bind-mounted files:

```bash
docker build -f docker/Dockerfile -t alert-correlate .
docker run --rm -v "$PWD/examples:/data:ro" -v /tmp/out:/out \
    alert-correlate scan --input /data/sample_alerts.json --output /out
```

## Test Data & CI

`scripts/generate_alerts.py` emits ~10k deterministic (`--seed`) alerts:
weighted noise (auth failures, logons, processes, flows, DNS, file events)
plus five embedded attacks at fixed timeline offsets:

| Attack | Rule | Shape |
|---|---|---|
| brute-force → success → sudo | R001, R002 | 12 failures + success + priv-esc |
| `svc-migrate` across 4 hosts | R003 | logons 4 min apart |
| 30 × 60-second beacons | R005 | zero-jitter outbound to one IP |
| 40 long-label DNS queries | R007 | ~34-char average label length |
| metadata hit → IAM token use | R010 | 169.254.169.254 then STS call |

CI (`.github/workflows/ci.yml`) on every push/PR:

1. installs the package + dev deps,
2. runs `pytest`,
3. regenerates `test_data/alerts_10k.json`,
4. runs `alertcorrelate scan` on it,
5. asserts incidents exist for R001, R003, R005, R007, R010 and that total
   incidents stay under 100,
6. smoke-tests the CLI on `examples/sample_alerts.json`.

## Development

```bash
pip install -e ".[dev]"
pytest -q                              # unit tests
python scripts/generate_alerts.py      # regenerate corpus
alertcorrelate scan --input test_data/alerts_10k.json --output /tmp/out
```

Code conventions: compact, typed, docstrings that explain *why* (especially
on rules); errors handled at boundaries (API calls, sinks) rather than
per-line; no comments that restate the code.

## Design Principles

- **No ML. No LLM. No black box.** Every rule is a readable Python class.
- **Every rule has a docstring** answering "why does this correlation matter
  in a real SOC?"
- **`never_suppress` is policy, not tuning** — hard-coded per rule.
- **CLI, not a web UI.** No database except optional OpenSearch for the
  Wazuh/live path. No telemetry. No phone home.
- **MIT licensed.** Audit it, fork it, ship it internally.

## Roadmap

- [ ] Atomic Red Team → live Wazuh → correlate CI harness (end-to-end atomic
      tests in the pipeline)
- [ ] More rules: Kerberoasting, DCSync, webshell access, LOLBins
- [ ] Suppression lists / tuning knobs per rule (opt-in, defaults unchanged)
- [ ] `incidents.json` → OpenSearch bulk API for high-volume watch mode
- [ ] Windows event log ingestion path (EVTX → Alert)
- [ ] Optional Sigma-rule import for rule coverage beyond the built-ins

## License

[MIT](LICENSE) © alert-correlate contributors. See `LICENSE` for details.
No telemetry. No phone home.
