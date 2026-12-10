# alert-correlate

**3,247 alerts in. 47 incidents out. The real attack is incident #12.**

A lightweight alert correlation engine for Wazuh. No ML. No LLM. No black
box. Every rule is a readable Python class mapped to MITRE ATT&CK kill chains.

```
$ alertcorrelate scan --input alerts.json --output incidents/
$ alertcorrelate scan --wazuh-api https://localhost:55000 --api-key $TOKEN --output incidents/
$ alertcorrelate watch --wazuh-api https://localhost:55000 --api-key $TOKEN --interval 60
```

## Why

A busy Wazuh manager emits thousands of alerts a day; most are noise. This
tool correlates them into a small set of actionable incidents using
hand-written rules — brute-force-then-success, lateral movement, C2 beacons,
DNS tunneling, credential access — each tagged with MITRE ATT&CK techniques.

## Install

```bash
pip install -e .
# or: pip install alert-correlate  (once published)
```

Requires Python 3.11+.

## Usage

### One-shot scan (file)

```bash
alertcorrelate scan --input examples/sample_alerts.json --output incidents/
# writes incidents/report.md + incidents/incidents.json
```

Alert JSON can be a flat list of normalized alerts, a `{"alerts": [...]}`
wrapper, or raw Wazuh `/alerts` API documents (`Alert.from_wazuh` normalizes
them automatically).

### One-shot scan (Wazuh API)

```bash
alertcorrelate scan --wazuh-api https://localhost:55000 \
    --api-key "$WAZUH_API_TOKEN" --insecure --output incidents/
# or basic auth:
alertcorrelate scan --wazuh-api https://localhost:55000 \
    --username wazuh-wui --password secret --output incidents/
```

Push incidents to OpenSearch/Kibana for dashboards:

```bash
alertcorrelate scan --input alerts.json --output incidents/ \
    --opensearch https://localhost:9201 --os-user admin --os-password secret
```

The sink auto-creates an `incidents` index (see
`docker/opensearch/incidents-template.json` for the full mapping) and indexes
one document per incident with compact `alert_refs` instead of raw alert
bodies. Sink failures never break the CLI.

### Continuous watch

```bash
alertcorrelate watch --wazuh-api https://localhost:55000 \
    --api-key "$TOKEN" --interval 60 --window 15
```

Polls `/alerts`, keeps a sliding window (default 15 min), correlates, and
rewrites `report.md` / `incidents.json` each cycle.

### Entity graph

```bash
alertcorrelate graph --input incidents/incidents.json --entity src_ip=10.0.0.50
```

Builds a NetworkX graph of entities (IPs, users, hosts, processes) linked by
co-occurrence in incidents — for cross-incident pivot questions.

## Rules

| ID | Name | ATT&CK | Logic |
|----|------|--------|-------|
| R001 | brute_force_success | T1110, T1078 | ≥3 auth failures + 1 success, same src_ip, ≤5 min |
| R002 | priv_escalation_chain | T1548, T1068 | priv-esc event + auth success, same user, ≤10 min |
| R003 | lateral_movement | T1021, T1570 | same user + src_ip, ≥3 distinct hosts, ≤15 min |
| R004 | execution_chain | T1059, T1204 | parent→child process chain depth ≥3, same host, ≤5 min |
| R005 | c2_beacon | T1071, T1571 | ≥5 outbound conns to same dst, interval stddev <50% mean, ≤30 min |
| R006 | data_staging_exfil | T1560, T1041 | file >10MB created + outbound >10MB, same host, ≤10 min |
| R007 | dns_tunneling | T1071.004 | ≥20 DNS queries, avg label >30 chars, same host, ≤5 min |
| R008 | registry_persistence | T1547.001 | Run/RunOnce write + process start, same host, ≤10 min |
| R009 | credential_access | T1003 | LSASS/SAM access + outbound conn, same host, ≤5 min |
| R010 | cloud_metadata_abuse | T1552.001 | request to 169.254.169.254 + API call with new token |

`never_suppress` (R002, R009, R010) is a hard-coded policy, not a tunable —
those incident classes always surface in the report.

## Alert field schema

Rules read a normalized `fields` dict. Common keys:

`src_ip, dst_ip, dst_port, user, hostname, process_name, parent_process,
dns_query, domain, file_path, file_size, bytes_out, action,
auth_result ("success"|"failure"), direction ("outbound"), registry_key,
registry_action, url, token_type, new_token, priv_esc, credential_access,
metadata_ip`

`Alert.get(key)` falls back to `agent_name` for `hostname`.

## ATT&CK mapping

`src/alert_correlate/data/attck-stix.json` is a compact STIX 2.1 bundle containing the 16
technique objects referenced by the rules, extracted from the MITRE
enterprise-attack export. Replace it with the full export for richer lookups.

## Test data

```bash
python scripts/generate_alerts.py --count 10000 --out test_data/alerts_10k.json
alertcorrelate scan --input test_data/alerts_10k.json --output incidents/
```

Generates ~10k noise alerts with 5 embedded attack patterns (R001, R003,
R005, R007, R010). CI asserts all five are detected.

## Docker

```bash
docker compose -f docker/docker-compose.yml up -d
```

Single-node Wazuh (manager + indexer + dashboard) plus a dedicated
OpenSearch + Kibana for long-term incident storage. The `correlator` service
(profile `cli`) can run one-shot scans against the manager API.

## Development

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT. No telemetry. No phone home.
