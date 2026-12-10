"""One test per correlation rule, plus engine/report smoke tests."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from alert_correlate.engine import Correlator
from alert_correlate.models import Alert
from alert_correlate.rules import DEFAULT_RULES

BASE = datetime(2026, 12, 10, 8, 0, 0, tzinfo=timezone.utc)
EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "sample_alerts.json"


def load_sample() -> list[Alert]:
    from alert_correlate.cli import _load_alerts
    return _load_alerts(str(EXAMPLES))


_RESERVED = {"id", "timestamp", "rule_id", "description", "level",
             "agent_name", "agent_id", "category", "fields", "raw"}


def mk(ts_offset: int, **kw) -> Alert:
    d = {
        "timestamp": (BASE + timedelta(seconds=ts_offset)).isoformat(),
        "rule_id": "1",
        "description": kw.pop("description", "test alert"),
        "level": 5,
        "agent_name": "host-01",
        "category": "network",
    }
    fields = {k: v for k, v in kw.items() if k not in _RESERVED}
    for k in _RESERVED & set(kw):
        d[k] = kw[k]
    d["fields"] = fields
    return Alert.model_validate(d)


# --- R001 brute force -------------------------------------------------

def test_r001_brute_force_success():
    alerts = [mk(i * 30, category="auth", src_ip="1.2.3.4", user="admin",
                auth_result="failure") for i in range(4)]
    alerts.append(mk(150, category="auth", src_ip="1.2.3.4", user="admin",
                     auth_result="success"))
    rule = [r for r in DEFAULT_RULES if r.id == "R001"][0]()
    incidents = rule.match(alerts)
    assert len(incidents) == 1
    assert incidents[0].severity in ("high", "critical")


def test_r001_requires_three_failures():
    alerts = [mk(i * 30, category="auth", src_ip="1.2.3.4", auth_result="failure")
              for i in range(2)]
    alerts.append(mk(90, category="auth", src_ip="1.2.3.4", auth_result="success"))
    rule = [r for r in DEFAULT_RULES if r.id == "R001"][0]()
    assert rule.match(alerts) == []


# --- R002 priv esc ----------------------------------------------------

def test_r002_priv_esc_chain():
    alerts = [
        mk(0, category="auth", user="admin", hostname="web-01", auth_result="success"),
        mk(60, category="process", user="admin", hostname="web-01", priv_esc=True,
           description="sudo: admin : COMMAND=/bin/bash"),
    ]
    rule = [r for r in DEFAULT_RULES if r.id == "R002"][0]()
    incidents = rule.match(alerts)
    assert len(incidents) == 1
    assert incidents[0].never_suppress is True


# --- R003 lateral movement ---------------------------------------------

def test_r003_lateral_movement():
    alerts = [mk(i * 120, category="auth", user="svc", hostname=h, auth_result="success")
              for i, h in enumerate(["h1", "h2", "h3"])]
    rule = [r for r in DEFAULT_RULES if r.id == "R003"][0]()
    incidents = rule.match(alerts)
    assert len(incidents) == 1
    assert any("hostname=h3" in e for e in incidents[0].entities)


# --- R004 execution chain ----------------------------------------------

def test_r004_execution_chain():
    alerts = [
        mk(0, category="process", hostname="h1", process_name="winword.exe",
           parent_process="explorer.exe"),
        mk(30, category="process", hostname="h1", process_name="cmd.exe",
           parent_process="winword.exe"),
        mk(60, category="process", hostname="h1", process_name="powershell.exe",
           parent_process="cmd.exe"),
    ]
    rule = [r for r in DEFAULT_RULES if r.id == "R004"][0]()
    incidents = rule.match(alerts)
    assert len(incidents) == 1
    assert incidents[0].alert_count == 3


# --- R005 c2 beacon -----------------------------------------------------

def test_r005_c2_beacon():
    alerts = [mk(i * 60, category="network", hostname="db-02",
                 dst_ip="203.0.113.66", dst_port=443, direction="outbound")
              for i in range(6)]
    rule = [r for r in DEFAULT_RULES if r.id == "R005"][0]()
    incidents = rule.match(alerts)
    assert len(incidents) == 1


def test_r005_irregular_intervals_not_beacon():
    offsets = [0, 60, 500, 560, 3000]
    alerts = [mk(o, category="network", hostname="db-02",
                 dst_ip="203.0.113.66", dst_port=443, direction="outbound")
              for o in offsets]
    rule = [r for r in DEFAULT_RULES if r.id == "R005"][0]()
    # windows of 5 need regular gaps; irregular data should not fire
    assert rule.match(alerts) == []


# --- R006 exfil ---------------------------------------------------------

def test_r006_data_staging_exfil():
    alerts = [
        mk(0, category="file", hostname="files-01", action="create",
           file_path="/tmp/stage.zip", file_size=50 * 1024 * 1024),
        mk(120, category="network", hostname="files-01", dst_ip="198.51.100.9",
           bytes_out=60 * 1024 * 1024, direction="outbound"),
    ]
    rule = [r for r in DEFAULT_RULES if r.id == "R006"][0]()
    incidents = rule.match(alerts)
    assert len(incidents) == 1
    assert incidents[0].severity == "critical"


# --- R007 dns tunneling -------------------------------------------------

def test_r007_dns_tunneling():
    label = "a" * 45
    alerts = [mk(i * 10, category="dns", hostname="app-03",
                 dns_query=f"{label}.{label}.{label}.com") for i in range(25)]
    rule = [r for r in DEFAULT_RULES if r.id == "R007"][0]()
    incidents = rule.match(alerts)
    assert len(incidents) == 1


# --- R008 registry persistence ------------------------------------------

def test_r008_registry_persistence():
    alerts = [
        mk(0, category="file", hostname="win-01",
           registry_key=r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
           registry_action="write", action="write"),
        mk(60, category="process", hostname="win-01", process_name="evil.exe",
           description="Process started: evil.exe"),
    ]
    rule = [r for r in DEFAULT_RULES if r.id == "R008"][0]()
    incidents = rule.match(alerts)
    assert len(incidents) == 1


# --- R009 credential access ----------------------------------------------

def test_r009_credential_access():
    alerts = [
        mk(0, category="process", hostname="win-01", process_name="mimikatz.exe",
           description="LSASS memory access detected"),
        mk(90, category="network", hostname="win-01", dst_ip="203.0.113.200",
           direction="outbound"),
    ]
    rule = [r for r in DEFAULT_RULES if r.id == "R009"][0]()
    incidents = rule.match(alerts)
    assert len(incidents) == 1
    assert incidents[0].never_suppress is True


# --- R010 cloud metadata --------------------------------------------------

def test_r010_cloud_metadata_abuse():
    alerts = [
        mk(0, category="web", hostname="files-01", dst_ip="169.254.169.254",
           url="http://169.254.169.254/latest/meta-data/"),
        mk(120, category="web", hostname="files-01",
           url="https://sts.amazonaws.com/?Action=GetSessionToken",
           token_type="iam", new_token=True),
    ]
    rule = [r for r in DEFAULT_RULES if r.id == "R010"][0]()
    incidents = rule.match(alerts)
    assert len(incidents) == 1
    assert incidents[0].never_suppress is True


# --- engine / models / report --------------------------------------------

def test_engine_finds_expected_rules_on_sample():
    alerts = load_sample()
    incidents = Correlator().correlate(alerts)
    rule_ids = {i.rule_id for i in incidents}
    assert {"R001", "R002", "R003", "R005"} <= rule_ids
    assert len(incidents) < len(alerts)


def test_incident_duration_and_to_dict():
    alerts = [mk(0, category="auth", src_ip="1.1.1.1", auth_result="failure"),
              mk(30, category="auth", src_ip="1.1.1.1", auth_result="failure"),
              mk(60, category="auth", src_ip="1.1.1.1", auth_result="failure"),
              mk(90, category="auth", src_ip="1.1.1.1", auth_result="success")]
    rule = [r for r in DEFAULT_RULES if r.id == "R001"][0]()
    inc = rule.match(alerts)[0]
    assert inc.duration == "1m 30s"
    d = inc.to_dict()
    assert d["rule_id"] == "R001" and d["alert_count"] == 4
    json.dumps(d)  # must be JSON serializable


def test_report_outputs(tmp_path):
    from alert_correlate.report import write_outputs
    alerts = load_sample()
    correlator = Correlator()
    incidents = correlator.correlate(alerts)
    md, js = write_outputs(tmp_path, alerts, incidents,
                           correlator.matched_alert_ids(incidents))
    text = md.read_text()
    assert "# Alert Correlation Report" in text
    assert "Reduction:" in text
    payload = json.loads(js.read_text())
    assert payload["stats"]["correlated_incidents"] == len(incidents)
    assert len(payload["incidents"]) == len(incidents)


def test_graph_build():
    from alert_correlate.graph import build_graph, incidents_for_entity
    alerts = load_sample()
    incidents = Correlator().correlate(alerts)
    g = build_graph(incidents)
    assert g.number_of_nodes() > 0
    assert incidents_for_entity(incidents, "src_ip=203.0.113.50")


def test_attck_lookup():
    from alert_correlate.attck import describe, technique_names
    names = technique_names()
    assert names["T1110"] == "Brute Force"
    assert "T1071.004" in names
    assert describe("T1003").startswith("T1003")
