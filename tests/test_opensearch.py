"""Tests for the OpenSearch sink (mocked transport, no server needed)."""

from __future__ import annotations

import json

import httpx
import pytest

from alert_correlate.models import Alert, Incident
from alert_correlate.opensearch import OpenSearchSink
from datetime import datetime, timezone

BASE = datetime(2026, 12, 10, 8, 0, 0, tzinfo=timezone.utc)


def _incident() -> Incident:
    a = Alert(
        id="a1",
        timestamp=BASE,
        rule_id="5710",
        description="fail",
        level=5,
        agent_name="web-01",
        category="auth",
        fields={"src_ip": "1.2.3.4", "auth_result": "failure"},
    )
    return Incident(
        rule_id="R001",
        name="brute_force_success",
        severity="high",
        attck=["T1110"],
        alerts=[a],
        entities={"src_ip=1.2.3.4"},
        first_seen=BASE,
        last_seen=BASE,
    )


def _mock_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "HEAD":
            return httpx.Response(404)
        if request.method == "PUT":
            return httpx.Response(200, json={"acknowledged": True})
        if request.method == "POST" and request.url.path.endswith("/_doc"):
            return httpx.Response(201, json={"_id": "doc-1"})
        return httpx.Response(500, text="unexpected")

    return httpx.MockTransport(handler)


def test_sink_creates_index_and_indexes_incident():
    sink = OpenSearchSink("http://os.test:9200", transport=_mock_transport())
    n = sink.index_incidents([_incident()])
    assert n == 1


def test_indexed_doc_shape():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "HEAD":
            return httpx.Response(200)  # index exists
        if request.method == "POST":
            captured["body"] = json.loads(request.content)
            return httpx.Response(201, json={"_id": "x"})
        return httpx.Response(500)

    sink = OpenSearchSink("http://os.test:9200", transport=httpx.MockTransport(handler))
    sink.index_incident(_incident())
    doc = captured["body"]
    assert doc["rule_id"] == "R001"
    assert doc["severity"] == "high"
    assert doc["attck"] == ["T1110"]
    assert doc["entities"] == ["src_ip=1.2.3.4"]
    assert "alerts" not in doc
    assert doc["alert_refs"][0]["rule_id"] == "5710"


def test_sink_swallows_http_errors():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom")

    sink = OpenSearchSink("http://os.test:9200", transport=httpx.MockTransport(handler))
    # ensure_index raises -> index_incidents propagates; caller (_maybe_push)
    # handles it. index_incident alone should propagate too.
    with pytest.raises(httpx.HTTPError):
        sink.index_incidents([_incident()])
