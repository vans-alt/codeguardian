"""Monitoring and observability: Prometheus metrics, JSON logs with trace ids, Slack alerts."""
import json
import logging

from fastapi import FastAPI
from fastapi.testclient import TestClient

from common import alerting, metrics, telemetry

TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"


def _value(name: str, **labels) -> float:
    from prometheus_client import REGISTRY

    return REGISTRY.get_sample_value(name, labels) or 0.0


def test_metrics_endpoint_and_scan_counters():
    app = FastAPI()
    metrics.instrument(app)

    @app.get("/ping")
    def ping():
        return {"ok": True}

    client = TestClient(app)
    client.get("/ping")
    before_ok = _value("cg_scans_total", mode="full", status="ok")
    before_failed = _value("cg_scans_total", mode="pr", status="failed")

    metrics.record("scan_requested", {"scan_id": "s1"})
    metrics.record("scan_published", {"scan_id": "s1", "mode": "full", "total": 3})
    metrics.record("pr_scan_requested", {"scan_id": "s2"})
    metrics.record("scan_failed", {"scan_id": "s2", "mode": "pr"})

    assert _value("cg_scans_total", mode="full", status="ok") == before_ok + 1
    assert _value("cg_scans_total", mode="pr", status="failed") == before_failed + 1
    body = client.get("/metrics").text
    assert "cg_scans_total" in body and "http_requests_total" in body and 'handler="/ping"' in body


def test_json_log_line_has_trace_id_and_event_fields(capsys):
    record = logging.LogRecord("codeguardian", logging.INFO, __file__, 1, "scan_failed {}", None, None)
    record.trace_id, record.span_id = TRACE, "00f067aa0ba902b7"
    record.cg_event, record.cg_scan_id = "scan_failed", "abc"
    doc = json.loads(telemetry._JsonFormatter().format(record))
    assert doc["trace_id"] == TRACE and doc["event"] == "scan_failed" and doc["scan_id"] == "abc"
    assert doc["level"] == "INFO"


def test_slack_message_for_failed_scan_has_trace_links(monkeypatch):
    monkeypatch.setenv("PUBLIC_BASE_URL", "http://10.0.0.5:8080")
    msg = alerting.build_message("scan_failed", {"scan_id": "abc", "mode": "pr", "repo": "o/r",
                                                 "reason": "analysis-mcp unreachable"}, TRACE)
    text = msg["text"]
    assert "FAILED" in text and TRACE in text and "analysis-mcp unreachable" in text
    assert f"http://10.0.0.5:16686/trace/{TRACE}" in text
    assert "http://10.0.0.5:5601/app/discover" in text


def test_slack_only_for_failures_and_blocked_prs():
    assert alerting.build_message("scan_published", {"scan_id": "a", "decision": "APPROVE"}, TRACE) is None
    assert alerting.build_message("scan_requested", {"scan_id": "a"}, TRACE) is None
    blocked = alerting.build_message("scan_published", {"scan_id": "a", "mode": "pr", "decision": "BLOCK", "total": 4}, TRACE)
    assert "blocked" in blocked["text"]


def test_notify_does_nothing_without_webhook(monkeypatch):
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    sent = []
    monkeypatch.setattr(alerting, "_post", sent.append)
    alerting.notify("scan_failed", {"scan_id": "a"}, TRACE)
    assert sent == []
