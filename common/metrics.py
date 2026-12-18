"""Prometheus metrics for every CodeGuardian service.

Each FastAPI app exposes GET /metrics, which Prometheus scrapes (see prometheus/prometheus.yml):
  * HTTP metrics for every endpoint (requests, status codes, latency) via instrument(app)
  * CodeGuardian business metrics, recorded from the structured events the code already
    emits through common.telemetry.event(), so the agent logic stays unchanged.

Metric names follow section 7.3 of the project document (cg_* prefix).
"""
from __future__ import annotations

import logging
import time

log = logging.getLogger(__name__)

try:  # metrics are optional: the services still run if the packages are missing
    from prometheus_client import Counter, Histogram

    ENABLED = True
except ImportError:  # pragma: no cover
    ENABLED = False

if ENABLED:
    EVENTS = Counter("cg_events_total", "Structured CodeGuardian events by name", ["event"])
    SCANS = Counter("cg_scans_total", "Scans finished, by mode (full|pr) and status (ok|failed)", ["mode", "status"])
    SCAN_SECONDS = Histogram("cg_scan_duration_seconds", "End-to-end scan time from request to publish", ["mode"],
                             buckets=[5, 10, 30, 60, 120, 180, 300, 600, 1200])
    FINDINGS = Counter("cg_findings_total", "Findings in published reports", ["mode"])
    PR_DECISIONS = Counter("cg_pr_decisions_total", "PR gate decisions", ["decision"])
    VALIDATOR = Counter("cg_validator_findings_total", "Code Validation Agent results per finding", ["result"])
    REPORT_VALIDATION = Counter("cg_report_validation_total", "Report Validation Agent results", ["status"])
    SCANNER_FILES = Counter("cg_scanner_files_total", "Files analysed by the Scanner Agent")

# scan_id -> (start time, mode); lives in the orchestrator process, where scans start and finish
_started: dict[str, tuple[float, str]] = {}
_MAX_TRACKED = 1000


def instrument(app) -> None:
    """Add GET /metrics, per-endpoint HTTP metrics and request tracing to a FastAPI app."""
    from common.telemetry import instrument_app

    instrument_app(app)  # one trace id per request, carried to the agents and MCP servers
    if not ENABLED:
        return
    try:
        from prometheus_fastapi_instrumentator import Instrumentator

        Instrumentator(excluded_handlers=["/metrics"]).instrument(app).expose(app, include_in_schema=False)
    except Exception as exc:  # pragma: no cover - never break a service because of metrics
        log.warning("Prometheus /metrics not enabled: %s", exc)


def _int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def record(name: str, fields: dict) -> None:
    """Translate a telemetry event into Prometheus metrics. Never raises."""
    if not ENABLED:
        return
    try:
        EVENTS.labels(event=name).inc()
        scan_id = str(fields.get("scan_id") or "")

        if name in ("scan_requested", "pr_scan_requested"):
            if len(_started) >= _MAX_TRACKED:
                _started.clear()
            _started[scan_id] = (time.monotonic(), "pr" if name == "pr_scan_requested" else "full")

        elif name == "scan_published":
            start, mode = _started.pop(scan_id, (None, str(fields.get("mode") or "full")))
            SCANS.labels(mode=mode, status="ok").inc()
            FINDINGS.labels(mode=mode).inc(_int(fields.get("total")))
            if start is not None:
                SCAN_SECONDS.labels(mode=mode).observe(time.monotonic() - start)
            if mode == "pr" and fields.get("decision"):
                PR_DECISIONS.labels(decision=str(fields["decision"])).inc()

        elif name == "scan_failed":
            start, mode = _started.pop(scan_id, (None, str(fields.get("mode") or "full")))
            SCANS.labels(mode=mode, status="failed").inc()
            if start is not None:
                SCAN_SECONDS.labels(mode=mode).observe(time.monotonic() - start)
            if mode == "pr":
                PR_DECISIONS.labels(decision="FAIL_CLOSED").inc()

        elif name == "gate_override":
            PR_DECISIONS.labels(decision="OVERRIDE").inc()

        elif name == "validation_completed":
            for result in ("validated", "rejected", "suppressed"):
                VALIDATOR.labels(result=result).inc(_int(fields.get(result)))

        elif name == "report_validation":
            REPORT_VALIDATION.labels(status=str(fields.get("status") or "unknown")).inc()

        elif name == "scan_completed":
            SCANNER_FILES.inc(_int(fields.get("files")))
    except Exception as exc:  # pragma: no cover
        log.debug("metrics record failed for %s: %s", name, exc)
