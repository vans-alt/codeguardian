"""Logging, tracing and Application Insights (OpenTelemetry) setup.

Observability for every service:
  * Logs: every line carries trace_id and span_id. With LOG_FORMAT=json (set in
    docker-compose.yml) each line is one JSON object, which Filebeat -> Logstash ->
    Elasticsearch index and Kibana searches (e.g. trace_id : "4bf92f...").
  * Traces: when OTEL_EXPORTER_OTLP_ENDPOINT is set (http://jaeger:4318 in Docker), every
    incoming request and every outgoing httpx call (A2A and MCP) becomes a span in Jaeger.
    The W3C `traceparent` header carries ONE trace id through orchestrator -> agents -> MCP.
  * Application Insights: unchanged, used when APPLICATIONINSIGHTS_CONNECTION_STRING is set.
"""
from __future__ import annotations

import json
import logging
import os
import time
from contextlib import contextmanager

_configured = False
_tracing = False
_service = "codeguardian"


# ---- trace context -----------------------------------------------------------
def _span_ids() -> tuple[str, str]:
    try:
        from opentelemetry import trace

        ctx = trace.get_current_span().get_span_context()
        if ctx.is_valid:
            return format(ctx.trace_id, "032x"), format(ctx.span_id, "016x")
    except Exception:  # pragma: no cover - OpenTelemetry not installed
        pass
    return "", ""


def current_trace_id() -> str:
    """Trace id of the current request ('' when tracing is off). Search it in Kibana or Jaeger."""
    return _span_ids()[0]


class _TraceContextFilter(logging.Filter):
    """Adds trace_id and span_id to every log record."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.trace_id, record.span_id = _span_ids()
        return True


class _JsonFormatter(logging.Formatter):
    """One JSON object per line, ready for Filebeat/Logstash/Elasticsearch."""

    def format(self, record: logging.LogRecord) -> str:
        doc = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S") + f".{int(record.msecs):03d}",
            "level": record.levelname,
            "service": _service,
            "logger": record.name,
            "message": record.getMessage(),
            "trace_id": getattr(record, "trace_id", ""),
            "span_id": getattr(record, "span_id", ""),
        }
        # structured event fields (cg_event, cg_scan_id, ...) become top-level fields: event, scan_id, ...
        for key, value in record.__dict__.items():
            if key.startswith("cg_"):
                doc[key[3:]] = value
        if record.exc_info:
            doc["exception"] = self.formatException(record.exc_info)
        return json.dumps(doc, default=str)


# ---- setup -------------------------------------------------------------------
def _setup_otlp_tracing(service: str) -> bool:
    """Send spans to an OTLP endpoint (Jaeger) and propagate trace ids on outgoing httpx calls."""
    if not os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT"):
        return False
    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        current = trace.get_tracer_provider()
        if isinstance(current, TracerProvider):
            # Application Insights already set a provider: send the same spans to Jaeger too
            current.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
        else:
            provider = TracerProvider(resource=Resource.create({"service.name": service}))
            provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
            trace.set_tracer_provider(provider)
        instrumentor = HTTPXClientInstrumentor()
        if not instrumentor.is_instrumented_by_opentelemetry:
            instrumentor.instrument()
        return True
    except Exception as exc:  # pragma: no cover - optional dependency
        logging.getLogger(__name__).warning("Tracing not enabled: %s", exc)
        return False


def setup(service: str) -> logging.Logger:
    global _configured, _tracing, _service
    if not _configured:
        _service = service
        if os.getenv("LOG_FORMAT", "").lower() == "json":
            handler = logging.StreamHandler()
            handler.setFormatter(_JsonFormatter())
            logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), handlers=[handler], force=True)
        else:
            logging.basicConfig(
                level=os.getenv("LOG_LEVEL", "INFO"),
                format=f"%(asctime)s %(levelname)s [{service}] [trace=%(trace_id)s] %(name)s: %(message)s",
            )
        for h in logging.getLogger().handlers:
            h.addFilter(_TraceContextFilter())

        conn = os.getenv("APPLICATIONINSIGHTS_CONNECTION_STRING", "")
        if conn:
            try:
                from azure.monitor.opentelemetry import configure_azure_monitor

                os.environ.setdefault("OTEL_SERVICE_NAME", service)
                configure_azure_monitor(connection_string=conn, logger_name="codeguardian")
            except Exception as exc:  # pragma: no cover - optional dependency
                logging.getLogger(__name__).warning("Application Insights not enabled: %s", exc)
        # Jaeger (OTLP) works with or without Application Insights
        _tracing = _setup_otlp_tracing(service)
        # the Azure SDKs log every HTTP request at INFO; keep only their warnings
        for noisy in ("azure", "azure.core.pipeline.policies.http_logging_policy", "azure.cosmos", "httpx", "urllib3"):
            logging.getLogger(noisy).setLevel(logging.WARNING)
        _configured = True
    return logging.getLogger("codeguardian")


def instrument_app(app) -> None:
    """Create a server span (and so a trace id) for every request to this FastAPI app."""
    if not _tracing:
        return
    try:
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

        FastAPIInstrumentor.instrument_app(app, excluded_urls="health,metrics")
    except Exception as exc:  # pragma: no cover
        logging.getLogger(__name__).warning("FastAPI tracing not enabled: %s", exc)


def serve_mcp(mcp) -> None:
    """Run a FastMCP server (streamable HTTP). With tracing on, every MCP request becomes a
    server span that joins the caller's trace (traceparent header), so the MCP servers' log
    lines carry the same trace_id as the orchestrator and agents."""
    if not _tracing:
        mcp.run(transport="streamable-http")
        return
    import uvicorn
    from opentelemetry.instrumentation.asgi import OpenTelemetryMiddleware

    app = OpenTelemetryMiddleware(mcp.streamable_http_app(), excluded_urls="health")
    uvicorn.run(app, host=mcp.settings.host, port=mcp.settings.port, log_level="warning")


def event(name: str, **fields) -> None:
    """Structured event: a log line (JSON fields in Kibana) plus Prometheus metrics."""
    # flat, prefixed attributes become customDimensions in Application Insights / JSON fields in ELK
    extra = {"cg_event": name, **{f"cg_{k}": str(v) for k, v in fields.items()}}
    logging.getLogger("codeguardian").info("%s %s", name, json.dumps(fields, default=str), extra=extra)
    # the same event also feeds the Prometheus metrics scraped at /metrics
    from common import alerting, metrics

    metrics.record(name, fields)
    # and, for a failed scan or a blocked PR, a Slack message with the trace id
    alerting.notify(name, fields, current_trace_id())


@contextmanager
def timed(name: str, **fields):
    start = time.perf_counter()
    try:
        yield
    finally:
        event(name, duration_ms=round((time.perf_counter() - start) * 1000), **fields)
