"""Logging and Application Insights (OpenTelemetry) setup."""
from __future__ import annotations

import json
import logging
import os
import time
from contextlib import contextmanager

_configured = False


def setup(service: str) -> logging.Logger:
    global _configured
    if not _configured:
        logging.basicConfig(
            level=os.getenv("LOG_LEVEL", "INFO"),
            format=f"%(asctime)s %(levelname)s [{service}] %(name)s: %(message)s",
        )
        conn = os.getenv("APPLICATIONINSIGHTS_CONNECTION_STRING", "")
        if conn:
            try:
                from azure.monitor.opentelemetry import configure_azure_monitor

                os.environ.setdefault("OTEL_SERVICE_NAME", service)
                configure_azure_monitor(connection_string=conn, logger_name="codeguardian")
            except Exception as exc:  # pragma: no cover - optional dependency
                logging.getLogger(__name__).warning("Application Insights not enabled: %s", exc)
        # the Azure SDKs log every HTTP request at INFO; keep only their warnings
        for noisy in ("azure", "azure.core.pipeline.policies.http_logging_policy", "azure.cosmos", "httpx", "urllib3"):
            logging.getLogger(noisy).setLevel(logging.WARNING)
        _configured = True
    return logging.getLogger("codeguardian")


def event(name: str, **fields) -> None:
    """Structured event: appears in Log Analytics as a trace with customDimensions."""
    # flat, prefixed attributes become customDimensions in Application Insights
    extra = {"cg_event": name, **{f"cg_{k}": str(v) for k, v in fields.items()}}
    logging.getLogger("codeguardian").info("%s %s", name, json.dumps(fields, default=str), extra=extra)


@contextmanager
def timed(name: str, **fields):
    start = time.perf_counter()
    try:
        yield
    finally:
        event(name, duration_ms=round((time.perf_counter() - start) * 1000), **fields)
