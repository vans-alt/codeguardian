"""Application alerts to Slack, with the trace id of the scan.

Prometheus + Alertmanager already alert on *infrastructure* problems (a container is down,
5xx rate, CPU, memory...). Those alerts cannot know which scan broke. This module sends the
*application* alerts, straight from the orchestrator, with everything needed to investigate:

    scan_failed                    -> :red_circle:  "Scan failed"       (scan id, repo, reason, trace id)
    scan_published + decision BLOCK -> :warning:     "PR blocked"        (scan id, repo, findings, trace id)

Each message has links to the trace in Jaeger and to the scan's logs in Kibana.
Set SLACK_WEBHOOK_URL in .env (the same incoming webhook Alertmanager uses). Empty = disabled.
"""
from __future__ import annotations

import logging
import os
import threading
from urllib.parse import quote, urlsplit

log = logging.getLogger(__name__)


def _webhook() -> str:
    return os.getenv("SLACK_WEBHOOK_URL", "").strip()


def _host() -> str:
    """Host name the user opens in the browser, taken from PUBLIC_BASE_URL (http://<host>:8080)."""
    base = os.getenv("PUBLIC_BASE_URL", "http://localhost:8080")
    return urlsplit(base).hostname or "localhost"


def links(trace_id: str, scan_id: str) -> dict[str, str]:
    """Jaeger trace and Kibana log search for one scan."""
    host = _host()
    jaeger = os.getenv("JAEGER_UI_URL", f"http://{host}:16686").rstrip("/")
    kibana = os.getenv("KIBANA_URL", f"http://{host}:5601").rstrip("/")
    query = f'trace_id : "{trace_id}"' if trace_id else f'scan_id : "{scan_id}"'
    discover = (f"{kibana}/app/discover#/?_g=(time:(from:now-24h,to:now))"
                f"&_a=(dataSource:(dataViewId:codeguardian-logs,type:dataView),"
                f"query:(language:kuery,query:'{quote(query, safe='')}'))")
    out = {"kibana": discover}
    if trace_id:
        out["jaeger"] = f"{jaeger}/trace/{trace_id}"
    return out


def build_message(name: str, fields: dict, trace_id: str) -> dict | None:
    """Slack message for an event, or None when the event is not worth an alert."""
    scan_id = str(fields.get("scan_id") or "")
    repo = fields.get("repo") or "-"
    if name == "scan_failed":
        title = ":red_circle: CodeGuardian scan FAILED"
        detail = f"*Reason:* {str(fields.get('reason') or '-')[:300]}"
    elif name == "scan_published" and str(fields.get("decision")) == "BLOCK":
        title = ":warning: CodeGuardian blocked a pull request"
        detail = f"*Findings in report:* {fields.get('total', '-')}"
    else:
        return None

    url = links(trace_id, scan_id)
    lines = [f"*{title}*",
             f"*Scan:* `{scan_id}`   *Mode:* {fields.get('mode') or '-'}   *Repo:* {repo}",
             detail,
             f"*Trace id:* `{trace_id or 'tracing off'}`"]
    actions = " | ".join(f"<{u}|{label}>" for label, u in
                         (("Open trace in Jaeger", url.get("jaeger")), ("Logs in Kibana", url["kibana"])) if u)
    lines.append(actions)
    return {"text": "\n".join(lines)}


def _post(payload: dict) -> None:
    try:
        import httpx

        r = httpx.post(_webhook(), json=payload, timeout=10)
        if r.status_code >= 300:
            log.warning("Slack alert not sent: HTTP %s %s", r.status_code, r.text[:200])
    except Exception as exc:  # never break a scan because Slack is unreachable
        log.warning("Slack alert not sent: %s", exc)


def notify(name: str, fields: dict, trace_id: str) -> None:
    """Send the alert in the background (event() is called from async code). Never raises."""
    if not _webhook():
        return
    msg = build_message(name, fields, trace_id)
    if msg is None:
        return
    log.info("slack_alert %s scan_id=%s trace_id=%s", name, fields.get("scan_id"), trace_id)
    threading.Thread(target=_post, args=(msg,), daemon=True).start()
