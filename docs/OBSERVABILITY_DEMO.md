# CodeGuardian AI: monitoring and observability (how it works and how to present it)

## 1. The three signals, and where each one goes

| Signal | Question it answers | Produced by | Stored in | You look at it in |
|---|---|---|---|---|
| **Metrics** | *How much / how fast / is it up?* | `common/metrics.py` (`GET /metrics` on every service) + node-exporter + cAdvisor + blackbox | **Prometheus** | **Grafana** dashboards |
| **Logs** | *What exactly happened?* | `common/telemetry.py` (one JSON line per log, with `trace_id`) | **Elasticsearch** (via Filebeat → Logstash) | **Kibana** (and Grafana Explore) |
| **Traces** | *Which agent / MCP call was slow or failed for THIS scan?* | OpenTelemetry in `common/telemetry.py` | **Jaeger** | Jaeger UI (and Grafana Explore) |
| **Alerts** | *Tell me when something is wrong* | Prometheus rules (`prometheus/alerts.yml`) + orchestrator (`common/alerting.py`) | Alertmanager | **Slack** |

The **trace id** is the thread that ties them together: the same 32-character id appears in the
`POST /scans` response, in every log line of that scan (all 9 services), in Jaeger, and in the Slack alert.

## 2. The flow

```
                     POST /scans  ──► returns {scan_id, trace_id}
                          │
                    ┌─────▼──────┐   traceparent header (same trace id) on every call
                    │orchestrator│──────────────┬───────────────┬──────────────┬─────────────┐
                    └─────┬──────┘              ▼               ▼              ▼             ▼
                          │              scanner-agent   validator-agent  report-agent  pr-gate-agent ...
                          │                    │  MCP calls (traceparent)
                          │                    ▼
                          │      repo-mcp / analysis-mcp / github-mcp
                          │
   every service writes:  ├─ stdout JSON log {level, service, message, trace_id, span_id, event, scan_id}
                          │      └─► Filebeat ─► Logstash (parse JSON) ─► Elasticsearch ─► Kibana
                          ├─ spans (OTLP http://jaeger:4318) ─────────────────────────► Jaeger
                          └─ GET /metrics ◄── Prometheus scrapes every 15 s ──► Grafana
                                                     │ alert rules (alerts.yml)
                                                     ▼
                                               Alertmanager ─────────► Slack  (FIRING / RESOLVED)
   orchestrator, on scan_failed or PR BLOCK ───────────────────────────► Slack  (with trace_id + links)
```

Step by step for one scan:
1. The FastAPI instrumentation opens a **server span** on `POST /scans`: that creates the trace id.
   The orchestrator returns it to the caller.
2. The orchestrator calls each agent over A2A with `httpx`. The httpx instrumentation adds the W3C
   `traceparent` header, so each agent continues **the same trace**. Agents call the MCP servers the same way.
3. Every log line passes through `_TraceContextFilter`, which stamps the current `trace_id`/`span_id`.
   With `LOG_FORMAT=json` the line is pure JSON. Docker stores it; Filebeat reads it, Logstash turns the
   JSON keys into fields (`level`, `service`, `trace_id`, `event_name`, `scan_id`) and indexes it as
   `codeguardian-logs-YYYY.MM.dd`.
4. `telemetry.event(...)` (e.g. `scan_published`, `scan_failed`) does three things at once:
   writes the structured log line, updates the Prometheus counters (`cg_scans_total`, `cg_findings_total`, …),
   and for a failed scan or a blocked PR posts a **Slack message with the trace id** and links to Jaeger and Kibana.
5. Prometheus scrapes `/metrics` from the 6 FastAPI services, the blackbox exporter health-checks the
   containers without `/metrics` (MCP servers, ELK, Jaeger, Grafana), cAdvisor gives per-container CPU/memory,
   node-exporter the VM.
6. When a rule in `prometheus/alerts.yml` is true for its `for:` time, Prometheus sends it to
   Alertmanager, which groups it and posts a red **FIRING** message to Slack, and a green **RESOLVED** one when it clears.

## 3. Metrics reference

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `http_requests_total` | counter | `job, handler, method, status` (2xx/4xx/5xx) | Requests per endpoint |
| `http_request_duration_seconds` | histogram | `handler, method` | Latency (p95 on the dashboard) |
| `cg_scans_total` | counter | `mode` (full/pr), `status` (ok/failed) | Finished scans |
| `cg_scan_duration_seconds` | histogram | `mode` | Request → published |
| `cg_findings_total` | counter | `mode` | Findings in published reports |
| `cg_pr_decisions_total` | counter | `decision` | APPROVE, APPROVE_WITH_WARNINGS, BLOCK, FAIL_CLOSED, OVERRIDE |
| `cg_validator_findings_total` | counter | `result` | validated / rejected / suppressed by the Code Validation Agent |
| `cg_report_validation_total` | counter | `status` | Report Validation Agent outcome |
| `cg_scanner_files_total` | counter | | Files analysed |
| `cg_events_total` | counter | `event` | Every structured event |
| `up`, `probe_success` | gauge | `job`, `container` | 1 = reachable, 0 = down |
| `container_*` (cAdvisor), `node_*` (node-exporter) | | | CPU, memory, disk, restarts |

## 4. Alerts reference

| Alert | Fires when | Severity | Sent by |
|---|---|---|---|
| `ServiceDown` | an agent/orchestrator `/metrics` is unreachable 30 s | critical | Alertmanager |
| `ContainerDown` | an MCP server / ELK / Jaeger / Grafana health check fails 30 s | critical | Alertmanager |
| `ContainerRestarting` | > 2 restarts in 10 min | warning | Alertmanager |
| `HighErrorRate` | > 5 % of a service's requests are 5xx for 2 min | warning | Alertmanager |
| `ScansFailing` | > 2 failed scans in 15 min | warning | Alertmanager |
| `HighCPU` / `HighMemory` / `DiskAlmostFull` | VM above 85 % / 90 % / 85 % for 5 min | warning | Alertmanager |
| **Scan FAILED** | a scan fails closed | – | orchestrator (has `trace_id`) |
| **PR blocked** | the PR gate decides BLOCK | – | orchestrator (has `trace_id`) |

Example Slack messages:

```
🔴 FIRING: ServiceDown
scanner-agent is DOWN
Prometheus cannot reach scanner-agent (scanner-agent:8000) for 30 seconds. Check: docker compose ps / docker compose logs scanner-agent
Severity: critical   Since: 10:42:13 UTC
```
```
🔴 CodeGuardian scan FAILED
Scan: 7f3c…   Mode: full   Repo: seeded_repo
Reason: A2A call to scanner failed: ...
Trace id: 4bf92f3577b34da6a3ce929d0e0e4736
Open trace in Jaeger | Logs in Kibana
```

## 5. Setup (once)

1. Docker Desktop (Windows) or Docker on an Ubuntu VM. On a Linux VM first run
   `sudo sysctl -w vm.max_map_count=262144` (Elasticsearch needs it). Give Docker at least 8 GB RAM.
2. Slack: create an app at <https://api.slack.com/apps> → *Incoming Webhooks* → *Add New Webhook to Workspace* →
   pick a channel (e.g. `#codeguardian-alerts`) → copy the URL.
3. In `.env`: `SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...` and `GRAFANA_ADMIN_PASSWORD=...`.
   If port 8080 is already used on your PC, add `ORCHESTRATOR_PORT=8180` and `PUBLIC_BASE_URL=http://localhost:8180`.
4. Start everything. **With working Azure resources** (`.env` has AOAI/Cosmos/Blob/Search):
   ```powershell
   docker compose up -d --build
   ```
   **Without Azure** (resources deleted or offline; local JSON storage, tools-only scanning):
   ```powershell
   docker compose -f docker-compose.yml -f docker-compose.local.yml up -d --build
   ```
   Then wait ~2 minutes (Elasticsearch and Kibana are slow to start) and check:
   ```powershell
   docker compose ps
   ```

| UI | URL | Login |
|---|---|---|
| Orchestrator API (Swagger) | http://localhost:8080/docs (or your `ORCHESTRATOR_PORT`) | header `X-API-Key` = `API_KEY` from `.env` |
| Grafana | http://localhost:3000 | `admin` / `GRAFANA_ADMIN_PASSWORD` |
| Prometheus | http://localhost:9090 | – |
| Alertmanager | http://localhost:9093 | – |
| Kibana | http://localhost:5601 | – |
| Jaeger | http://localhost:16686 | – |

## 6. Demo script (about 10 minutes)

**Step 1 – Everything is up (1 min).**
Prometheus → *Status → Targets*: every job is UP. Grafana → *Dashboards → CodeGuardian AI → Containers*:
all services green, CPU/memory per container ("like kubectl get pods / kubectl top").

**Step 2 – Run a scan and get its trace id (1 min).**
```powershell
$h = @{ "X-API-Key" = "local-dev-key" }   # API_KEY from .env; use your ORCHESTRATOR_PORT below if not 8080
$r = Invoke-RestMethod -Method Post http://localhost:8080/scans -Headers $h -ContentType application/json -Body '{"repo_url":"/repos/seeded_repo"}'
$r
```
Point at `trace_id` in the response. Then `Invoke-RestMethod http://localhost:8080/scans/$($r.scan_id) -Headers $h` until it is `completed`.

**Step 3 – Follow the trace (2 min).**
Jaeger → paste the trace id in the search box (top) → one timeline: orchestrator → scanner-agent → analysis-mcp/repo-mcp →
validator-agent → report-agent → report-validator-agent. Show which step took the longest.

**Step 4 – Same trace id in the logs (2 min).**
Kibana → Discover → data view *CodeGuardian logs* → query `trace_id : "<id>"`. Every service's lines for this
scan appear, in order. Open one line: `service`, `level`, `event_name`, `scan_id`, `trace_id`.
Saved searches: *CodeGuardian - errors*, *CodeGuardian - scan events*.

**Step 5 – Metrics (2 min).**
Grafana → *CodeGuardian AI - Overview*: requests/s, error rate, p95 latency, scans per hour, PR decisions,
validator results. Last row: scan events with `trace_id` (expand a line, click the trace id → opens Jaeger).
Prometheus → Graph: `cg_scans_total`, `rate(http_requests_total[5m])`.

**Step 6 – Alert to Slack (2 min).**
```powershell
docker compose stop scanner-agent
```
Prometheus → *Alerts*: `ServiceDown` goes *pending* then *firing* (~30–60 s). Alertmanager UI shows it; Slack gets
🔴 FIRING. Grafana Containers dashboard shows the service red.
```powershell
docker compose start scanner-agent
```
~1 min later Slack gets 🟢 RESOLVED.

**Step 7 – Application alert with the trace id (optional, 1 min).**
While scanner-agent is stopped, start another scan (step 2). It fails closed; Slack gets *CodeGuardian scan FAILED*
with the trace id and two links. Click *Open trace in Jaeger*: the failing call is red.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| Kibana has no data view / no logs | `docker compose logs kibana-setup` (it waits for Kibana); `docker compose restart kibana-setup` |
| No traces in Jaeger | containers need `OTEL_EXPORTER_OTLP_ENDPOINT` (set in docker-compose.yml); rebuild after code changes |
| No Slack messages | `SLACK_WEBHOOK_URL` in `.env`, then `docker compose up -d alertmanager orchestrator`; `docker compose logs alertmanager` |
| Elasticsearch exits | Linux: `sudo sysctl -w vm.max_map_count=262144`; give Docker more memory |
| node-exporter fails on Docker Desktop | expected on Windows (it measures a Linux host); everything else works. On the Azure VM it works |
| Kibana shows no CodeGuardian logs | the app services must use the `json-file` log driver (set in `x-common` in docker-compose.yml); Filebeat cannot read Docker's `local` driver |
| `port is already allocated` for the orchestrator | another app uses 8080: set `ORCHESTRATOR_PORT` (and `PUBLIC_BASE_URL`) in `.env` |
| `GET /scans/<id>` returns 500, logs show `Failed to resolve ...documents.azure.com` | the Azure resources in `.env` are gone: use `docker-compose.local.yml` (section 5) |
