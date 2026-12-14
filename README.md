# CodeGuardian AI

Agentic code review, vulnerability scanning and pull-request security gate on Microsoft Azure.
A team of agents scans a repository, confirms each finding against the real code, writes an
HTML/PDF/JSON report, checks the report for hallucinations, and approves or blocks pull requests.

**Start here on Windows: [docs/WINDOWS_DEPLOYMENT.md](docs/WINDOWS_DEPLOYMENT.md)** (setup, local test, Azure deploy, GitHub, Foundry, demo).

## Architecture

```
 GitHub PR webhook ─┐                       ┌──────────── Azure Container Apps environment ─────────────┐
 POST /scans ───────┼──► Orchestrator (LangGraph, external ingress)                                     │
                    │      │  A2A (JSON-RPC message/send, agent cards)                                  │
                    │      ├──► Scanner Agent ──────┐   MCP (streamable HTTP)                          │
                    │      ├──► Code Validation Agent ├──► repo-mcp     (clone, read, search, check)     │
                    │      ├──► Report Generator Agent│   analysis-mcp (Semgrep, Bandit, pip-audit,     │
                    │      ├──► Report Validation Agent    Gitleaks, Ruff)                             │
                    │      └──► PR Gate Agent ────────┴──► github-mcp   (PR files, checks, reviews)     │
                    └────────────────────────────────────────────────────────────────────────────────────┘
   Azure OpenAI (chat + embeddings) · Azure AI Search (RAG: OWASP, CWE, standards) · Cosmos DB (memory,
   runs, feedback, overrides) · Blob Storage (reports) · Key Vault + managed identity · App Insights
   Foundry Agent Service (optional host for the Report Validation Agent) · ACR (images)
```

Workflow (`services/orchestrator/graph.py`): `prepare_repo → scan (fan-out per file group) → validate_findings →
build_report → validate_report → publish | decide_pr → publish → human_review (interrupt)`; a report with
defects is rebuilt up to 2 times, then the run **fails closed**. The approve/block decision is plain code
(`common/gate_policy.py`), never the LLM.

## Repository layout (Appendix A)

| Path | What it is |
|---|---|
| `common/` | Finding schema, config, A2A client/server, MCP client, RAG retrieval, memory (Cosmos), storage (Blob), gate policy |
| `mcp_servers/repo_mcp` | Read-only repo tools with path-traversal protection |
| `mcp_servers/analysis_mcp` | Static analysers normalised to the Finding schema (+ bundled Semgrep rules) |
| `mcp_servers/github_mcp` | PR files/diff, check runs, reviews, comments (GitHub App or PAT) |
| `services/scanner_agent` | LangChain + RAG reviewer on top of tool evidence |
| `services/validator_agent` | Evidence check, memory suppression, LLM verdict |
| `services/report_agent` | HTML/PDF/JSON report (Jinja2 + xhtml2pdf) |
| `services/report_validator_agent` | Mechanical checks in Python + judgement on Foundry Agent Service or Azure OpenAI |
| `services/pr_gate_agent` | Gate policy, check run + annotations + review; `maf_gate.py` = Microsoft Agent Framework track |
| `services/orchestrator` | FastAPI API, webhook, LangGraph workflow |
| `rag/` | Knowledge documents and `ingest.py` for Azure AI Search |
| `evaluation/` | Seeded vulnerable repo, ground truth (27 defects), `evaluate.py` (precision/recall/F1) |
| `infra/` | `deploy.ps1` (one-command Azure deployment), `cleanup.ps1` |
| `scripts/` | `local_scan.py` (whole pipeline in one process), `create_foundry_agent.py` |
| `tests/` | 26 offline tests (gate, path safety, webhook signature, validators, LLM paths with a fake model, full workflow) |

## Quick start (local, no Azure)

```powershell
py -3.12 -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
Copy-Item .env.example .env
python -m pytest
python scripts\local_scan.py evaluation\seeded_repo
python -m evaluation.evaluate data\reports\<scan_id>\report.json
```

Tools-only result on the seeded repo (no LLM): **precision 100%, recall 85%** (vulnerabilities 11/11).
The LLM reviewer adds the logic bugs static tools miss (off-by-one, None handling, division by zero).

## Deploy to Azure

```powershell
az login
.\infra\deploy.ps1
```

See the Windows guide for the GitHub App, RAG ingestion, Foundry agent and the demo script.

## API

| Method | Path | Auth |
|---|---|---|
| POST | `/scans` `{"repo_url", "ref"}` | `X-API-Key` |
| GET | `/scans/{scan_id}` | `X-API-Key` |
| GET | `/reports/{scan_id}/report.html\|pdf\|json` | scan id (unguessable UUID) |
| POST | `/webhooks/github` | HMAC `X-Hub-Signature-256` |
| POST | `/feedback` `{"repo", "fingerprint", "decision", "user", "reason"}` | `X-API-Key` |
| POST | `/overrides` `{"scan_id", "user", "reason"}` | `X-API-Key` |

Interactive docs: `https://<orchestrator>/docs`.

## Design notes and limits

- Static analysers produce the evidence; the LLM explains, prioritises and validates. Every finding's
  path, lines and snippet are checked against the real file before it reaches a report.
- Repository text is treated as data in every prompt; the gate decision is deterministic code.
- A2A here is a small dependency-free implementation of the A2A JSON-RPC `message/send` flow and agent
  cards (`common/a2a.py`); agents only expose async skill functions, so the official `a2a-sdk` can replace it.
- LangGraph checkpoints use `MemorySaver`, so the orchestrator runs with one replica. For durable
  checkpoints switch to `langgraph-checkpoint-postgres`.
- MCP SDK is pinned to 1.x (the FastMCP API in the project guide). MCP 2.x renamed it to `MCPServer`.
- Container Apps ingress times out a single request at 240 s. Keep `MAX_LLM_FILES` moderate for large repos.
