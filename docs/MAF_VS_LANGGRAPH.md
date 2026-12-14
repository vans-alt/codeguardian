# LangGraph vs Microsoft Agent Framework (Phase 11B comparison - fill in)

Record the versions you used: LangGraph `____`, agent-framework `____`.

| Aspect | LangGraph (services/orchestrator/graph.py) | Microsoft Agent Framework (services/pr_gate_agent/maf_gate.py) |
|---|---|---|
| Lines of code for the PR gate flow | | |
| State handling | Typed `ScanState`, reducers for fan-out (`operator.add`) | |
| Conditional routing / retries | `add_conditional_edges`, retry counter in state | |
| Human-in-the-loop | `interrupt()` in `human_review`, resumed with `Command(resume=...)` from `POST /overrides` | |
| Checkpointing | `MemorySaver` (swap for Postgres/SQLite for durability) | |
| Tools / MCP | Called through `common.tools` (MCP client) | `MCPStreamableHTTPTool` |
| Observability | OpenTelemetry via Application Insights | |
| Deployment | Container App | |
| What I would choose and why | | |

## Notes
- The approve/block decision is the same deterministic `common.gate_policy.decide` in both tracks.
- Keep this to one page.
