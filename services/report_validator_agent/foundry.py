"""Call the Report Validation Agent hosted on Foundry Agent Service (Phase 11A).

Create the agent once (see docs/FOUNDRY_SETUP.md), then set
FOUNDRY_PROJECT_ENDPOINT and FOUNDRY_AGENT_ID.

The Foundry SDKs move fast: this uses azure-ai-projects 1.x with the
azure-ai-agents threads/messages/runs API. If your SDK version differs, adapt
this one function; the rest of the agent does not change, and any failure
falls back to Azure OpenAI.
"""
from __future__ import annotations

from common.config import get_credential, get_settings


def ask_agent(prompt: str) -> str:
    from azure.ai.projects import AIProjectClient

    s = get_settings()
    project = AIProjectClient(endpoint=s.foundry_project_endpoint, credential=get_credential())
    agents = project.agents
    thread = agents.threads.create()
    agents.messages.create(thread_id=thread.id, role="user", content=prompt)
    run = agents.runs.create_and_process(thread_id=thread.id, agent_id=s.foundry_agent_id)
    if str(getattr(run, "status", "")).lower().endswith("failed"):
        raise RuntimeError(f"Foundry run failed: {getattr(run, 'last_error', '')}")
    reply = ""
    for m in agents.messages.list(thread_id=thread.id, order="desc"):
        if str(m.role).lower().endswith("assistant") and getattr(m, "text_messages", None):
            reply = m.text_messages[-1].text.value
            break  # list() returns newest first
    try:
        agents.threads.delete(thread.id)
    except Exception:
        pass
    if not reply:
        raise RuntimeError("Foundry agent returned no text")
    return reply
