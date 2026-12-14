"""Phase 11B (optional track): the PR Gate Agent with Microsoft Agent Framework.

Not used by the deployed pipeline. Run it locally to compare MAF with the
LangGraph implementation and write the one-page comparison
(docs/MAF_VS_LANGGRAPH.md).

    pip install agent-framework --pre
    python -m services.pr_gate_agent.maf_gate --owner me --repo demo --pr 3 --sha <head-sha> --findings findings.json

The decision is still made by common.gate_policy (code, not the LLM). The MAF
agent only writes the review text and calls the github-mcp tools. MAF is
evolving quickly: check class names against the current getting-started guide
and record the version you used.
"""
from __future__ import annotations

import argparse
import asyncio
import json

from common.config import get_settings
from common.gate_policy import decide

INSTRUCTIONS = """You are the CodeGuardian PR Gate Agent. You receive a decision that was
already made by policy code and the findings behind it. Do not change the decision.
1. Call update_check_run with conclusion 'failure' for BLOCK, else 'success'.
2. Call submit_review with REQUEST_CHANGES for BLOCK, else APPROVE, and a short body with
   counts by severity and the blocking findings."""


async def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--owner", required=True)
    p.add_argument("--repo", required=True)
    p.add_argument("--pr", type=int, required=True)
    p.add_argument("--sha", required=True)
    p.add_argument("--findings", required=True, help="JSON file with validated findings")
    a = p.parse_args()

    from agent_framework import ChatAgent, MCPStreamableHTTPTool
    from agent_framework.azure import AzureOpenAIChatClient
    from azure.identity import AzureCliCredential

    s = get_settings()
    findings = json.load(open(a.findings, encoding="utf-8"))
    decision = decide(findings)
    client = AzureOpenAIChatClient(endpoint=s.aoai_endpoint, deployment_name=s.chat_deployment,
                                   credential=AzureCliCredential())
    async with MCPStreamableHTTPTool(name="github", url=s.github_mcp_url) as github_tools:
        agent = ChatAgent(chat_client=client, name="pr-gate", instructions=INSTRUCTIONS, tools=github_tools)
        result = await agent.run(json.dumps({
            "owner": a.owner, "repo": a.repo, "number": a.pr, "head_sha": a.sha,
            "decision": decision, "findings": findings[:30]}))
    print(result.text)


if __name__ == "__main__":
    asyncio.run(main())
