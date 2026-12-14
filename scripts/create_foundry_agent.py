"""Phase 11A: create the Report Validation Agent in Foundry Agent Service.

    python scripts/create_foundry_agent.py --endpoint https://<resource>.services.ai.azure.com/api/projects/<project> --model <deployment>

Prints the agent id. Then re-run infra/deploy.ps1 with
-FoundryProjectEndpoint <endpoint> -FoundryAgentId <id>.
Uses your `az login` identity (needs the Azure AI User role on the project).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from services.report_validator_agent.agent import CHECKLIST  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--endpoint", required=True, help="Foundry project endpoint")
    ap.add_argument("--model", required=True, help="model deployment name inside the Foundry project")
    ap.add_argument("--name", default="report-validator")
    a = ap.parse_args()

    from azure.ai.projects import AIProjectClient
    from azure.identity import AzureCliCredential

    project = AIProjectClient(endpoint=a.endpoint, credential=AzureCliCredential())
    agent = project.agents.create_agent(model=a.model, name=a.name, instructions=CHECKLIST)
    print(f"Created agent {agent.name}: {agent.id}")
    print(f"\nNext: .\\infra\\deploy.ps1 -SkipBuild -FoundryProjectEndpoint {a.endpoint} -FoundryAgentId {agent.id}")


if __name__ == "__main__":
    main()
