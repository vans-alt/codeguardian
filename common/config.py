"""Configuration loader.

Every setting comes from an environment variable (see .env.example and
Appendix B of the project guide). Nothing secret is ever hard-coded.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache

try:  # .env is optional and only used for local development
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass


def _s(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


def _i(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _b(name: str, default: bool = False) -> bool:
    v = os.getenv(name)
    if v is None or v.strip() == "":
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    # Azure OpenAI
    aoai_endpoint: str
    aoai_api_key: str
    aoai_api_version: str
    chat_deployment: str
    embed_deployment: str
    chat_temperature: str
    reasoning_effort: str
    embed_dimensions: int
    # Azure AI Search
    search_endpoint: str
    search_index: str
    search_api_key: str
    # Cosmos DB and Blob Storage
    cosmos_endpoint: str
    cosmos_db: str
    cosmos_key: str
    blob_account_url: str
    blob_connection_string: str
    report_container: str
    # GitHub
    webhook_secret: str
    github_app_id: str
    github_private_key: str
    github_token: str
    git_token: str
    # MCP endpoints
    repo_mcp_url: str
    analysis_mcp_url: str
    github_mcp_url: str
    # A2A endpoints
    scanner_a2a_url: str
    validator_a2a_url: str
    report_a2a_url: str
    report_validator_a2a_url: str
    prgate_a2a_url: str
    a2a_shared_token: str
    # Foundry
    foundry_project_endpoint: str
    foundry_agent_id: str
    # Limits
    max_files: int
    max_llm_files: int
    max_tokens_per_file: int
    scan_timeout_seconds: int
    a2a_timeout_seconds: int
    llm_concurrency: int
    max_report_retries: int
    # Orchestrator
    api_key: str
    public_base_url: str
    human_review_enabled: bool
    # Local development
    local_inprocess: bool
    local_data_dir: str
    allow_local_repos: bool
    work_dir: str


@lru_cache
def get_settings() -> Settings:
    return Settings(
        aoai_endpoint=_s("AOAI_ENDPOINT"),
        aoai_api_key=_s("AOAI_API_KEY"),
        aoai_api_version=_s("AOAI_API_VERSION", "2025-04-01-preview"),
        chat_deployment=_s("CHAT_DEPLOYMENT", "chat"),
        embed_deployment=_s("EMBED_DEPLOYMENT", "embed"),
        chat_temperature=_s("CHAT_TEMPERATURE", "none"),
        reasoning_effort=_s("CHAT_REASONING_EFFORT"),
        embed_dimensions=_i("EMBED_DIMENSIONS", 1536),
        search_endpoint=_s("SEARCH_ENDPOINT"),
        search_index=_s("SEARCH_INDEX", "security-knowledge"),
        search_api_key=_s("SEARCH_API_KEY"),
        cosmos_endpoint=_s("COSMOS_ENDPOINT"),
        cosmos_db=_s("COSMOS_DB", "codeguardian"),
        cosmos_key=_s("COSMOS_KEY"),
        blob_account_url=_s("BLOB_ACCOUNT_URL"),
        blob_connection_string=_s("BLOB_CONNECTION_STRING"),
        report_container=_s("REPORT_CONTAINER", "reports"),
        webhook_secret=_s("WEBHOOK_SECRET"),
        github_app_id=_s("GITHUB_APP_ID"),
        github_private_key=os.getenv("GITHUB_PRIVATE_KEY", "").replace("\\n", "\n").strip(),
        github_token=_s("GITHUB_TOKEN"),
        git_token=_s("GIT_TOKEN") or _s("GITHUB_TOKEN"),
        repo_mcp_url=_s("REPO_MCP_URL", "http://localhost:8101/mcp"),
        analysis_mcp_url=_s("ANALYSIS_MCP_URL", "http://localhost:8102/mcp"),
        github_mcp_url=_s("GITHUB_MCP_URL", "http://localhost:8103/mcp"),
        scanner_a2a_url=_s("SCANNER_A2A_URL", "http://localhost:8201"),
        validator_a2a_url=_s("VALIDATOR_A2A_URL", "http://localhost:8202"),
        report_a2a_url=_s("REPORT_A2A_URL", "http://localhost:8203"),
        report_validator_a2a_url=_s("REPORT_VALIDATOR_A2A_URL", "http://localhost:8204"),
        prgate_a2a_url=_s("PRGATE_A2A_URL", "http://localhost:8205"),
        a2a_shared_token=_s("A2A_SHARED_TOKEN"),
        foundry_project_endpoint=_s("FOUNDRY_PROJECT_ENDPOINT"),
        foundry_agent_id=_s("FOUNDRY_AGENT_ID"),
        max_files=_i("MAX_FILES", 400),
        max_llm_files=_i("MAX_LLM_FILES", 15),
        max_tokens_per_file=_i("MAX_TOKENS_PER_FILE", 6000),
        scan_timeout_seconds=_i("SCAN_TIMEOUT_SECONDS", 900),
        a2a_timeout_seconds=_i("A2A_TIMEOUT_SECONDS", 230),
        llm_concurrency=_i("LLM_CONCURRENCY", 4),
        max_report_retries=_i("MAX_REPORT_RETRIES", 2),
        api_key=_s("API_KEY"),
        public_base_url=_s("PUBLIC_BASE_URL", "http://localhost:8080").rstrip("/"),
        human_review_enabled=_b("HUMAN_REVIEW_ENABLED", True),
        local_inprocess=_b("LOCAL_INPROCESS", False),
        local_data_dir=_s("LOCAL_DATA_DIR", "./data"),
        allow_local_repos=_b("ALLOW_LOCAL_REPOS", False),
        work_dir=_s("WORK_DIR", "/work" if os.name != "nt" else "./work"),
    )


@lru_cache
def get_credential():
    """DefaultAzureCredential: managed identity in Azure, `az login` on a laptop.

    In Container Apps the user-assigned identity is selected through the
    AZURE_CLIENT_ID environment variable set by the deployment script.
    """
    from azure.identity import DefaultAzureCredential

    return DefaultAzureCredential(exclude_interactive_browser_credential=True)
