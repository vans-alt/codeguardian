"""Azure OpenAI clients (LangChain). Returns None when no endpoint is configured,
so the whole pipeline still runs in 'tools only' mode for local testing."""
from __future__ import annotations

from functools import lru_cache

from .config import get_credential, get_settings

SCOPE = "https://cognitiveservices.azure.com/.default"


def _auth_kwargs() -> dict:
    s = get_settings()
    if s.aoai_api_key:
        return {"api_key": s.aoai_api_key}
    from azure.identity import get_bearer_token_provider

    return {"azure_ad_token_provider": get_bearer_token_provider(get_credential(), SCOPE)}


@lru_cache
def get_chat_model():
    s = get_settings()
    if not s.aoai_endpoint:
        return None
    from langchain_openai import AzureChatOpenAI

    kw = dict(azure_endpoint=s.aoai_endpoint, azure_deployment=s.chat_deployment,
              api_version=s.aoai_api_version, max_retries=5, timeout=120, **_auth_kwargs())
    if s.chat_temperature.lower() not in ("", "none"):  # reasoning models (gpt-5.x) reject temperature
        kw["temperature"] = float(s.chat_temperature)
    if s.reasoning_effort:  # only for reasoning models: low keeps latency and cost down
        kw["reasoning_effort"] = s.reasoning_effort
    return AzureChatOpenAI(**kw)


@lru_cache
def get_embeddings():
    s = get_settings()
    if not s.aoai_endpoint:
        return None
    from langchain_openai import AzureOpenAIEmbeddings

    return AzureOpenAIEmbeddings(azure_endpoint=s.aoai_endpoint, azure_deployment=s.embed_deployment,
                                 api_version=s.aoai_api_version, **_auth_kwargs())


def structured(model_cls):
    """Chat model that must answer with an instance of model_cls."""
    llm = get_chat_model()
    if llm is None:
        return None
    return llm.with_structured_output(model_cls, method="function_calling")
