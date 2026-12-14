"""Phase 4: build the Azure AI Search knowledge index from rag/data/*.md.

    python -m rag.ingest            # create/update the index and upload chunks
    python -m rag.ingest --test     # run the 10 retrieval test questions

Uses your `az login` identity (needs Search Service Contributor + Search Index
Data Contributor) or SEARCH_API_KEY, and the Azure OpenAI embedding deployment.
Add your own documents to rag/data with the same front matter and re-run.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

from common.config import get_credential, get_settings
from common.llm import get_embeddings
from common.rag import DATA_DIR, chunk_document, retrieve

TEST_QUESTIONS = [
    ("How should SQL queries be built safely in Python?", "CWE-89"),
    ("Is it safe to call subprocess with shell=True?", "CWE-78"),
    ("Where should API keys and passwords be stored?", "CWE-798"),
    ("Can I unpickle data received from users?", "CWE-502"),
    ("Is MD5 acceptable for password hashing?", "CWE-327"),
    ("How do I load YAML configuration safely?", "CWE-502"),
    ("How should files be closed to avoid resource leaks?", "CWE-772"),
    ("What should I do with a dependency that has a known CVE?", "CWE-1104"),
    ("How should exceptions be handled in our services?", "ORG"),
    ("How do I avoid dividing by zero on empty lists?", "CWE-369"),
]


def _index_client():
    from azure.core.credentials import AzureKeyCredential
    from azure.search.documents.indexes import SearchIndexClient

    s = get_settings()
    cred = AzureKeyCredential(s.search_api_key) if s.search_api_key else get_credential()
    return SearchIndexClient(s.search_endpoint, cred)


def create_index() -> None:
    from azure.search.documents.indexes.models import (
        HnswAlgorithmConfiguration, SearchableField, SearchField, SearchFieldDataType, SearchIndex,
        SimpleField, VectorSearch, VectorSearchProfile)

    s = get_settings()
    fields = [
        SimpleField(name="id", type=SearchFieldDataType.String, key=True),
        SearchableField(name="content", type=SearchFieldDataType.String),
        SearchField(name="content_vector", type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
                    searchable=True, vector_search_dimensions=s.embed_dimensions, vector_search_profile_name="hnsw-profile"),
        SimpleField(name="source", type=SearchFieldDataType.String, filterable=True),
        SearchableField(name="topic", type=SearchFieldDataType.String),
        SimpleField(name="language", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="cwe_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="owasp_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="mandatory", type=SearchFieldDataType.Boolean, filterable=True),
    ]
    vs = VectorSearch(algorithms=[HnswAlgorithmConfiguration(name="hnsw")],
                      profiles=[VectorSearchProfile(name="hnsw-profile", algorithm_configuration_name="hnsw")])
    _index_client().create_or_update_index(SearchIndex(name=s.search_index, fields=fields, vector_search=vs))
    print(f"index '{s.search_index}' ready")


def upload() -> int:
    from common.rag import _search_client

    emb = get_embeddings()
    if emb is None:
        sys.exit("AOAI_ENDPOINT is not set: embeddings are required for ingestion")
    chunks = []
    for p in sorted(Path(DATA_DIR).glob("*.md")):
        chunks.extend(chunk_document(p.read_text(encoding="utf-8"), p.stem))
    for i in range(0, len(chunks), 16):
        batch = chunks[i:i + 16]
        vectors = emb.embed_documents([c["content"] for c in batch])
        docs = [{**c, "id": hashlib.sha1(f"{c['source']}|{c['topic']}|{c['content'][:200]}".encode()).hexdigest(),
                 "content_vector": v} for c, v in zip(batch, vectors)]
        _search_client().upload_documents(docs)
        print(f"uploaded {i + len(batch)}/{len(chunks)}")
    return len(chunks)


def run_tests() -> None:
    ok = 0
    for q, expected in TEST_QUESTIONS:
        hits = retrieve(q, "python", k=4)
        good = any(expected in (h.get("cwe_id") or "") or expected in h["content"] or
                   (expected == "ORG" and "org" in (h.get("source") or "")) for h in hits)
        ok += good
        print(f"[{'PASS' if good else 'FAIL'}] {q} -> {[h['source'] for h in hits]}")
    print(f"\nRetrieval: {ok}/{len(TEST_QUESTIONS)} relevant (checkpoint target: 9/10)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", action="store_true", help="only run the retrieval test questions")
    a = ap.parse_args()
    if not a.test:
        if not get_settings().search_endpoint:
            sys.exit("SEARCH_ENDPOINT is not set (see .env.example)")
        create_index()
        print(f"{upload()} chunks indexed")
    run_tests()
