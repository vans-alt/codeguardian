"""RAG: chunking shared with rag/ingest.py, and retrieval (section 4.6).

Hybrid search (keyword + vector) on Azure AI Search when configured; a small
keyword search over rag/data otherwise, so development works offline.
"""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

from .config import get_credential, get_settings

DATA_DIR = Path(__file__).resolve().parent.parent / "rag" / "data"
_CWE = re.compile(r"CWE-\d+")
_OWASP = re.compile(r"A\d{2}:2021")


def parse_front_matter(text: str) -> tuple[dict, str]:
    meta: dict = {}
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end != -1:
            for line in text[3:end].strip().splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    meta[k.strip()] = v.strip()
            text = text[end + 4:]
    return meta, text


def chunk_document(text: str, source: str, max_chars: int = 2800, overlap: int = 350) -> list[dict]:
    """Heading-based chunks (~500-800 tokens) with ~12% overlap, keeping metadata."""
    meta, body = parse_front_matter(text)
    sections = re.split(r"\n(?=#{1,3} )", "\n" + body)
    chunks: list[dict] = []
    for sec in sections:
        sec = sec.strip()
        if not sec:
            continue
        heading = sec.splitlines()[0].lstrip("# ").strip()
        start = 0
        while start < len(sec):
            piece = sec[start:start + max_chars]
            cwes = sorted(set(_CWE.findall(piece)))
            owasps = sorted(set(_OWASP.findall(piece)))
            chunks.append({
                "content": piece if start == 0 else f"{heading}\n{piece}",
                "source": meta.get("source", source),
                "topic": heading[:200],
                "language": meta.get("language", "any"),
                "cwe_id": cwes[0] if cwes else "",
                "owasp_id": owasps[0] if owasps else "",
                "mandatory": meta.get("mandatory", "false").lower() == "true",
            })
            if start + max_chars >= len(sec):
                break
            start += max_chars - overlap
    return chunks


@lru_cache
def _local_chunks() -> list[dict]:
    out: list[dict] = []
    for p in sorted(DATA_DIR.glob("*.md")):
        out.extend(chunk_document(p.read_text(encoding="utf-8"), p.stem))
    return out


def _tokens(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]+(?:-[0-9]+)?", text.lower()) if len(t) > 2}


def _local_retrieve(query: str, language: str | None, k: int) -> list[dict]:
    q = _tokens(query)
    scored = []
    for c in _local_chunks():
        if language and c["language"] not in ("any", language):
            continue
        score = len(q & _tokens(c["content"]))
        if c["cwe_id"] and c["cwe_id"].lower() in query.lower():
            score += 10
        if score:
            scored.append((score, c))
    scored.sort(key=lambda x: -x[0])
    return [c for _, c in scored[:k]]


@lru_cache
def _search_client():
    from azure.core.credentials import AzureKeyCredential
    from azure.search.documents import SearchClient

    s = get_settings()
    cred = AzureKeyCredential(s.search_api_key) if s.search_api_key else get_credential()
    return SearchClient(s.search_endpoint, s.search_index, cred)


def retrieve(query: str, language: str | None = None, k: int = 5) -> list[dict]:
    """Return passages: [{content, source, topic, cwe_id, owasp_id}]."""
    s = get_settings()
    if not s.search_endpoint:
        return _local_retrieve(query, language, k)
    from azure.search.documents.models import VectorizedQuery

    from .llm import get_embeddings

    vector_queries = []
    emb = get_embeddings()
    if emb is not None:
        vector_queries = [VectorizedQuery(vector=emb.embed_query(query), k_nearest_neighbors=k, fields="content_vector")]
    flt = f"language eq '{language}' or language eq 'any'" if language and re.fullmatch(r"[a-z]+", language) else None
    results = _search_client().search(search_text=query, vector_queries=vector_queries or None, filter=flt, top=k,
                                      select=["content", "source", "topic", "cwe_id", "owasp_id"])
    return [{key: r.get(key) for key in ("content", "source", "topic", "cwe_id", "owasp_id")} for r in results]


def format_passages(passages: list[dict], max_chars: int = 1200) -> str:
    return "\n\n".join(f"[{p['source']}] {p.get('topic', '')}\n{p['content'][:max_chars]}" for p in passages)
