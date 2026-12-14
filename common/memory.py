"""Long-term memory (section 4.5): findings history, feedback, runs and overrides.

Cosmos DB (containers findings, feedback, runs; partition key /repo) in Azure,
JSON files under LOCAL_DATA_DIR in development.
"""
from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path

from .config import get_credential, get_settings

CONTAINERS = ("findings", "feedback", "runs")
FEEDBACK_DECISIONS = {"false_positive", "accepted_risk", "fixed"}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _doc_id(*parts: str) -> str:
    return hashlib.sha1("|".join(parts).encode()).hexdigest()


class _FileBackend:
    _lock = threading.Lock()

    def __init__(self, root: str):
        self.root = Path(root).resolve() / "memory"
        self.root.mkdir(parents=True, exist_ok=True)

    def _load(self, c: str) -> dict:
        p = self.root / f"{c}.json"
        return json.loads(p.read_text()) if p.exists() else {}

    def upsert(self, c: str, item: dict) -> None:
        with self._lock:
            data = self._load(c)
            data[item["id"]] = item
            (self.root / f"{c}.json").write_text(json.dumps(data, indent=1, default=str))

    def by_repo(self, c: str, repo: str) -> list[dict]:
        return [d for d in self._load(c).values() if d.get("repo") == repo]

    def get(self, c: str, item_id: str) -> dict | None:
        return self._load(c).get(item_id)


class _CosmosBackend:
    def __init__(self):
        from azure.cosmos import CosmosClient

        s = get_settings()
        client = CosmosClient(s.cosmos_endpoint, credential=s.cosmos_key or get_credential())
        if s.cosmos_key:
            # key access may create what is missing (Entra ID data roles cannot)
            from azure.cosmos import PartitionKey

            db = client.create_database_if_not_exists(s.cosmos_db)
            for name in CONTAINERS:
                db.create_container_if_not_exists(id=name, partition_key=PartitionKey(path="/repo"))
        else:
            db = client.get_database_client(s.cosmos_db)
        self.c = {name: db.get_container_client(name) for name in CONTAINERS}

    def upsert(self, c: str, item: dict) -> None:
        self.c[c].upsert_item(json.loads(json.dumps(item, default=str)))

    def by_repo(self, c: str, repo: str) -> list[dict]:
        return list(self.c[c].query_items("SELECT * FROM c WHERE c.repo = @r",
                                          parameters=[{"name": "@r", "value": repo}], partition_key=repo))

    def get(self, c: str, item_id: str) -> dict | None:
        items = list(self.c[c].query_items("SELECT * FROM c WHERE c.id = @id",
                                           parameters=[{"name": "@id", "value": item_id}],
                                           enable_cross_partition_query=True))
        return items[0] if items else None


class MemoryStore:
    def __init__(self):
        s = get_settings()
        self.b = _CosmosBackend() if s.cosmos_endpoint else _FileBackend(s.local_data_dir)

    # ---- findings history ---------------------------------------------------
    def open_fingerprints(self, repo: str) -> list[str]:
        return [d["fingerprint"] for d in self.b.by_repo("findings", repo) if d.get("state") == "open"]

    def record_full_scan(self, repo: str, scan_id: str, findings: list[dict]) -> list[dict]:
        """Store this scan's findings; returns findings that were open before and are now gone (fixed)."""
        current = {f["fingerprint"]: f for f in findings}
        fixed = []
        for d in self.b.by_repo("findings", repo):
            if d.get("state") == "open" and d["fingerprint"] not in current:
                d.update(state="fixed", fixed_in=scan_id, updated_at=now_iso())
                self.b.upsert("findings", d)
                fixed.append(d)
        for fp, f in current.items():
            doc_id = _doc_id(repo, fp)
            prev = self.b.get("findings", doc_id) if hasattr(self.b, "get") else None
            self.b.upsert("findings", {
                "id": doc_id, "repo": repo, "fingerprint": fp, "state": "open",
                "first_seen": (prev or {}).get("first_seen", scan_id), "last_seen": scan_id,
                "title": f.get("title"), "file_path": f.get("file_path"), "severity": f.get("severity"),
                "category": f.get("category"), "rule_id": f.get("rule_id"), "updated_at": now_iso(),
            })
        return fixed

    # ---- developer feedback -------------------------------------------------
    def add_feedback(self, repo: str, fingerprint: str, decision: str, user: str, reason: str) -> dict:
        if decision not in FEEDBACK_DECISIONS:
            raise ValueError(f"decision must be one of {sorted(FEEDBACK_DECISIONS)}")
        doc = {"id": _doc_id(repo, "fb", fingerprint), "type": "feedback", "repo": repo, "fingerprint": fingerprint,
               "decision": decision, "user": user, "reason": reason, "at": now_iso()}
        self.b.upsert("feedback", doc)
        return doc

    def feedback_map(self, repo: str) -> dict[str, dict]:
        return {d["fingerprint"]: d for d in self.b.by_repo("feedback", repo) if d.get("type") == "feedback"}

    # ---- runs and overrides -------------------------------------------------
    def save_run(self, run: dict) -> None:
        self.b.upsert("runs", {**run, "id": run["scan_id"], "updated_at": now_iso()})

    def get_run(self, scan_id: str) -> dict | None:
        return self.b.get("runs", scan_id)

    def save_override(self, repo: str, scan_id: str, user: str, reason: str) -> dict:
        doc = {"id": _doc_id(repo, "override", scan_id), "type": "override", "repo": repo, "scan_id": scan_id,
               "user": user, "reason": reason, "at": now_iso()}
        self.b.upsert("feedback", doc)
        return doc
