"""GitHub webhook handling: HMAC verification, event filter, de-duplication."""
from __future__ import annotations

import hashlib
import hmac
from collections import OrderedDict

PR_ACTIONS = {"opened", "synchronize", "reopened"}


def verify_signature(secret: str, body: bytes, header: str) -> bool:
    if not secret or not header:
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(header, expected)


class DeliveryDeduper:
    """Remembers recent X-GitHub-Delivery ids so retried deliveries are ignored."""

    def __init__(self, size: int = 2000):
        self.size = size
        self.seen: OrderedDict[str, None] = OrderedDict()

    def first_time(self, delivery_id: str) -> bool:
        if not delivery_id:
            return True
        if delivery_id in self.seen:
            return False
        self.seen[delivery_id] = None
        if len(self.seen) > self.size:
            self.seen.popitem(last=False)
        return True


def parse_pull_request(payload: dict) -> dict | None:
    if payload.get("action") not in PR_ACTIONS or "pull_request" not in payload:
        return None
    pr = payload["pull_request"]
    repo = payload["repository"]
    return {
        "owner": repo["owner"]["login"], "repo": repo["name"], "number": pr["number"],
        "head_sha": pr["head"]["sha"], "clone_url": repo["clone_url"], "full_name": repo["full_name"],
        "title": pr.get("title", ""),
    }
