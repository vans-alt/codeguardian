import hashlib
import hmac
import json

import pytest

from common.models import Finding
from common.security import UnsafePathError, mask_secret, safe_join
from services.orchestrator.webhook import DeliveryDeduper, parse_pull_request, verify_signature


def test_finding_validates_sample_json():
    sample = {"category": "vulnerability", "severity": "critical", "title": "SQL injection",
              "file_path": "app/db/users.py", "start_line": 42, "end_line": 47,
              "evidence": "query = \"SELECT * FROM users WHERE name = '%s'\" % name",
              "explanation": "User input in SQL", "cwe": "CWE-89", "suggested_fix": "Use parameters"}
    f = Finding(**sample)
    assert f.cwe == "CWE-89" and len(f.fingerprint()) == 24


def test_fingerprint_ignores_whitespace():
    a = Finding(category="bug", severity="minor", title="t", file_path="a.py", start_line=1, end_line=1, evidence="x =  1")
    b = Finding(category="bug", severity="minor", title="t", file_path="a.py", start_line=9, end_line=9, evidence="x = 1")
    assert a.fingerprint() == b.fingerprint()


@pytest.mark.parametrize("bad", ["../etc/passwd", "a/../../x", "/etc/passwd", "C:/Windows", "..\\..\\x"])
def test_path_traversal_rejected(tmp_path, bad):
    with pytest.raises(UnsafePathError):
        safe_join(tmp_path, bad)


def test_safe_join_allows_inside(tmp_path):
    assert safe_join(tmp_path, "a/b.py") == (tmp_path / "a" / "b.py").resolve()


def test_mask_secret():
    assert "Pr0****" in mask_secret('ADMIN_PASSWORD = "Pr0d-Admin-P4ssw0rd"')
    assert mask_secret("key=abcdef123456", "abcdef123456") == "key=abc****"


def test_signed_webhook_accepted_unsigned_rejected():
    body = json.dumps({"action": "opened"}).encode()
    sig = "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    assert verify_signature("s3cret", body, sig)
    assert not verify_signature("s3cret", body, "")
    assert not verify_signature("s3cret", body + b" ", sig)
    assert not verify_signature("", body, sig)


def test_dedupe_delivery():
    d = DeliveryDeduper()
    assert d.first_time("abc") and not d.first_time("abc")


def test_parse_pull_request_filters_actions():
    payload = {"action": "closed", "pull_request": {}, "repository": {}}
    assert parse_pull_request(payload) is None
    payload = {"action": "opened", "pull_request": {"number": 3, "head": {"sha": "abc"}},
               "repository": {"owner": {"login": "me"}, "name": "demo", "clone_url": "https://github.com/me/demo.git",
                              "full_name": "me/demo"}}
    assert parse_pull_request(payload)["head_sha"] == "abc"
