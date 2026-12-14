"""Path safety and secret masking helpers."""
from __future__ import annotations

import re
from pathlib import Path


class UnsafePathError(ValueError):
    pass


def safe_join(root: Path | str, rel: str) -> Path:
    """Join rel onto root and refuse anything that escapes root (path traversal)."""
    root_p = Path(root).resolve()
    if rel is None:
        raise UnsafePathError("empty path")
    rel = str(rel).replace("\\", "/")
    if rel.startswith("/") or re.match(r"^[A-Za-z]:", rel):
        raise UnsafePathError("absolute paths are not allowed")
    p = (root_p / rel).resolve()
    if p != root_p and root_p not in p.parents:
        raise UnsafePathError("path outside workspace")
    return p


_QUOTED = re.compile(r"""(['"])([^'"\n]{6,})\1""")


def mask_secret(text: str, secret: str | None = None) -> str:
    """Mask a known secret, or every long quoted literal, keeping 3 characters."""
    if not text:
        return text
    if secret and len(secret) >= 4:
        return text.replace(secret, secret[:3] + "****")
    return _QUOTED.sub(lambda m: f"{m.group(1)}{m.group(2)[:3]}****{m.group(1)}", text)
