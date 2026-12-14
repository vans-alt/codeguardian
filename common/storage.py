"""Report storage: Azure Blob Storage in Azure, a local folder in development."""
from __future__ import annotations

from pathlib import Path

from .config import get_credential, get_settings
from .security import safe_join

CONTENT_TYPES = {".html": "text/html; charset=utf-8", ".pdf": "application/pdf", ".json": "application/json"}


def _container():
    from azure.storage.blob import BlobServiceClient

    s = get_settings()
    if s.blob_connection_string:  # key-based access, when roles cannot be assigned
        svc = BlobServiceClient.from_connection_string(s.blob_connection_string)
    else:
        svc = BlobServiceClient(account_url=s.blob_account_url, credential=get_credential())
    return svc.get_container_client(s.report_container)


def _local_dir(scan_id: str) -> Path:
    return safe_join(Path(get_settings().local_data_dir).resolve() / "reports", scan_id)


def _use_blob() -> bool:
    s = get_settings()
    return bool(s.blob_account_url or s.blob_connection_string)


def save_report_files(scan_id: str, files: dict[str, bytes]) -> list[str]:
    if _use_blob():
        from azure.storage.blob import ContentSettings

        cc = _container()
        for name, data in files.items():
            ctype = CONTENT_TYPES.get(Path(name).suffix, "application/octet-stream")
            cc.upload_blob(f"{scan_id}/{name}", data, overwrite=True, content_settings=ContentSettings(content_type=ctype))
    else:
        d = _local_dir(scan_id)
        d.mkdir(parents=True, exist_ok=True)
        for name, data in files.items():
            (d / name).write_bytes(data)
    return list(files)


def read_report_file(scan_id: str, name: str) -> bytes | None:
    try:
        if _use_blob():
            return _container().download_blob(f"{scan_id}/{name}").readall()
        p = _local_dir(scan_id) / name
        return p.read_bytes() if p.exists() else None
    except Exception:
        return None


def report_links(scan_id: str) -> dict[str, str]:
    base = get_settings().public_base_url
    return {k: f"{base}/reports/{scan_id}/report.{k}" for k in ("html", "pdf", "json")}
