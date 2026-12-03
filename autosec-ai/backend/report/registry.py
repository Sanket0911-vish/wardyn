"""Small on-disk registry for immutable report snapshots."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from loguru import logger


def registry_path(data_dir: Path) -> Path:
    return Path(data_dir) / "report_registry.json"


def load(data_dir: Path) -> dict:
    path = registry_path(data_dir)
    try:
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
    except Exception as exc:
        logger.warning(f"[report] Could not read registry: {exc}")
    return {}


def record(
    data_dir: Path,
    path: Path,
    *,
    scan_id: str,
    owner_id: str,
    version: str,
    report_type: str,
    generated_at: str,
    finding_count: int,
) -> dict:
    """Register a generated snapshot and return its entry."""
    path = Path(path)
    entry = {
        "report_id": path.stem,
        "scan_id": scan_id,
        "owner_id": owner_id,
        "version": version,
        "report_type": report_type,
        "generated_at": generated_at,
        "file_name": path.name,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "finding_count": finding_count,
    }
    registry = load(data_dir)
    registry[entry["report_id"]] = entry
    try:
        Path(data_dir).mkdir(parents=True, exist_ok=True)
        registry_path(data_dir).write_text(
            json.dumps(registry, indent=2), encoding="utf-8"
        )
    except Exception as exc:
        logger.warning(f"[report] Could not persist registry: {exc}")
    return entry
